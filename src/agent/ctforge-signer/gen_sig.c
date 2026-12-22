// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Generate a signature for an eBPF program along with appending
 * map hashes as signed attributes
 *
 * Copyright © 2025      Microsoft Corporation.
 *
 * Authors: Blaise Boscaccy <bboscaccy@linux.microsoft.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * as published by the Free Software Foundation; either version 2.1
 * of the licence, or (at your option) any later version.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <err.h>

#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/objects.h>
#include <openssl/asn1.h>
#include <openssl/opensslv.h>
#include <openssl/bio.h>

#if OPENSSL_VERSION_MAJOR >= 3
# define USE_PKCS11_PROVIDER
# include <openssl/provider.h>
# include <openssl/store.h>
#else
# if !defined(OPENSSL_NO_ENGINE) && !defined(OPENSSL_NO_DEPRECATED_3_0)
#  define USE_PKCS11_ENGINE
#  include <openssl/engine.h>
# endif
#endif

#include "ctforge.h"

/*
 * OpenSSL error-dump helpers, from the kernel's scripts/ssl-common.h
 * (LGPL-2.1+), so this tool stays self-contained within ctforge and
 * carries no dependency on scripts/ headers. One local change: the
 * error banner names this file instead of the kernel's "main.c".
 */
static void drain_openssl_errors(int l, int silent)
{
	const char *file;
	char buf[120];
	int e, line;

	if (ERR_peek_error() == 0)
		return;
	if (!silent)
		fprintf(stderr, "At gen_sig.c:%d:\n", l);

	while ((e = ERR_peek_error_line(&file, &line))) {
		ERR_error_string(e, buf);
		if (!silent)
			fprintf(stderr, "- SSL %s: %s:%d\n", buf, file, line);
		ERR_get_error();
	}
}

#define ERR(cond, fmt, ...)				\
	do {						\
		bool __cond = (cond);			\
		drain_openssl_errors(__LINE__, 0);	\
		if (__cond) {				\
			errx(1, fmt, ## __VA_ARGS__);	\
		}					\
	} while (0)

#define SHA256_LEN 32
#define BUF_SIZE   (1 << 15) // 32 KiB
#define MAX_HASHES 64

struct hash_spec {
	char *file;
};

/*
 * Hornet map attribute, encoded by hand as DER:
 *
 *	MAP_SET ::= SEQUENCE {			tag 0x30
 *	    maps SET OF HORNET_MAP		tag 0x31
 *	}
 *	HORNET_MAP ::= SEQUENCE {		tag 0x30
 *	    index INTEGER,			tag 0x02
 *	    hash  OCTET STRING			tag 0x04
 *	}
 *
 * The OpenSSL ASN.1 template machinery (ASN1_SEQUENCE and
 * friends) was dropped: it fundamentally requires new typedefs,
 * which the project style rules reject. The wire format is fixed
 * (SHA-256 hashes, one entry per --add-hash), so the encoding is
 * emitted directly below. Entries carry ascending indices, which
 * is also the canonical SET OF ordering, so the output is
 * byte-identical to what the macro machinery produced.
 */

/* one HORNET_MAP: SEQUENCE header + INTEGER + OCTET STRING header + hash */
#define MAP_ENTRY_LEN (2 + 3 + 2 + SHA256_LEN)

struct hornet_map {
	unsigned char enc[MAP_ENTRY_LEN];
};

/* size of the DER definite-length field for len */
static size_t der_len_size(size_t len)
{
	size_t n = 0;

	if (len < 0x80)
		return 1;
	while (len) {
		n++;
		len >>= 8;
	}
	return 1 + n;
}

static int der_put_len(unsigned char **p, const unsigned char *end, size_t len)
{
	unsigned char tmp[sizeof(size_t)];
	int n = 0;

	if (len < 0x80) {
		if (*p >= end)
			return -1;
		*(*p)++ = (unsigned char)len;
		return 0;
	}
	while (len) {
		tmp[n++] = (unsigned char)(len & 0xff);
		len >>= 8;
	}
	if (*p + 1 + n > end)
		return -1;
	*(*p)++ = (unsigned char)(0x80 | n);
	while (n > 0) {
		n--;
		*(*p)++ = tmp[n];
	}
	return 0;
}

/* write tag + definite length for len */
static int der_put_tlv(unsigned char **p, const unsigned char *end,
		       unsigned char tag, size_t len)
{
	if (*p >= end)
		return -1;
	*(*p)++ = tag;
	return der_put_len(p, end, len);
}

/* encode one HORNET_MAP: SEQUENCE { INTEGER index, OCTET STRING hash } */
static int map_entry_encode(struct hornet_map *m, int index,
			    const unsigned char hash[SHA256_LEN])
{
	/* index is bounded by the maps[] array and stays below 0x80,
	 * which keeps the INTEGER in its single-byte minimal form
	 */
	if (index < 0 || index >= MAX_HASHES)
		return -1;

	/* 3-byte INTEGER, then OCTET STRING header + hash */
	m->enc[0] = 0x30;
	m->enc[1] = (unsigned char)(3 + 2 + SHA256_LEN);
	m->enc[2] = 0x02;
	m->enc[3] = 0x01;
	m->enc[4] = (unsigned char)index;
	m->enc[5] = 0x04;
	m->enc[6] = (unsigned char)SHA256_LEN;
	memcpy(m->enc + 7, hash, SHA256_LEN);
	return 0;
}

/* DER-encode the whole MAP_SET; the caller frees *der with OPENSSL_free */
static int map_set_der(const struct hornet_map *maps, int count,
		       unsigned char **der, int *der_len)
{
	unsigned char *buf, *p;
	const unsigned char *end;
	size_t set_len, seq_len, total;
	int i;

	set_len = (size_t)count * MAP_ENTRY_LEN;
	seq_len = 1 + der_len_size(set_len) + set_len;
	total = 1 + der_len_size(seq_len) + seq_len;

	buf = OPENSSL_malloc(total);
	if (!buf)
		return -1;

	p = buf;
	end = buf + total;
	if (der_put_tlv(&p, end, 0x30, seq_len) ||
	    der_put_tlv(&p, end, 0x31, set_len)) {
		OPENSSL_free(buf);
		return -1;
	}
	for (i = 0; i < count; i++) {
		if ((size_t)(end - p) < MAP_ENTRY_LEN) {
			OPENSSL_free(buf);
			return -1;
		}
		memcpy(p, maps[i].enc, MAP_ENTRY_LEN);
		p += MAP_ENTRY_LEN;
	}

	*der = buf;
	*der_len = (int)total;
	return 0;
}

#define DIE(...)							\
	do {								\
		fprintf(stderr, __VA_ARGS__);				\
		fputc('\n', stderr);					\
		exit(EXIT_FAILURE);					\
	} while (0)

static BIO *bio_open_wr(const char *path)
{
	BIO *b = BIO_new_file(path, "wb");

	if (!b) {
		perror(path);
		ERR_print_errors_fp(stderr);
		exit(EXIT_FAILURE);
	}
	return b;
}

static void usage(void)
{
	fprintf(stderr,
		"Usage:\n"
		"  ctforge-signer hornet -hash_algo ALG -i SKEL.H -cert CRT -key KEY\n"
		"     [-pass PASS] -emit-c -out SIG.C\n"
		"  ctforge-signer hornet -hash_algo ALG -data CONTENT.BIN\n"
		"     [--add-hash FILE ...] [-pass PASS] -cert CRT -key KEY -out OUT.P7B\n"
		"\n"
		"Options:\n"
		"  -i SKEL.H        decode loader insns/data from a skeleton header:\n"
		"                   the insns become the signed content, the data\n"
		"                   blob hash rides as hornet map entry 0\n"
		"  -emit-c          write generated C source (ctforge_get_hornet_sig())\n"
		"                   instead of raw DER\n"
		"  -data FILE       sign FILE as the content (raw blob mode)\n"
		"  --add-hash FILE  append sha256(FILE) to the map set attribute\n"
		"  --add-skip-check append an all-zero map entry; the kernel compares\n"
		"                   it for real (BADSIG) - upstream relic, do not use\n"
		"  -hash_algo ALG   content digest (sm3 in this tree)\n"
		"  -cert CRT        signer certificate (SM2 pair)\n"
		"  -key KEY         signer private key\n"
		"  -pass PASS       private key passphrase\n"
		"  -out FILE        output path (.c source with -emit-c, DER otherwise)\n"
		"\n"
		"Examples (paths relative to the security/ctforge tree root):\n"
		"  # primary form: sign straight from a module skeleton, emit C source\n"
		"  ctforge-signer/ctforge-signer hornet -hash_algo sm3 \\\n"
		"     -i payload-ebpf/banopen/build/banopen_skel.h \\\n"
		"     -cert ../certs/sign-ebpf-key/bpf-sm3.crt \\\n"
		"     -key ../certs/sign-ebpf-key/bpf-sm3.key \\\n"
		"     -emit-c -o payload-ebpf/banopen/build/banopen_hornet_sig.c\n"
		"\n"
		"  # raw mode: sign pre-extracted blobs, embed the data blob hash\n"
		"  ctforge-signer/ctforge-signer hornet -hash_algo sm3 -data insn.bin \\\n"
		"     --add-hash data.bin -cert ../certs/sign-ebpf-key/bpf-sm3.crt \\\n"
		"     -key ../certs/sign-ebpf-key/bpf-sm3.key -out hornet.p7b\n");
}

static const char *key_pass;

static int pem_pw_cb(char *buf, int len, int w, void *v)
{
	int pwlen;

	(void)w;
	(void)v;
	if (!key_pass)
		return -1;

	pwlen = strlen(key_pass);
	if (pwlen >= len)
		return -1;

	memcpy(buf, key_pass, pwlen + 1);

	key_pass = NULL;

	return pwlen;
}

static EVP_PKEY *read_private_key(const char *private_key_name)
{
	EVP_PKEY *private_key;
	BIO *b;

	b = BIO_new_file(private_key_name, "rb");
	ERR(!b, "%s", private_key_name);
	private_key = PEM_read_bio_PrivateKey(b, NULL, pem_pw_cb,
					      NULL);
	ERR(!private_key, "%s", private_key_name);
	BIO_free(b);

	return private_key;
}

static X509 *read_x509(const char *x509_name)
{
	unsigned char buf[2];
	X509 *x509;
	BIO *b;
	int n;

	b = BIO_new_file(x509_name, "rb");
	ERR(!b, "%s", x509_name);

	/* Look at the first two bytes of the file to determine the encoding */
	n = BIO_read(b, buf, 2);
	if (n != 2) {
		if (BIO_should_retry(b)) {
			fprintf(stderr, "%s: Read wanted retry\n", x509_name);
			exit(1);
		}
		if (n >= 0) {
			fprintf(stderr, "%s: Short read\n", x509_name);
			exit(1);
		}
		ERR(1, "%s", x509_name);
	}

	ERR(BIO_reset(b) != 0, "%s", x509_name);

	if (buf[0] == 0x30 && buf[1] >= 0x81 && buf[1] <= 0x84)
		/* Assume raw DER encoded X.509 */
		x509 = d2i_X509_bio(b, NULL);
	else
		/* Assume PEM encoded X.509 */
		x509 = PEM_read_bio_X509(b, NULL, NULL, NULL);

	BIO_free(b);
	ERR(!x509, "%s", x509_name);

	return x509;
}

static int sha256(const char *path, unsigned char out[SHA256_LEN], unsigned int *out_len)
{
	FILE *f;
	int rc;
	EVP_MD_CTX *ctx;
	unsigned char buf[BUF_SIZE];
	size_t n;
	unsigned int mdlen = 0;

	if (!path || !out)
		return -1;

	f = fopen(path, "rb");
	if (!f) {
		perror("fopen");
		return -2;
	}

	ERR_load_crypto_strings();

	ctx = EVP_MD_CTX_new();
	if (!ctx) {
		rc = -4;
		goto done;
	}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	if (EVP_DigestInit_ex2(ctx, EVP_sha256(), NULL) != 1) {
		rc = -5;
		goto done;
	}
#else
	if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
		rc = -5;
		goto done;
	}
#endif
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
		if (EVP_DigestUpdate(ctx, buf, n) != 1) {
			rc = -6;
			goto done;
		}
	}
	if (ferror(f)) {
		rc = -7;
		goto done;
	}

	if (EVP_DigestFinal_ex(ctx, out, &mdlen) != 1) {
		rc = -8;
		goto done;
	}
	if (mdlen != SHA256_LEN) {
		rc = -9;
		goto done;
	}

	if (out_len)
		*out_len = mdlen;
	rc = 0;

done:
	EVP_MD_CTX_free(ctx);
	fclose(f);
	ERR_free_strings();
	return rc;
}

/* SHA-256 over a memory buffer */
static int sha256_buf(const void *buf, size_t len,
		      unsigned char out[SHA256_LEN])
{
	unsigned int mdlen = 0;

	if (EVP_Digest(buf, len, out, &mdlen, EVP_sha256(), NULL) != 1)
		return -1;
	if (mdlen != SHA256_LEN)
		return -1;
	return 0;
}

static int is_sm2_key(EVP_PKEY *pkey)
{
#if OPENSSL_VERSION_MAJOR >= 3
	return EVP_PKEY_is_a(pkey, "SM2");
#else
	return EVP_PKEY_id(pkey) == EVP_PKEY_SM2;
#endif
}

static int sm2_resign_attrs_no_z(CMS_SignerInfo *si, EVP_PKEY *pkey,
				  const EVP_MD *md)
{
	EVP_MD_CTX *mctx = EVP_MD_CTX_new();
	EVP_PKEY_CTX *pctx = NULL;
	unsigned char attr_digest[EVP_MAX_MD_SIZE];
	unsigned int attr_digest_len;
	unsigned char *abuf = NULL;
	int alen;
	unsigned char *sig = NULL;
	size_t siglen;
	int num_attrs;
	int j;
	unsigned char *p;
	int r = 0;

	if (mctx == NULL)
		return 0;

	num_attrs = CMS_signed_get_attr_count(si);
	if (num_attrs < 0) {
		EVP_MD_CTX_free(mctx);
		return 0;
	}

	int content_len = 0;

	for (j = 0; j < num_attrs; j++) {
		X509_ATTRIBUTE *attr = CMS_signed_get_attr(si, j);

		content_len += i2d_X509_ATTRIBUTE(attr, NULL);
	}

	alen = ASN1_object_size(1, content_len, V_ASN1_SET);

	abuf = OPENSSL_malloc(alen);
	if (!abuf)
		goto err;

	p = abuf;
	ASN1_put_object(&p, 1, content_len, V_ASN1_SET, V_ASN1_UNIVERSAL);

	for (j = 0; j < num_attrs; j++) {
		X509_ATTRIBUTE *attr = CMS_signed_get_attr(si, j);

		i2d_X509_ATTRIBUTE(attr, &p);
	}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	if (EVP_DigestInit_ex2(mctx, md, NULL) != 1)
		goto err;
#else
	if (EVP_DigestInit_ex(mctx, md, NULL) != 1)
		goto err;
#endif

	if (EVP_DigestUpdate(mctx, abuf, alen) != 1)
		goto err;

	if (EVP_DigestFinal_ex(mctx, attr_digest, &attr_digest_len) != 1)
		goto err;

	siglen = EVP_PKEY_get_size(pkey);
	sig = OPENSSL_malloc(siglen);
	if (sig == NULL)
		goto err;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	pctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
#else
	pctx = EVP_PKEY_CTX_new(pkey);
#endif
	if (pctx == NULL)
		goto err;

	if (EVP_PKEY_sign_init(pctx) <= 0)
		goto err;
	if (EVP_PKEY_CTX_set_signature_md(pctx, md) <= 0)
		goto err;
	if (EVP_PKEY_sign(pctx, sig, &siglen, attr_digest, attr_digest_len) <= 0)
		goto err;

	ASN1_STRING_set0(CMS_SignerInfo_get0_signature(si), sig, siglen);
	sig = NULL;

	r = 1;

err:
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_CTX_free(pctx);
	OPENSSL_free(abuf);
	OPENSSL_free(sig);
	return r;
}

/*
 * Entry point of the "ctforge-signer hornet" subcommand. argv[0] is the
 * subcommand name, options start at argv[1].
 */
int gen_sig_main(int argc, char **argv)
{
	const char *cert_path = NULL;
	const char *key_path = NULL;
	const char *data_path = NULL;
	const char *out_path = NULL;
	const char *hash_algo = NULL;
	const char *skel_path = NULL;

	X509 *signer;
	EVP_PKEY *pkey;
	BIO *data_in;
	CMS_ContentInfo *cms_out;
	const EVP_MD *digest_algo;
	struct hash_spec hashes[MAX_HASHES];
	int hash_count = 0;
	int flags;
	CMS_SignerInfo *si;
	struct hornet_map maps[MAX_HASHES];
	unsigned char hash_buffer[SHA256_LEN];
	unsigned int hash_len;
	ASN1_OBJECT *oid;
	unsigned char *der = NULL;
	int der_len;
	int err;
	BIO *b_out = NULL;
	BIO *mem_out = NULL;
	unsigned char *cms_der = NULL;
	unsigned char *skel_hdr = NULL;
	unsigned char *skel_insns = NULL;
	unsigned char *skel_data = NULL;
	size_t skel_hdr_len = 0;
	size_t skel_insns_len = 0;
	size_t skel_data_len = 0;
	int emit_c = 0;
	int nmaps = 0;
	int i;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-cert") && i+1 < argc)
			cert_path = argv[++i];
		else if (!strcmp(argv[i], "-data") && i+1 < argc)
			data_path = argv[++i];
		else if (!strcmp(argv[i], "-key") && i+1 < argc)
			key_path  = argv[++i];
		else if (!strcmp(argv[i], "-pass") && i+1 < argc)
			key_pass  = argv[++i];
		else if (!strcmp(argv[i], "-out") && i+1 < argc)
			out_path  = argv[++i];
		else if (!strcmp(argv[i], "-hash_algo") && i+1 < argc)
			hash_algo  = argv[++i];
		else if (!strcmp(argv[i], "--add-skip-check")) {
			if (hash_count >= MAX_HASHES)
				DIE("too many hash entries (max %d)",
				    MAX_HASHES);
			hashes[hash_count++].file = NULL;
		} else if (!strcmp(argv[i], "--add-hash") && i+1 < argc) {
			if (hash_count >= MAX_HASHES)
				DIE("too many hash entries (max %d)",
				    MAX_HASHES);
			hashes[hash_count++].file = argv[++i];
		} else if (!strcmp(argv[i], "-i") && i+1 < argc) {
			skel_path = argv[++i];
		} else if (!strcmp(argv[i], "-emit-c")) {
			emit_c = 1;
		} else {
			usage();
			return EXIT_FAILURE;
		}
	}

	if (!cert_path || !key_path || !out_path || !hash_algo ||
	    (!data_path && !skel_path) || (data_path && skel_path)) {
		usage();
		return EXIT_FAILURE;
	}

	/* the skeleton data blob takes one map slot of its own */
	if (hash_count + (skel_path ? 1 : 0) > MAX_HASHES)
		DIE("too many hash entries (max %d)", MAX_HASHES);

	OpenSSL_add_all_algorithms();
	ERR_load_crypto_strings();

	signer = read_x509(cert_path);
	if (!signer) {
		ERR_print_errors_fp(stderr);
		DIE("Load cert failed");
	}

	pkey = read_private_key(key_path);
	if (!pkey) {
		ERR_print_errors_fp(stderr);
		DIE("Load key failed");
	}

	if (skel_path) {
		/* decode the loader blob from the skeleton header: the
		 * instructions are the signed content, the data blob
		 * hash rides as hornet map entry 0
		 */
		skel_hdr = load_file((char *)skel_path, &skel_hdr_len);
		if (!skel_hdr)
			DIE("cannot read skeleton header %s", skel_path);

		skel_insns = decode_skel_array((const char *)skel_hdr,
					       "insns", &skel_insns_len);
		if (!skel_insns)
			DIE("decode loader insns from %s failed", skel_path);

		skel_data = decode_skel_array((const char *)skel_hdr,
					      "data", &skel_data_len);
		if (!skel_data)
			DIE("decode loader data from %s failed", skel_path);

		data_in = BIO_new_mem_buf(skel_insns, (int)skel_insns_len);
	} else {
		data_in = BIO_new_file(data_path, "rb");
	}
	if (!data_in) {
		ERR_print_errors_fp(stderr);
		DIE("Load data failed");
	}

	cms_out = CMS_sign(NULL, NULL, NULL, NULL,
			   CMS_NOCERTS | CMS_PARTIAL | CMS_BINARY | CMS_DETACHED | CMS_STREAM);

	if (!cms_out) {
		ERR_print_errors_fp(stderr);
		DIE("create cms failed");
	}

	flags = CMS_NOCERTS | CMS_PARTIAL | CMS_BINARY | CMS_NOSMIMECAP | CMS_DETACHED;

	digest_algo = EVP_get_digestbyname(hash_algo);
	ERR(!digest_algo, "EVP_get_digestbyname");

	si = CMS_add1_signer(cms_out, signer, pkey, digest_algo, flags);
	if (!si)
		DIE("add signer failed");

	if (skel_path) {
		if (sha256_buf(skel_data, skel_data_len, hash_buffer))
			DIE("hash loader data blob failed");
		if (map_entry_encode(&maps[nmaps], nmaps, hash_buffer))
			DIE("encode hornet map entry failed");
		nmaps++;
	}

	for (i = 0; i < hash_count; i++) {
		if (hashes[i].file) {
			if (sha256(hashes[i].file, hash_buffer, &hash_len))
				DIE("hash %s failed", hashes[i].file);
		} else {
			memset(hash_buffer, 0, SHA256_LEN);
			hash_len = SHA256_LEN;
		}
		if (map_entry_encode(&maps[nmaps], nmaps, hash_buffer))
			DIE("encode hornet map entry failed");
		nmaps++;
	}

	oid = OBJ_txt2obj("2.25.316487325684022475439036912669789383960", 1);
	if (!oid) {
		ERR_print_errors_fp(stderr);
		DIE("create oid failed");
	}

	if (map_set_der(maps, nmaps, &der, &der_len))
		DIE("encode hornet map set failed");
	if (!CMS_signed_add1_attr_by_OBJ(si, oid, V_ASN1_SEQUENCE, der, der_len))
		DIE("add hornet map attribute failed");

	err = CMS_final(cms_out, data_in, NULL, CMS_NOCERTS | CMS_BINARY);
	if (err == 0) {
		ERR_print_errors_fp(stderr);
		DIE("CMS_final failed");
	}

	if (is_sm2_key(pkey)) {
		if (!sm2_resign_attrs_no_z(si, pkey, digest_algo))
			DIE("sm2 resign without z digest failed");
	}

	ASN1_OBJECT_free(oid);
	OPENSSL_free(der);

	if (emit_c) {
		long der_size;
		size_t cms_der_len;

		/* serialize to memory first so an empty result (the
		 * silent i2d failure seen with buggy OpenSSL builds)
		 * is caught before it becomes an empty C array
		 */
		mem_out = BIO_new(BIO_s_mem());
		if (!mem_out)
			DIE("alloc memory BIO failed");
		if (!i2d_CMS_bio_stream(mem_out, cms_out, NULL, 0))
			DIE("serialize CMS failed");
		der_size = BIO_get_mem_data(mem_out, &cms_der);
		if (der_size <= 0)
			DIE("empty CMS output");
		cms_der_len = (size_t)der_size;

		if (emit_sig_source(out_path, cms_der, cms_der_len,
				    "ctforge_hornet_sig",
				    "ctforge_get_hornet_sig", "hornet",
				    "HORNET PKCS#7 over loader instructions; blob hash is signed"))
			DIE("write %s failed", out_path);
	} else {
		/* bio_open_wr never returns NULL: it exits on
		 * failure, so the call needs no check here.
		 */
		b_out = bio_open_wr(out_path);

		if (!i2d_CMS_bio_stream(b_out, cms_out, NULL, 0))
			DIE("write CMS output failed");
	}

	BIO_free(data_in);
	BIO_free(b_out);
	BIO_free(mem_out);
	free(skel_hdr);
	free(skel_insns);
	free(skel_data);
	CMS_ContentInfo_free(cms_out);
	X509_free(signer);
	EVP_PKEY_free(pkey);
	EVP_cleanup();
	ERR_free_strings();
	return 0;
}
