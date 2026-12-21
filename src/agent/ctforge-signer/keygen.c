// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ctforge-signer keygen: generate a fresh SM2 key pair.
 *
 * Outputs (in the directory given with -o):
 *   private.pem  - PKCS#8 SM2 private key ("BEGIN PRIVATE KEY",
 *                  openssl genpkey -algorithm SM2 compatible)
 *   public.pem   - PEM public key (openssl pkey -pubout compatible)
 *
 * With -c the emitted default_key_snippet.c is the rotation artifact
 * for the compiled-in keys: the new pair as PEM string constants
 * (for ctforge-signer/default_key.c) plus the raw public point array
 * (for common/signature.c, the built-in trust anchor). Paste both
 * sections, rebuild the signer and the daemon, and the new pair is
 * live everywhere.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "ctforge.h"

/* Self-test message for the new-pair sign/verify roundtrip */
#define KEYGEN_TEST_MESSAGE "Hello, CTyunOS 4 SM2 Algorithm"

/* SM2 uncompressed public point: 0x04 || X || Y */
#define SM2_PUB_RAW_LEN 65

static void usage(void)
{
	printf("Usage:\n");
	printf("  ctforge-signer keygen [-o OUTDIR] [-c] [-t TYPE]\n");
	printf("     generate an SM2 key pair (private.pem, public.pem)\n");
	printf("\n");
	printf("  -o OUTDIR  output directory, created if missing\n");
	printf("             (single level; default: current directory)\n");
	printf("  -c         also emit the rotation snippet for the\n");
	printf("             compiled-in keys\n");
	printf("  -t TYPE    key domain: 'default' (CTFORGED payload pair,\n");
	printf("             ebpf .so + script payloads) or 'kmod'\n");
	printf("             (kernel-module payload pair)\n");
	printf("\n");
	printf("Examples (paths relative to the security/ctforge tree root):\n");
	printf("  # generate a fresh pair\n");
	printf("  ctforge-signer/ctforge-signer keygen -o /tmp/newkey\n");
	printf("\n");
	printf("  # rotate the compiled-in CTFORGED pair\n");
	printf("  ctforge-signer/ctforge-signer keygen -o /tmp/newkey -c\n");
	printf("  # paste Section 1 of /tmp/newkey/default_key_snippet.c into\n");
	printf("  # ctforge-signer/default_key.c and Section 2 into\n");
	printf("  # common/signature.c, then rebuild the signer and daemon\n");
	printf("\n");
	printf("  # rotate the kmod-domain pair (kernel-module payloads)\n");
	printf("  ctforge-signer/ctforge-signer keygen -o /tmp/kmodkey -c -t kmod\n");
	printf("  # paste the sections of default_kmod_key_snippet.c into\n");
	printf("  # the kmod arrays of ctforge-signer/default_key.c and the\n");
	printf("  # sm2_kmod_public_key[] anchor of common/signature.c\n");
}

static EVP_PKEY *generate_sm2_pair(void)
{
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;

	ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, NULL);
	if (!ctx)
		goto out;
	if (EVP_PKEY_keygen_init(ctx) <= 0)
		goto out;
	if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
		pkey = NULL;
out:
	EVP_PKEY_CTX_free(ctx);
	return pkey;
}

/* Private-key material: create the file with mode 0600 from the
 * start (open with O_CREAT applies the mode atomically), so there
 * is no umask-dependent exposure window before a chmod.
 */
static FILE *open_private_out(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	FILE *fp;

	if (fd < 0) {
		pr_err("cannot open %s for writing: %s", path,
		       strerror(errno));
		return NULL;
	}
	(void)fchmod(fd, 0600);
	fp = fdopen(fd, "w");
	if (!fp) {
		pr_err("fdopen %s failed: %s", path, strerror(errno));
		close(fd);
		return NULL;
	}
	return fp;
}

static int write_private_pem(EVP_PKEY *pkey, const char *path)
{
	FILE *fp = open_private_out(path);

	if (!fp)
		return -1;
	if (!PEM_write_PrivateKey(fp, pkey, NULL, NULL, 0, NULL, NULL)) {
		pr_err("failed to write private key PEM");
		fclose(fp);
		return -1;
	}
	fclose(fp);
	return 0;
}

static int write_public_pem(EVP_PKEY *pkey, const char *path)
{
	FILE *fp = fopen(path, "w");

	if (!fp) {
		pr_err("cannot open %s for writing: %s", path,
		       strerror(errno));
		return -1;
	}
	fchmod(fileno(fp), 0644);
	if (!PEM_write_PUBKEY(fp, pkey)) {
		pr_err("failed to write public key PEM");
		fclose(fp);
		return -1;
	}
	fclose(fp);
	return 0;
}

/* Extracts the uncompressed public point from @pkey. */
static int get_pub_raw(EVP_PKEY *pkey, unsigned char *raw, size_t *len)
{
	size_t need = 0;

	if (!EVP_PKEY_get_octet_string_param(pkey,
					     OSSL_PKEY_PARAM_PUB_KEY,
					     NULL, 0, &need) ||
	    need != SM2_PUB_RAW_LEN)
		return -1;
	if (!EVP_PKEY_get_octet_string_param(pkey,
					     OSSL_PKEY_PARAM_PUB_KEY,
					     raw, SM2_PUB_RAW_LEN, len))
		return -1;
	return *len == SM2_PUB_RAW_LEN ? 0 : -1;
}

static void emit_byte_array(FILE *fp, const char *decl, const char *len_decl,
			    const unsigned char *buf, size_t len)
{
	size_t i;

	fprintf(fp, "%s = {\n\t", decl);
	for (i = 0; i < len; i++) {
		fprintf(fp, "0x%02x", buf[i]);
		if (i + 1 < len)
			fprintf(fp, ", ");
		if ((i + 1) % 12 == 0 && i + 1 < len)
			fprintf(fp, "\n\t");
	}
	fprintf(fp, "\n};\n\n");
	fprintf(fp, "%s = %zuU;\n\n", len_decl, len);
}

/* Emits one PEM file as a C string array body. */
static int emit_pem_array(FILE *out, const char *var_name,
			  const char *pem_path)
{
	char line[512];
	FILE *in = fopen(pem_path, "r");

	if (!in) {
		pr_err("cannot read %s", pem_path);
		return -1;
	}
	fprintf(out, "\nstatic const char %s[] =\n", var_name);
	while (fgets(line, sizeof(line), in)) {
		line[strcspn(line, "\n")] = '\0';
		fprintf(out, "\t\"%s\\n\"\n", line);
	}
	fprintf(out, ";\n");
	fclose(in);
	return 0;
}

/*
 * The tree carries two key domains: the CTFORGED pair (ebpf .so
 * and script payloads, anchor sm2_public_key[]) and the kmod pair
 * (kernel-module payloads, anchor sm2_kmod_public_key[]). A
 * leaked or default-signing CTFORGED key must never be able to
 * mint kernel-code payloads, so the two domains never share keys.
 */
struct keygen_domain {
	const char *name;
	const char *priv_var;
	const char *pub_var;
	const char *anchor_var;
	const char *anchor_len_var;
	const char *snippet_file;
	const char *desc;
};

static const struct keygen_domain keygen_domains[] = {
	{ "default", "default_private_pem", "default_public_pem",
	  "sm2_public_key", "sm2_public_key_len",
	  "default_key_snippet.c", "CTFORGED payload pair" },
	{ "kmod", "default_kmod_private_pem", "default_kmod_public_pem",
	  "sm2_kmod_public_key", "sm2_kmod_public_key_len",
	  "default_kmod_key_snippet.c", "kernel-module payload pair" },
};

/*
 * Emits the rotation snippet for the compiled-in keys of one
 * domain:
 *   Section 1: the new pair as PEM string constants, for the
 *              matching arrays in ctforge-signer/default_key.c
 *   Section 2: the raw public point array, for the domain's
 *              trust anchor in common/signature.c
 */
static int emit_c_snippet(const char *path, const struct keygen_domain *dom,
			  const char *priv_pem_path, const char *pub_pem_path,
			  const unsigned char *pub_raw)
{
	char decl[128], len_decl[128];

	/* The snippet embeds the private key PEM, so it is private
	 * material too: write it with mode 0600 from the start
	 */
	FILE *out = open_private_out(path);

	if (!out)
		return -1;
	fprintf(out, "/* Generated by ctforge-signer keygen -c -t %s.\n",
		dom->name);
	fprintf(out, " * Rotation snippet for the compiled-in keys (%s).\n",
		dom->desc);
	fprintf(out, " */\n");
	fprintf(out, "\n/* Section 1: ctforge-signer/default_key.c\n");
	fprintf(out, " * Replace the %s and %s arrays\n",
		dom->priv_var, dom->pub_var);
	fprintf(out, " * with the ones below.\n");
	fprintf(out, " */\n");
	if (emit_pem_array(out, dom->priv_var, priv_pem_path) ||
	    emit_pem_array(out, dom->pub_var, pub_pem_path)) {
		fclose(out);
		return -1;
	}
	fprintf(out, "\n/* Section 2: common/signature.c\n");
	fprintf(out, " * Replace the %s[] array and\n", dom->anchor_var);
	fprintf(out, " * its length constant %s with the ones below.\n",
		dom->anchor_len_var);
	fprintf(out, " */\n");
	snprintf(decl, sizeof(decl), "static const unsigned char %s[]",
		 dom->anchor_var);
	snprintf(len_decl, sizeof(len_decl), "static const size_t %s",
		 dom->anchor_len_var);
	emit_byte_array(out, decl, len_decl, pub_raw, SM2_PUB_RAW_LEN);
	fclose(out);
	return 0;
}

int keygen_main(int argc, char **argv)
{
	const struct keygen_domain *dom = &keygen_domains[0];
	const char *out_dir = NULL;
	char priv_path[PATH_MAX], pub_path[PATH_MAX];
	char snip_path[PATH_MAX];
	unsigned char *sig = NULL;
	unsigned char pub_raw[SM2_PUB_RAW_LEN];
	EVP_PKEY *pkey = NULL;
	size_t sig_len = 0, pub_len = 0;
	int emit_c = 0, opt, ret = -1;

	while ((opt = getopt(argc, argv, "o:cht:")) != -1) {
		switch (opt) {
		case 'o':
			out_dir = optarg;
			break;
		case 'c':
			emit_c = 1;
			break;
		case 't': {
			size_t di, ndom = sizeof(keygen_domains) /
					   sizeof(keygen_domains[0]);

			for (di = 0; di < ndom; di++)
				if (!strcmp(optarg, keygen_domains[di].name))
					break;
			if (di == ndom) {
				pr_err("unknown key domain '%s' (default|kmod)",
				       optarg);
				usage();
				return -1;
			}
			dom = &keygen_domains[di];
			break;
		}
		case 'h':
		default:
			usage();
			return -1;
		}
	}
	if (argc == 1) {
		usage();
		return -1;
	}
	if (optind < argc) {
		pr_err("unexpected argument '%s' (keygen takes only options)",
		       argv[optind]);
		usage();
		return -1;
	}
	if (!out_dir)
		out_dir = ".";

	if (mkdir(out_dir, 0755) && errno != EEXIST) {
		pr_err("cannot create output dir %s: %s", out_dir,
		       strerror(errno));
		return -1;
	}
	snprintf(priv_path, sizeof(priv_path), "%s/private.pem", out_dir);
	snprintf(pub_path, sizeof(pub_path), "%s/public.pem", out_dir);
	snprintf(snip_path, sizeof(snip_path), "%s/%s", out_dir,
		 dom->snippet_file);

	pkey = generate_sm2_pair();
	if (!pkey) {
		pr_err("SM2 key generation failed");
		goto out;
	}
	if (write_private_pem(pkey, priv_path))
		goto out;
	if (write_public_pem(pkey, pub_path))
		goto out;
	if (get_pub_raw(pkey, pub_raw, &pub_len)) {
		pr_err("failed to extract the public key point");
		goto out;
	}

	/* Self-test: sign through the production path (sm2_sign) with
	 * the freshly written private.pem, so a generated pair is known
	 * good before it is ever used.
	 */
	if (sm2_sign(KEYGEN_TEST_MESSAGE, strlen(KEYGEN_TEST_MESSAGE),
		     priv_path, &sig, &sig_len)) {
		pr_err("self-test sign with the new key failed");
		goto out;
	}
	if (sm2_verify(KEYGEN_TEST_MESSAGE, strlen(KEYGEN_TEST_MESSAGE),
		       pub_path, sig, sig_len)) {
		pr_err("self-test verify with the new key failed");
		goto out;
	}

	if (emit_c && emit_c_snippet(snip_path, dom, priv_path, pub_path,
				      pub_raw))
		goto out;

	pr_info("generated SM2 key pair (%s domain) in %s:", dom->name,
		out_dir);
	pr_info("  private.pem       keep secret");
	pr_info("  public.pem");
	if (emit_c)
		pr_info("  %s   compiled-in key rotation",
			dom->snippet_file);
	ret = 0;
out:
	/* sm2_sign() allocates through OPENSSL_malloc, so the free
	 * must go through OPENSSL_free to stay allocator-consistent
	 */
	OPENSSL_free(sig);
	EVP_PKEY_free(pkey);
	return ret;
}
