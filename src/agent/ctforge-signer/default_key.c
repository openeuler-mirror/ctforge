// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Compiled-in default SM2 key pairs for ctforge-signer.
 *
 * The first pair below is the CTFORGED trust anchor. Its public
 * half matches the sm2_public_key[] raw point compiled into
 * common/signature.c, which is the anchor every daemon tail-sign
 * check and libbpf loader/program check verifies against. Signing
 * falls back to this pair when -k (or lskel -k/-K) is omitted, so a
 * matching signer+daemon pair works out of the box with no key
 * arguments.
 *
 * The second pair is the kmod-domain key: kernel-module payloads
 * are signed with it, and sm2_kmod_public_key[] in signature.c is
 * its anchor, so the root-userspace and kernel-code payload
 * domains never share a key. "-t kmod" falls back to this pair.
 *
 * Embedding the private keys is a deliberate trade-off: the signer
 * binary must be handled with the same care as a private key file.
 * To rotate, run "ctforge-signer keygen -c [-t kmod]" and paste
 * the emitted snippet sections into this file and
 * common/signature.c, then rebuild both the signer and the daemon.
 */

#define _GNU_SOURCE	/* memfd_create */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ctforge.h"

static const char default_private_pem[] =
		"-----BEGIN PRIVATE KEY-----\n"
		"MIGIAgEAMBQGCCqBHM9VAYItBggqgRzPVQGCLQRtMGsCAQEEIIgLg7FEy8wXoGeV\n"
		"T9f/RepgF+ubKfb8mesP37r7wbeioUQDQgAEuhMOnPrF7IZAiDmNiK/LlnMYZg8w\n"
		"Itx1xYsKYnBQ02635dUcAExvWe06D0B5ih6PI5uZFDeU2XnOT+Gx911law==\n"
		"-----END PRIVATE KEY-----\n"
;

static const char default_public_pem[] =
		"-----BEGIN PUBLIC KEY-----\n"
		"MFowFAYIKoEcz1UBgi0GCCqBHM9VAYItA0IABLoTDpz6xeyGQIg5jYivy5ZzGGYP\n"
		"MCLcdcWLCmJwUNNut+XVHABMb1ntOg9AeYoejyObmRQ3lNl5zk/hsfddZWs=\n"
		"-----END PUBLIC KEY-----\n"
;

/* Kernel-module payload signing pair (kmod domain); see the file
 * header. Its anchor is sm2_kmod_public_key[] in signature.c.
 */
static const char default_kmod_private_pem[] =
		"-----BEGIN PRIVATE KEY-----\n"
		"MIGIAgEAMBQGCCqBHM9VAYItBggqgRzPVQGCLQRtMGsCAQEEIAqDnHTcS9xbNkVP\n"
		"Ay9/4uwDHO/kPkmzBPefZkw82/jYoUQDQgAE34AFEw0BkvX8iDawHiyncpksIFEf\n"
		"D4zhdSNYLg9g8WYpnqQhFpv4JlaUX3bs4d5nnkO2FuvrZ4/KKv+TKMiYEw==\n"
		"-----END PRIVATE KEY-----\n"
;

static const char default_kmod_public_pem[] =
		"-----BEGIN PUBLIC KEY-----\n"
		"MFowFAYIKoEcz1UBgi0GCCqBHM9VAYItA0IABN+ABRMNAZL1/Ig2sB4sp3KZLCBR\n"
		"Hw+M4XUjWC4PYPFmKZ6kIRab+CZWlF927OHeZ55Dthbr62ePyir/kyjImBM=\n"
		"-----END PUBLIC KEY-----\n"
;

/* /proc/self/fd paths of the lazily materialized PEM copies */
static char default_priv_path[64];
static char default_pub_path[64];
static int default_priv_fd = -1;
static int default_pub_fd = -1;
static int default_checked;
static int default_ok;

/* kmod-domain counterparts */
static char default_kmod_priv_path[64];
static char default_kmod_pub_path[64];
static int default_kmod_priv_fd = -1;
static int default_kmod_pub_fd = -1;
static int default_kmod_checked;
static int default_kmod_ok;

/*
 * Writes @pem into a memfd and keeps the fd open for the lifetime of
 * the process, so the returned /proc/self/fd path keeps resolving for
 * the fopen()-based key loaders in signature.c.
 */
static int materialize_pem(const char *pem, int *fd_out, char *path,
			   size_t path_sz)
{
	size_t len = strlen(pem);
	int fd;

	fd = memfd_create("ctforge-signer-default-key", MFD_CLOEXEC);
	if (fd < 0)
		return -1;

	if ((size_t)write(fd, pem, len) != len)
		goto err;

	if (snprintf(path, path_sz, "/proc/self/fd/%d", fd) >= (int)path_sz)
		goto err;

	*fd_out = fd;
	return 0;
err:
	close(fd);
	return -1;
}

/*
 * One-shot consistency self-check: sign a test message with the
 * embedded private key, then verify the signature against BOTH the
 * embedded public key and the built-in trust anchor. A half-rotated
 * tree (new anchor in signature.c, stale embedded pair) fails here
 * instead of producing signatures the daemon would reject.
 */
static int check_default_pair(void)
{
	static const char msg[] = "ctforge default key self-test";
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	int ret = -1;

	if (sm2_sign(msg, sizeof(msg) - 1, default_priv_path, &sig,
		     &sig_len))
		goto out;
	if (sm2_verify(msg, sizeof(msg) - 1, default_pub_path, sig,
		       sig_len))
		goto out;
	if (sm2_verify_builtinkey(msg, sizeof(msg) - 1, (const char *)sig,
				  sig_len))
		goto out;
	ret = 0;
out:
	/* sm2_sign() allocates through OPENSSL_malloc, so the free
	 * must go through OPENSSL_free to stay allocator-consistent
	 */
	OPENSSL_free(sig);
	return ret;
}

/* Same one-shot self-check for the kmod-domain pair. */
static int check_kmod_pair(void)
{
	static const char msg[] = "ctforge kmod key self-test";
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	int ret = -1;

	if (sm2_sign(msg, sizeof(msg) - 1, default_kmod_priv_path, &sig,
		     &sig_len))
		goto out;
	if (sm2_verify(msg, sizeof(msg) - 1, default_kmod_pub_path, sig,
		       sig_len))
		goto out;
	if (sm2_verify_kmodkey(msg, sizeof(msg) - 1, (const char *)sig,
			       sig_len))
		goto out;
	ret = 0;
out:
	OPENSSL_free(sig);
	return ret;
}

/* Materializes both halves and runs the self-check once. */
static int default_keys_ready(void)
{
	if (default_priv_fd < 0 &&
	    materialize_pem(default_private_pem, &default_priv_fd,
			    default_priv_path,
			    sizeof(default_priv_path)))
		return -1;
	if (default_pub_fd < 0 &&
	    materialize_pem(default_public_pem, &default_pub_fd,
			    default_pub_path,
			    sizeof(default_pub_path)))
		return -1;
	if (!default_checked) {
		default_checked = 1;
		default_ok = !check_default_pair();
		if (!default_ok) {
			pr_err("default key self-check failed:");
			pr_err("embedded pair and built-in trust anchor disagree");
			pr_err("rotate with 'ctforge-signer keygen' and rebuild");
		}
	}
	/* A failed self-check stays failed: the pair must never be
	 * handed out again in this process, only the error path is
	 * remembered
	 */
	return default_ok ? 0 : -1;
}

/* Materializes the kmod-domain halves and self-checks once. */
static int default_kmod_keys_ready(void)
{
	if (default_kmod_priv_fd < 0 &&
	    materialize_pem(default_kmod_private_pem, &default_kmod_priv_fd,
			    default_kmod_priv_path,
			    sizeof(default_kmod_priv_path)))
		return -1;
	if (default_kmod_pub_fd < 0 &&
	    materialize_pem(default_kmod_public_pem, &default_kmod_pub_fd,
			    default_kmod_pub_path,
			    sizeof(default_kmod_pub_path)))
		return -1;
	if (!default_kmod_checked) {
		default_kmod_checked = 1;
		default_kmod_ok = !check_kmod_pair();
		if (!default_kmod_ok) {
			pr_err("kmod key self-check failed:");
			pr_err("embedded kmod pair and kmod anchor disagree");
			pr_err("rotate with 'ctforge-signer keygen -t kmod' and rebuild");
		}
	}
	/* the kmod domain keeps the same sticky-failure contract */
	return default_kmod_ok ? 0 : -1;
}

/*
 * Returns the default private (sign) or public (verify) key as a
 * path, or NULL when the pair failed its self-check.
 */
const char *ctforge_default_privkey_path(void)
{
	if (default_keys_ready())
		return NULL;
	return default_priv_path;
}

const char *ctforge_default_pubkey_path(void)
{
	if (default_keys_ready())
		return NULL;
	return default_pub_path;
}

/* Same contract, kmod domain. */
const char *ctforge_kmod_default_privkey_path(void)
{
	if (default_kmod_keys_ready())
		return NULL;
	return default_kmod_priv_path;
}

const char *ctforge_kmod_default_pubkey_path(void)
{
	if (default_kmod_keys_ready())
		return NULL;
	return default_kmod_pub_path;
}
