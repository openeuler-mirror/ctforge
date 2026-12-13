#include "ctforge.h"

unsigned char *load_file(const char *filename, size_t *len)
{
	struct stat f_stat;
	unsigned char *data = NULL;
	bool flag = false;
	FILE *file;

	file = fopen(filename, "rb");
	if (!file) {
		pr_err("open failed!");
		return NULL;
	}
	if (fstat(fileno(file), &f_stat) == -1) {
		pr_err("fstat failed");
		goto end;
	}
	data = (unsigned char *)malloc(f_stat.st_size + 1);
	if (!data) {
		pr_err("malloc failed");
		goto end;
	}
	if (fread(data, 1, (size_t)f_stat.st_size, file) != (size_t)f_stat.st_size) {
		pr_err("fread failed!");
		goto end;
	}
	flag = true;
	data[f_stat.st_size] = '\0';
	if (len)
		*len = f_stat.st_size;
end:
	if (!flag && data) {
		free(data);
		data = NULL;
	}
	fclose(file);
	return data;
}

/*
 * SM2 digest helpers. The one-shot EVP_DigestSign/EVP_DigestVerify
 * path disagrees on the implicit SM2 user id between OpenSSL patch
 * releases (a host on 3.0.13 and a guest on 3.0.12 produce mutually
 * unverifiable signatures), so sign and verify go through the
 * low-level EVP_PKEY_sign/EVP_PKEY_verify API with the digest
 * computed here: SM3 over the message, hashed identically by every
 * OpenSSL version.
 */
#define SM2_DIGEST_LEN	32

static int sm2_msg_digest(const char *msg, size_t msg_len,
			  unsigned char digest[SM2_DIGEST_LEN])
{
	unsigned int len = SM2_DIGEST_LEN;

	if (!msg || !EVP_Digest(msg, msg_len, digest, &len, EVP_sm3(), NULL))
		return -1;
	if (len != SM2_DIGEST_LEN)
		return -1;
	return 0;
}

/*
 * Signs a message using SM2 private key from PEM file.
 */
int sm2_sign(const char *msg, size_t msg_len, const char *privkey_pem_path,
	     unsigned char **sig, size_t *sig_len)
{
	unsigned char digest[SM2_DIGEST_LEN];
	EVP_PKEY_CTX *pkey_ctx = NULL;
	EVP_PKEY *pkey = NULL;
	FILE *fp;
	int ret;

	if (!msg || !privkey_pem_path || !sig || !sig_len)
		return -1;

	fp = fopen(privkey_pem_path, "r");
	if (!fp)
		return -2;

	pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
	fclose(fp);
	if (!pkey)
		return -3;

	ret = sm2_msg_digest(msg, msg_len, digest);
	if (ret)
		goto cleanup;

	pkey_ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!pkey_ctx) {
		ret = -4;
		goto cleanup;
	}

	if (EVP_PKEY_sign_init(pkey_ctx) <= 0 ||
	    EVP_PKEY_CTX_set_signature_md(pkey_ctx, EVP_sm3()) <= 0) {
		ret = -5;
		goto cleanup;
	}

	if (EVP_PKEY_sign(pkey_ctx, NULL, sig_len, digest, SM2_DIGEST_LEN) <= 0) {
		ret = -6;
		goto cleanup;
	}

	*sig = OPENSSL_malloc(*sig_len);
	if (!*sig) {
		ret = -7;
		goto cleanup;
	}

	if (EVP_PKEY_sign(pkey_ctx, *sig, sig_len, digest, SM2_DIGEST_LEN) <= 0) {
		OPENSSL_free(*sig);
		*sig = NULL;
		ret = -8;
		goto cleanup;
	}

	ret = 0;

cleanup:
	EVP_PKEY_CTX_free(pkey_ctx);
	EVP_PKEY_free(pkey);
	return ret;
}

int sm2_verify(const char *msg, size_t msg_len, const char *pubkey_pem_path,
	       const unsigned char *sig, size_t sig_len)
{
	unsigned char digest[SM2_DIGEST_LEN];
	EVP_PKEY_CTX *pkey_ctx = NULL;
	EVP_PKEY *pkey = NULL;
	FILE *fp;
	int ret;

	if (!msg || !pubkey_pem_path || !sig)
		return -1;

	fp = fopen(pubkey_pem_path, "r");
	if (!fp)
		return -2;

	pkey = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
	fclose(fp);
	if (!pkey)
		return -3;

	ret = sm2_msg_digest(msg, msg_len, digest);
	if (ret)
		goto cleanup;

	pkey_ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!pkey_ctx) {
		ret = -4;
		goto cleanup;
	}

	if (EVP_PKEY_verify_init(pkey_ctx) <= 0 ||
	    EVP_PKEY_CTX_set_signature_md(pkey_ctx, EVP_sm3()) <= 0) {
		ret = -5;
		goto cleanup;
	}

	if (EVP_PKEY_verify(pkey_ctx, sig, sig_len, digest, SM2_DIGEST_LEN) == 1)
		ret = 0;
	else
		ret = -6;

cleanup:
	EVP_PKEY_CTX_free(pkey_ctx);
	EVP_PKEY_free(pkey);
	return ret;
}

/* the built-in trust anchor never changes at runtime: build the
 * EVP_PKEY once and reuse it for every verification instead of
 * running the fromdata dance per call
 */
static pthread_once_t builtin_pkey_once = PTHREAD_ONCE_INIT;
static EVP_PKEY *builtin_pkey;

/*
 * The built-in trust anchor: the raw public point (0x04 || X || Y)
 * of the compiled-in default SM2 pair. The private half and both
 * PEMs live in ctforge-signer/default_key.c; the signer's
 * default-key self-check signs with that private half and verifies
 * through sm2_verify_builtinkey(), so the two copies cannot drift
 * apart silently. Rotate with "ctforge-signer keygen -c" and paste
 * the emitted arrays into both files.
 */
static const unsigned char sm2_public_key[] = {
	0x04, 0xba, 0x13, 0x0e, 0x9c, 0xfa, 0xc5, 0xec, 0x86, 0x40, 0x88,
	0x39, 0x8d, 0x88, 0xaf, 0xcb, 0x96, 0x73, 0x18, 0x66, 0x0f, 0x30,
	0x22, 0xdc, 0x75, 0xc5, 0x8b, 0x0a, 0x62, 0x70, 0x50, 0xd3, 0x6e,
	0xb7, 0xe5, 0xd5, 0x1c, 0x00, 0x4c, 0x6f, 0x59, 0xed, 0x3a, 0x0f,
	0x40, 0x79, 0x8a, 0x1e, 0x8f, 0x23, 0x9b, 0x99, 0x14, 0x37, 0x94,
	0xd9, 0x79, 0xce, 0x4f, 0xe1, 0xb1, 0xf7, 0x5d, 0x65, 0x6b
};

static const size_t sm2_public_key_len = 65U;

/*
 * The kmod-domain trust anchor: kernel-module payloads are signed
 * with their own SM2 pair, so the two payload domains (root
 * userspace .so vs kernel code) never share a key. Rotate
 * with "ctforge-signer keygen -c -t kmod" and paste the emitted
 * arrays into this file and ctforge-signer/default_key.c.
 */
static const unsigned char sm2_kmod_public_key[] = {
	0x04, 0xdf, 0x80, 0x05, 0x13, 0x0d, 0x01, 0x92, 0xf5, 0xfc, 0x88,
	0x36, 0xb0, 0x1e, 0x2c, 0xa7, 0x72, 0x99, 0x2c, 0x20, 0x51, 0x1f,
	0x0f, 0x8c, 0xe1, 0x75, 0x23, 0x58, 0x2e, 0x0f, 0x60, 0xf1, 0x66,
	0x29, 0x9e, 0xa4, 0x21, 0x16, 0x9b, 0xf8, 0x26, 0x56, 0x94, 0x5f,
	0x76, 0xec, 0xe1, 0xde, 0x67, 0x9e, 0x43, 0xb6, 0x16, 0xeb, 0xeb,
	0x67, 0x8f, 0xca, 0x2a, 0xff, 0x93, 0x28, 0xc8, 0x98, 0x13
};

static const size_t sm2_kmod_public_key_len = 65U;

static pthread_once_t builtin_kmod_pkey_once = PTHREAD_ONCE_INIT;
static EVP_PKEY *builtin_kmod_pkey;

static void builtin_pkey_init(void)
{
	EVP_PKEY_CTX *fromdata_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2,
							NULL);
	OSSL_PARAM params[3];

	if (!fromdata_ctx)
		return;

	params[0] = OSSL_PARAM_construct_utf8_string("group", (char *)"SM2", 0);

	params[1] = OSSL_PARAM_construct_octet_string(
		"pub", (void *)sm2_public_key, sm2_public_key_len);

	params[2] = OSSL_PARAM_construct_end();

	if (EVP_PKEY_fromdata_init(fromdata_ctx) <= 0 ||
	    EVP_PKEY_fromdata(fromdata_ctx, &builtin_pkey,
			      EVP_PKEY_PUBLIC_KEY, params) <= 0)
		builtin_pkey = NULL; /* callers see -9 */

	EVP_PKEY_CTX_free(fromdata_ctx);
}

static void builtin_kmod_pkey_init(void)
{
	EVP_PKEY_CTX *fromdata_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2,
							NULL);
	OSSL_PARAM params[3];

	if (!fromdata_ctx)
		return;

	params[0] = OSSL_PARAM_construct_utf8_string("group", (char *)"SM2", 0);

	params[1] = OSSL_PARAM_construct_octet_string(
		"pub", (void *)sm2_kmod_public_key, sm2_kmod_public_key_len);

	params[2] = OSSL_PARAM_construct_end();

	if (EVP_PKEY_fromdata_init(fromdata_ctx) <= 0 ||
	    EVP_PKEY_fromdata(fromdata_ctx, &builtin_kmod_pkey,
			      EVP_PKEY_PUBLIC_KEY, params) <= 0)
		builtin_kmod_pkey = NULL; /* callers see -9 */

	EVP_PKEY_CTX_free(fromdata_ctx);
}

/*
 * Shared low-level verify for a compiled-in anchor: EVP_PKEY_verify
 * with an explicit SM3 digest, matching sm2_verify() and
 * sm2_sign(). The high-level EVP_DigestVerify API derives the SM2
 * Z-value implicitly and produces mutually unverifiable signatures
 * across OpenSSL patch releases (3.0.12 vs 3.0.13).
 */
static int sm2_verify_pkey(EVP_PKEY *pkey, const char *msg, size_t msg_len,
			   const char *sig, size_t sig_len)
{
	unsigned char digest[SM2_DIGEST_LEN];
	int ret = -3;
	EVP_PKEY_CTX *verify_ctx = NULL;

	if (!pkey || !msg || !sig)
		return -1;

	ret = sm2_msg_digest(msg, msg_len, digest);
	if (ret)
		return ret;

	verify_ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!verify_ctx) {
		ret = -4;
		goto cleanup;
	}

	if (EVP_PKEY_verify_init(verify_ctx) <= 0 ||
	    EVP_PKEY_CTX_set_signature_md(verify_ctx, EVP_sm3()) <= 0) {
		ret = -5;
		goto cleanup;
	}

	if (EVP_PKEY_verify(verify_ctx, (const unsigned char *)sig,
			    sig_len, digest, SM2_DIGEST_LEN) == 1)
		ret = 0;
	else
		ret = -6;

cleanup:
	if (verify_ctx)
		EVP_PKEY_CTX_free(verify_ctx);

	return ret;
}

/*
 * Verifies an SM2 signature against the CTFORGE built-in trust
 * anchor. Returns 0 on success, negative value on error.
 */
int sm2_verify_builtinkey(const char *msg, size_t msg_len, const char *sig,
			  size_t sig_len)
{
	pthread_once(&builtin_pkey_once, builtin_pkey_init);

	if (!builtin_pkey)
		return -9;

	return sm2_verify_pkey(builtin_pkey, msg, msg_len, sig, sig_len);
}

/* Same, against the kmod-domain anchor. */
int sm2_verify_kmodkey(const char *msg, size_t msg_len, const char *sig,
		       size_t sig_len)
{
	pthread_once(&builtin_kmod_pkey_once, builtin_kmod_pkey_init);

	if (!builtin_kmod_pkey)
		return -9;

	return sm2_verify_pkey(builtin_kmod_pkey, msg, msg_len, sig, sig_len);
}

/*
 * Verifies an SM2 signature using a built-in public key (OpenSSL 3.0+).
 * Returns 0 on success, negative value on error.
 */
bool is_tail_signed(char *input_file)
{
	FILE *file;
	char buffer[8];
	bool result = false;

	file = fopen(input_file, "rb");
	if (file == NULL) {
		pr_err("Unable to open file %s", input_file);
		return false;
	}

	/* a file smaller than the sign header cannot be tail-signed */
	if (fseek(file, -(long)sizeof(struct ctforged_sign_header),
		  SEEK_END) != 0) {
		pr_err("Unable to seek position in %s", input_file);
		fclose(file);
		return false;
	}

	if (fread(buffer, 1, 8, file) != 8) {
		pr_err("read flag failed!");
		fclose(file);
		return false;
	}

	if (memcmp(buffer, "CTFORGE", 7) == 0)
		result = true;

	fclose(file);
	return result;
}

/*
 * Payload type byte: flag[7] of the tail-sign header selects the
 * payload kind. It is part of the signed message (content ||
 * type), so it is authenticated together with the content and
 * cannot be rewritten after signing.
 */
int payload_type_valid(unsigned char type)
{
	return type == CTFORGE_TYPE_EBPF ||
	       type == CTFORGE_TYPE_KMOD ||
	       type == CTFORGE_TYPE_ELF;
}

enum payload_kind payload_kind_from_type(unsigned char type)
{
	switch (type) {
	case CTFORGE_TYPE_KMOD:
		return PAYLOAD_KIND_KMOD;
	case CTFORGE_TYPE_ELF:
		return PAYLOAD_KIND_ELF;
	default:
		return PAYLOAD_KIND_EBPF;
	}
}

/* Read the (unauthenticated) type byte from a tail-signed file.
 * Returns 0 and fills *type_out when the file carries a CTFORGE
 * tail header; callers must treat the value as a hint until the
 * signature verification has bound it.
 */
int payload_type_from_file(const char *input_file, unsigned char *type_out)
{
	FILE *file;
	char buffer[8];

	if (!input_file || !type_out)
		return -1;

	file = fopen(input_file, "rb");
	if (!file)
		return -1;

	if (fseek(file, -(long)sizeof(struct ctforged_sign_header),
		  SEEK_END) != 0) {
		fclose(file);
		return -1;
	}
	if (fread(buffer, 1, 8, file) != 8) {
		fclose(file);
		return -1;
	}
	fclose(file);

	if (memcmp(buffer, "CTFORGE", 7) != 0)
		return -1;

	*type_out = (unsigned char)buffer[7];
	return 0;
}

Elf *open_elf(const char *input_filename, int *fd)
{
	*fd = open(input_filename, O_RDWR, 0);

	if (*fd < 0) {
		pr_err("Unable to open %s", input_filename);
		return NULL;
	}

	if (elf_version(EV_CURRENT) == EV_NONE) {
		pr_err("init libelf failed!");
		close(*fd);
		return NULL;
	}

	Elf *elf = elf_begin(*fd, ELF_C_RDWR, NULL);

	if (!elf) {
		pr_err("elf_begin failed!");
		close(*fd);
		return NULL;
	}

	return elf;
}

void close_elf(Elf *elf, int fd)
{
	if (elf)
		elf_end(elf);
	if (fd >= 0)
		close(fd);
}

/* open an ELF for read-only inspection: verification paths must
 * work on read-only files and read-only mounts; only create_section
 * needs write access.
 */
static Elf *open_elf_rd(const char *input_filename, int *fd)
{
	*fd = open(input_filename, O_RDONLY, 0);

	if (*fd < 0) {
		pr_err("Unable to open %s", input_filename);
		return NULL;
	}

	if (elf_version(EV_CURRENT) == EV_NONE) {
		pr_err("init libelf failed!");
		close(*fd);
		return NULL;
	}

	Elf *elf = elf_begin(*fd, ELF_C_READ, NULL);

	if (!elf) {
		pr_err("elf_begin failed!");
		close(*fd);
		return NULL;
	}

	return elf;
}

/* gcc's -fanalyzer reports two leaks at the error exits below that are
 * exploration artifacts, not real ones: the default per-path budget
 * stops the fill loop mid-flight and then merges impossible loop
 * states into the element-free loops. Both error paths free every
 * filled slot, the array itself and the ELF handle; clang --analyze
 * reports this file clean, and doubling
 * --param=analyzer-max-enodes-per-path makes both gcc findings
 * disappear. Hide this single warning from gcc's analyzer around this
 * function only; the !__clang__ guard keeps the pragma away from the
 * production build and the clang gates, whose analyzer stays active. */
#if !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wanalyzer-malloc-leak"
#endif
char **list_sections(const char *input_filename, int *section_count)
{
	int fd;
	Elf *elf = open_elf_rd(input_filename, &fd);
	Elf_Scn *scn = NULL;
	GElf_Shdr shdr;
	int count = 0;

	if (!elf)
		return NULL;

	size_t shstrndx;

	if (elf_getshdrstrndx(elf, &shstrndx) != 0) {
		pr_err("elf_getshdrstrndx failed!");
		close_elf(elf, fd);
		return NULL;
	}

	while ((scn = elf_nextscn(elf, scn)) != NULL)
		count++;

	/* A zero-section ELF would make this malloc(0): glibc hands back a
	 * free-able but unwritable zero-size block, and libcs that return
	 * NULL for zero-size requests would misreport a valid empty file
	 * as OOM. Allocate at least one slot; the contract is unchanged
	 * (*section_count stays 0 and callers iterate nothing). */
	char **section_names = malloc((count > 0 ? count : 1) * sizeof(char *));

	if (!section_names) {
		pr_err("malloc failed!");
		close_elf(elf, fd);
		return NULL;
	}

	scn = NULL;
	int index = 0;

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		gelf_getshdr(scn, &shdr);
		char *name = elf_strptr(elf, shstrndx, shdr.sh_name);

		if (!name) {
			pr_err("corrupt section name at index %d\n", index);
			for (int i = 0; i < index; i++)
				free(section_names[i]);

			free(section_names);
			close_elf(elf, fd);
			return NULL;
		}

		section_names[index] = strdup(name);
		if (!section_names[index]) {
			pr_err("strdup failed! malloc memory failed!");
			for (int i = 0; i < index; i++)
				free(section_names[i]);

			free(section_names);
			close_elf(elf, fd);
			return NULL;
		}
		index++;
	}

	*section_count = count;
	close_elf(elf, fd);
	return section_names;
}
#if !defined(__clang__)
#pragma GCC diagnostic pop
#endif

struct ctforge_elf_sec *get_section_content(const char *input_filename,
					    const char *section_name)
{
	int fd;
	struct ctforge_elf_sec *section_content =
		calloc(1, sizeof(struct ctforge_elf_sec));

	if (!section_content)
		return NULL;

	Elf *elf = open_elf_rd(input_filename, &fd);

	if (!elf) {
		free(section_content);
		return NULL;
	}

	size_t shstrndx;
	Elf_Scn *scn = NULL;
	GElf_Shdr shdr;

	elf_getshdrstrndx(elf, &shstrndx);

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		gelf_getshdr(scn, &shdr);
		const char *name = elf_strptr(elf, shstrndx, shdr.sh_name);

		if (name && strcmp(name, section_name) == 0) {
			const Elf_Data *data = elf_getdata(scn, NULL);

			if (data && data->d_size > 0) {
				section_content->data = malloc(data->d_size);
				if (section_content->data) {
					memcpy(section_content->data,
					       data->d_buf, data->d_size);
					section_content->size = data->d_size;
				}
			}
			break;
		}
	}

	close_elf(elf, fd);
	return section_content;
}

int section_exists(const char *input_filename, const char *section_name)
{
	int fd;
	size_t shstrndx;
	Elf_Scn *scn = NULL;
	GElf_Shdr shdr;
	int exists = 0;
	Elf *elf = open_elf_rd(input_filename, &fd);

	if (!elf)
		return 0;

	elf_getshdrstrndx(elf, &shstrndx);

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		gelf_getshdr(scn, &shdr);
		const char *name = elf_strptr(elf, shstrndx, shdr.sh_name);

		if (name && strcmp(name, section_name) == 0) {
			exists = 1;
			break;
		}
	}

	close_elf(elf, fd);
	return exists;
}

int create_section(const char *input_filename, const char *section_name,
		   const void *data, size_t size)
{
	int fd;
	Elf *elf = open_elf(input_filename, &fd);

	if (!elf)
		return -1;

	size_t shstrndx;

	if (elf_getshdrstrndx(elf, &shstrndx) != 0) {
		pr_err("elf_getshdrstrndx error");
		close_elf(elf, fd);
		return -1;
	}

	Elf_Scn *shstrscn = elf_getscn(elf, shstrndx);
	Elf_Data *shstrdata = elf_getdata(shstrscn, NULL);

	if (!shstrdata) {
		pr_err("get shstrtab error");
		close_elf(elf, fd);
		return -1;
	}

	char *new_strtab = malloc(shstrdata->d_size + strlen(section_name) + 1);

	if (!new_strtab) {
		pr_err("malloc failed!");
		close_elf(elf, fd);
		return -1;
	}
	memcpy(new_strtab, shstrdata->d_buf, shstrdata->d_size);

	strscpy(new_strtab + shstrdata->d_size, section_name,
		strlen(section_name) + 1);

	shstrdata->d_buf = new_strtab;
	shstrdata->d_size += strlen(section_name) + 1;

	Elf_Scn *scn = elf_newscn(elf);

	if (!scn) {
		free(new_strtab);
		close_elf(elf, fd);
		return -1;
	}
	GElf_Shdr shdr;
	const GElf_Shdr *shdrp;

	shdrp = gelf_getshdr(scn, &shdr);
	if (!shdrp) {
		free(new_strtab);
		close_elf(elf, fd);
		return -1;
	}

	shdr.sh_name = shstrdata->d_size - strlen(section_name) - 1;
	shdr.sh_type = SHT_PROGBITS;
	shdr.sh_flags = SHF_ALLOC | SHF_WRITE;
	shdr.sh_addr = 0;
	shdr.sh_offset = 0;
	shdr.sh_size = size;
	shdr.sh_link = 0;
	shdr.sh_info = 0;
	shdr.sh_addralign = 1;
	shdr.sh_entsize = 0;

	if (!gelf_update_shdr(scn, &shdr)) {
		free(new_strtab);
		close_elf(elf, fd);
		return -1;
	}

	Elf_Data *new_data = elf_newdata(scn);

	if (!new_data) {
		free(new_strtab);
		close_elf(elf, fd);
		return -1;
	}
	new_data->d_buf = malloc(size);
	if (!new_data->d_buf) {
		pr_err("malloc failed!");
		free(new_strtab);
		close_elf(elf, fd);
		return -1;
	}
	memcpy(new_data->d_buf, data, size);
	new_data->d_type = ELF_T_BYTE;
	new_data->d_size = size;
	new_data->d_off = 0;
	new_data->d_align = 1;
	new_data->d_version = EV_CURRENT;

	if (elf_update(elf, ELF_C_WRITE) < 0) {
		pr_err("elf_update failed!");
		free(new_data->d_buf);
		free(new_strtab);
		close_elf(elf, fd);
		return -1;
	}

	/* elf_update consumed both buffers: libelf does not take
	 * ownership of the replaced shstrtab or of elf_newdata
	 * buffers, so the success path frees them too (ASAN-verified
	 * leak; the original shstrtab stays libelf-owned and is
	 * released by elf_end)
	 */
	free(new_data->d_buf);
	free(new_strtab);
	close_elf(elf, fd);
	return 0;
}

int do_verify_ebpf_section_sign(const char *key_path, const char *input_file)
{
	size_t len = 0;
	unsigned char *buf;
	int ret;

	/* delegate to the in-memory variant: it parses the ELF once,
	 * while the previous file-based loop re-opened the ELF three
	 * times per section (list/exists/content) and shared the same
	 * degenerate-object weakness
	 */
	buf = load_file(input_file, &len);
	if (!buf)
		return -1;

	ret = do_verify_ebpf_section_sign_from_mem(key_path, buf, len);
	free(buf);
	return ret;
}

/*
 * Signer-side tail-sign verify. key_path selects the verifying key;
 * with a NULL key_path the built-in anchors are used (the kmod
 * anchor for K payloads, the CTFORGE anchor otherwise). The signed
 * message is content || type, matching do_sign_tail().
 */
int do_verify_tail_sign(const char *key_path, char *input_file)
{
	if (!is_tail_signed(input_file)) {
		pr_err("File %s does not have tail signed!", input_file);
		return 1;
	}

	size_t total_size = 0;
	unsigned char *file_content = load_file(input_file, &total_size);

	if (!file_content) {
		pr_err("read file %s failed!", input_file);
		return 1;
	}

	/* The buffer and its length come from the same read, so a
	 * file rewritten between open and verify can no longer
	 * desynchronize them (this used to re-stat the path via
	 * get_file_size()).
	 */
	if (total_size < sizeof(struct ctforged_sign_header)) {
		pr_err("file %s too small to carry a tail signature",
		       input_file);
		free(file_content);
		return 1;
	}
	size_t file_size = total_size - sizeof(struct ctforged_sign_header);
	struct ctforged_sign_header *head =
		(struct ctforged_sign_header *)(file_content + file_size);

	/* the type byte selects the payload kind (and its anchor) */
	unsigned char type = (unsigned char)head->flag[7];

	if (!payload_type_valid(type)) {
		pr_err("File %s carries unknown payload type 0x%02x",
		       input_file, type);
		free(file_content);
		return 1;
	}

	/* validate sign_len to prevent an out-of-bounds read */
	if (head->sign_len == 0 || head->sign_len > sizeof(head->sign)) {
		pr_err("invalid signature length %u in %s",
		       head->sign_len, input_file);
		free(file_content);
		return 1;
	}

	/* the signed message is content || type */
	unsigned char *msg = malloc(file_size + 1);
	int ret;

	if (!msg) {
		pr_err("alloc verify message failed");
		free(file_content);
		return 1;
	}
	memcpy(msg, file_content, file_size);
	msg[file_size] = type;

	if (key_path)
		ret = sm2_verify((const char *)msg, file_size + 1, key_path,
				 (const unsigned char *)head->sign,
				 head->sign_len);
	else if (payload_kind_from_type(type) == PAYLOAD_KIND_KMOD)
		ret = sm2_verify_kmodkey((const char *)msg, file_size + 1,
					 (const char *)head->sign,
					 head->sign_len);
	else
		ret = sm2_verify_builtinkey((const char *)msg, file_size + 1,
					    (const char *)head->sign,
					    head->sign_len);

	free(msg);
	free(file_content);

	if (ret != 0) {
		pr_err("verify %s tail sign failed! error: %d", input_file,
		       ret);
		return 1;
	}
	pr_info("verify %s tail sign success!", input_file);
	return 0;
}

/*
 * Verify the tail signature of @input_file against the built-in
 * public key compiled into the daemon (sm2_verify_builtinkey).
 *
 * The load-time gate (payload.c) uses this variant so that every
 * verification layer -- tail sign, loader blob, per-program -- shares
 * the single compiled-in trust anchor. A .so payload is a native ELF
 * object; a raw eBPF object (e_machine 0xf7) is not dlopen-able and
 * is rejected here outright.
 *
 * Returns 0 on success, 1 on failure.
 */
/*
 * do_verify_tail_sign_typed - daemon load gate for every payload
 * kind.
 *
 * The signature covers the payload content PLUS the type byte in
 * flag[7], so the signed kind cannot be swapped after signing: an
 * attacker flipping the byte changes the signed message and this
 * check fails (e.g. a signed .so re-packaged as a kmod payload
 * would otherwise be handed to finit_module).
 *
 * The anchor is picked via the still-untrusted flag[7]: a flipped
 * byte changes both the anchor choice and the message, so every
 * flip fails verification either way.
 *
 * On success *kind_out receives the authenticated payload kind.
 */
int do_verify_tail_sign_typed(char *input_file, enum payload_kind *kind_out)
{
	if (!input_file)
		return 1;

	if (!is_tail_signed(input_file)) {
		pr_err("File %s does not have tail signed!", input_file);
		return 1;
	}

	size_t total_size = 0;
	unsigned char *file_content = load_file(input_file, &total_size);

	if (!file_content) {
		pr_err("read file %s failed!", input_file);
		return 1;
	}

	/* The buffer and its length come from the same read, so a
	 * file rewritten between open and verify can no longer
	 * desynchronize them (this used to re-stat the path via
	 * get_file_size() and open the file a third time for the
	 * ELF magic).
	 */
	if (total_size < sizeof(struct ctforged_sign_header)) {
		pr_err("file %s too small to carry a tail signature",
		       input_file);
		free(file_content);
		return 1;
	}

	size_t file_size = total_size - sizeof(struct ctforged_sign_header);
	struct ctforged_sign_header *head =
		(struct ctforged_sign_header *)(file_content + file_size);

	/* the type byte selects the payload kind (and its anchor) */
	unsigned char type = (unsigned char)head->flag[7];

	if (!payload_type_valid(type)) {
		pr_err("File %s carries unknown payload type 0x%02x",
		       input_file, type);
		free(file_content);
		return 1;
	}
	enum payload_kind kind = payload_kind_from_type(type);

	/* every supported payload kind is an ELF: .so and .ko must
	 * carry the ELF magic and must not be a raw eBPF object
	 */
	if (!(file_content[0] == 0x7f && file_content[1] == 'E' &&
	      file_content[2] == 'L' && file_content[3] == 'F')) {
		pr_err("File %s is not valid elf file!", input_file);
		free(file_content);
		return 1;
	}

	uint16_t magic;

	memcpy(&magic, (const char *)file_content + 18, sizeof(magic));

	if (magic == 0xf7) {
		pr_err("File %s is a raw eBPF object, not a loadable payload",
		       input_file);
		free(file_content);
		return 1;
	}

	/* an elf payload must be an executable image: the backend
	 * execve()s the verified memfd, so a relocatable object
	 * (a .ko or a raw .o re-signed with the elf type byte) would
	 * pass the signature gate and then die at exec
	 */
	if (kind == PAYLOAD_KIND_ELF) {
		uint16_t e_type;

		memcpy(&e_type, (const char *)file_content + 16,
		       sizeof(e_type));
		if (e_type != 2 /* ET_EXEC */ && e_type != 3 /* ET_DYN */) {
			pr_err("File %s is not an executable elf image (e_type %u)",
			       input_file, e_type);
			free(file_content);
			return 1;
		}
	}

	/* validate sign_len to prevent an out-of-bounds read */
	if (head->sign_len == 0 || head->sign_len > sizeof(head->sign)) {
		pr_err("invalid signature length %u in %s",
		       head->sign_len, input_file);
		free(file_content);
		return 1;
	}

	/* the signed message is content || type: build it in one
	 * bounded copy so the type byte is authenticated too
	 */
	unsigned char *msg = malloc(file_size + 1);
	int ret;

	if (!msg) {
		pr_err("alloc verify message failed");
		free(file_content);
		return 1;
	}
	memcpy(msg, file_content, file_size);
	msg[file_size] = type;

	if (payload_kind_from_type(type) == PAYLOAD_KIND_KMOD)
		ret = sm2_verify_kmodkey((const char *)msg, file_size + 1,
					 (const char *)head->sign,
					 head->sign_len);
	else
		ret = sm2_verify_builtinkey((const char *)msg, file_size + 1,
					    (const char *)head->sign,
					    head->sign_len);

	free(msg);
	free(file_content);

	if (ret != 0) {
		pr_err("verify %s tail sign failed! error: %d", input_file,
		       ret);
		return 1;
	}
	pr_info("verify %s tail sign success (payload kind %u)!",
		input_file, (unsigned int)kind);
	if (kind_out)
		*kind_out = kind;
	return 0;
}

// Verify SM2 signatures of eBPF sections from an in-memory ELF buffer.
// For every non-dot-prefixed section (e.g., "my_prog"), expect a corresponding
// "SIGN_my_prog" section containing its signature.
// Returns 0 on success, -1 on failure.
int do_verify_ebpf_section_sign_from_mem(const char *key_path, const void *buf,
					 size_t buf_size)
{
	if (!key_path || !buf || buf_size == 0) {
		pr_err("Invalid input");
		return -1;
	}

	// Initialize libelf library
	if (elf_version(EV_CURRENT) == EV_NONE) {
		pr_err("ELF library initialization failed");
		return -1;
	}

	// Create an Elf object from memory buffer (does not copy data)
	Elf *elf = elf_memory((char *)buf, buf_size);

	if (!elf) {
		pr_err("Failed to parse ELF from memory: %s", elf_errmsg(-1));
		return -1;
	}

	// Get index of section header string table
	size_t shstrndx;

	if (elf_getshdrstrndx(elf, &shstrndx) != 0) {
		pr_err("Failed to get section header string table index");
		elf_end(elf);
		return -1;
	}

	int has_sign_section = 0;
	int verified_count = 0;
	int result = 0;

	// Iterate over all sections
	Elf_Scn *scn = NULL;

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		GElf_Shdr shdr;

		if (gelf_getshdr(scn, &shdr) != &shdr)
			continue;

		// Get section name
		char *name = elf_strptr(elf, shstrndx, shdr.sh_name);

		if (!name || name[0] == '\0')
			continue;

		// Skip standard ELF sections (those starting with '.')
		if (name[0] == '.')
			continue;

		// If this is a signature section (SIGN_*), just mark existence
		if (starts_with(name, "SIGN_")) {
			has_sign_section = 1;
			continue;
		}

		// Construct expected signature section name: "SIGN_<original_name>"
		char sign_sec_name[256];

		snprintf(sign_sec_name, sizeof(sign_sec_name), "SIGN_%s", name);

		// Search for the corresponding SIGN_* section
		Elf_Scn *sign_scn = NULL;
		GElf_Shdr sign_shdr;
		int found_sign = 0;

		Elf_Scn *tmp_scn = NULL;

		while ((tmp_scn = elf_nextscn(elf, tmp_scn)) != NULL) {
			if (gelf_getshdr(tmp_scn, &sign_shdr) != &sign_shdr)
				continue;

			const char *tmp_name =
				elf_strptr(elf, shstrndx, sign_shdr.sh_name);

			if (tmp_name && strcmp(tmp_name, sign_sec_name) == 0) {
				sign_scn = tmp_scn;
				found_sign = 1;
				break;
			}
		}

		if (!found_sign) {
			pr_err("Section '%s' missing signature section '%s'",
			       name, sign_sec_name);
			result = -1;
			goto cleanup;
		}

		// Retrieve raw data of the original section
		const Elf_Data *data = elf_getdata(scn, NULL);

		if (!data || !data->d_buf || data->d_size == 0) {
			pr_err("Failed to get data for section '%s'", name);
			result = -1;
			goto cleanup;
		}

		// Retrieve raw data of the signature section
		const Elf_Data *sig_data = elf_getdata(sign_scn, NULL);

		if (!sig_data || !sig_data->d_buf || sig_data->d_size == 0) {
			pr_err("Failed to get signature data for '%s'",
			       sign_sec_name);
			result = -1;
			goto cleanup;
		}

		// Perform SM2 signature verification
		int ret = sm2_verify((const char *)data->d_buf, data->d_size,
				     key_path,
				     (const unsigned char *)sig_data->d_buf,
				     sig_data->d_size);

		if (ret != 0) {
			pr_err("SM2 verify failed for section '%s', error: %d",
			       name, ret);
			result = -1;
			goto cleanup;
		} else {
			pr_info("SM2 verify succeeded for section '%s'", name);
			verified_count++;
		}
	}

	// Ensure at least one SIGN_* section exists
	if (!has_sign_section) {
		pr_err("No SIGN_* sections found in ELF");
		result = -1;
	}

	// A degenerate object (only SIGN_*/dot sections, or payload
	// sections skipped via corrupt headers or empty names) would
	// pass with zero verifications -- fail closed instead
	if (result == 0 && verified_count == 0) {
		pr_err("no payload section was verified");
		result = -1;
	}

cleanup:
	elf_end(elf);
	return result;
}
