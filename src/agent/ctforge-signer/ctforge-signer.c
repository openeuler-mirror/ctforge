#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ctforge.h"

struct ctforge_config ctforged_config;


int do_sign_ebpf_section(const char *key_path, char *input_file)
{
	int i, section_number;
	int status = EXIT_SUCCESS;
	int signable = 0;
	char **secname;

	secname = list_sections(input_file, &section_number);
	if (!secname) {
		pr_err("Failed to list sections");
		return -1;
	}

	struct ctforge_elf_sec *sc;
	unsigned char *signature = NULL;
	size_t sign_len = 0;
	char newsec_name[PATH_MAX];

	for (i = 0; i < section_number; i++) {
		if (secname[i][0] != '.') {
			signable++;
			pr_info("sec %d [%s]", i + 1, secname[i]);
			/* an already-signed section is skipped, not a
			 * success short-circuit: any remaining unsigned
			 * sections still need their signatures
			 */
			if (starts_with(secname[i], "SIGN_")) {
				pr_info("section %s already signed, skip",
				       secname[i]);
				continue;
			}
			snprintf(newsec_name, sizeof(newsec_name), "SIGN_%s",
				 secname[i]);
			if (section_exists(input_file, newsec_name)) {
				pr_info("section %s already signed, skip",
				       newsec_name);
				continue;
			}

			sc = get_section_content(input_file, secname[i]);
			if (!sc || !sc->data) {
				pr_err("get section content failed!");
				status = EXIT_FAILURE;
				goto cleanup;
			}

			int ret = sm2_sign((const char *)sc->data, sc->size,
					   key_path, &signature, &sign_len);
			if (ret != 0) {
				pr_err("sign data failed! error code: %d", ret);
				free(sc->data);
				free(sc);
				status = EXIT_FAILURE;
				goto cleanup;
			}

			pr_info("sign for %s (%s), sig len: %zu", secname[i],
			       newsec_name, sign_len);

			if (create_section(input_file, newsec_name, signature,
					   sign_len) != 0) {
				pr_err("add new sec failed!");
				/* signature is freed once by the common
				 * cleanup path below
				 */
				free(sc->data);
				free(sc);
				status = EXIT_FAILURE;
				goto cleanup;
			}
			pr_info("add new sec success!");

			OPENSSL_free(signature);
			signature = NULL;
			free(sc->data);
			free(sc);
		}
	}

	/* an ELF without any signable section must not exit with
	 * success: the build pipeline would treat it as signed
	 */
	if (!signable) {
		pr_err("no signable section found in %s", input_file);
		status = EXIT_FAILURE;
	}

cleanup:
	for (int j = 0; j < section_number; j++)
		free(secname[j]);

	free(secname);
	if (signature)
		OPENSSL_free(signature);
	/* The benign paths ("already signed, do nothing") keep
	 * EXIT_SUCCESS; every real failure above overrides it, so the
	 * build pipeline can trust the exit code.
	 */
	return status;
}

/*
 * Appends the CTFORGE tail-signature header. The signed message is
 * content || type: flag[7] carries the payload type byte and is
 * covered by the signature, so the signed kind cannot be swapped
 * after signing (see do_verify_tail_sign_typed in common).
 */
int do_sign_tail(const char *key_path, char *input_file, unsigned char type)
{
	size_t input_file_size = 0;
	void *data;

	if (!payload_type_valid(type)) {
		pr_err("unknown payload type 0x%02x", type);
		return -1;
	}

	data = load_file(input_file, &input_file_size);
	if (!data) {
		pr_err("load input file failed!");
		return -1;
	}

	struct ctforged_sign_header *head =
		calloc(1, sizeof(struct ctforged_sign_header));
	if (!head) {
		free(data);
		return -1;
	}

	snprintf(head->flag, sizeof(head->flag), "%s", "CTFORGE");
	head->flag[7] = (char)type;

	unsigned char *signature = NULL;
	size_t sign_len = 0;

	if (is_tail_signed(input_file)) {
		pr_info("file %s already tail signed!", input_file);
		free(data);
		free(head);
		return 0;
	}

	/* the signed message is content || type */
	void *msg = malloc(input_file_size + 1);

	if (!msg) {
		pr_err("alloc sign message failed");
		free(data);
		free(head);
		return -1;
	}
	memcpy(msg, data, input_file_size);
	((unsigned char *)msg)[input_file_size] = type;

	int ret = sm2_sign((const char *)msg, input_file_size + 1, key_path,
			   &signature, &sign_len);
	free(msg);
	if (ret != 0) {
		pr_err("sign data failed! error: %d", ret);
		free(data);
		free(head);
		return -1;
	}

	if (sign_len > CTSECFS_SM3_SIG_SIZE) {
		pr_err("signature too long! (%zu > %d)", sign_len,
		       CTSECFS_SM3_SIG_SIZE);
		OPENSSL_free(signature);
		free(data);
		free(head);
		return -1;
	}

	memcpy((void *)head->sign, signature, sign_len);
	head->sign_len = sign_len;

	pr_info("data_size: %zu", input_file_size);
	pr_info("tail sign size: %zu (sign len %zu)",
		sizeof(struct ctforged_sign_header), sign_len);

	ret = write2file(input_file, data, input_file_size, 0);
	if (ret != 0)
		goto end;

	ret = write2file(input_file, head, sizeof(struct ctforged_sign_header),
			 input_file_size);
	if (ret != 0)
		goto end;

	pr_info("write file with sign to %s success!", input_file);

end:
	OPENSSL_free(signature);
	free(data);
	free(head);
	return ret;
}

/*
 * Signs a payload. Kind rules:
 *  - ebpf (default): an eBPF ELF gets per-section signatures plus
 *    the tail sign; a normal ELF gets the tail sign only
 *  - kmod: kernel module, tail sign only; an eBPF object is
 *    rejected (wrong domain, would never load as a module)
 *  - elf: executable payload, tail sign only; an eBPF object is
 *    rejected the same way (wrong domain, would never exec)
 */
int do_sign(const char *key_path, char *input_file, enum payload_kind kind)
{
	int ret = 0;

	if (!is_elf_file(input_file)) {
		pr_err("File %s is not valid elf file!", input_file);
		exit(1);
	}

	bool check_ebpf_elf = is_ebpf_file(input_file);

	if (kind != PAYLOAD_KIND_EBPF && check_ebpf_elf) {
		pr_err("File %s is an eBPF object, not a %s payload",
		       input_file,
		       kind == PAYLOAD_KIND_KMOD ? "kernel module" :
						   "executable");
		return -1;
	}

	if (check_ebpf_elf) {
		pr_info("File %s is ebpf object, sign all ebpf section",
			input_file);
		ret = do_sign_ebpf_section(key_path, input_file);
		if (ret != 0) {
			/* A failed section sign must abort: continuing
			 * to the tail sign would mask the failure with
			 * a successful tail-sign exit code
			 */
			pr_err("add ebpf section sign failed!");
			return ret;
		}
		pr_info("add ebpf section sign ok!");
	} else {
		pr_info("File %s is normal ELF, just add tail sign",
			input_file);
	}

	ret = do_sign_tail(key_path, input_file,
			   kind == PAYLOAD_KIND_KMOD ?
			   CTFORGE_TYPE_KMOD :
			   kind == PAYLOAD_KIND_ELF ?
			   CTFORGE_TYPE_ELF : CTFORGE_TYPE_EBPF);
	if (ret == 0)
		pr_info("add tail sign ok!");

	return ret;
}

/*
 * Verifies a payload. The kind is taken from the file's type byte
 * (an unauthenticated hint; do_verify_tail_sign verifies the byte
 * as part of the signed message):
 *  - ebpf (or a legacy unsigned file): eBPF sections + tail sign
 *  - kmod: tail sign only; an eBPF object is rejected
 */
int do_verify_sign(const char *key_path, char *input_file)
{
	unsigned char type = CTFORGE_TYPE_EBPF;
	int have_type = !payload_type_from_file(input_file, &type);
	enum payload_kind kind = payload_kind_from_type(type);

	if (!is_elf_file(input_file)) {
		pr_err("File %s is not valid elf file!", input_file);
		exit(1);
	}

	bool check_ebpf_elf = is_ebpf_file(input_file);
	int ebpf_ret = 0, tail_ret = 0;

	if (have_type && kind != PAYLOAD_KIND_EBPF && check_ebpf_elf) {
		pr_err("File %s is an eBPF object, not a %s payload",
		       input_file,
		       kind == PAYLOAD_KIND_KMOD ? "kernel module" :
						   "executable");
		return 1;
	}

	if (check_ebpf_elf) {
		pr_info("%s is ebpf object, check all ebpf section",
			input_file);
		ebpf_ret = do_verify_ebpf_section_sign(key_path, input_file);
		if (ebpf_ret != 0) {
			pr_err("ebpf section sign verify failed!");
			return ebpf_ret;
		}
		pr_info("ebpf section sign verify ok!");
	}

	tail_ret = do_verify_tail_sign(key_path, input_file);
	if (tail_ret == 0)
		pr_info("tail sign verify ok!");
	else
		pr_err("tail sign verify failed!");

	if (check_ebpf_elf)
		return (ebpf_ret == 0 && tail_ret == 0) ? 0 : 1;
	else
		return tail_ret;
}

int do_remove_section(const char *input_filename, const char *section_name)
{
	char secopt[PATH_MAX];
	char *argv[4];
	pid_t pid;
	int status;

	/* Section names come from ELF files and the input path from
	 * the command line, so neither may ever reach a shell: build
	 * an argv and exec objcopy directly.
	 */
	if (snprintf(secopt, sizeof(secopt), "--remove-section=%s",
		     section_name) >= (int)sizeof(secopt)) {
		pr_err("Section name too long: %s", section_name);
		return -1;
	}
	argv[0] = (char *)"objcopy";
	argv[1] = secopt;
	argv[2] = (char *)input_filename;
	argv[3] = NULL;

	pid = fork();
	if (pid < 0) {
		pr_err("fork failed: %s", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		execvp("objcopy", argv);
		pr_err("execvp objcopy failed: %s", strerror(errno));
		_exit(127);
	}
	if (waitpid(pid, &status, 0) < 0) {
		pr_err("waitpid failed: %s", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		pr_err("Error: Failed to remove section '%s' from %s.",
		       section_name, input_filename);
		return -1;
	}
	return 0;
}

int do_remove_ebpf_section_sign(char *input_file)
{
	int i, section_number;
	int flag = 0;
	int status = EXIT_SUCCESS;
	char **secname;

	secname = list_sections(input_file, &section_number);
	if (!secname)
		return -1;

	/* A failed removal must surface as a failure exit: the caller
	 * would otherwise treat a partially unsigned file as clean.
	 * Keep removing the remaining sections even after a failure.
	 */
	for (i = 0; i < section_number; i++) {
		if (starts_with(secname[i], "SIGN_")) {
			pr_info("find signed section %s", secname[i]);
			if (do_remove_section(input_file, secname[i]) != 0) {
				status = EXIT_FAILURE;
				continue;
			}
			flag = 1;
		}
	}

	for (int j = 0; j < section_number; j++)
		free(secname[j]);

	free(secname);

	if (!flag && status == EXIT_SUCCESS)
		pr_info("file %s does not have ebpf section signed! do nothing",
			input_file);

	return status;
}

int do_remove_tail_sign(char *input_file)
{
	if (!is_tail_signed(input_file)) {
		pr_info("file %s does not have tail signed! do nothing.",
			input_file);
		return 0;
	}
	return file_tail_truncate(input_file,
				  sizeof(struct ctforged_sign_header));
}

int do_remove_sign(char *input_file)
{
	if (!is_elf_file(input_file)) {
		pr_err("File %s is not valid elf file!", input_file);
		exit(1);
	}

	bool check_ebpf_elf = is_ebpf_file(input_file);
	int ret = 0;

	if (check_ebpf_elf) {
		ret = do_remove_tail_sign(input_file);
		if (ret == 0)
			pr_info("remove tail sign ok!");
		/* A failed tail removal must not be masked by a
		 * successful section removal below: a remove->resign
		 * rotation would keep the old tail signature while
		 * the pipeline believes the file is clean.
		 */
		int sec_ret = do_remove_ebpf_section_sign(input_file);
		if (sec_ret == 0)
			pr_info("remove ebpf section sign ok!");
		else if (ret == 0)
			ret = sec_ret;
	} else {
		ret = do_remove_tail_sign(input_file);
		if (ret == 0)
			pr_info("remove tail sign ok!");
	}

	return ret;
}

static void usage(const char *exec_name)
{
	printf("Usage:\n");
	printf("  %s -s [-k /PATH/TO/PRIVATE.KEY] [-t ebpf|kmod|elf] -i /PATH/TO/FILENAME\n",
	       exec_name);
	printf("     sign a payload (eBPF sections + tail for -t ebpf,\n");
	printf("     tail sign only for kmod/elf - an executable payload);\n");
	printf("     without -k uses the compiled-in default key\n");
	printf("     (kmod payloads use their own compiled-in pair)\n");
	printf("  %s -v [-k /PATH/TO/PUBLIC.KEY] [-t ebpf|kmod|elf] -i /PATH/TO/FILENAME\n",
	       exec_name);
	printf("     verify payload signature; the kind is read from the\n");
	printf("     file's type byte; without -k uses the default key\n");
	printf("     (-t kmod selects the kmod default pair)\n");
	printf("  %s -r -i /PATH/TO/FILENAME\n", exec_name);
	printf("     remove payload signature\n");
	printf("  %s lskel [-k PRIVATE.KEY] [-K PUBLIC.KEY] -i SKEL.H -o LSKEL_SIG.C\n",
	       exec_name);
	printf("     sign light-skeleton loader blob (former ctforge-lsiggen);\n");
	printf("     without -k/-K uses the compiled-in default key\n");
	printf("  %s hornet -hash_algo sm3 -i SKEL.H -cert CRT -key KEY -emit-c -out SIG.C\n",
	       exec_name);
	printf("     generate Hornet PKCS#7 signature (former ctforge-gensig)\n");
	printf("     (also: -data INSN.BIN [--add-hash DATA.BIN] -out OUT.P7B)\n");
	printf("  %s keygen [-o OUTDIR] [-c]\n", exec_name);
	printf("     generate an SM2 key pair for explicit signing or rotation\n");
	printf("\n");
	printf("Examples (paths relative to the security/ctforge tree root):\n");
	printf("  # tail-sign a module .so with the default key, then verify\n");
	printf("  ctforge-signer/ctforge-signer -s -i payload-ebpf/banopen/ctforge_banopen.so\n");
	printf("  ctforge-signer/ctforge-signer -v -i payload-ebpf/banopen/ctforge_banopen.so\n");
	printf("\n");
	printf("  # tail-sign a kmod payload with the kmod default pair\n");
	printf("  ctforge-signer/ctforge-signer -s -t kmod \\\n");
	printf("     -i payload-kmod/nlreg/ctforge_nlreg.ko\n");
	printf("\n");
	printf("  # same, with an explicitly generated key pair\n");
	printf("  ctforge-signer/ctforge-signer keygen -o /tmp/k\n");
	printf("  ctforge-signer/ctforge-signer -s -k /tmp/k/private.pem \\\n");
	printf("     -i payload-ebpf/banopen/ctforge_banopen.so\n");
	printf("  ctforge-signer/ctforge-signer -v -k /tmp/k/public.pem \\\n");
	printf("     -i payload-ebpf/banopen/ctforge_banopen.so\n");
	printf("\n");
	printf("  # generate a hornet signature C file straight from a skeleton\n");
	printf("  ctforge-signer/ctforge-signer hornet -hash_algo sm3 \\\n");
	printf("     -i payload-ebpf/banopen/build/banopen_skel.h \\\n");
	printf("     -cert ../certs/sign-ebpf-key/bpf-sm3.crt \\\n");
	printf("     -key ../certs/sign-ebpf-key/bpf-sm3.key \\\n");
	printf("     -emit-c -o payload-ebpf/banopen/build/banopen_hornet_sig.c\n");
	printf("\n");
	printf("Notes:\n");
	printf("  1. Remove signature depends on objcopy (sudo yum install binutils)\n");
	printf("  2. \"hornet\", \"lskel\" and \"keygen\" print their own help\n");
	printf("     when run with no options\n");
	printf("  3. -s/-v/lskel fall back to the compiled-in default SM2 pair\n");
	printf("     when -k/-K is omitted; \"hornet\" has no default (kernel\n");
	printf("     keyring trust domain, explicit -cert/-key required)\n");
	printf("  4. -t selects the payload kind for -s/-r and the default-key\n");
	printf("     domain for -v/-s; kinds: ebpf (.so, default), kmod (.ko)\n");
	exit(-1);
}

int main(int argc, char *argv[])
{
	int opt;
	bool opt_verify = false;
	bool opt_sign = false;
	bool opt_remove_sign = false;
	enum payload_kind opt_kind = PAYLOAD_KIND_EBPF;
	const char *key_path = NULL;
	char *input_file = NULL;

	/* Subcommand dispatch: "lskel" and "hornet" used to be the
	 * standalone tools ctforge-lsiggen / ctforge-gensig; "keygen"
	 * absorbs the key/Makefile genkey + user-test flow.
	 */
	if (argc > 1 && argv[1][0] != '-') {
		if (!strcmp(argv[1], "lskel"))
			return lsiggen_main(argc - 1, argv + 1);
		if (!strcmp(argv[1], "hornet"))
			return gen_sig_main(argc - 1, argv + 1);
		if (!strcmp(argv[1], "keygen"))
			return keygen_main(argc - 1, argv + 1);
		usage(argv[0]);
	}

	/* -k and -i take their argument the usual getopt way (both
	 * "-k path" and "-kpath" forms), so an option-looking
	 * argument can no longer be stolen as the key path
	 */
	while ((opt = getopt(argc, argv, "k:i:svrt:")) != -1) {
		switch (opt) {
		case 'k':
			key_path = optarg;
			break;
		case 's':
			opt_sign = true;
			break;
		case 'v':
			opt_verify = true;
			break;
		case 'r':
			opt_remove_sign = true;
			break;
		case 'i':
			input_file = optarg;
			break;
		case 't':
			if (!strcmp(optarg, "ebpf")) {
				opt_kind = PAYLOAD_KIND_EBPF;
			} else if (!strcmp(optarg, "kmod")) {
				opt_kind = PAYLOAD_KIND_KMOD;
			} else if (!strcmp(optarg, "elf")) {
				opt_kind = PAYLOAD_KIND_ELF;
			} else {
				pr_err("unknown payload type '%s' (ebpf|kmod|elf)",
				       optarg);
				usage(argv[0]);
			}
			break;
		default:
			usage(argv[0]);
		}
	}

	if (optind < argc) {
		pr_err("unexpected argument '%s' (the input file is given with -i)",
		       argv[optind]);
		usage(argv[0]);
	}

	if (opt_verify) {
		if (!input_file)
			goto show_usage;
		/* fall back to the compiled-in default pair; kmod
		 * payloads verify against the kmod-domain key
		 */
		if (!key_path) {
			key_path = (char *)
				(opt_kind == PAYLOAD_KIND_KMOD ?
				 ctforge_kmod_default_pubkey_path() :
				 ctforge_default_pubkey_path());
			if (!key_path)
				return -1;
		}
		return do_verify_sign(key_path, input_file);
	} else if (opt_sign) {
		if (!input_file)
			goto show_usage;
		if (!key_path) {
			key_path = (char *)
				(opt_kind == PAYLOAD_KIND_KMOD ?
				 ctforge_kmod_default_privkey_path() :
				 ctforge_default_privkey_path());
			if (!key_path)
				return -1;
		}
		return do_sign(key_path, input_file, opt_kind);
	} else if (opt_remove_sign) {
		if (!input_file)
			goto show_usage;
		return do_remove_sign(input_file);
	}

show_usage:
	usage(argv[0]);
}
