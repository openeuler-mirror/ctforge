// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * kmod payload backend: a signed .ko loaded via finit_module(2).
 *
 * The tail-sign header rides after the module image - the same
 * appended layout the kernel's own module signatures use, so the
 * module loader ignores it. The kernel-side module name must
 * equal "ctforge_<payload name>", which keeps a payload from
 * registering under (or shadowing) an unrelated kernel module
 * name.
 *
 * Subcommands map to sysfs module parameters:
 *   mod <name>                -> list the parameters
 *   mod <name> <param>        -> read a parameter
 *   mod <name> <param> <val>  -> write a parameter
 */
#include "ctforge.h"
#include "payload_backend.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

/* syscall numbers for glibc builds without the wrappers */
#ifndef SYS_finit_module
#define SYS_finit_module 313
#endif
#ifndef SYS_delete_module
#define SYS_delete_module 176
#endif

/* delete_module(2) flags: O_NONBLOCK ("do not wait for refcounts
 * to drop") keeps a busy module from blocking the RPC thread
 */
#define KMOD_DELETE_FLAGS O_NONBLOCK

/* kernel module names and sysfs parameter names are identifiers:
 * they become path components, so the charset is validated before
 * any path is built
 */
static int kmod_name_ok(const char *name)
{
	if (!name || !name[0])
		return 0;
	for (const char *c = name; *c; c++)
		if (!isalnum((unsigned char)*c) && *c != '_')
			return 0;
	return 1;
}

/*
 * kmod_parse_modinfo - parse "name=" and "vermagic=" out of the
 * .modinfo section of the decompressed module image on
 * mi->payload_fd. Returns 0 with name_out filled on success.
 */
static int kmod_parse_modinfo(struct module_info *mi, char *name_out,
			      size_t name_sz, char *vermagic_out,
			      size_t vm_sz)
{
	unsigned char *buf;
	Elf *elf = NULL;
	GElf_Ehdr ehdr;
	Elf_Scn *scn;
	size_t shstrndx;
	int ret = -1;

	buf = malloc(mi->payload_size);
	if (!buf)
		return -1;
	if (lseek(mi->payload_fd, 0, SEEK_SET) == -1 ||
	    read(mi->payload_fd, buf, mi->payload_size) !=
	    (ssize_t)mi->payload_size)
		goto out;

	if (elf_version(EV_CURRENT) == EV_NONE)
		goto out;
	elf = elf_memory((char *)buf, mi->payload_size);
	if (!elf)
		goto out;
	if (gelf_getehdr(elf, &ehdr) != &ehdr)
		goto out;
	if (ehdr.e_type != ET_REL) {
		pr_err("module %s is not a kernel module (e_type %u, ET_REL expected)",
		       mi->module_name, ehdr.e_type);
		goto out;
	}
	if (elf_getshdrstrndx(elf, &shstrndx) != 0)
		goto out;

	scn = NULL;
	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		GElf_Shdr shdr;
		const char *sname;
		Elf_Data *data;
		char *p;
		const char *end;

		if (gelf_getshdr(scn, &shdr) != &shdr)
			continue;
		sname = elf_strptr(elf, shstrndx, shdr.sh_name);
		if (!sname || strcmp(sname, ".modinfo") != 0)
			continue;

		/* .modinfo is a sequence of NUL-terminated
		 * "key=value" entries
		 */
		data = elf_getdata(scn, NULL);
		if (!data || !data->d_buf || data->d_size == 0)
			continue;
		p = (char *)data->d_buf;
		end = p + data->d_size;
		while (p < end) {
			char *nul = memchr(p, '\0', (size_t)(end - p));
			size_t len = nul ? (size_t)(nul - p)
					 : (size_t)(end - p);

			if (!strncmp(p, "name=", 5) && len > 5)
				snprintf(name_out, name_sz, "%.*s",
					 (int)(len - 5), p + 5);
			else if (!strncmp(p, "vermagic=", 9) && len > 9)
				snprintf(vermagic_out, vm_sz, "%.*s",
					 (int)(len - 9), p + 9);
			if (!nul)
				break;
			p = nul + 1;
		}
		break;
	}
	if (name_out[0])
		ret = 0;
out:
	if (elf)
		elf_end(elf);
	free(buf);
	return ret;
}

static int kmod_load(struct ctforged_params *s, const char *params)
{
	struct module_info *mi = s->modinfo;
	char kmod_name[64] = { 0 };
	char vermagic[128] = { 0 };
	char expect[NAME_MAX];
	char sys_path[PATH_MAX];
	struct utsname uts;
	const char *kp = (params && params[0]) ? params : "";

	if (kmod_parse_modinfo(mi, kmod_name, sizeof(kmod_name),
			       vermagic, sizeof(vermagic))) {
		pr_err("module %s: no .modinfo name found (not a kernel module?)",
		       mi->module_name);
		return -1;
	}
	if (!kmod_name_ok(kmod_name)) {
		pr_err("module %s: invalid internal module name '%s'",
		       mi->module_name, kmod_name);
		return -1;
	}

	/* governance: a signed ko must carry the ctforge payload name
	 * as its internal module name
	 */
	snprintf(expect, sizeof(expect), "ctforge_%s", mi->module_name);
	if (strcmp(kmod_name, expect) != 0) {
		pr_err("module %s: ko internal name '%s' != expected '%s'",
		       mi->module_name, kmod_name, expect);
		return -1;
	}
	snprintf(mi->kmod_name, sizeof(mi->kmod_name), "%s", kmod_name);

	/* cheap pre-flight: the release token of vermagic must equal
	 * the running kernel's release, so a wrong-tree build fails
	 * with a clear message instead of a bare finit_module errno
	 */
	if (vermagic[0] && uname(&uts) == 0) {
		size_t vlen = strcspn(vermagic, " ");

		if (strncmp(vermagic, uts.release, vlen) != 0 ||
		    strlen(uts.release) != vlen) {
			pr_err("module %s: vermagic '%s' does not match running kernel '%s' (rebuild the payload against the target tree)",
			       mi->module_name, vermagic, uts.release);
			return -1;
		}
	}

	/* a daemon restart leaves loaded kos in the kernel: adopt a
	 * resident module instead of failing the restore with EEXIST
	 */
	snprintf(sys_path, sizeof(sys_path), "/sys/module/%s", kmod_name);
	if (access(sys_path, F_OK) == 0) {
		pr_info("module %s: kernel module %s already resident, adopting",
			mi->module_name, kmod_name);
		return 0;
	}

	if (lseek(mi->payload_fd, 0, SEEK_SET) == -1) {
		pr_err("module %s: seek payload failed: %s",
		       mi->module_name, strerror(errno));
		return -1;
	}

	if (syscall(SYS_finit_module, mi->payload_fd, kp, 0) < 0) {
		pr_err("module %s: finit_module failed: %s",
		       mi->module_name, strerror(errno));
		return -1;
	}

	pr_info("module %s: kernel module %s loaded", mi->module_name,
		mi->kmod_name);
	return 0;
}

static int kmod_unload(struct module_info *mi)
{
	if (syscall(SYS_delete_module, mi->kmod_name,
		    KMOD_DELETE_FLAGS) == 0)
		goto unloaded;

	/* the daemon's own netlink socket pins the registrar module
	 * (socket creation on a kernel-registered protocol takes a
	 * module reference, so delete_module returns EAGAIN):
	 * suspend netlink to drop the reference and retry once
	 */
	if (errno == EAGAIN || errno == EBUSY) {
		pr_info("module %s pinned by the netlink socket, suspending netlink and retrying",
			mi->module_name);
		netlink_thread_stop();
		if (syscall(SYS_delete_module, mi->kmod_name,
			    KMOD_DELETE_FLAGS) == 0)
			goto unloaded;
		/* somebody else still holds it: bring netlink back up */
		netlink_thread_start();
	}

	pr_err("module %s: delete_module(%s) failed: %s (keep it loaded)",
	       mi->module_name, mi->kmod_name, strerror(errno));
	return -1;

unloaded:
	pr_info("module %s: kernel module %s unloaded", mi->module_name,
		mi->kmod_name);
	return 0;
}

/* list the module's sysfs parameters (the kmod "help") */
static json_object *kmod_list_params(struct module_info *mi,
				     const char *base)
{
	DIR *dir;
	struct dirent *de;
	json_object *res, *arr;
	char msg[160];

	dir = opendir(base);
	if (!dir) {
		if (errno == ENOENT) {
			res = json_object_new_object();
			if (res) {
				json_object_object_add(
					res, "code", json_object_new_int(0));
				json_object_object_add(
					res, "module",
					json_object_new_string(
						mi->module_name));
				json_object_object_add(
					res, "msg",
					json_object_new_string(
						"module has no parameters"));
			}
			return res;
		}
		snprintf(msg, sizeof(msg), "cannot list parameters: %s",
			 strerror(errno));
		return payload_err_json(msg);
	}

	res = json_object_new_object();
	arr = json_object_new_array();
	if (!res || !arr) {
		if (res)
			json_object_put(res);
		if (arr)
			json_object_put(arr);
		closedir(dir);
		return payload_err_json("out of memory");
	}
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		json_object_array_add(arr,
				      json_object_new_string(de->d_name));
	}
	closedir(dir);

	json_object_object_add(res, "code", json_object_new_int(0));
	json_object_object_add(res, "module",
			       json_object_new_string(mi->module_name));
	json_object_object_add(res, "params", arr);
	json_object_object_add(res, "msg", json_object_new_string(
				       "mod <name> <param> [value] to get/set"));
	return res;
}

static json_object *kmod_read_param(struct module_info *mi,
				    const char *base, const char *param)
{
	char path[PATH_MAX];
	char buf[4096];
	json_object *res;
	int fd;
	ssize_t n;
	char msg[160];

	snprintf(path, sizeof(path), "%s/%s", base, param);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		snprintf(msg, sizeof(msg), "cannot read parameter '%s': %s",
			 param, strerror(errno));
		return payload_err_json(msg);
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n < 0) {
		snprintf(msg, sizeof(msg), "read parameter '%s' failed: %s",
			 param, strerror(errno));
		return payload_err_json(msg);
	}
	buf[n] = '\0';
	if (n > 0 && buf[n - 1] == '\n')
		buf[n - 1] = '\0';

	res = json_object_new_object();
	if (res) {
		json_object_object_add(res, "code", json_object_new_int(0));
		json_object_object_add(res, "param",
				       json_object_new_string(param));
		json_object_object_add(res, "value",
				       json_object_new_string(buf));
	}
	return res;
}

static json_object *kmod_write_param(struct module_info *mi,
				     const char *base, const char *param,
				     int argc, char **argv)
{
	char path[PATH_MAX];
	char val[4096];
	size_t off = 0;
	json_object *res;
	int fd, i;
	char msg[160];

	/* join argv[2..] back into one value string; the kernel
	 * parses it according to the parameter's type
	 */
	for (i = 2; i < argc; i++) {
		size_t len = strlen(argv[i]);
		size_t room = sizeof(val) - off;

		if (len + 1 >= room) {
			snprintf(msg, sizeof(msg),
				 "parameter value too long (max %zu)",
				 sizeof(val));
			return payload_err_json(msg);
		}
		if (off > 0)
			val[off++] = ' ';
		memcpy(val + off, argv[i], len);
		off += len;
	}
	val[off] = '\0';

	snprintf(path, sizeof(path), "%s/%s", base, param);
	fd = open(path, O_WRONLY);
	if (fd < 0) {
		snprintf(msg, sizeof(msg), "cannot write parameter '%s': %s",
			 param, strerror(errno));
		return payload_err_json(msg);
	}
	if (write(fd, val, off) != (ssize_t)off) {
		snprintf(msg, sizeof(msg), "write parameter '%s' failed: %s",
			 param, strerror(errno));
		close(fd);
		return payload_err_json(msg);
	}
	close(fd);

	res = json_object_new_object();
	if (res) {
		json_object_object_add(res, "code", json_object_new_int(0));
		json_object_object_add(res, "param",
				       json_object_new_string(param));
		json_object_object_add(res, "value",
				       json_object_new_string(val));
	}
	return res;
}

static json_object *kmod_dispatch(struct module_info *mi, int argc,
				  char **argv)
{
	char base[PATH_MAX];
	char msg[128];

	snprintf(base, sizeof(base), "/sys/module/%s/parameters",
		 mi->kmod_name);

	if (argc == 1)
		return kmod_list_params(mi, base);

	/* "<module> <param> [value...]": the param name becomes a
	 * path component, so the charset is validated first
	 */
	if (!kmod_name_ok(argv[1])) {
		snprintf(msg, sizeof(msg), "invalid parameter name '%s'",
			 argv[1]);
		return payload_err_json(msg);
	}
	if (argc == 2)
		return kmod_read_param(mi, base, argv[1]);

	return kmod_write_param(mi, base, argv[1], argc, argv);
}

const struct payload_backend kmod_backend = {
	.kind = PAYLOAD_KIND_KMOD,
	.file_suffix = ".ko.xz",
	.kind_name = "kmod",
	.load = kmod_load,
	.unload = kmod_unload,
	.dispatch = kmod_dispatch,
};
