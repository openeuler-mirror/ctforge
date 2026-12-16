#include "ctforge.h"
#include "payload_backend.h"

/* MFD_EXEC (kernel 6.3+) is missing from older glibc headers */
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010
#endif

/* payload_probe stat()s the candidate payload files */
#include <sys/stat.h>

static pthread_mutex_t module_list_lock = PTHREAD_MUTEX_INITIALIZER;

/* module ops (insmod/rmmod/reconcile) are serialized: a reconcile
 * thread racing an RPC insmod could otherwise run a module's exit
 * on a freshly registered module
 */
static pthread_mutex_t module_op_lock = PTHREAD_MUTEX_INITIALIZER;

/* the module list is persisted so a daemon restart can restore
 * every module that was loaded before the restart
 */
#define MODULES_STATE_DIR "/var/lib/ctforge"
#define MODULES_LIST_PATH MODULES_STATE_DIR "/modules.list"

int payload_init(void)
{
	char line[512];
	FILE *f;
	int restored = 0, failed = 0;

	/* reconcile: re-load every module that was insmod'ed before
	 * the daemon (re)started, so restarts do not orphan modules
	 */
	f = fopen(MODULES_LIST_PATH, "r");
	if (!f)
		return 0;

	pr_info("restoring modules from %s", MODULES_LIST_PATH);
	while (fgets(line, sizeof(line), f)) {
		char *name, *params = NULL;

		line[strcspn(line, "\n")] = '\0';
		if (line[0] == '\0')
			continue;
		/* "name[\tparams]": replay the load arguments a module
		 * was insmod'ed with (kmod module-params, elf child
		 * argv); a line without a tab restores bare, as before
		 */
		name = line;
		params = strchr(line, '\t');
		if (params) {
			*params = '\0';
			params++;
			if (!*params)
				params = NULL;
		}
		if (do_one_insmod(name, params) == 0) {
			restored++;
		} else {
			failed++;
			pr_err("restore module %s failed", name);
		}
	}
	fclose(f);
	pr_info("module restore done: %d ok, %d failed", restored, failed);
	return 0;
}

/* Persist the loaded-module list so a daemon restart can restore it.
 *
 * Callers must hold module_op_lock: it serialises the whole module list
 * (add/delete also take module_list_lock internally, but taking it here
 * would be needed only if this were callable without module_op_lock).
 */
static void modules_list_save(void)
{
	struct module_info *iter;
	char tmp[PATH_MAX];
	FILE *f;

	mkdir(MODULES_STATE_DIR, 0755);
	snprintf(tmp, sizeof(tmp), "%s.tmp", MODULES_LIST_PATH);
	f = fopen(tmp, "w");
	if (!f) {
		pr_err("cannot save module list: %s", strerror(errno));
		return;
	}
	list_for_each_entry(iter, &module_list_head, list) {
		/* one line per module, "name[\tparams]"; a params
		 * string containing a tab or newline cannot round-trip
		 * through the line format, so it is dropped from the
		 * persisted line (the module still restores, without
		 * arguments). The name gate upstream only allows
		 * [A-Za-z0-9_-], so only params need the check.
		 */
		if (iter->params &&
		    strcspn(iter->params, "\t\n\r") ==
			    strlen(iter->params))
			fprintf(f, "%s\t%s\n", iter->module_name,
				iter->params);
		else
			fprintf(f, "%s\n", iter->module_name);
	}
	/* Flush to disk before the rename publishes the list, so a
	 * crash cannot leave an empty (renamed) file behind
	 */
	fflush(f);
	if (fsync(fileno(f)) != 0)
		pr_err("cannot sync module list: %s", strerror(errno));
	fclose(f);
	if (rename(tmp, MODULES_LIST_PATH) != 0)
		pr_err("cannot publish module list: %s", strerror(errno));
}

static inline void __list_add(struct list_head *new, struct list_head *prev,
			      struct list_head *next)
{
	next->prev = new;
	new->next = next;
	new->prev = prev;
	prev->next = new;
}

static inline void list_add(struct list_head *new, struct list_head *head)
{
	__list_add(new, head, head->next);
}

static inline void __list_del(struct list_head *prev, struct list_head *next)
{
	next->prev = prev;
	prev->next = next;
}

static inline void list_del(struct list_head *entry)
{
	__list_del(entry->prev, entry->next);
	entry->next = NULL;
	entry->prev = NULL;
}

static struct module_info *find_module_unlocked(const char *name)
{
	struct module_info *iter;

	list_for_each_entry(iter, &module_list_head, list) {
		if (strncmp(iter->module_name, name, NAME_MAX) == 0)
			return iter;
	}
	return NULL;
}

int add_module(struct module_info *mod)
{
	pthread_mutex_lock(&module_list_lock);
	if (find_module_unlocked(mod->module_name)) {
		pthread_mutex_unlock(&module_list_lock);
		return -1;
	}
	list_add(&mod->list, &module_list_head);
	pthread_mutex_unlock(&module_list_lock);
	return 0;
}

void delete_module(struct module_info *mod)
{
	pthread_mutex_lock(&module_list_lock);
	list_del(&mod->list);
	pthread_mutex_unlock(&module_list_lock);
}

struct module_info *find_module(const char *name)
{
	struct module_info *iter;

	pthread_mutex_lock(&module_list_lock);
	list_for_each_entry(iter, &module_list_head, list) {
		if (strncmp(iter->module_name, name, NAME_MAX) == 0) {
			pthread_mutex_unlock(&module_list_lock);
			return iter;
		}
	}
	pthread_mutex_unlock(&module_list_lock);
	return NULL;
}

/*
 * payload_module_list_json - build the loaded-module list for lsmod.
 * @result: receives a JSON reply (always set on return)
 *
 * The list is iterated under module_list_lock: the restore path runs
 * on a workpool thread and mutates the list (list_add/list_del write
 * two pointers non-atomically), so an unlocked reader could walk a
 * half-linked node and crash. Building the JSON under the lock keeps
 * the snapshot consistent.
 *
 * Returns 0 when a reply object was produced, -1 on allocation
 * failure.
 */
int payload_module_list_json(json_object **result)
{
	struct module_info *iter;
	json_object *result_array;
	json_object *res;

	*result = NULL;

	result_array = json_object_new_array();
	res = json_object_new_object();
	if (!result_array || !res) {
		if (result_array)
			json_object_put(result_array);
		if (res)
			json_object_put(res);
		return -1;
	}

	pthread_mutex_lock(&module_list_lock);
	if (list_empty(&module_list_head)) {
		pthread_mutex_unlock(&module_list_lock);
		json_object_put(result_array);
		json_object_object_add(
			res, "msg",
			json_object_new_string("no module insmod!"));
		*result = res;
		return 0;
	}

	list_for_each_entry(iter, &module_list_head, list) {
		json_object *mod_obj = json_object_new_object();

		if (!mod_obj)
			break;
		json_object_object_add(
			mod_obj, "name",
			json_object_new_string(iter->module_name));
		json_object_object_add(
			mod_obj, "loaded",
			json_object_new_boolean(true));
		json_object_object_add(
			mod_obj, "path",
			json_object_new_string(iter->payload_fullpath));
		json_object_object_add(
			mod_obj, "type",
			json_object_new_string(
				iter->backend ? iter->backend->kind_name :
						"ebpf"));
		/* optional per-kind live state (elf children report
		 * their pid, uptime and exit state here)
		 */
		if (iter->backend && iter->backend->status)
			iter->backend->status(iter, mod_obj);
		json_object_array_add(result_array, mod_obj);
	}
	pthread_mutex_unlock(&module_list_lock);

	*result = result_array;
	json_object_put(res);
	return 0;
}

/*
 * payload_err_json - shared error reply for the dispatch paths.
 */
json_object *payload_err_json(const char *msg)
{
	json_object *res = json_object_new_object();

	if (!res)
		return NULL;
	json_object_object_add(res, "code", json_object_new_int(-1));
	json_object_object_add(res, "msg", json_object_new_string(msg));
	return res;
}

/*
 * Backend registry. The signed type byte is the authoritative
 * router; this table only maps kinds to their implementations.
 */
static const struct payload_backend *const payload_backends[] = {
	&ebpf_backend,
	&kmod_backend,
	&elf_backend,
	NULL
};

const struct payload_backend *const *payload_backend_all(void)
{
	return payload_backends;
}

/*
 * payload_probe - find the payload file for NAME by trying every
 * backend's suffix.
 *
 * Returns 0 and fills *be_out (and path_out when non-NULL) when
 * exactly one file matches, -1 when none does, -2 when more than
 * one does: two files with the same payload name (e.g. a .so.xz
 * and a .ko.xz) are an ambiguity that must be refused, otherwise a
 * deployed file could shadow another backend's payload.
 */
static int payload_probe(const char *name,
			 const struct payload_backend **be_out,
			 char *path_out, size_t path_sz)
{
	const struct payload_backend *const *be;
	const struct payload_backend *hit = NULL;
	int hits = 0;

	for (be = payload_backends; *be; be++) {
		char candidate[PATH_MAX];
		struct stat st;

		if (snprintf(candidate, sizeof(candidate),
			     "%s/ctforge_%s%s",
			     ctforged_config.payload_dir, name,
			     (*be)->file_suffix) >= (int)sizeof(candidate))
			continue;
		if (stat(candidate, &st) != 0 || !S_ISREG(st.st_mode))
			continue;
		hits++;
		hit = *be;
		if (path_out && path_sz > 0)
			snprintf(path_out, path_sz, "%s", candidate);
	}

	if (hits == 1) {
		*be_out = hit;
		return 0;
	}
	return hits == 0 ? -1 : -2;
}

int decompress_xzpayload(struct ctforged_params *s)
{
	lzma_stream strm = LZMA_STREAM_INIT;
	uint8_t out_buf[BUFSIZ];
	FILE *infile = NULL;
	uint8_t *file_data = NULL;
	size_t file_size = 0;
	lzma_ret ret;

	s->modinfo->payload_fd = -1;
	infile = fopen(s->modinfo->payload_fullpath, "rb");
	if (!infile) {
		pr_err("Cannot open xz file: %s", s->modinfo->payload_fullpath);
		goto fail;
	}

	if (fseek(infile, 0, SEEK_END) != 0) {
		pr_err("fseek failed");
		goto fail;
	}

	long sz = ftell(infile);

	if (sz < 0) {
		pr_err("ftell failed");
		goto fail;
	}

	file_size = (size_t)sz;

	if (fseek(infile, 0, SEEK_SET) != 0) {
		pr_err("rewind failed");
		goto fail;
	}

	file_data = malloc(file_size);
	if (!file_data) {
		pr_err("malloc for file data failed");
		goto fail;
	}

	if (fread(file_data, 1, file_size, infile) != file_size) {
		pr_err("failed to read entire file");
		goto fail;
	}
	fclose(infile);
	infile = NULL;

	s->modinfo->payload_fd = memfd_create("ctforge_payload",
					      MFD_CLOEXEC | MFD_EXEC);
	if (s->modinfo->payload_fd == -1) {
		pr_err("memfd_create failed: %s", strerror(errno));
		goto fail;
	}
	pr_dbg("module %s payload fd %d", s->modinfo->module_name,
	       s->modinfo->payload_fd);

	ret = lzma_auto_decoder(&strm, UINT64_MAX, 0);
	if (ret != LZMA_OK) {
		pr_err("lzma_auto_decoder error: %d", ret);
		goto fail;
	}

	strm.next_in = file_data;
	strm.avail_in = file_size;

	while (1) {
		strm.next_out = out_buf;
		strm.avail_out = sizeof(out_buf);

		ret = lzma_code(&strm, LZMA_FINISH);

		if (ret != LZMA_OK && ret != LZMA_STREAM_END) {
			pr_err("Decompression error: %d", ret);
			goto fail;
		}

		size_t produced = sizeof(out_buf) - strm.avail_out;

		if (produced > 0) {
			if (write(s->modinfo->payload_fd, out_buf, produced) !=
			    (ssize_t)produced) {
				pr_err("write to memfd failed: %s",
				       strerror(errno));
				goto fail;
			}
		}

		if (ret == LZMA_STREAM_END)
			break;
	}

	off_t payload_size = lseek(s->modinfo->payload_fd, 0, SEEK_END);

	if (payload_size == -1) {
		pr_err("lseek failed: %s", strerror(errno));
		goto fail;
	}
	s->modinfo->payload_size = (size_t)payload_size;

	if (lseek(s->modinfo->payload_fd, 0, SEEK_SET) == -1)
		pr_err("lseek to beginning failed");

	snprintf(s->modinfo->payload_memfd_path,
		 sizeof(s->modinfo->payload_memfd_path), "/proc/self/fd/%d",
		 s->modinfo->payload_fd);
	lzma_end(&strm);
	free(file_data);
	return 0;

fail:
	if (infile)
		fclose(infile);
	if (file_data)
		free(file_data);
	if (s->modinfo->payload_fd != -1) {
		close(s->modinfo->payload_fd);
		s->modinfo->payload_fd = -1;
	}
	lzma_end(&strm);
	return -1;
}

/*
 * do_one_insmod_impl - kind-independent load pipeline.
 *
 * name gate -> payload_probe (exactly one backend's file must
 * match) -> decompress -> tail-sign verify (authenticates the
 * content AND the payload kind) -> kind/backend consistency ->
 * register -> backend->load. The backend owns everything
 * kind-specific (dlopen/finit_module) and undoes its
 * own partial work on failure; this function only refuses,
 * unregisters and closes the shared fds.
 */
static int do_one_insmod_impl(char *module_name, const char *params)
{
	int ret;
	struct ctforged_params *s;
	struct module_info *mi;
	const struct payload_backend *probe_be;
	char payload_path[PATH_MAX];
	enum payload_kind kind;

	pr_dbg("do load module [%s]", module_name);

	/* Module names become payload file names and are persisted in
	 * modules.list: only [A-Za-z0-9_-] is accepted, so neither
	 * path traversal ("../") nor newlines can smuggle in through
	 * the RPC or the restore path. The signature gate already
	 * contains traversal; this closes it at the door.
	 */
	for (const char *c = module_name; *c; c++) {
		if (!isalnum((unsigned char)*c) && *c != '_' && *c != '-') {
			pr_err("invalid module name '%s'", module_name);
			return 1;
		}
	}

	/* locate the payload file across the backend suffixes; the
	 * suffix is only a hint - the type byte in the signature
	 * decides the backend below
	 */
	ret = payload_probe(module_name, &probe_be, payload_path,
			    sizeof(payload_path));
	if (ret) {
		if (ret == -2)
			pr_err("module %s is ambiguous: multiple payload files share this name",
			       module_name);
		else
			pr_err("module %s payload file not found",
			       module_name);
		return 1;
	}

	s = calloc(1, sizeof(struct ctforged_params));
	if (!s) {
		pr_err("alloc ctforged_params failed");
		return 1;
	}
	s->argc = 0;
	s->argv = NULL;

	mi = calloc(1, sizeof(struct module_info));
	if (!mi) {
		pr_err("alloc module_info failed");
		free(s);
		return 1;
	}
	mi->payload_fd = -1;
	mi->module_name = malloc(NAME_MAX);
	if (!mi->module_name) {
		pr_err("alloc module name failed");
		free(mi);
		free(s);
		return 1;
	}
	snprintf(mi->module_name, NAME_MAX, "%s", module_name);
	snprintf(mi->payload_fullpath, PATH_MAX, "%s", payload_path);
	pr_info("try load module from %s", mi->payload_fullpath);

	s->modinfo = mi;

	if (find_module(module_name)) {
		pr_err("module %s already loaded!\n", module_name);
		goto err_free;
	}

	ret = decompress_xzpayload(s);
	if (ret) {
		pr_err("unpack %s payload failed! ret=[%d]\n",
		       mi->payload_fullpath, ret);
		goto err_free;
	}

	/* Verify the tail signature against the built-in trust anchor
	 * (the public key compiled into the daemon), the same anchor
	 * the loader-blob and per-program checks use. The configured
	 * public_key file is not part of the load gate: a missing or
	 * mismatched key file must not break or redirect verification.
	 * The signature covers the content AND the type byte, so the
	 * returned kind is authenticated truth.
	 */
	ret = do_verify_tail_sign_typed(mi->payload_memfd_path, &kind);
	if (ret) {
		pr_err("Signature check failed!");
		goto err_free;
	}

	/* consistency: the authenticated kind must match the probed
	 * file's backend (extension hint vs signed truth)
	 */
	mi->backend = probe_be;
	if (probe_be->kind != kind) {
		pr_err("module %s payload kind mismatch: suffix %s but signature kind %d",
		       module_name, probe_be->kind_name, (int)kind);
		goto err_free;
	}

	/* register before the backend load so a duplicate insmod is
	 * refused even while a slow backend load is in flight; on
	 * load failure the backend has undone its own work, so only
	 * the list entry and the shared fds remain to clean up
	 */
	ret = add_module(mi);
	if (ret != 0) {
		pr_err("load module %s failed, ret=%d\n", module_name, ret);
		goto err_free;
	}

	/* retain the load arguments: modules.list replays them at
	 * daemon restart (kmod module-params, elf child argv)
	 */
	if (params && params[0]) {
		mi->params = strdup(params);
		if (!mi->params) {
			pr_err("alloc load params for %s failed",
			       module_name);
			probe_be->unload(mi);
			delete_module(mi);
			goto err_free;
		}
	}

	ret = probe_be->load(s, params);
	if (ret) {
		pr_err("module %s backend load failed, ret=%d\n",
		       module_name, ret);
		delete_module(mi);
		goto err_free;
	}

	pr_debug("load module %s success!", module_name);

	/* a registrar-class kmod registers the netlink protocol at
	 * load; bring the reader back up so heartbeats resume
	 * without a daemon restart
	 */
	if (probe_be->kind == PAYLOAD_KIND_KMOD)
		netlink_thread_maybe_start();

	modules_list_save();

	/* Keep the memfd open for the module's whole lifetime.
	 * dlopen() caches loaded objects by path string: if this fd
	 * were closed here, the next module's memfd would likely
	 * reuse the same fd number, "/proc/self/fd/N" would hit the
	 * stale cache entry and dlsym() would search the WRONG
	 * module. do_one_rmmod() closes the fd at unload time.
	 */
	free(s);
	return 0;

err_free:
	if (mi->payload_fd != -1)
		close(mi->payload_fd);
	free(mi->module_name);
	free(mi->params);
	free(mi);
	free(s);
	return 1;
}

static int do_one_rmmod_impl(char *module_name)
{
	struct module_info *mi = find_module(module_name);
	int ret;

	if (mi == NULL) {
		pr_dbg("module %s not found!", module_name);
		return -1;
	}

	/* backend unload (module exit / delete_module);
	 * -1 means the module must stay loaded
	 */
	ret = mi->backend->unload(mi);
	if (ret) {
		pr_err("module %s unload failed, keep it loaded",
		       module_name);
		return -1;
	}

	if (mi->payload_fd != -1) {
		pr_dbg("close %s memfd [%d]", module_name, mi->payload_fd);
		close(mi->payload_fd);
		mi->payload_fd = -1;
	}

	delete_module(mi);
	pr_dbg("clean module memory %s", module_name);

	modules_list_save();

	/* stop continuous event collection for this module */
	collector_unregister(module_name);

	free(mi->module_name);
	free(mi->params);
	free(mi);
	return 0;
}

int do_one_insmod(char *module_name, const char *params)
{
	int ret;

	pthread_mutex_lock(&module_op_lock);
	ret = do_one_insmod_impl(module_name, params);
	pthread_mutex_unlock(&module_op_lock);
	return ret;
}

int do_one_rmmod(char *module_name)
{
	int ret;

	pthread_mutex_lock(&module_op_lock);
	ret = do_one_rmmod_impl(module_name);
	pthread_mutex_unlock(&module_op_lock);
	return ret;
}

/* dispatch commands are capped at 10 tokens (module + subcmd + args) */
#define DISPATCH_ARGV_MAX 10

/* Split a space-separated dispatch command into argv.
 * Returns the token count, or -1 when there are too many tokens.
 */
static int dispatch_split_argv(char *params_copy, char **argv, int argv_max)
{
	char *token, *save_ptr;
	int argc = 0;

	token = strtok_r(params_copy, " ", &save_ptr);
	while (token != NULL && argc < argv_max) {
		argv[argc++] = token;
		token = strtok_r(NULL, " ", &save_ptr);
	}
	if (token != NULL)
		return -1;
	return argc;
}

/*
 * payload_module_dispatch - run a module subcommand.
 * @params: space-separated command: "<module> [subcmd] [args...]"
 * @result: receives the module's JSON reply (always set on return)
 *
 * The whole call runs under module_op_lock so a subcommand cannot
 * race an rmmod of the same module (the TTL expiry thread reuses
 * this path). argv[0] is the module name; the call is routed to
 * the module's payload backend (exported dlsym symbol for eBPF,
 * sysfs parameter access for kmod).
 *
 * Returns 0 when a reply object was produced (module reply or a
 * constructed error object), or -1 if *result is NULL (out of
 * memory). Callers distinguish success by the reply's "code".
 */
int payload_module_dispatch(const char *params, json_object **result)
{
	struct module_info *mi;
	char *params_copy = NULL;
	char **argv = NULL;
	json_object *res = NULL;
	const char *module_name;
	char msg[128];
	int argc;

	*result = NULL;

	if (!params || strlen(params) == 0) {
		*result = payload_err_json("Invalid parameter");
		return -1;
	}

	params_copy = strdup(params);
	argv = calloc(DISPATCH_ARGV_MAX, sizeof(char *));
	if (!params_copy || !argv)
		goto oom;

	argc = dispatch_split_argv(params_copy, argv, DISPATCH_ARGV_MAX);
	if (argc < 1)
		goto invalid;

	module_name = argv[0];

	/* hold the op lock from lookup to the backend call so the
	 * module cannot be unloaded mid-call
	 */
	pthread_mutex_lock(&module_op_lock);
	mi = find_module(module_name);
	if (!mi) {
		pthread_mutex_unlock(&module_op_lock);
		snprintf(msg, sizeof(msg), "module '%s' not found!",
			 module_name);
		*result = payload_err_json(msg);
		goto out;
	}

	if (!mi->backend) {
		pthread_mutex_unlock(&module_op_lock);
		snprintf(msg, sizeof(msg),
			 "module '%s' has no payload backend", module_name);
		*result = payload_err_json(msg);
		goto out;
	}

	res = mi->backend->dispatch(mi, argc, argv);
	pthread_mutex_unlock(&module_op_lock);

	if (!res) {
		*result = payload_err_json("Internal error");
		goto out;
	}

	*result = res;
	goto out;

invalid:
	*result = payload_err_json("Invalid parameter");
	goto out;
oom:
	*result = payload_err_json("out of memory");
out:
	free(params_copy);
	free(argv);
	return (*result) ? 0 : -1;
}
