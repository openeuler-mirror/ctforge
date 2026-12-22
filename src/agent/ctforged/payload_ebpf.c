// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * eBPF payload backend: the historical ctforge payload.
 *
 * A userspace .so (light-skeleton eBPF programs) is dlopen'ed
 * from the verified memfd; every subcommand is an exported
 * ctforge_<module>_<subcmd> symbol returning a JSON object.
 */
#include "ctforge.h"
#include "payload_backend.h"

#include <dlfcn.h>

static so_func_t module_find_symbol(struct module_info *mi,
				    const char *module_name, const char *sym_name)
{
	char symbol_full_name[PATH_MAX];
	so_func_t sym_func;

	snprintf(symbol_full_name, PATH_MAX, "ctforge_%s_%s", module_name,
		 sym_name);
	pr_info("try find [%s]", symbol_full_name);
	sym_func = dlsym(mi->dl_handle, symbol_full_name);
	if (sym_func == NULL) {
		/* stay silent and let the caller log with the real
		 * dlerror text: this helper is also used for optional
		 * symbols (the "log" lookup) whose absence is an
		 * expected, silently-skipped condition
		 */
		return NULL;
	}
	return sym_func;
}

/*
 * ebpf_load - finish loading a verified .so payload: resolve
 * init/exit, run init (with no arguments: the insmod params do
 * not apply to eBPF payloads) and register the module's ring
 * buffer with the event collector.
 */
static int ebpf_load(struct ctforged_params *s, const char *params)
{
	struct module_info *mi = s->modinfo;
	json_object *result = NULL;

	if (params && params[0])
		pr_dbg("module %s: eBPF payloads take no load arguments (params ignored)",
		       mi->module_name);

	mi->dl_handle = dlopen(mi->payload_memfd_path, RTLD_NOW);
	if (!mi->dl_handle) {
		pr_err("Unable to load module: %s\n", dlerror());
		return -1;
	}
	pr_dbg("mod %s dlopen ret %p", mi->module_name, mi->dl_handle);

	mi->module_ops.init = module_find_symbol(mi, mi->module_name,
						 "init");
	if (!mi->module_ops.init) {
		pr_err("dlsym ctforge_%s_%s failed: %s\n",
		       mi->module_name, "init", dlerror());
		goto err_close;
	}

	mi->module_ops.exit = module_find_symbol(mi, mi->module_name,
						 "exit");
	if (!mi->module_ops.exit) {
		pr_err("dlsym ctforge_%s_%s failed: %s\n",
		       mi->module_name, "exit", dlerror());
		goto err_close;
	}

	result = mi->module_ops.init(s->argc, s->argv);

	if (result == NULL) {
		pr_err("module %s loaded failed\n", mi->module_name);
		goto err_close;
	}

	if (!json_object_is_type(result, json_type_object)) {
		pr_err("module %s init did not return a JSON object (type=%d)\n",
		       mi->module_name, json_object_get_type(result));
		json_object_put(result);
		goto err_close;
	}

	int code = 0;
	const char *message = NULL;

	json_object *code_obj, *msg_obj;

	if (json_object_object_get_ex(result, "code", &code_obj)) {
		if (json_object_is_type(code_obj, json_type_int))
			code = json_object_get_int(code_obj);
		else
			code = -1;
	}
	if (json_object_object_get_ex(result, "message", &msg_obj)) {
		if (json_object_is_type(msg_obj, json_type_string))
			message = json_object_get_string(msg_obj);
	}

	/* message points into result: log it before the put frees it */
	if (code != 0) {
		pr_debug("init module %s failed! %s", mi->module_name,
			 message);
		json_object_put(result);
		goto err_close;
	}

	json_object_put(result);

	/* register the module's ring buffer with the event collector
	 * so its logs are continuously drained to the events file.
	 * The logmap fd is obtained by calling the module's "log"
	 * subcommand which returns {"code":0,"logmap":<fd>}; modules
	 * without a ringbuf (e.g. hardbase) are silently skipped.
	 */
	{
		so_func_t log_fn = module_find_symbol(mi, mi->module_name,
						      "log");
		int logmap_fd = -1;

		if (log_fn) {
			json_object *log_result = log_fn(0, NULL);

			if (log_result) {
				json_object *logmap_obj = NULL;

				if (json_object_object_get_ex(log_result,
							      "logmap",
							      &logmap_obj) &&
				    json_object_is_type(logmap_obj,
							json_type_int))
					logmap_fd = json_object_get_int(
						logmap_obj);
				json_object_put(log_result);
			}
		}
		/* The fd returned by the module belongs to its skeleton
		 * (its exit path closes it with the skeleton). Hand a dup
		 * to the collector instead, so collector_unregister()
		 * closes its own copy and can never double-close the
		 * module's fd (or an unrelated fd that re-used the
		 * number) after the module has been unloaded.
		 */
		if (logmap_fd >= 0) {
			int collector_fd = dup(logmap_fd);

			if (collector_fd < 0) {
				pr_err("dup logmap fd for %s failed: %s",
				       mi->module_name, strerror(errno));
			} else {
				/* collector_register owns collector_fd from
				 * here (it closes it on failure)
				 */
				collector_register(mi->module_name,
						   collector_fd);
			}
		}
	}

	pr_debug("init module %s success!", mi->module_name);
	return 0;

err_close:
	dlclose(mi->dl_handle);
	mi->dl_handle = NULL;
	return -1;
}

/*
 * ebpf_unload - run the module's exit and drop the dlopen handle.
 * A failed exit means the module is still active: report it so
 * the caller keeps the module registered and loaded.
 */
static int ebpf_unload(struct module_info *mi)
{
	json_object *result;

	if (!mi->module_ops.exit) {
		pr_dbg("module %s exit func not found!", mi->module_name);
		return -1;
	}

	result = mi->module_ops.exit(0, NULL);

	/* A missing "code" field keeps the historical success
	 * semantics (json_object_get_int(NULL) == 0) but is logged:
	 * an exit that reports no status is a module bug.
	 */
	if (result && json_object_is_type(result, json_type_object) &&
	    !json_object_object_get_ex(result, "code", NULL))
		pr_warn("module %s exit returned no code field",
			mi->module_name);

	/* a failed exit means the module is still active: keep it loaded */
	if (!result || !json_object_is_type(result, json_type_object) ||
	    json_object_get_int(json_object_object_get(result, "code"))) {
		pr_err("module %s exit failed, keep it loaded",
		       mi->module_name);
		if (result)
			json_object_put(result);
		return -1;
	}
	json_object_put(result);

	dlerror();
	if (mi->dl_handle) {
		int ret = dlclose(mi->dl_handle);
		mi->dl_handle = NULL;
		pr_dbg("dlclose %s so handle ret=%d", mi->module_name, ret);
	}
	return 0;
}

/*
 * ebpf_dispatch - eBPF subcommands are exported symbols; a call
 * with no subcommand resolves to the module's "help" symbol.
 */
static json_object *ebpf_dispatch(struct module_info *mi, int argc,
				  char **argv)
{
	const char *sym_name = (argc == 1) ? "help" : argv[1];

	/* "init"/"exit" are lifecycle entry points driven by
	 * insmod/rmmod, which pair them with the module list and
	 * collector bookkeeping. Letting "mod <name> init|exit"
	 * reach them would desync that bookkeeping -- a dispatched
	 * exit leaves the module registered with a destroyed
	 * skeleton, and the next dispatched subcommand
	 * dereferences it -- so they are refused here.
	 */
	if (strcmp(sym_name, "init") == 0 || strcmp(sym_name, "exit") == 0) {
		char msg[128];

		snprintf(msg, sizeof(msg),
			 "mod '%s' subcommand '%s' is reserved (use insmod/rmmod)",
			 mi->module_name, sym_name);
		return payload_err_json(msg);
	}
	so_func_t so_func = module_find_symbol(mi, mi->module_name,
					       sym_name);
	if (!so_func) {
		char msg[128];

		snprintf(msg, sizeof(msg), "mod '%s' symbol '%s' not found",
			 mi->module_name, sym_name);
		return payload_err_json(msg);
	}

	return so_func(argc, argv);
}

const struct payload_backend ebpf_backend = {
	.kind = PAYLOAD_KIND_EBPF,
	.file_suffix = ".so.xz",
	.kind_name = "ebpf",
	.load = ebpf_load,
	.unload = ebpf_unload,
	.dispatch = ebpf_dispatch,
};
