/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Payload backend contract.
 *
 * Every payload kind (eBPF userspace .so, kernel module)
 * implements this vtable. payload.c runs only the
 * kind-independent pipeline (name gate, file probe, xz
 * decompress, tail-sign verify with type authentication) and
 * hands the module to its backend; adding a new payload kind is a
 * new backend file plus one line in the payload.c registry.
 */
#ifndef CTFORGE_PAYLOAD_BACKEND_H
#define CTFORGE_PAYLOAD_BACKEND_H

#include "ctforge.h"

struct payload_backend {
	/* payload kind handled by this backend */
	enum payload_kind kind;
	/* payload file suffix inside payload_dir, leading dot
	 * included (".so.xz")
	 */
	const char *file_suffix;
	/* short kind name for show/lsmod replies */
	const char *kind_name;

	/* Finish loading a verified and decompressed payload.
	 * PARAMS is the optional insmod argument string (module
	 * params for kmod payloads); eBPF payloads ignore it.
	 * Returns 0 on success; on failure the backend must fully
	 * undo its own partial work (the caller only unregisters
	 * the module and closes the fds).
	 */
	int (*load)(struct ctforged_params *s, const char *params);

	/* Undo a load. Returns 0 when the module may be unregistered
	 * and freed, -1 when it must stay loaded (a failed exit, a
	 * busy kernel module).
	 */
	int (*unload)(struct module_info *mi);

	/* Run a subcommand; argv[0] is the module name, argv[1] the
	 * subcommand when present. Returns a JSON reply object (or
	 * NULL on allocation failure).
	 */
	json_object *(*dispatch)(struct module_info *mi, int argc,
				 char **argv);

	/* Optional: add backend-specific live state fields to one
	 * lsmod entry (MOD_OBJ). Called under module_list_lock; may
	 * be NULL (nothing to add).
	 */
	void (*status)(struct module_info *mi, json_object *mod_obj);
};

extern const struct payload_backend ebpf_backend;
extern const struct payload_backend kmod_backend;
extern const struct payload_backend elf_backend;

/* NULL-terminated registry of every backend */
const struct payload_backend *const *payload_backend_all(void);

/* shared error-reply helper for the dispatch paths */
json_object *payload_err_json(const char *msg);

#endif /* CTFORGE_PAYLOAD_BACKEND_H */
