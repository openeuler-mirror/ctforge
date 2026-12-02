// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ELF payload backend: a signed executable run as a child process.
 *
 * A tail-signed executable image (the reference build is a small
 * Go program) is fork/exec'ed from its verified memfd. The daemon
 * talks to the child over its stdin/stdout pipes with the same
 * line-based JSON-RPC shape the daemon's own socket server uses:
 * requests carry a taskid, replies echo it, and the child may
 * also emit unrequested notifications (a ready handshake at
 * startup, runtime events streamed to the events file). The
 * child's stderr is mirrored into the daemon log.
 *
 * Subcommands map to child RPC methods (see elf_dispatch), and
 * insmod arguments become the child's argv.
 */
#include "ctforge.h"
#include "payload_backend.h"

static int elf_load(struct ctforged_params *s, const char *params)
{
	(void)s;
	(void)params;
	pr_err("elf payload backend not implemented yet");
	return -1;
}

static int elf_unload(struct module_info *mi)
{
	(void)mi;
	pr_err("elf payload backend not implemented yet");
	return -1;
}

static json_object *elf_dispatch(struct module_info *mi, int argc,
				 char **argv)
{
	char msg[128];

	(void)argc;
	(void)argv;
	snprintf(msg, sizeof(msg), "elf payload '%s' backend not implemented yet",
		 mi->module_name);
	return payload_err_json(msg);
}

const struct payload_backend elf_backend = {
	.kind = PAYLOAD_KIND_ELF,
	.file_suffix = ".elf.xz",
	.kind_name = "elf",
	.load = elf_load,
	.unload = elf_unload,
	.dispatch = elf_dispatch,
};
