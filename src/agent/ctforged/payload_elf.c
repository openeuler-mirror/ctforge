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

/* ---- child context ---- */

/*
 * elf_ctx_create - allocate and initialize the per-child state.
 * The context is owned by module_info (mi->elf) and is freed by
 * elf_ctx_destroy once the child is reaped and the reader thread
 * has been joined - callers must not touch it afterwards.
 */
static struct payload_elf_proc *elf_ctx_create(void)
{
	struct payload_elf_proc *ctx = calloc(1, sizeof(*ctx));

	if (!ctx) {
		pr_err("elf: alloc child context failed");
		return NULL;
	}
	ctx->pid = -1;
	ctx->stdin_fd = -1;
	ctx->stdout_fd = -1;
	ctx->stderr_fd = -1;
	ctx->wait_taskid = -1;
	if (pthread_mutex_init(&ctx->rpc_lock, NULL) != 0) {
		pr_err("elf: init rpc lock failed");
		free(ctx);
		return NULL;
	}
	if (pthread_cond_init(&ctx->rpc_done, NULL) != 0) {
		pthread_mutex_destroy(&ctx->rpc_lock);
		pr_err("elf: init rpc cond failed");
		free(ctx);
		return NULL;
	}
	return ctx;
}

/*
 * elf_ctx_destroy - release the per-child state. Safe only after
 * the reader thread has been joined and every reply object has
 * been consumed; frees nothing that is still referenced.
 */
static void elf_ctx_destroy(struct payload_elf_proc *ctx)
{
	if (!ctx)
		return;
	if (ctx->wait_reply)
		json_object_put(ctx->wait_reply);
	pthread_cond_destroy(&ctx->rpc_done);
	pthread_mutex_destroy(&ctx->rpc_lock);
	free(ctx);
}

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
