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

#include <sys/syscall.h>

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

/* ---- child spawn ---- */

/* argv budget for the child: the module name plus the
 * space-separated insmod arguments
 */
#define ELF_ARGV_MAX 16

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

/*
 * elf_spawn - fork the payload executable from its verified memfd.
 *
 * Three pipes: in_pipe carries daemon->child requests (becomes
 * the child's stdin), out_pipe child->daemon replies (stdout) and
 * err_pipe the child's stderr for the log mirror. The child wires
 * the pipes onto the standard descriptors, closes every other fd
 * (listen sockets, the payload_dir, pipe ends) while keeping the
 * memfd, clears the inherited signal mask, resets SIGPIPE and
 * execve()s "/proc/self/fd/<memfd>" - the memfd was created with
 * MFD_EXEC and the path resolves before CLOEXEC closes the fd in
 * the new image, so the executed bytes are exactly the verified
 * ones.
 *
 * PARAMS is the optional space-separated insmod argument string;
 * the kmod-style "=" continuation has already assembled it.
 *
 * Returns 0 with ctx filled (pid and the parent-side pipe ends,
 * ownership moves to ctx); on failure every fd is closed and the
 * child does not exist.
 */
static int elf_spawn(struct module_info *mi, struct payload_elf_proc *ctx,
		     const char *params)
{
	int in_pipe[2] = { -1, -1 }, out_pipe[2] = { -1, -1 };
	int err_pipe[2] = { -1, -1 };
	char *argv[ELF_ARGV_MAX + 2];
	char *params_copy = NULL;
	char *token, *save_ptr = NULL;
	pid_t pid;
	int argc = 1;

	argv[0] = mi->module_name;
	if (params && params[0]) {
		params_copy = strdup(params);
		if (!params_copy) {
			pr_err("elf: alloc params failed");
			return -1;
		}
		for (token = strtok_r(params_copy, " \t", &save_ptr);
		     token && argc < ELF_ARGV_MAX;
		     token = strtok_r(NULL, " \t", &save_ptr))
			argv[argc++] = token;
		if (token) {
			pr_err("elf: too many load arguments (max %d)",
			       ELF_ARGV_MAX);
			free(params_copy);
			return -1;
		}
	}
	argv[argc] = NULL;

	if (pipe(in_pipe) < 0 || pipe(out_pipe) < 0 || pipe(err_pipe) < 0) {
		pr_err("elf: pipe failed: %s", strerror(errno));
		goto fail;
	}

	pid = fork();
	if (pid < 0) {
		pr_err("elf: fork failed: %s", strerror(errno));
		goto fail;
	}

	if (pid == 0) {
		/* child: the pipes become stdio, everything else
		 * closes except the memfd the exec resolves to; a
		 * payload talks to the daemon only through the pipes
		 */
		sigset_t empty;

		if (dup2(in_pipe[0], STDIN_FILENO) < 0 ||
		    dup2(out_pipe[1], STDOUT_FILENO) < 0 ||
		    dup2(err_pipe[1], STDERR_FILENO) < 0)
			_exit(127);
		if (mi->payload_fd >= 3) {
			syscall(SYS_close_range, 3, mi->payload_fd - 1, 0);
			syscall(SYS_close_range, mi->payload_fd + 1,
				~0U, 0);
		}
		sigemptyset(&empty);
		sigprocmask(SIG_SETMASK, &empty, NULL);
		signal(SIGPIPE, SIG_DFL);
		{
			char *envp[] = {
				"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
				NULL
			};

			execve(mi->payload_memfd_path, argv, envp);
		}
		_exit(127);
	}

	/* parent: keep our ends, drop the child's */
	close(in_pipe[0]);
	close(out_pipe[1]);
	close(err_pipe[1]);
	ctx->pid = pid;
	ctx->stdin_fd = in_pipe[1];
	ctx->stdout_fd = out_pipe[0];
	ctx->stderr_fd = err_pipe[0];
	ctx->started_at = time(NULL);
	free(params_copy);
	pr_info("elf: spawned %s pid %d (%d load args)",
		mi->module_name, (int)pid, argc - 1);
	return 0;

fail:
	if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
	if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
	if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
	free(params_copy);
	return -1;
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
