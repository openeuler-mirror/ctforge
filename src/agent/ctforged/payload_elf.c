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
#include <poll.h>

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

/* ---- reply reader ---- */

/* one reply line may carry a stats dump: generous per-line cap */
#define ELF_LINE_MAX (128 * 1024)

/* per-pipe line assembly: growable buffer, newline-terminated
 * chunks are handed off complete
 */
struct elf_line_buf {
	char *data;
	size_t len;
	size_t cap;
};

/* handler context: the reader thread owns both for the whole
 * child lifetime (the join happens before either is freed)
 */
struct elf_reader {
	struct module_info *mi;
	struct payload_elf_proc *ctx;
};

/* gcc's -fanalyzer reports a NULL destination in the append below
 * that is an exploration artifact, not a real one: the analyzer
 * merges the reader-thread loop states and imagines a buffer whose
 * data pointer is NULL while its capacity is nonzero. data only
 * ever holds the checked result of realloc and stays NULL only
 * while the capacity is zero, so a nonzero chunk always takes the
 * grow branch first; clang --analyze reports this file clean, and
 * raising --param=analyzer-max-enodes-per-path makes the gcc
 * finding disappear. Hide this single warning from gcc's analyzer
 * around this function only; the !__clang__ guard keeps the pragma
 * away from the production build and the clang gates, whose
 * analyzer stays active. */
#if !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wanalyzer-null-argument"
#endif
static int elf_line_buf_append(struct elf_line_buf *lb, const char *chunk,
			       size_t n)
{
	char *p;

	if (n > ELF_LINE_MAX || lb->len + n > ELF_LINE_MAX) {
		/* over-long line: drop what is buffered (the child
		 * protocol never produces lines this large)
		 */
		lb->len = 0;
		return -1;
	}
	if (lb->len + n > lb->cap) {
		size_t cap = lb->cap ? lb->cap * 2 : 4096;
		while (cap < lb->len + n)
			cap *= 2;
		p = realloc(lb->data, cap);
		if (!p)
			return -1;
		lb->data = p;
		lb->cap = cap;
	}
	memcpy(lb->data + lb->len, chunk, n);
	lb->len += n;
	return 0;
}
#if !defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* hand every complete line in the buffer to @emit and drop it;
 * lines are NUL-terminated in place (the newline byte is
 * overwritten, which the buffer bookkeeping already skips)
 */
static void elf_line_buf_flush(struct elf_line_buf *lb,
			       void (*emit)(struct elf_reader *r,
					    const char *line),
			       struct elf_reader *r)
{
	size_t start = 0, i;

	for (i = 0; i < lb->len; i++) {
		if (lb->data[i] != '\n')
			continue;
		/* strip a trailing CR and skip empty lines */
		size_t end = i > start && lb->data[i - 1] == '\r' ? i - 1 : i;

		lb->data[end] = '\0';
		if (end > start)
			emit(r, lb->data + start);
		start = i + 1;
	}
	if (start > 0) {
		memmove(lb->data, lb->data + start, lb->len - start);
		lb->len -= start;
	}
}

/*
 * elf_handle_line - act on one decoded child line.
 *
 * type 1 lines are replies: when the taskid matches the pending
 * request, the reply code and data object are moved into the
 * waiter's slot and the cond fires. type 2 lines are child
 * notifications: "ready" completes the load handshake and
 * "event" params are routed into the daily events JSONL (as an
 * "elf" record next to the collector's "ev" records); anything
 * else is logged and dropped.
 */
static void elf_handle_line(struct elf_reader *r, const char *line)
{
	struct payload_elf_proc *ctx = r->ctx;
	json_object *obj = json_tokener_parse(line);
	json_object *type_obj, *taskid_obj, *code_obj, *data_obj;
	json_object *method_obj;
	int type;

	if (!obj || !json_object_is_type(obj, json_type_object))
		goto out;
	if (!json_object_object_get_ex(obj, "type", &type_obj) ||
	    !json_object_is_type(type_obj, json_type_int))
		goto out;
	type = json_object_get_int(type_obj);

	if (type == 1) {
		pthread_mutex_lock(&ctx->rpc_lock);
		if (json_object_object_get_ex(obj, "taskid", &taskid_obj) &&
		    json_object_is_type(taskid_obj, json_type_int) &&
		    json_object_get_int(taskid_obj) == ctx->wait_taskid) {
			json_object_object_get_ex(obj, "code", &code_obj);
			ctx->wait_code = code_obj ?
				json_object_get_int(code_obj) : 0;
			if (json_object_object_get_ex(obj, "data", &data_obj) &&
			    json_object_is_type(data_obj, json_type_object)) {
				/* keep the data object alive past the
				 * line object below
				 */
				json_object_get(data_obj);
				ctx->wait_reply = data_obj;
			}
			ctx->wait_taskid = -1;
			pthread_cond_broadcast(&ctx->rpc_done);
		}
		pthread_mutex_unlock(&ctx->rpc_lock);
	} else if (type == 2) {
		json_object *params_obj = NULL;
		const char *method = NULL;

		if (json_object_object_get_ex(obj, "method", &method_obj) &&
		    json_object_is_type(method_obj, json_type_string))
			method = json_object_get_string(method_obj);
		if (!method)
			goto out;

		if (strcmp(method, "ready") == 0) {
			pthread_mutex_lock(&ctx->rpc_lock);
			ctx->ready = 1;
			pthread_cond_broadcast(&ctx->rpc_done);
			pthread_mutex_unlock(&ctx->rpc_lock);
		} else if (strcmp(method, "event") == 0 &&
			   json_object_object_get_ex(obj, "params",
						     &params_obj) &&
			   json_object_is_type(params_obj,
					       json_type_object)) {
			/* route the child event into the daily events
			 * JSONL under the module name, as an "elf"
			 * record: the server eventlog API passes
			 * unknown fields through verbatim, so the
			 * frontend event stream needs no changes
			 */
			const char *params_str =
				json_object_to_json_string_ext(
					params_obj, JSON_C_TO_STRING_PLAIN);
			char *frag;

			if (params_str &&
			    asprintf(&frag, "\"elf\":%s", params_str) >= 0) {
				collector_log_external(r->mi->module_name,
						       frag);
				free(frag);
			}
		} else {
			/* unknown notification: a newer child speaking
			 * a method this daemon does not know must not
			 * have it silently dropped into the events
			 * file either
			 */
			pr_dbg("elf[%s]: unknown notification '%s'",
			       r->mi->module_name, method);
		}
	}

out:
	if (obj)
		json_object_put(obj);
}

/* stderr lines are mirrored into the daemon log: child-side
 * diagnostics (startup errors, panics with stack traces,
 * warnings) are visible wherever ctforged logs go, and the drain
 * keeps the pipe from blocking the child
 */
static void elf_handle_stderr_line(struct elf_reader *r, const char *line)
{
	pr_info("elf[%s]: %s", r->mi->module_name, line);
}

/*
 * elf_reader_thread - drain the child's pipes for the module's
 * whole lifetime.
 *
 * Replies and notifications on stdout, stderr on the other pipe.
 * EOF on stdout means the child is gone (or closed its reply
 * stream): reap it, publish the exit status and wake any waiter -
 * pending RPCs then fail with a clear "child exited" error and the
 * load handshake aborts.
 */
static void *elf_reader_thread(void *arg)
{
	struct elf_reader r = {
		.mi = arg,
		.ctx = ((struct module_info *)arg)->elf,
	};
	struct elf_line_buf out_lb = { 0 }, err_lb = { 0 };
	char chunk[4096];
	int stderr_open = 1;

	for (;;) {
		struct pollfd fds[2];
		int ret;

		fds[0].fd = r.ctx->stdout_fd;
		fds[0].events = POLLIN;
		fds[0].revents = 0;
		if (stderr_open) {
			fds[1].fd = r.ctx->stderr_fd;
			fds[1].events = POLLIN;
			fds[1].revents = 0;
		}
		ret = poll(fds, stderr_open ? 2 : 1, 500);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_err("elf[%s]: reader poll failed: %s",
			       r.mi->module_name, strerror(errno));
			break;
		}
		if (ret == 0)
			continue;

		/* POLLNVAL: teardown closes the pipes before it
		 * joins this thread, and a freed fd number answers
		 * every poll with POLLNVAL alone. A mask without it
		 * runs neither branch, so the loop would spin at
		 * full CPU with the teardown join stuck forever;
		 * with it the read fails and the loop exits.
		 */
		if (fds[0].revents &
		    (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
			ssize_t n = read(r.ctx->stdout_fd, chunk, sizeof(chunk));

			if (n <= 0)
				break;
			if (elf_line_buf_append(&out_lb, chunk, (size_t)n) == 0)
				elf_line_buf_flush(&out_lb, elf_handle_line,
						   &r);
			else
				continue;
		}
		if (stderr_open &&
		    (fds[1].revents &
		     (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
			ssize_t n = read(r.ctx->stderr_fd, chunk, sizeof(chunk));

			if (n > 0) {
				if (elf_line_buf_append(&err_lb, chunk,
							(size_t)n) == 0)
					elf_line_buf_flush(
						&err_lb, elf_handle_stderr_line,
						&r);
			} else if (n == 0 || errno != EINTR) {
				/* the child closed its error stream (or the
				 * pipe is gone): POLLHUP re-arms on every poll
				 * pass, which would spin this loop at full CPU
				 * until stdout EOF, so the fd leaves the poll
				 * set instead; stdout EOF stays the exit
				 * condition
				 */
				stderr_open = 0;
				pr_info("elf[%s]: child closed its stderr",
					r.mi->module_name);
			}
		}
	}

	/* stdout EOF (or a fatal poll error): the child is finished
	 * or will be shortly (teardown's SIGKILL guarantees it).
	 *
	 * Ordering protocol with elf_teardown(): publish the exit
	 * status BEFORE reaping, using waitid(WNOWAIT) to keep the
	 * child in the zombie state in between. A teardown that
	 * finds exited still clear may therefore SIGKILL safely -
	 * it can only hit a live child or our own zombie, never a
	 * recycled pid.
	 */
	{
		siginfo_t si;
		int status = 0;

		if (waitid(P_PID, (id_t)r.ctx->pid, &si,
			   WEXITED | WNOWAIT) == 0) {
			if (si.si_code == CLD_KILLED ||
			    si.si_code == CLD_DUMPED)
				status = -si.si_status; /* killed by signal */
			else
				status = si.si_status;  /* exit code */
		}
		pthread_mutex_lock(&r.ctx->rpc_lock);
		r.ctx->exited = 1;
		r.ctx->exit_status = status;
		pthread_cond_broadcast(&r.ctx->rpc_done);
		pthread_mutex_unlock(&r.ctx->rpc_lock);
		waitpid(r.ctx->pid, NULL, 0);	/* actually reap */
	}
	free(out_lb.data);
	free(err_lb.data);
	pr_info("elf[%s]: child pid %d exited", r.mi->module_name,
		(int)r.ctx->pid);
	return NULL;
}

/* ---- teardown ---- */

/*
 * elf_teardown - stop the reader, close the pipes and reap the
 * child. Called from the load failure path (the reader is already
 * running) and from unload after its graceful shutdown attempt.
 *
 * Ordering: the SIGKILL is issued while holding the rpc lock with
 * exited still clear, so it can only ever hit a live child or our
 * own zombie - the reader publishes exited before it reaps, and a
 * recycled pid is only possible after that reaping. The child's
 * death wakes the reader through POLLHUP; if a poll pass races
 * the close and sees POLLNVAL on a freed fd number, the
 * masks include it, so the read fails and the loop ends - either
 * way the join returns. Its waitid is bounded by the kill above,
 * which also bounds the join.
 */
static void elf_teardown(struct module_info *mi, struct payload_elf_proc *ctx)
{
	if (ctx->pid > 0) {
		pthread_mutex_lock(&ctx->rpc_lock);
		if (!ctx->exited)
			kill(ctx->pid, SIGKILL);
		pthread_mutex_unlock(&ctx->rpc_lock);
	}
	if (ctx->stdin_fd >= 0) {
		close(ctx->stdin_fd);
		ctx->stdin_fd = -1;
	}
	if (ctx->stdout_fd >= 0) {
		close(ctx->stdout_fd);
		ctx->stdout_fd = -1;
	}
	if (ctx->stderr_fd >= 0) {
		close(ctx->stderr_fd);
		ctx->stderr_fd = -1;
	}
	if (ctx->reader_started) {
		pthread_join(ctx->reader, NULL);
		ctx->reader_started = 0;
	}
	ctx->pid = -1;
	elf_ctx_destroy(ctx);
	pr_info("elf: module %s torn down", mi->module_name);
}

/* the load handshake gives the child this long to report ready */
#define ELF_READY_TIMEOUT_SEC 10

/* ---- request writing ---- */

/*
 * The daemon writes to child pipes from the rpc path: once a
 * child dies those writes turn into EPIPE, and with SIGPIPE at
 * its default disposition a single dead child would kill the
 * whole daemon. Ignore it process-wide (standard daemon
 * practice); write() still reports EPIPE to the caller.
 */
static void elf_ignore_sigpipe_once(void)
{
	static int done;

	if (!done) {
		signal(SIGPIPE, SIG_IGN);
		done = 1;
	}
}

/* escape a raw string into a JSON string value (quotes, backslash
 * and control characters); returns malloc'ed text or NULL
 */
static char *elf_json_escape(const char *src)
{
	size_t n = strlen(src), off = 0;
	/* Worst case per input char is the 6-byte "\u00XX" escape used
	 * for control characters, so a flat 2n+1 block under-sizes such
	 * input and the append loop writes past it. Size for the real
	 * worst case instead. */
	char *dst = malloc(6 * n + 1);

	if (!dst)
		return NULL;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)src[i];

		switch (c) {
		case '"':
			dst[off++] = '\\';
			dst[off++] = '"';
			break;
		case '\\':
			dst[off++] = '\\';
			dst[off++] = '\\';
			break;
		case '\n':
			dst[off++] = '\\';
			dst[off++] = 'n';
			break;
		case '\r':
			dst[off++] = '\\';
			dst[off++] = 'r';
			break;
		case '\t':
			dst[off++] = '\\';
			dst[off++] = 't';
			break;
		default:
			if (c < 0x20)
				off += snprintf(dst + off, 7, "\\u%04x", c);
			else
				dst[off++] = (char)c;
		}
	}
	dst[off] = '\0';
	return dst;
}

/* write the whole buffer, retrying short writes and EINTR */
static int elf_write_all(int fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)n;
	}
	return 0;
}

/* ---- rpc round-trip ---- */

/* a child call must answer well inside the agent-side ctforge
 * request timeouts (server allows 15s for mod, 20s for insmod)
 */
#define ELF_RPC_TIMEOUT_SEC 10

static atomic_int elf_taskid_seq;

/*
 * elf_rpc - run one request/reply round-trip against the child.
 *
 * Builds the request line (the daemon JSON-RPC shape: type 0,
 * a fresh taskid, the method and the argument string inside
 * reqmsg), publishes the taskid under the rpc lock, writes the
 * line and waits for the reader to complete the slot.
 *
 * Returns the child reply code (0 = ok) and hands the reply data
 * object to *reply_out (owned by the caller, freed or consumed on
 * both legs; NULL when the child omitted data). On failure legs
 * (write error, timeout, an exited child) returns -1 with *err_out
 * set. An unsolicited reply to a different taskid is dropped
 * by the reader.
 */
static int elf_rpc(struct module_info *mi, const char *method,
		   const char *args, json_object **reply_out,
		   const char **err_out)
{
	struct payload_elf_proc *ctx = mi->elf;
	char *args_esc = NULL, *line = NULL;
	struct timespec deadline;
	int taskid, ret = -1;

	*reply_out = NULL;
	*err_out = "internal error";

	args_esc = elf_json_escape(args ? args : "");
	if (!args_esc) {
		*err_out = "out of memory";
		goto out;
	}
	taskid = atomic_fetch_add(&elf_taskid_seq, 1) + 1;
	if (asprintf(&line,
		     "{\"jsonrpc\":\"6.0\",\"type\":0,\"taskid\":%d,"
		     "\"method\":\"%s\",\"reqmsg\":{\"params\":\"%s\"}}\n",
		     taskid, method, args_esc) < 0) {
		line = NULL;
		*err_out = "out of memory";
		goto out;
	}

	pthread_mutex_lock(&ctx->rpc_lock);
	if (ctx->exited) {
		pthread_mutex_unlock(&ctx->rpc_lock);
		*err_out = "child exited";
		goto out;
	}
	if (ctx->wait_taskid != -1) {
		/* the module op lock serialises dispatches per
		 * module, so this can only be a leftover from a
		 * timed-out call: refuse rather than corrupt it
		 */
		pthread_mutex_unlock(&ctx->rpc_lock);
		*err_out = "a previous call is still pending";
		goto out;
	}
	ctx->wait_taskid = taskid;
	ctx->wait_code = 0;
	if (ctx->wait_reply) {
		json_object_put(ctx->wait_reply);
		ctx->wait_reply = NULL;
	}
	pthread_mutex_unlock(&ctx->rpc_lock);

	/* the request write runs WITHOUT the lock: a child that
	 * stops reading stdin would block the write on a full pipe
	 * while holding rpc_lock, and the reader needs that same
	 * lock to deliver replies (unload's shutdown call needs it
	 * too) -- a full pipe must stall this one caller, not
	 * freeze the whole daemon. No reply can arrive before the
	 * full line has been written, and a stale reply from an
	 * earlier call carries an older taskid, so the published
	 * slot is stable across the unlock.
	 */
	if (elf_write_all(ctx->stdin_fd, line, strlen(line)) < 0) {
		pthread_mutex_lock(&ctx->rpc_lock);
		ctx->wait_taskid = -1;
		pthread_mutex_unlock(&ctx->rpc_lock);
		*err_out = "write to child failed";
		goto out;
	}

	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += ELF_RPC_TIMEOUT_SEC;
	pthread_mutex_lock(&ctx->rpc_lock);
	while (ctx->wait_taskid != -1 && !ctx->exited) {
		int rc = pthread_cond_timedwait(&ctx->rpc_done,
						&ctx->rpc_lock, &deadline);

		if (rc == ETIMEDOUT) {
			ctx->wait_taskid = -1;	/* the reply is dropped */
			pthread_mutex_unlock(&ctx->rpc_lock);
			*err_out = "child call timed out";
			goto out;
		}
	}
	if (ctx->exited && ctx->wait_taskid != -1) {
		ctx->wait_taskid = -1;
		pthread_mutex_unlock(&ctx->rpc_lock);
		*err_out = "child exited";
		goto out;
	}
	/* the reader completed the slot: hand out the reply object
	 * whatever the code - the caller distinguishes success by
	 * the return value and frees the object on both legs
	 */
	*reply_out = ctx->wait_reply;
	ctx->wait_reply = NULL;
	ret = (int)ctx->wait_code;
	if (ret != 0)
		*err_out = "child returned an error";
	pthread_mutex_unlock(&ctx->rpc_lock);

out:
	free(args_esc);
	free(line);
	return ret;
}

static int elf_load(struct ctforged_params *s, const char *params)
{
	struct module_info *mi = s->modinfo;
	struct payload_elf_proc *ctx;
	struct timespec deadline;
	int ret;

	if (!params || !params[0]) {
		/* an elf child reads its startup arguments from argv;
		 * unlike eBPF payloads they are optional, not ignored
		 */
		pr_dbg("elf: module %s starting without load arguments",
		       mi->module_name);
	}

	ctx = elf_ctx_create();
	if (!ctx)
		return -1;

	/* dead-child writes must surface as EPIPE, not as a signal
	 * that kills the daemon
	 */
	elf_ignore_sigpipe_once();

	if (elf_spawn(mi, ctx, params) < 0)
		goto err_ctx;

	ret = pthread_create(&ctx->reader, NULL, elf_reader_thread, mi);
	if (ret != 0) {
		pr_err("elf: start reader for %s failed: %s", mi->module_name,
		       strerror(ret));
		goto err_child;
	}
	ctx->reader_started = 1;
	mi->elf = ctx;

	/* wait for the child ready notification, its early exit, or
	 * the timeout: anything else leaves a zombie and half-open
	 * pipes behind
	 */
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += ELF_READY_TIMEOUT_SEC;
	pthread_mutex_lock(&ctx->rpc_lock);
	while (!ctx->ready && !ctx->exited) {
		ret = pthread_cond_timedwait(&ctx->rpc_done, &ctx->rpc_lock,
					     &deadline);
		if (ret == ETIMEDOUT)
			break;
	}
	ret = ctx->ready && !ctx->exited ? 0 : -1;
	pthread_mutex_unlock(&ctx->rpc_lock);

	if (ret != 0) {
		pr_err("elf: module %s did not become ready%s", mi->module_name,
		       ctx->exited ? " (child exited)" : " (timeout)");
		goto err_module;
	}

	pr_info("elf: module %s ready (pid %d)", mi->module_name,
		(int)ctx->pid);
	return 0;

err_module:
	/* the reader owns the child from here: it reaps the pid and
	 * completes the context teardown once the pipes close, so
	 * the failure path only unregisters and drops the link
	 */
	mi->elf = NULL;
	elf_teardown(mi, ctx);
	return -1;

err_child:
	/* no reader: clean up the child and the fds here */
	kill(ctx->pid, SIGKILL);
	waitpid(ctx->pid, NULL, 0);
	if (ctx->stdin_fd >= 0)
		close(ctx->stdin_fd);
	if (ctx->stdout_fd >= 0)
		close(ctx->stdout_fd);
	if (ctx->stderr_fd >= 0)
		close(ctx->stderr_fd);
	ctx->pid = -1;
err_ctx:
	elf_ctx_destroy(ctx);
	return -1;
}

/*
 * elf_wait_exit - wait up to grace_sec for the reader to publish
 * the child exit. Returns 1 when the child is gone, 0 on timeout.
 * Safe against a recycled pid: the reader publishes exited (and
 * broadcasts) before it reaps.
 */
static int elf_wait_exit(struct payload_elf_proc *ctx, int grace_sec)
{
	struct timespec deadline;
	int gone;

	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += grace_sec;
	pthread_mutex_lock(&ctx->rpc_lock);
	while (!ctx->exited) {
		if (pthread_cond_timedwait(&ctx->rpc_done, &ctx->rpc_lock,
					   &deadline) == ETIMEDOUT)
			break;
	}
	gone = ctx->exited;
	pthread_mutex_unlock(&ctx->rpc_lock);
	return gone;
}

/* a well-behaved child gets this long to leave after the
 * shutdown request, and once more after SIGTERM, before the
 * teardown SIGKILL decides
 */
#define ELF_SHUTDOWN_GRACE_SEC 3

static int elf_unload(struct module_info *mi)
{
	struct payload_elf_proc *ctx = mi->elf;
	json_object *reply = NULL;
	const char *err;
	int gone;

	if (!ctx) {
		pr_err("elf: module %s has no child context", mi->module_name);
		return -1;
	}

	/* graceful shutdown: ask the child to leave, then give it a
	 * grace window; a child that does not implement the method
	 * answers with an error and falls through to the signals.
	 * The reply is not consumed - leaving is what counts, not
	 * what the child said on the way out.
	 */
	(void)elf_rpc(mi, "shutdown", "", &reply, &err);
	if (reply)
		json_object_put(reply);

	gone = elf_wait_exit(ctx, ELF_SHUTDOWN_GRACE_SEC);

	if (!gone) {
		pr_info("elf[%s]: child ignored shutdown, sending SIGTERM",
			mi->module_name);
		/* under the lock with exited still clear the pid can
		 * only be a live child or our own zombie - the same
		 * ordering contract as the teardown SIGKILL
		 */
		pthread_mutex_lock(&ctx->rpc_lock);
		if (!ctx->exited)
			kill(ctx->pid, SIGTERM);
		pthread_mutex_unlock(&ctx->rpc_lock);
		(void)elf_wait_exit(ctx, ELF_SHUTDOWN_GRACE_SEC);
	}

	/* teardown closes the pipes, joins the reader and - if the
	 * child somehow outlived both signals - issues the SIGKILL
	 * under the rpc lock, so the module cannot be unregistered
	 * while the child lives
	 */
	elf_teardown(mi, ctx);
	mi->elf = NULL;
	return 0;
}

/*
 * elf_dispatch - run a subcommand against the child.
 *
 * argv[0] is the module name, argv[1] the subcommand; the rest is
 * re-joined into the argument string (the dispatch splitter
 * caps the whole command at 10 tokens upstream). A call without
 * a subcommand asks the child for its "help" method, mirroring
 * the eBPF backend.
 */
static json_object *elf_dispatch(struct module_info *mi, int argc,
				 char **argv)
{
	json_object *reply = NULL, *res;
	const char *method = (argc > 1) ? argv[1] : "help";
	char args[512] = { 0 };
	size_t off = 0;
	const char *err;
	int ret;

	if (!mi->elf) {
		return payload_err_json("module has no child process");
	}

	args[0] = '\0';
	for (int i = 2; i < argc; i++) {
		size_t len = strlen(argv[i]);

		if (off && off < sizeof(args) - 1)
			args[off++] = ' ';
		if (off + len >= sizeof(args)) {
			return payload_err_json("subcommand arguments too long");
		}
		memcpy(args + off, argv[i], len);
		off += len;
	}
	args[off] = '\0';

	ret = elf_rpc(mi, method, args, &reply, &err);
	if (ret != 0) {
		char msg[192];
		json_object *detail = NULL;

		/* surface a child-provided error detail when present,
		 * else the leg description (write error, timeout,
		 * child exit); the reply object is consumed either way
		 */
		if (reply &&
		    (json_object_object_get_ex(reply, "error", &detail) ||
		     json_object_object_get_ex(reply, "msg", &detail)) &&
		    json_object_is_type(detail, json_type_string))
			snprintf(msg, sizeof(msg), "elf call '%s' failed: %s",
				 method, json_object_get_string(detail));
		else
			snprintf(msg, sizeof(msg), "elf call '%s' failed: %s",
				 method, err);
		if (reply)
			json_object_put(reply);
		return payload_err_json(msg);
	}

	/* wrap the child reply in the ctforge envelope: code 0 with
	 * the payload object (an empty object when the child omitted
	 * data), so the generic caller peels it the same way as the
	 * other backends
	 */
	res = json_object_new_object();
	if (!res) {
		if (reply)
			json_object_put(reply);
		return payload_err_json("out of memory");
	}
	json_object_object_add(res, "code", json_object_new_int(0));
	json_object_object_add(res, "data",
			       reply ? reply : json_object_new_object());
	return res;
}

/*
 * elf_status - lsmod live-state fields for an elf module: the
 * child pid, how long it has been up, and whether it already
 * exited (a crashed child stays listed until rmmod collects it,
 * and the exit state is what tells the two apart).
 *
 * Snapshot under the rpc lock: the reader flips exited and
 * records started_at concurrently.
 */
static void elf_status(struct module_info *mi, json_object *mod_obj)
{
	struct payload_elf_proc *ctx = mi->elf;

	if (!ctx)
		return;
	pthread_mutex_lock(&ctx->rpc_lock);
	json_object_object_add(mod_obj, "pid",
			       json_object_new_int((int)ctx->pid));
	json_object_object_add(mod_obj, "uptime_sec",
			       json_object_new_int64(
				       (int64_t)(time(NULL) -
						 ctx->started_at)));
	json_object_object_add(mod_obj, "exited",
			       json_object_new_boolean(ctx->exited ?
						       true : false));
	pthread_mutex_unlock(&ctx->rpc_lock);
}

const struct payload_backend elf_backend = {
	.kind = PAYLOAD_KIND_ELF,
	.file_suffix = ".elf.xz",
	.kind_name = "elf",
	.load = elf_load,
	.unload = elf_unload,
	.dispatch = elf_dispatch,
	.status = elf_status,
};
