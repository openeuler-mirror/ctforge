#include "ctforge.h"
#include <bpf/bpf.h>

/* Hard cap for a single connection's receive buffer (DoS guard) */
#define RECV_BUFFER_MAX 8192

struct ctforged_ringbuf {
	struct ctforge_conn_ctx *ctx;
	json_object *result;
};

/**
 * @brief Check a peer uid against the configured control-plane whitelist.
 *
 * Root (uid 0) is always allowed; the optional "control_uids" config
 * array grants additional uids (by number or user name).
 */
static int control_uid_allowed(uid_t uid)
{
	int i;

	if (uid == 0)
		return 1;

	for (i = 0; i < ctforged_config.control_uid_count; i++) {
		if (ctforged_config.control_uids[i] == uid)
			return 1;
	}

	return 0;
}

/**
 * @brief Authenticate an accepted unix-socket client via SO_PEERCRED.
 *
 * The kernel-provided credentials cannot be forged by the peer, so
 * this is the authoritative check for the local control plane.
 *
 * @return 0 if the peer is allowed, -1 otherwise (connection closed).
 */
static int authorize_unix_peer(uv_stream_t *client)
{
	struct ucred cred;
	socklen_t cred_len = sizeof(cred);
	uv_os_fd_t fd;

	if (uv_fileno((const uv_handle_t *)client, &fd) != 0 || fd < 0) {
		pr_err("Failed to get client fd for peer credentials");
		return -1;
	}

	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
		pr_err("getsockopt(SO_PEERCRED) failed: %s", strerror(errno));
		return -1;
	}

	if (!control_uid_allowed(cred.uid)) {
		pr_warn("Rejected control-plane client uid=%u pid=%d",
			cred.uid, cred.pid);
		return -1;
	}

	pr_info("Authorized control-plane client uid=%u pid=%d",
		cred.uid, cred.pid);
	return 0;
}

/**
 * @brief Take a connection-context reference.
 */
static void ctx_hold(struct ctforge_conn_ctx *ctx)
{
	ctx->refs++;
}

/**
 * @brief Drop a connection-context reference.
 *
 * The stream owns one reference, dropped in on_client_close; each
 * async op queued to the workpool holds one more until its
 * completion is processed. The stream is always closed before its
 * own reference is dropped, so the final put frees the context
 * from whichever thread gets there with no concurrent access
 * left.
 */
static void ctx_put(struct ctforge_conn_ctx *ctx)
{
	if (!ctx)
		return;

	if (--ctx->refs > 0)
		return;

	free(ctx->recv_buffer);
	free(ctx->client_msg);
	free(ctx);
	pr_info("Client connection closed and context freed.");
}

/**
 * @brief Cleanup client context on connection close.
 */
static void on_client_close(uv_handle_t *handle)
{
	struct ctforge_conn_ctx *ctx = (struct ctforge_conn_ctx *)handle->data;

	if (!ctx)
		return;

	/* Drop only the stream's reference: async ops still in
	 * flight keep the context alive until their completions are
	 * processed on the loop thread.
	 */
	ctx_put(ctx);
}

/**
 * @brief Initiate graceful client closure.
 */
static void request_close_client(struct ctforge_conn_ctx *ctx)
{
	uv_stream_t *stream;

	if (!ctx)
		return;

	stream = (uv_stream_t *)&ctx->stream_handle;

	/* Close unconditionally: libuv deactivates a stream before it
	 * delivers UV_EOF (or a read error) to the read callback, so
	 * gating on uv_is_active() would skip uv_close() on exactly
	 * the disconnect path and leak the accepted socket fd -- one
	 * per RPC client. Each connection reaches this exactly once
	 * (every caller returns right after), so there is no
	 * double-close to guard against.
	 */
	uv_close((uv_handle_t *)stream, on_client_close);
}

/**
 * @brief Simple write callback that frees the message buffer and request.
 */
static void on_write_end(uv_write_t *req, int status)
{
	free(req->data);
	free(req);

	if (status < 0)
		pr_err("Write error: %s", uv_strerror(status));
}

/**
 * @brief Send a null-terminated message to the client with a trailing newline.
 * This function must be called from the libuv loop thread.
 *
 * @param ctx Client context.
 * @param msg Message to send (must be valid and non-empty).
 * @return 0 on success, -1 on failure.
 */
static int send_message_to_client(struct ctforge_conn_ctx *ctx, const char *msg)
{
	if (!ctx || !msg)
		return -1;

	uv_stream_t *stream = (uv_stream_t *)&ctx->stream_handle;

	if (!uv_is_writable(stream)) {
		pr_dbg("Stream is not writable");
		return -1;
	}

	if (strlen(msg) == 0)
		return 0;

	char *final_msg = NULL;
	int ret = asprintf(&final_msg, "%s\n", msg);

	if (ret < 0) {
		pr_err("asprintf failed to allocate final message");
		return -1;
	}

	uv_buf_t buf = uv_buf_init(final_msg, strlen(final_msg));
	uv_write_t *write_req = (uv_write_t *)malloc(sizeof(uv_write_t));

	if (!write_req) {
		free(final_msg);
		return -1;
	}

	write_req->data = final_msg;

	int r = uv_write(write_req, stream, &buf, 1, on_write_end);

	if (r < 0) {
		free(final_msg);
		free(write_req);
		pr_err("uv_write failed: %s", uv_strerror(r));
		return -1;
	}

	pr_dbg("Sent to client: [%s]", final_msg);
	return 0;
}

/**
 * @brief Send raw string response to client.
 */
static void make_raw_res(struct ctforge_conn_ctx *ctx, const char *raw_msg)
{
	if (!ctx || !raw_msg)
		return;

	if (send_message_to_client(ctx, raw_msg) != 0)
		pr_err("Failed to send raw response");
}

/**
 * @brief Construct and send a JSON-formatted response.
 */
static void make_json_res(struct ctforge_conn_ctx *ctx, int taskid, int type,
			  const char *method, const char *msg)
{
	if (!ctx || !method || !msg)
		return;

	json_object *root = json_object_new_object();

	if (!root) {
		make_raw_res(ctx, "Failed to create JSON root object");
		return;
	}

	json_object_object_add(root, "type", json_object_new_int(type));
	json_object_object_add(root, "taskid", json_object_new_int(taskid));
	json_object_object_add(root, "message", json_object_new_string(msg));

	const char *json_str =
		json_object_to_json_string_ext(root, JSON_C_TO_STRING_SPACED);

	if (!json_str) {
		json_object_put(root);
		make_raw_res(ctx, "Failed to serialize JSON");
		return;
	}

	char *dup_msg = strdup(json_str);

	json_object_put(root);
	if (!dup_msg) {
		make_raw_res(ctx, "strdup failed: out of memory");
		return;
	}

	if (send_message_to_client(ctx, dup_msg) != 0)
		pr_err("Failed to send JSON response");

	free(dup_msg);
}

/**
 * @brief Send an error message as raw text.
 */
static void make_err_res(struct ctforge_conn_ctx *ctx, const char *err_msg)
{
	make_raw_res(ctx, err_msg);
}

/**
 * @brief Handle ring buffer events and forward messages to client.
 */
static int handle_log_event(void *ctx, void *data, size_t data_sz)
{
	struct ctforged_ringbuf *r = (struct ctforged_ringbuf *)ctx;

	if (data_sz != sizeof(struct ebpf_log)) {
		pr_err("Invalid message size: %zu", data_sz);
		return -1;
	}
	const struct ebpf_log *msg = (struct ebpf_log *)data;

	/* The producer (bpf_snprintf) terminates the string, but the
	 * record is a fixed 256-byte array: force termination here so
	 * a buggy or older module cannot push the JSON string past
	 * the buffer. Mirrors the defense in collector.c.
	 */
	char msg_local[sizeof(msg->msg) + 1];

	memcpy(msg_local, msg->msg, sizeof(msg->msg));
	msg_local[sizeof(msg->msg)] = '\0';

	// new json object
	json_object *newres_obj = json_object_new_object();

	json_object_object_add(newres_obj, "msg",
			       json_object_new_string(msg_local));
	// replase resmsg in result
	json_object_object_add(r->result, "resmsg", newres_obj);
	// format string

	const char *resp_str = json_object_to_json_string_ext(
		r->result, JSON_C_TO_STRING_PLAIN);

	if (resp_str)
		send_message_to_client(r->ctx, resp_str);
	else
		make_err_res(r->ctx, "Failed to serialize response");
	return 0;
}

/**
 * @brief Enable ring buffer watching if 'log' field is set in result.
 */
void handle_log(struct ctforge_conn_ctx *ctx, json_object *result)
{
	if (!ctx || !result || !json_object_is_type(result, json_type_object))
		return;

	struct json_object *resmsg_obj = NULL;

	if (!json_object_object_get_ex(result, "resmsg", &resmsg_obj) ||
	    !json_object_is_type(resmsg_obj, json_type_object))
		return;

	json_object *watch_obj = NULL;

	if (!json_object_object_get_ex(resmsg_obj, "log", &watch_obj) ||
	    !json_object_is_type(watch_obj, json_type_int))
		return;

	int watch_val = json_object_get_int(watch_obj);

	if (watch_val != 1)
		return;

	json_object *logmap_obj = NULL;
	int logmap_fd = -1;

	if (json_object_object_get_ex(resmsg_obj, "logmap", &logmap_obj) &&
	    json_object_is_type(logmap_obj, json_type_int)) {
		logmap_fd = json_object_get_int(logmap_obj);
		pr_info("log enabled with logmap_fd = %d", logmap_fd);
	} else {
		pr_info("log enabled (no logmap_fd provided)");
	}

	pr_dbg("find logmap fd=%d", logmap_fd);

	/* A module without a ring buffer returns no logmap fd; fd < 0
	 * would make ring_buffer__new() fail deep in epoll_ctl with
	 * EBADF noise. Reject early with a clean error instead.
	 */
	if (logmap_fd < 0) {
		make_err_res(ctx, "log requested but no logmap fd provided");
		return;
	}

	/* The fd arrives in a client-supplied JSON field: validate it
	 * is really a BPF_MAP_TYPE_RINGBUF map before handing it to
	 * libbpf, so an unrelated fd cannot be epoll'd and read as a
	 * ring buffer.
	 */
	struct bpf_map_info info = {};
	__u32 info_len = sizeof(info);

	if (bpf_obj_get_info_by_fd(logmap_fd, &info, &info_len) != 0 ||
	    info.type != BPF_MAP_TYPE_RINGBUF) {
		pr_err("logmap fd %d is not a ring buffer map", logmap_fd);
		make_err_res(ctx, "logmap fd is not a ring buffer map");
		return;
	}

	struct ctforged_ringbuf r = {
		.ctx = ctx,
		.result = result,
	};
	struct ring_buffer *rb =
		ring_buffer__new(logmap_fd, handle_log_event, &r, NULL);

	if (!rb) {
		make_err_res(ctx, "Failed to create ring buffer");
		return;
	}

	json_object *newres_obj = json_object_new_object();
	int consumed = ring_buffer__consume(rb);

	if (consumed < 0) {
		char msg[64];

		snprintf(msg, sizeof(msg), "Consume failed: %d", consumed);

		json_object_object_add(newres_obj, "msg",
				       json_object_new_string(msg));
		json_object_object_add(result, "resmsg", newres_obj);

	} else {
		char msg[64];

		snprintf(msg, sizeof(msg), "Consumed %d events", consumed);

		json_object_object_add(newres_obj, "msg",
				       json_object_new_string(msg));
		json_object_object_add(result, "resmsg", newres_obj);
	}

	const char *resp_str =
		json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN);

	if (resp_str)
		send_message_to_client(ctx, resp_str);
	else
		make_err_res(ctx, "Failed to serialize response");

	ring_buffer__free(rb);
}

/* ---------------------------------------------------------------- *
 * Asynchronous module ops
 *
 * insmod/rmmod/mod/ttl execute payload-module code that can block
 * for seconds (xz decompress, SM2 verify, dlopen, module init).
 * Running them inline on the libuv loop stalled every client of
 * the control plane, so these methods run on the workpool and the
 * reply is marshalled back to the loop thread: responses must be
 * written from the loop (send_message_to_client is loop-thread
 * only), which is what the async_responder callback does.
 *
 * Completions of concurrent ops may be delivered out of order;
 * replies carry the request's taskid so clients correlate by it
 * (ctforgectl issues one op per connection anyway).
 *
 * ------------------------------------------------------------------
 */

struct ctforge_async_work {
	/* completion FIFO link, guarded by async_res_lock */
	struct ctforge_async_work *next;

	/* request side: filled on the loop thread at dispatch time */
	struct ctforge_conn_ctx *ctx; /* holds one ctx reference */
	jsonrpc_method_fn ops_fn;
	void *user_data;
	char *method_str; /* strdup'd */
	json_object *reqmsg; /* owned reference, NULL allowed */
	json_object *taskid_obj; /* owned reference, NULL allowed */
	json_object *type_obj; /* owned reference, NULL allowed */

	/* completion side: filled by the worker thread */
	int ops_ret;
	json_object *ops_fn_result; /* owned, NULL allowed */
};

static pthread_mutex_t async_res_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ctforge_async_work *async_res_head;
static struct ctforge_async_work *async_res_tail;
static uv_async_t async_responder;

/**
 * @brief Build the response envelope and send it (loop thread).
 *
 * Mirrors the synchronous tail of do_one_hard_work: the same JSON
 * envelope, the same send + handle_log ordering. The owned
 * objects are transferred into the response object and NULLed
 * here; anything still set on return is released by
 * free_async_work().
 */
static void deliver_async_response(struct ctforge_async_work *w)
{
	json_object *resp;
	const char *resp_str;

	resp = json_object_new_object();
	if (!resp) {
		make_raw_res(w->ctx, "Failed to allocate response object");
		return;
	}

	json_object_object_add(resp, "jsonrpc",
			       json_object_new_string("2.0"));
	if (w->type_obj) {
		json_object_object_add(resp, "type", w->type_obj);
		w->type_obj = NULL;
	}
	if (w->taskid_obj) {
		json_object_object_add(resp, "taskid", w->taskid_obj);
		w->taskid_obj = NULL;
	}
	json_object_object_add(resp, "method",
			       json_object_new_string(w->method_str));
	json_object_object_add(resp, "resmsg",
			       w->ops_fn_result ? w->ops_fn_result :
						  json_object_new_null());
	w->ops_fn_result = NULL;

	resp_str = json_object_to_json_string_ext(resp,
						  JSON_C_TO_STRING_PLAIN);

	if (resp_str)
		send_message_to_client(w->ctx, resp_str);
	else
		make_err_res(w->ctx, "Failed to serialize response");

	/* only a successful op reply can carry a log subscription */
	if (w->ops_ret == 0)
		handle_log(w->ctx, resp);

	json_object_put(resp);
}

/**
 * @brief Release an async work item and its ctx reference.
 *
 * Called on the loop thread from the responder callback, or from
 * the shutdown drain once the loop is gone.
 */
static void free_async_work(struct ctforge_async_work *w)
{
	struct ctforge_conn_ctx *ctx = w->ctx;

	/* objects not transferred into a response are dropped here */
	if (w->reqmsg)
		json_object_put(w->reqmsg);
	if (w->taskid_obj)
		json_object_put(w->taskid_obj);
	if (w->type_obj)
		json_object_put(w->type_obj);
	if (w->ops_fn_result)
		json_object_put(w->ops_fn_result);
	free(w->method_str);
	free(w);
	ctx_put(ctx);
}

/**
 * @brief Drain completed ops and write their replies (loop thread).
 *
 * One uv_async_send can stand for several completions (libuv
 * coalesces them), so the callback drains the whole queue.
 */
static void on_async_response(uv_async_t *handle)
{
	struct ctforge_async_work *batch, *w;

	(void)handle;

	pthread_mutex_lock(&async_res_lock);
	batch = async_res_head;
	async_res_head = async_res_tail = NULL;
	pthread_mutex_unlock(&async_res_lock);

	while ((w = batch) != NULL) {
		batch = w->next;
		deliver_async_response(w);
		free_async_work(w);
	}
}

/**
 * @brief Shutdown drain: the loop is gone, drop pending replies.
 *
 * Runs after workpool_cleanup() joined the workers, so nothing
 * can post new completions behind the drain.
 */
void async_response_drain(void)
{
	struct ctforge_async_work *batch, *w;

	pthread_mutex_lock(&async_res_lock);
	batch = async_res_head;
	async_res_head = async_res_tail = NULL;
	pthread_mutex_unlock(&async_res_lock);

	while ((w = batch) != NULL) {
		batch = w->next;
		free_async_work(w);
	}
}

/**
 * @brief Workpool body: run the op, post the completion.
 *
 * Runs on a worker thread. Only ops_fn and json-c objects with
 * held references are touched; ctx is carried as a pointer but
 * never dereferenced here (its reference is dropped later, on the
 * loop thread).
 */
static void async_work_run(void *arg)
{
	struct ctforge_async_work *w = arg;
	json_object *result = NULL;

	w->ops_ret = w->ops_fn(w->reqmsg, &result, w->user_data);
	w->ops_fn_result = result;

	pthread_mutex_lock(&async_res_lock);
	w->next = NULL;
	if (async_res_tail)
		async_res_tail->next = w;
	else
		async_res_head = w;
	async_res_tail = w;
	pthread_mutex_unlock(&async_res_lock);

	/* wakes the loop; coalesced sends are fine, the callback
	 * drains the queue
	 */
	uv_async_send(&async_responder);
}

/**
 * @brief Queue one async op for a parsed request (loop thread).
 *
 * @return 0 when queued (the reply arrives via async_responder),
 * -1 when the workpool refused it (queue full or shutting down)
 * or on OOM; the caller then falls back to the synchronous path.
 */
static int dispatch_async_op(struct ctforge_conn_ctx *ctx,
			     jsonrpc_method_fn ops_fn, void *user_data,
			     const char *method_str, json_object *reqmsg,
			     json_object *taskid_obj, json_object *type_obj)
{
	struct ctforge_async_work *w;

	w = (struct ctforge_async_work *)calloc(1, sizeof(*w));
	if (!w)
		return -1;

	w->method_str = strdup(method_str);
	if (!w->method_str)
		goto drop;

	w->ops_fn = ops_fn;
	w->user_data = user_data;
	w->reqmsg = reqmsg ? json_object_get(reqmsg) : NULL;
	w->taskid_obj = taskid_obj ? json_object_get(taskid_obj) : NULL;
	w->type_obj = type_obj ? json_object_get(type_obj) : NULL;
	w->ctx = ctx;
	ctx_hold(ctx);

	if (threadpool_add(workpool, async_work_run, w) == 0)
		return 0;

	pr_warn("workpool busy: '%s' falls back to the loop thread",
		method_str);

	/* queue pressure only: the caller retries inline, which is
	 * the pre-async blocking behaviour, so a reply always comes
	 */
drop:
	if (w->reqmsg)
		json_object_put(w->reqmsg);
	if (w->taskid_obj)
		json_object_put(w->taskid_obj);
	if (w->type_obj)
		json_object_put(w->type_obj);
	free(w->method_str);
	ctx_put(w->ctx);
	free(w);
	return -1;
}

/**
 * @brief Process a single JSON-RPC request.
 */
static int do_one_hard_work(struct ctforge_conn_ctx *ctx, json_object *req)
{
	json_object *taskid_obj = NULL;
	json_object *type_obj = NULL;
	json_object *method_obj = NULL;
	json_object *data_obj = NULL;
	const char *method_str = NULL;
	json_object *ops_fn_result = NULL;
	json_object *resp = NULL;
	int ret = 0;

	pr_dbg("Processing JSON-RPC request");

	// Validate JSON-RPC version
	if (!json_object_object_get_ex(req, "jsonrpc", NULL)) {
		make_err_res(ctx, "Invalid Request: missing jsonrpc field");
		return -1;
	}

	// Extract method
	if (!json_object_object_get_ex(req, "method", &method_obj) ||
	    !json_object_is_type(method_obj, json_type_string)) {
		make_err_res(ctx, "Invalid Request: invalid or missing method");
		return -1;
	}
	method_str = json_object_get_string(method_obj);

	// Optional fields
	json_object_object_get_ex(req, "taskid", &taskid_obj);
	json_object_object_get_ex(req, "type", &type_obj);
	json_object_object_get_ex(req, "reqmsg", &data_obj);

	// Find handler
	void *user_data;
	int is_async = 0;
	jsonrpc_method_fn ops_fn = find_method(method_str, &user_data,
					       &is_async);

	if (!ops_fn) {
		make_err_res(ctx, "Invalid argument, Method not found");
		goto error;
	}

	/* Heavy methods (module ops) run on the workpool; the reply
	 * comes back through async_responder. When the workpool
	 * refuses the task (queue full) dispatch_async_op fails, so
	 * the request continues on the synchronous path below and a
	 * reply is always produced.
	 */
	if (is_async &&
	    dispatch_async_op(ctx, ops_fn, user_data, method_str, data_obj,
			      taskid_obj, type_obj) == 0)
		return 0;

	// Build response
	resp = json_object_new_object();
	if (!resp) {
		make_err_res(ctx, "Failed to allocate response object");
		goto error;
	}

	pr_dbg("Executing method: %s", method_str);
	ret = ops_fn(data_obj, &ops_fn_result, user_data);
	if (ret != 0) {
		json_object_object_add(resp, "jsonrpc",
				       json_object_new_string("2.0"));
		if (type_obj)
			json_object_object_add(resp, "type",
					       json_object_get(type_obj));
		if (taskid_obj)
			json_object_object_add(resp, "taskid",
					       json_object_get(taskid_obj));
		json_object_object_add(resp, "method",
				       json_object_new_string(method_str));

		json_object_object_add(resp, "resmsg",
				       ops_fn_result ? ops_fn_result :
							     json_object_new_null());
		/* ownership moved to resp; avoid double free in error path */
		ops_fn_result = NULL;

		const char *resp_str = json_object_to_json_string_ext(
			resp, JSON_C_TO_STRING_PLAIN);

		if (!resp_str)
			make_err_res(ctx, "Failed to serialize response");

		send_message_to_client(ctx, resp_str);

		goto error;
	}

	json_object_object_add(resp, "jsonrpc", json_object_new_string("2.0"));
	if (type_obj)
		json_object_object_add(resp, "type", json_object_get(type_obj));
	if (taskid_obj)
		json_object_object_add(resp, "taskid",
				       json_object_get(taskid_obj));
	json_object_object_add(resp, "method",
			       json_object_new_string(method_str));

	// Transfer ownership of ops_fn_result to resp
	json_object_object_add(resp, "resmsg",
			       ops_fn_result ? ops_fn_result :
						     json_object_new_null());
	ops_fn_result = NULL; // Clear to avoid accidental double-free

	// beautify_json(resp);
	const char *resp_str =
		json_object_to_json_string_ext(resp, JSON_C_TO_STRING_PLAIN);

	if (resp_str)
		send_message_to_client(ctx, resp_str);
	else
		make_err_res(ctx, "Failed to serialize response");

	handle_log(ctx, resp);

	pr_dbg("done handle_log");

	json_object_put(resp);
	return 0;

error:
	if (ops_fn_result)
		json_object_put(ops_fn_result);

	if (resp)
		json_object_put(resp);

	return -1;
}

/**
 * @brief Synchronously process a client request (called from main loop thread).
 */
static void do_per_request(struct ctforge_conn_ctx *ctx, const char *client_msg)
{
	if (!client_msg || client_msg[0] == '\0')
		return;

	size_t len = strlen(client_msg);

	if (len == 0 || len > RECV_BUFFER_MAX) {
		pr_err("Invalid message length: %zu", len);
		send_message_to_client(ctx,
				       "Invalid Request: message too long");
		return;
	}

	pr_dbg("Received client message: [%s]", client_msg);

	json_object *jreq = json_tokener_parse(client_msg);

	if (!jreq) {
		send_message_to_client(ctx, "Parse error: invalid JSON");
		return;
	}

	if (json_object_is_type(jreq, json_type_object)) {
		do_one_hard_work(ctx, jreq);
	} else {
		send_message_to_client(ctx,
				       "Invalid Request: expected JSON object");
	}

	json_object_put(jreq);
	/* Keep the connection open: the client may pipeline further
	 * requests on the same connection, and the log-subscription
	 * path (handle_log) pushes events back over it. Closing here
	 * would drop any already-buffered complete lines and break
	 * the subscription. The connection closes when the peer goes
	 * away (on_client_read sees UV_EOF).
	 */
}

/**
 * @brief Callback invoked when data is read from client.
 */
static void on_client_read(uv_stream_t *stream, ssize_t nread,
			   const uv_buf_t *buf)
{
	struct ctforge_conn_ctx *ctx = (struct ctforge_conn_ctx *)stream->data;

	if (!ctx) {
		free(buf->base);
		return;
	}

	if (nread <= 0) {
		free(buf->base);

		if (nread == UV_EOF) {
			pr_info("Client gracefully disconnected");
		} else if (nread < 0) {
			pr_err("Client connection error: %s",
			       uv_strerror((int)nread));
		}

		request_close_client(ctx);
		return;
	}

	// Append new data to receive buffer (with a hard cap: a client
	// sending data without newline would otherwise grow it unbounded)
	if (ctx->recv_buffer_len + nread > RECV_BUFFER_MAX) {
		pr_err("Receive buffer limit %d exceeded, closing connection",
		       RECV_BUFFER_MAX);
		free(buf->base);
		send_message_to_client(ctx, "Request too large");
		request_close_client(ctx);
		return;
	}

	char *new_buf =
		(char *)realloc(ctx->recv_buffer, ctx->recv_buffer_len + nread);
	if (!new_buf) {
		pr_err("Failed to realloc receive buffer");
		free(buf->base);
		request_close_client(ctx);
		return;
	}
	ctx->recv_buffer = new_buf;
	memcpy(ctx->recv_buffer + ctx->recv_buffer_len, buf->base, nread);
	ctx->recv_buffer_len += nread;
	free(buf->base);

	// Process complete lines (newline-delimited)
	char *start = ctx->recv_buffer;
	char *end;

	while ((end = memchr(start, '\n',
			     ctx->recv_buffer_len -
				     (start - ctx->recv_buffer)))) {
		*end = '\0';
		do_per_request(ctx, start);
		start = end + 1;
	}

	// Keep unprocessed partial line
	size_t remaining = ctx->recv_buffer_len - (start - ctx->recv_buffer);

	if (remaining > 0) {
		memmove(ctx->recv_buffer, start, remaining);
		ctx->recv_buffer_len = remaining;
	} else {
		free(ctx->recv_buffer);
		ctx->recv_buffer = NULL;
		ctx->recv_buffer_len = 0;
	}
}

/**
 * @brief Allocate read buffer for libuv.
 */
static void alloc_buffer(uv_handle_t *handle, size_t suggested_size,
			 uv_buf_t *buf)
{
	buf->base = (char *)malloc(suggested_size);

	/* libuv convention: len = 0 tells the loop allocation failed */
	if (!buf->base) {
		buf->len = 0;
		return;
	}
	buf->len = suggested_size;
}

/**
 * @brief Accept new client connection.
 */
void on_new_connection(uv_stream_t *server, int status)
{
	if (status < 0) {
		pr_err("Accept error: %s", uv_strerror(status));
		return;
	}

	struct ctforge_conn_ctx *ctx = (struct ctforge_conn_ctx *)calloc(
		1, sizeof(struct ctforge_conn_ctx));
	if (!ctx) {
		pr_err("Failed to allocate client context");
		return;
	}

	ctx->recv_buffer = NULL;
	ctx->recv_buffer_len = 0;
	ctx->client_msg = NULL;
	ctx->refs = 1; /* the stream handle's own reference */

	int ret;

	if (server->type == UV_TCP) {
		ret = uv_tcp_init(ctforged_uv_loop, &ctx->stream_handle.tcp);
	} else if (server->type == UV_NAMED_PIPE) {
		ret = uv_pipe_init(ctforged_uv_loop, &ctx->stream_handle.pipe, 0);
	} else {
		free(ctx);
		pr_err("Unsupported server stream type");
		return;
	}

	if (ret != 0) {
		/* init failed: handle is not registered in the loop yet */
		free(ctx);
		pr_err("stream init failed: %s", uv_strerror(ret));
		return;
	}

	ctx->stream_handle.tcp.data = ctx;
	ret = uv_accept(server, (uv_stream_t *)&ctx->stream_handle);

	if (ret != 0) {
		/* handle is initialized and tracked by the loop:
		 * it must go through uv_close, not a raw free
		 */
		uv_close((uv_handle_t *)&ctx->stream_handle, on_client_close);
		pr_err("uv_accept failed: %s", uv_strerror(ret));
		return;
	}

	/* Unix-socket clients must pass SO_PEERCRED authentication before
	 * any request is read; TCP is legacy and stays unauthenticated
	 * (config should point listen at a unix socket).
	 */
	if (server->type == UV_NAMED_PIPE) {
		if (authorize_unix_peer((uv_stream_t *)&ctx->stream_handle) != 0) {
			uv_close((uv_handle_t *)&ctx->stream_handle,
				 on_client_close);
			return;
		}
	}

	uv_read_start((uv_stream_t *)&ctx->stream_handle, alloc_buffer,
		      on_client_read);
	pr_dbg("New client connected. Awaiting messages.");
}

/**
 * @brief Start the server based on configuration.
 */
int start_uv_server(struct ctforge_config *daemon_cfg)
{
	const char *listen_addr = daemon_cfg->listen;
	struct stat st;

	/* async op completions are written back from the loop thread;
	 * this must be in place before any client can queue an op
	 */
	if (uv_async_init(ctforged_uv_loop, &async_responder,
			  on_async_response) != 0) {
		pr_err("uv_async_init for op completions failed");
		return -1;
	}

	if (strncmp(listen_addr, "unix://", 7) == 0) {
		const char *path = listen_addr + 7;

		/* Remove a stale socket left by an unclean shutdown, so
		 * the daemon does not spin on EADDRINUSE after a crash.
		 * Only unlinks when the path is an actual socket file.
		 */
		if (stat(path, &st) == 0 && S_ISSOCK(st.st_mode)) {
			pr_warn("Removing stale socket file %s", path);
			(void)unlink(path);
		}

		uv_pipe_init(ctforged_uv_loop, &ctforged_unix_server, 0);
		int r = uv_pipe_bind(&ctforged_unix_server, path);
		if (r == 0) {
			/* Explicit chmod overrides a permissive umask
			 * (a 0666 umask would otherwise yield 0777).
			 * Root-only setups stay 0660; when non-root uids
			 * are whitelisted they must also be able to
			 * connect() the socket, so open it to all local
			 * users -- SO_PEERCRED remains the authoritative
			 * gate for every accepted connection.
			 */
			mode_t sock_mode = daemon_cfg->control_uid_count > 0 ?
						   0666 : 0660;

			(void)chmod(path, sock_mode);
			r = uv_listen((uv_stream_t *)&ctforged_unix_server, 128,
				      on_new_connection);
		}
		if (r != 0) {
			pr_err("Unix socket listen error: %s", uv_strerror(r));
			return -1;
		}
		register_cleanup(ctforged_clean_sock, "clean_unix_socket");
		pr_info("Listening on Unix socket: %s", path);
		pr_info("SO_PEERCRED auth: root + %d whitelisted uid%s",
			daemon_cfg->control_uid_count,
			daemon_cfg->control_uid_count == 1 ? "" : "s");
	} else {
		/* The TCP listener has no authentication: any host that
		 * reaches the port can issue insmod/rmmod/module
		 * commands. Fail closed instead of exposing an
		 * unauthenticated root control plane over the network;
		 * point "listen" at a unix:// socket.
		 */
		pr_err("Refusing TCP listener '%s': the control plane has no TCP authentication; configure \"listen\": \"unix://<path>\"",
		       listen_addr);
		return -1;
	}

	return uv_run(ctforged_uv_loop, UV_RUN_DEFAULT);
}
