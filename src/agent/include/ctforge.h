#ifndef _CTFORGE_H
#define _CTFORGE_H

#define _GNU_SOURCE

/* Standard C library */
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lzma.h>
#include <stdatomic.h>
#include <time.h>

/* POSIX / System interfaces */
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Network */
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/epoll.h>
#include <sys/mman.h>

/* Linux-specific (userspace-accessible) */
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/types.h>

/* ELF & binary manipulation */
#include <elf.h>
#include <gelf.h>
#include <libelf.h>

/* OpenSSL */
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>

/* libuv */
#include <uv.h>

/* json-c  */
#include <json-c/json.h>

#include <bpf/libbpf.h>

/* The vendored libbpf is patched to verify per-program signatures
 * through the daemon-provided sm2_verify_builtinkey(). Its trust
 * anchor (sm2_public_key[]) is compiled into common/signature.c;
 * the matching private half lives in ctforge-signer/default_key.c.
 */

#define CONFIG_PATH "/etc/ctforge/ctforge.cfg"
#define PUBLICKEY_PATH "/etc/ctforge/public.pem"

/* Max entries for the "control_uids" SO_PEERCRED whitelist */
#define CTFORGE_MAX_CONTROL_UIDS 32

/* Max length of a TTL rule command string (apply or revert) */
#define TTL_CMD_MAX 256

/* log levels used by the pr_* macros below */
#define USER_EMERG 0
#define USER_ALERT 1
#define USER_CRIT 2
#define USER_ERR 3
#define USER_WARNING 4
#define USER_NOTICE 5
#define USER_INFO 6
#define USER_DEBUG 7

/* Log and event files are synced at most once per this many
 * seconds instead of once per line/event; bounds the loss window
 * on a crash while keeping the logging hot path off disk latency.
 */
#define LOG_FSYNC_SEC 5

#define pr_emerg(fmt, ...) printu(USER_EMERG, fmt, ##__VA_ARGS__)
#define pr_alert(fmt, ...) printu(USER_ALERT, fmt, ##__VA_ARGS__)
#define pr_crit(fmt, ...) printu(USER_CRIT, fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...) printu(USER_ERR, fmt, ##__VA_ARGS__)
#define pr_error(fmt, ...) printu(USER_ERR, fmt, ##__VA_ARGS__)
#define pr_warning(fmt, ...) printu(USER_WARNING, fmt, ##__VA_ARGS__)
#define pr_warn pr_warning
#define pr_notice(fmt, ...) printu(USER_NOTICE, fmt, ##__VA_ARGS__)
#define pr_info(fmt, ...) printu(USER_INFO, fmt, ##__VA_ARGS__)
#define pr_debug(fmt, ...) printu(USER_DEBUG, fmt, ##__VA_ARGS__)
#define pr_dbg(fmt, ...) printu(USER_DEBUG, fmt, ##__VA_ARGS__)

#define CTFORGED_KLOG_FILENAME "ctforge_kernel.log"
#define CTFORGED_SLOG_FILENAME "ctforge_service.log"

#define xstr(s) str(s)
#define str(s) #s

/* kernel-style printf-format attribute shorthand, not provided
 * by userspace headers (mirrors the kernel's compiler-attributes)
 */
#ifndef __printf
#define __printf(a, b)	__attribute__\
((format(printf, a, b)))
#endif

#define CTFORGE_VERSION_MAJOR 0
#define CTFORGE_VERSION_MINOR 1
#define CTFORGE_VERSION_PATCH 1
#define CTFORGE_RELEASE "20261127"
#define CTFORGE_VERSION_STR                       \
	"v" xstr(CTFORGE_VERSION_MAJOR) "." xstr( \
		CTFORGE_VERSION_MINOR) "." xstr(CTFORGE_VERSION_PATCH)
#define CTFORGE_VERSION CTFORGE_VERSION_STR "-" CTFORGE_RELEASE

/* Netlink protocol constants shared with kernel payloads:
 * ctforge_nl.h is kernel-safe (plain defines, no libc) so kmod
 * payloads can include the exact same definitions as the daemon
 */
#include "ctforge_nl.h"

#define MAX_THREADS 10
#define QUEUE_SIZE 10

#define CTSECFS_SM3_SIG_SIZE 128
#define SM2_DEFAULT_USERID "1234567812345678"
#define SM2_DEFAULT_USERID_LEN 16

#define MAX_CLEANUP_TASKS 64

/* ctforged cmd type */
#define CTFORGED_TYPE_CMD 0x8001

/* Linux kernel-style list macros */
#define LIST_HEAD_INIT(name)     \
	{                        \
		&(name), &(name) \
	}
#define LIST_HEAD(name) struct list_head name = LIST_HEAD_INIT(name)

// clang-format off
#define container_of(ptr, type, member)                            \
	({                                                         \
		const typeof(((type *)0)->member) * __mptr = (ptr); \
		(type *)((char *)__mptr - offsetof(type, member)); \
	})
// clang-format on

#define list_entry(ptr, type, member) container_of(ptr, type, member)

#define list_first_entry(ptr, type, member) \
	list_entry((ptr)->next, type, member)

#define list_last_entry(ptr, type, member) list_entry((ptr)->prev, type, member)

#define list_first_entry_or_null(ptr, type, member) \
	(!list_empty(ptr) ? list_first_entry(ptr, type, member) : NULL)

#define list_next_entry(pos, member) \
	list_entry((pos)->member.next, typeof(*(pos)), member)

#define list_prev_entry(pos, member) \
	list_entry((pos)->member.prev, typeof(*(pos)), member)

#define list_for_each(pos, head) \
	for (pos = (head)->next; pos != (head); pos = pos->next)

#define list_for_each_entry(pos, head, member)                   \
	for (pos = list_first_entry(head, typeof(*pos), member); \
	     &pos->member != (head); pos = list_next_entry(pos, member))

#define list_empty(head) list_empty_careful(head)

struct list_head {
	struct list_head *next, *prev;
};

struct payload_backend;	/* ctforged/payload_backend.h */

struct module_ops {
	json_object *(*init)(int argc, char **argv);
	json_object *(*exit)(int argc, char **argv);
};

/* Payload kinds: every payload file is tail-signed with a type
 * byte (flag[7] of ctforged_sign_header) and routed to its
 * backend after the signature has authenticated both the content
 * and the kind. The byte values are part of the signed message.
 */
#define CTFORGE_TYPE_EBPF	0x00	/* userspace .so + light skeleton */
#define CTFORGE_TYPE_KMOD	'K'	/* kernel module (.ko) */
#define CTFORGE_TYPE_ELF	'E'	/* executable payload (Go/C binary) */

enum payload_kind {
	PAYLOAD_KIND_EBPF,	/* legacy type byte 0x00 */
	PAYLOAD_KIND_KMOD,
	PAYLOAD_KIND_ELF,
};

/* elf payload child process state (payload_elf.c backend only) */
struct payload_elf_proc {
	pid_t pid;			/* child pid */
	int stdin_fd;			/* ctforged -> child requests */
	int stdout_fd;			/* child -> ctforged replies */
	int stderr_fd;			/* child stderr (log mirror) */
	pthread_t reader;		/* reply/notification reader */
	int reader_started;
	/* RPC correlation: the waiting dispatch caller publishes
	 * taskid + cond and the reader thread completes it
	 */
	pthread_mutex_t rpc_lock;
	pthread_cond_t rpc_done;
	int wait_taskid;		/* -1 = no pending request */
	int64_t wait_code;		/* reply code (0 = ok) */
	json_object *wait_reply;	/* reply "data" object (owned) */
	int ready;			/* ready notification seen */
	int exited;			/* child died (reader saw EOF) */
	int exit_status;		/* waitpid status, valid if exited */
	time_t started_at;		/* uptime base for lsmod replies */
};

struct module_info {
	char *module_name;
	char payload_fullpath[PATH_MAX];
	char payload_memfd_path[PATH_MAX];
	struct module_ops module_ops;	/* ebpf backend only */
	void *dl_handle;		/* ebpf backend only */
	struct list_head list;
	__u32 payload_fd;
	size_t payload_size;
	/* kind-specific backend; set before the module is registered */
	const struct payload_backend *backend;
	/* kernel-side module name for kmod payloads (modinfo name=) */
	char kmod_name[64];
	/* elf payload child process (payload_elf.c backend only) */
	struct payload_elf_proc *elf;
	/* insmod argument string, retained so modules.list can
	 * restore a module with the same arguments it was loaded
	 * with (kmod module-params, elf child argv)
	 */
	char *params;
};

/* per-dispatch context handed to the payload backends: the module
 * init parameters and the module it belongs to
 */
struct ctforged_params {
	__u32 argc;
	char **argv;
	struct module_info *modinfo;
};

struct ebpf_log {
	char msg[256];
};

typedef void (*task_func)(void *);

struct ctforge_task {
	task_func function;
	void *arg;
};

struct ctforge_threadpool {
	pthread_mutex_t lock;
	pthread_cond_t notify;
	pthread_t *threads;
	struct ctforge_task *tasks;
	int thread_count;
	int queue_size;
	int head;
	int tail;
	int count;
	int shutdown;
	int started;
};

struct ctforged_sign_header {
	char flag[8];
	uint32_t sign_len;
	const unsigned char sign[CTSECFS_SM3_SIG_SIZE];
};

struct ctforge_elf_sec {
	void *data;
	size_t size;
};

struct ctforge_config {
	char *listen;
	char *payload_dir;
	char *log_dir;
	/* 主机唯一标识：配置文件 "machineid" 字段。缺失/为空时首启确定：
	 * 物理机/虚机优先继承 OS 机器标识（/etc/machine-id →
	 * /var/lib/dbus/machine-id，每台唯一且跨 ctforge 重装稳定）；
	 * 容器内（/.dockerenv//run/.containerenv）跳过镜像共享值改生成
	 * 每实例 UUID。均回写配置文件持久化（跨重启/升级保持不变）。
	 * agent 侧 agent_id 未配置时默认以其为身份上报服务端。
	 * 定长数组，随 ctforged_clean_config 的 memset 一并清零。 */
	char machineid[64];
	/* Uids allowed on the control plane; the peer's real uid is
	 * obtained via SO_PEERCRED (unix socket only). Root (uid 0) is
	 * always allowed, regardless of this list.
	 */
	uid_t control_uids[CTFORGE_MAX_CONTROL_UIDS];
	int control_uid_count;
};

struct ctforge_conn_ctx {
	union {
		uv_tcp_t tcp;
		uv_pipe_t pipe;
	} stream_handle;

	char *recv_buffer;
	size_t recv_buffer_len;

	char *client_msg;

	/* Reference count: the stream handle owns one reference
	 * (dropped in the close callback) and every async op queued
	 * to the workpool owns another (dropped when its completion
	 * is processed). It can only reach zero after the stream is
	 * closed, so the final put frees the context from whichever
	 * thread drops the last reference with no concurrent access
	 * left. All mutations happen on the libuv loop thread (or on
	 * the shutdown path, once the loop is gone), so a plain int
	 * needs no locking.
	 */
	int refs;
};

struct ctforge_write_req {
	uv_write_t req;
	char *buf;
};

typedef int (*jsonrpc_method_fn)(json_object *params, json_object **result,
				 void *user_data);

int jsonrpc_register(const char *method_name, jsonrpc_method_fn fn,
		     void *user_data);
/* Same as jsonrpc_register, but the method body runs on the
 * workpool (for ops that execute payload-module code and can
 * block for seconds); the reply is marshalled back to the loop
 * thread through the async responder in server.c.
 */
int jsonrpc_register_async(const char *method_name, jsonrpc_method_fn fn,
			   void *user_data);

struct cleanup_task {
	void (*fn)(void);
	const char *name;
};

//typedef int (*sym_func_t)(int argc, char **argv);
//typedef char *(*sym_func_char_t)(int argc, char **argv);
typedef json_object *(*so_func_t)(int argc, char **argv);

extern const char *loglevel[];
extern struct list_head module_list_head;
extern struct ctforge_threadpool *workpool;
extern struct ctforge_config ctforged_config;

extern uv_loop_t *ctforged_uv_loop;
extern uv_tcp_t ctforged_tcp_server;
extern uv_pipe_t ctforged_unix_server;

/* Configuration */
char *ctforged_config_strdup(const char *s, const char *field_name);
const char *ctforged_get_config(json_object *root, const char *field_name,
				const char *default_value);
void ctforged_clean_config(void);
int ctforged_init_config(const char *config_path, struct ctforge_config *cfg);
int register_cleanup(void (*fn)(void), const char *name);
void shutdown_cleanup(void);

/* ctforge-signer subcommands (merged from former standalone tools) */
int lsiggen_main(int argc, char **argv);
int gen_sig_main(int argc, char **argv);
int keygen_main(int argc, char **argv);

/*
 * Compiled-in default key pair (ctforge-signer/default_key.c).
 * Returns the private (sign) or public (verify) half as a
 * /proc/self/fd path usable wherever a key path is expected, or
 * NULL when the pair failed its self-consistency check.
 */
const char *ctforge_default_privkey_path(void);
const char *ctforge_default_pubkey_path(void);

/* Same contract, kmod domain: kernel-module payloads are signed
 * with their own pair (trust anchor sm2_kmod_public_key[]) so the
 * root-userspace and kernel-code domains never share a key.
 */
const char *ctforge_kmod_default_privkey_path(void);
const char *ctforge_kmod_default_pubkey_path(void);

/* shared signer helpers: skeleton array decoding and signature
 * C-source emission (used by the lskel and hornet subcommands)
 */
unsigned char *decode_skel_array(const char *hdr, const char *name,
				 size_t *out_len);
int emit_sig_source(const char *out_path, const unsigned char *sig,
		    size_t sig_len, const char *sym, const char *getter,
		    const char *who, const char *desc);

/* Logging */
void printu(int level, char *fmt, ...) __printf(2, 3);
void ctforged_klog_to_file(char *info);
void ctforged_slog_to_file(char *info);
int ctforged_log_init(void);

/* Module & Payload */
struct module_info *find_module(const char *name);
int add_module(struct module_info *mod);
void delete_module(struct module_info *mod);
int payload_init(void);

/* Event Collector */
int collector_start(void);
void collector_stop(void);
int collector_register(const char *module_name, int logmap_fd);
void collector_unregister(const char *module_name);
int collector_status(json_object **result);
/* append one JSONL record for a non-eBPF producer (e.g. an elf
 * child event notification); json_fragment must be a valid
 * "key":value,... piece - it is spliced in unescaped
 */
void collector_log_external(const char *module_name,
			    const char *json_fragment);

/* Netlink & Command Ops */
int netlink_thread_start(void);
void netlink_thread_stop(void);
void netlink_thread_maybe_start(void);

/* Thread Pool */
struct ctforge_threadpool *threadpool_create(int thread_count, int queue_size);
int threadpool_add(struct ctforge_threadpool *pool, task_func function,
		   void *arg);
int threadpool_destroy(struct ctforge_threadpool *pool);
int threadpool_free(struct ctforge_threadpool *pool);
void *threadpool_thread(void *threadpool);
int threadpoll_init(void);
void workpool_cleanup(void);

/* Signature (conditional) */
unsigned char *load_file(const char *filename, size_t *len);
int do_verify_ebpf_section_sign(const char *key_path, const char *input_file);
int do_verify_ebpf_section_sign_from_mem(const char *key_path, const void *buf,
					 size_t buf_size);
int do_verify_tail_sign(const char *key_path, char *input_file);
/* Typed load gate: verifies content + type byte and returns the
 * authenticated payload kind in *kind_out
 */
int do_verify_tail_sign_typed(char *input_file, enum payload_kind *kind_out);
int sm2_verify_kmodkey(const char *msg, size_t msg_len, const char *sig,
		       size_t sig_len);
int payload_type_valid(unsigned char type);
enum payload_kind payload_kind_from_type(unsigned char type);
/* Read the (unauthenticated) type byte from a tail-signed file;
 * treat the value as a hint until verification has bound it
 */
int payload_type_from_file(const char *input_file, unsigned char *type_out);
bool is_tail_signed(char *input_file);
Elf *open_elf(const char *input_filename, int *fd);
void close_elf(Elf *elf, int fd);
char **list_sections(const char *input_filename, int *section_count);
struct ctforge_elf_sec *get_section_content(const char *input_filename,
					    const char *section_name);
int section_exists(const char *input_filename, const char *section_name);
int create_section(const char *input_filename, const char *section_name,
		   const void *data, size_t size);

/* Utilities */
int update_rlimit(void);
bool is_ebpf_file(const char *filename);
bool is_elf_file(const char *filename);
void hexdump(const void *data, size_t size);
int write2file(char *filename, const void *data, int datalen, size_t start);
size_t get_file_size(char *input_file);
int file_tail_truncate(char *input_file, size_t size);
bool starts_with(const char *str, const char *substr);
int list_empty_careful(const struct list_head *head);
int gen_timestamp(void);
ssize_t strscpy(char *dest, const char *src, size_t count);
int ctforge_attach_tracepoint(int prog_fd, const char *tp_category,
			      const char *tp_name);

/* Main Runtime */
void do_exit_clean(void);

/* payload */
int do_one_rmmod(char *mod_name);
/* params: optional insmod argument string (module params for
 * kmod payloads; eBPF payloads ignore it)
 */
int do_one_insmod(char *mod_name, const char *params);
int payload_module_dispatch(const char *params, json_object **result);
int payload_module_list_json(json_object **result);

/* TTL rules (time-limited rules with automatic revert) */
int ttl_start(void);
void ttl_stop(void);
int ttl_apply(const char *apply_cmd, const char *revert_cmd, int seconds,
	      json_object **result);
int ttl_cancel(int id, json_object **result);
int ttl_list(json_object **result);

/* server */
int start_uv_server(struct ctforge_config *ctforged_config);
jsonrpc_method_fn find_method(const char *name, void **user_data,
			      int *is_async);
void ctforged_clean_sock(void);
/* Shutdown drain for queued async-op completions (server.c);
 * called after the workpool was joined, with the loop gone.
 */
void async_response_drain(void);

int sm2_sign(const char *msg, size_t msg_len, const char *privkey_pem_path,
	     unsigned char **sig, size_t *sig_len);

int sm2_verify(const char *msg, size_t msg_len, const char *pubkey_pem_path,
	       const unsigned char *sig, size_t sig_len);

/*
 * Verify against the built-in trust anchor (sm2_public_key[] compiled
 * into common/signature.c): the anchor every daemon tail-sign check
 * and libbpf loader/program check uses.
 */
int sm2_verify_builtinkey(const char *msg, size_t msg_len, const char *sig,
			  size_t sig_len);

int do_sign_ebpf_section(const char *key_path, char *input_file);
int do_sign(const char *key_path, char *input_file, enum payload_kind kind);
int do_verify_sign(const char *key_path, char *input_file);
int do_remove_section(const char *input_filename, const char *section_name);
int do_remove_ebpf_section_sign(char *input_file);
int do_remove_sign(char *input_file);

#endif /* _CTFORGE_H */
