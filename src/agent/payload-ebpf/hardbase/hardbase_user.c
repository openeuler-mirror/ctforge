/*
 * hardbase - kernel hardening baseline via sysctl orchestration
 *
 * A pure userspace payload module (no eBPF program): init applies a
 * set of kernel hardening sysctls and remembers the original values,
 * exit restores them. Originals are persisted to a state file so a
 * daemon restart cannot lose the ability to restore.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <json-c/json.h>

#define PROC_SYS "/proc/sys/"
#define STATE_DIR "/var/lib/ctforge"
#define STATE_FILE STATE_DIR "/hardbase.state"
#define STATE_TMP STATE_FILE ".tmp"
#define PATH_MAX_ 256
#define VAL_MAX 64

struct sysctl_rule {
	const char *path;	/* proc path below /proc/sys/ */
	const char *value;	/* baseline value */
	const char *desc;
};

static const struct sysctl_rule baseline_rules[] = {
	{ "kernel/kptr_restrict", "2", "hide kernel pointers" },
	{ "kernel/dmesg_restrict", "1", "restrict dmesg to CAP_SYSLOG" },
	{ "kernel/perf_event_paranoid", "3", "disable unprivileged perf" },
	/*
	 * 2, not 1: since v6.6 the bpf_unpriv_handler one-way lock
	 * rejects every write of a value != 1 with EPERM once this
	 * sysctl reads 1, even for CAP_SYS_ADMIN, so an applied 1
	 * could never be restored. 2 blocks unprivileged BPF just
	 * the same but stays reversible.
	 */
	{ "kernel/unprivileged_bpf_disabled", "2", "disable unprivileged BPF" },
	/*
	 * 2, not KSPP's 3: Yama scope 3 is a one-way setting (it
	 * cannot be changed again), which would break restore.
	 */
	{ "kernel/yama/ptrace_scope", "2", "restrict ptrace to descendants" },
	{ "kernel/randomize_va_space", "2", "full ASLR" },
	{ "fs/protected_hardlinks", "1", "restrict hardlink creation" },
	{ "fs/protected_symlinks", "1", "restrict symlink following" },
	{ "fs/protected_fifos", "2", "restrict fifo open in sticky dirs" },
	{ "fs/protected_regular", "2", "restrict file creation in sticky dirs" },
	{ "fs/suid_dumpable", "0", "no core dumps of suid binaries" },
	{ "net/core/bpf_jit_harden", "2", "blind BPF JIT constants" },
};

#define RULE_COUNT (sizeof(baseline_rules) / sizeof(*baseline_rules))

/* shared state: original values, one entry per rule; "-" means the
 * rule has not been applied in this hardbase generation
 */
static char g_orig[RULE_COUNT][VAL_MAX];
static int g_state_loaded;

static const char hardbase_help[] =
	"\nhardbase help info:\n"
	"    hardbase apply     # (re-)apply the hardening baseline\n"
	"    hardbase restore   # restore original sysctl values\n"
	"    hardbase dump      # show baseline vs current state\n"
	"    hardbase help      # show help info\n";

static int read_sysctl(const char *path, char *buf, size_t len)
{
	char full[PATH_MAX_];
	int fd;
	ssize_t n;

	snprintf(full, sizeof(full), "%s%s", PROC_SYS, path);
	fd = open(full, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' '))
		buf[--n] = '\0';
	return 0;
}

static int write_sysctl(const char *path, const char *value)
{
	char full[PATH_MAX_];
	int fd;
	ssize_t n;

	snprintf(full, sizeof(full), "%s%s", PROC_SYS, path);
	fd = open(full, O_WRONLY);
	if (fd < 0)
		return -1;
	n = write(fd, value, strlen(value));
	close(fd);
	return (n == (ssize_t)strlen(value)) ? 0 : -1;
}

/* the state file keeps "<path> <orig>" lines so the originals
 * survive a daemon restart (the .so memory is lost on restart);
 * it is the only recovery path, so write it via tmp + fsync +
 * rename: a crash or a full disk must never truncate it in place
 */
static int state_save(void)
{
	FILE *f;
	size_t i;

	f = fopen(STATE_TMP, "w");
	if (!f)
		return -1;
	for (i = 0; i < RULE_COUNT; i++)
		fprintf(f, "%s %s\n", baseline_rules[i].path, g_orig[i]);
	if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
		fclose(f);
		unlink(STATE_TMP);
		return -1;
	}
	if (fclose(f) != 0 || rename(STATE_TMP, STATE_FILE) != 0) {
		unlink(STATE_TMP);
		return -1;
	}
	return 0;
}

static int state_load(void)
{
	FILE *f;
	char path[PATH_MAX_];
	char val[VAL_MAX];
	size_t i, j;

	if (g_state_loaded)
		return 0;
	g_state_loaded = 1;

	for (i = 0; i < RULE_COUNT; i++)
		snprintf(g_orig[i], VAL_MAX, "-");

	f = fopen(STATE_FILE, "r");
	if (!f)
		return 0;
	while (fscanf(f, "%255s %63s", path, val) == 2) {
		for (j = 0; j < RULE_COUNT; j++) {
			if (strcmp(baseline_rules[j].path, path) == 0) {
				snprintf(g_orig[j], VAL_MAX, "%s", val);
				break;
			}
		}
	}
	fclose(f);
	return 0;
}

static int rule_changed(size_t i)
{
	return strcmp(g_orig[i], "-") != 0;
}

static json_object *build_report(void)
{
	json_object *arr = json_object_new_array();
	char cur[VAL_MAX];
	size_t i;

	if (!arr)
		return NULL;
	for (i = 0; i < RULE_COUNT; i++) {
		json_object *e = json_object_new_object();
		const char *status;

		if (!e)
			return arr;
		if (read_sysctl(baseline_rules[i].path, cur, sizeof(cur)) != 0) {
			status = "not-present";
			cur[0] = '\0';
		} else if (strcmp(cur, baseline_rules[i].value) == 0) {
			status = "applied";
		} else if (rule_changed(i)) {
			status = "drifted";
		} else {
			status = "baseline-off";
		}

		json_object_object_add(e, "path", json_object_new_string(
			baseline_rules[i].path));
		json_object_object_add(e, "baseline", json_object_new_string(
			baseline_rules[i].value));
		json_object_object_add(e, "current",
				       json_object_new_string(cur));
		json_object_object_add(e, "orig",
				       json_object_new_string(g_orig[i]));
		json_object_object_add(e, "status",
				       json_object_new_string(status));
		json_object_array_add(arr, e);
	}
	return arr;
}

/* apply the full baseline, remembering the pre-apply value of
 * every rule actually written; *failed counts sysctls that
 * reject the baseline value. Returns 0 only when every write
 * and the state save succeeded.
 */
static int apply_baseline(int *applied, int *failed)
{
	char cur[VAL_MAX];
	size_t i;

	*applied = 0;
	*failed = 0;

	state_load();
	for (i = 0; i < RULE_COUNT; i++) {
		int was_changed = rule_changed(i);

		if (read_sysctl(baseline_rules[i].path, cur,
				sizeof(cur)) != 0)
			continue;
		if (strcmp(cur, baseline_rules[i].value) == 0)
			continue;
		/* remember the pre-apply value before overwriting */
		if (!was_changed)
			snprintf(g_orig[i], VAL_MAX, "%s", cur);
		if (write_sysctl(baseline_rules[i].path,
				 baseline_rules[i].value) == 0) {
			(*applied)++;
		} else {
			(*failed)++;
			/* the write did not take effect: forget the
			 * recorded original so a later restore does
			 * not replay a change that never happened
			 */
			if (!was_changed)
				snprintf(g_orig[i], VAL_MAX, "-");
		}
	}

	mkdir(STATE_DIR, 0755);
	if (state_save() != 0)
		return -1;
	return *failed ? -1 : 0;
}

json_object *ctforge_hardbase_apply(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[VAL_MAX * 2];
	int applied = 0;
	int failed = 0;
	int rc;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	rc = apply_baseline(&applied, &failed);
	if (failed)
		snprintf(msg, sizeof(msg),
			 "hardening baseline incomplete: %d sysctl write(s) failed", failed);
	else if (rc)
		snprintf(msg, sizeof(msg),
			 "baseline applied but state save failed");
	else
		snprintf(msg, sizeof(msg),
			 "hardening baseline applied");
	json_object_object_add(result, "code", json_object_new_int(rc));
	json_object_object_add(result, "applied",
			       json_object_new_int(applied));
	json_object_object_add(result, "failed",
			       json_object_new_int(failed));
	json_object_object_add(result, "rules",
			       json_object_new_int((int)RULE_COUNT));
	json_object_object_add(result, "msg",
			       json_object_new_string(msg));
	return result;
}

/* restore every remembered original; entries whose write fails
 * keep their original value and their state file entry so a
 * retry stays possible. Returns 0 only when every write
 * succeeded.
 */
static int restore_baseline(int *restored, int *failed)
{
	size_t i;

	*restored = 0;
	*failed = 0;

	state_load();
	for (i = 0; i < RULE_COUNT; i++) {
		if (!rule_changed(i))
			continue;
		if (write_sysctl(baseline_rules[i].path, g_orig[i]) == 0) {
			(*restored)++;
			snprintf(g_orig[i], VAL_MAX, "-");
		} else {
			(*failed)++;
		}
	}

	if (*failed) {
		/* a partial restore must not discard the remaining
		 * originals: persist them for a retry instead of
		 * unlinking the state file
		 */
		if (state_save() != 0)
			return -1;
	} else {
		unlink(STATE_FILE);
	}
	g_state_loaded = 0;
	return *failed ? -1 : 0;
}

json_object *ctforge_hardbase_restore(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[VAL_MAX * 2];
	int restored = 0;
	int failed = 0;
	int rc;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	rc = restore_baseline(&restored, &failed);
	if (failed)
		snprintf(msg, sizeof(msg),
			 "restore incomplete: %d write(s) failed, originals kept", failed);
	else if (rc)
		snprintf(msg, sizeof(msg),
			 "originals restored, state file kept");
	else
		snprintf(msg, sizeof(msg),
			 "original sysctl values restored");
	json_object_object_add(result, "code", json_object_new_int(rc));
	json_object_object_add(result, "restored",
			       json_object_new_int(restored));
	json_object_object_add(result, "failed",
			       json_object_new_int(failed));
	json_object_object_add(result, "msg",
			       json_object_new_string(msg));
	return result;
}

json_object *ctforge_hardbase_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *report;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	state_load();
	report = build_report();
	if (!report)
		report = json_object_new_array();
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "sysctls", report);
	return result;
}

/*
 * insmod path: the daemon drops the .so (dlclose) whenever init
 * reports failure, which would discard the only restore handle
 * while the sysctls are already (partially) hardened. A partial
 * apply therefore still reports code 0; the failure detail is
 * visible in the failed count and via the dump subcommand.
 */
json_object *ctforge_hardbase_init(int argc, char **argv)
{
	json_object *result = ctforge_hardbase_apply(argc, argv);

	if (!result)
		return NULL;
	json_object_object_add(result, "code", json_object_new_int(0));
	return result;
}

/*
 * rmmod path: the daemon keeps the .so loaded whenever exit
 * reports failure, so a partial restore leaves the module and
 * its retained originals in place for a retry instead of
 * silently losing the recovery path.
 */
json_object *ctforge_hardbase_exit(int argc, char **argv)
{
	return ctforge_hardbase_restore(argc, argv);
}

json_object *ctforge_hardbase_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(hardbase_help));
	return result;
}

/* ==== META-BEGIN ==== */
static const char hardbase_meta_json[] =
	"{\"desc\":\"系统加固基线（一键 apply/restore sysctl 基线）\",\"cmds\":[{\"name\":\"apply\",\"desc\":\"应用加固基线\",\"report\":true},{\"name\":\"restore\",\"desc\":\"还原加固基线\",\"report\":true},{\"name\":\"dump\",\"desc\":\"查看基线状态\",\"report\":true}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_hardbase_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(hardbase_meta_json) - 1;

	(void)argc;
	(void)argv;
	if (!result)
		return NULL;
	tok = json_tokener_new();
	if (!tok) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string("meta: tokener oom"));
		return result;
	}
	meta = json_tokener_parse_ex(tok, hardbase_meta_json, (int)len);
	if (!meta || json_tokener_get_error(tok) != json_tokener_success) {
		if (meta)
			json_object_put(meta);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string("meta: bad json"));
		json_tokener_free(tok);
		return result;
	}
	json_tokener_free(tok);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "meta", meta);
	return result;
}
/* ==== META-END ==== */
