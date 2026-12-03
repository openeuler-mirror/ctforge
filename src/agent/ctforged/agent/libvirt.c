/*
 * 虚拟机管理（libvirt）：检测、管控、运维目标环境中的虚机。
 *
 * 实现路线与 Docker 面板一致——封装官方 CLI（virsh）而非链接
 * libvirt C 库：agent 二进制零新增链接依赖（构建容器与目标机
 * 都不必装 libvirt-devel），目标机装 libvirt-client 即可用，
 * 这也是几乎所有 KVM 宿主机的默认配置。
 *
 * 可靠性要点：
 *   - 连接 URI 固定 qemu:///system：root 全系统域，不读进程
 *     环境里的 LIBVIRT_DEFAULT_URI（杜绝环境注入，行为可预期）
 *   - 自带执行器 virsh_run：退出码 + stdout/stderr 合并捕获
 *     （docker 封装丢弃 stderr，virsh 的错误信息全走 stderr，
 *     丢掉它动作失败时就只剩一句无解的 rc!=0）
 *   - 域名与动作双重白名单校验：入口函数拒绝任何不符合
 *     [A-Za-z0-9._+-]{1,64} 的域名（virsh 不支持 "--" 分隔符，
 *     首字符限制为字母数字杜绝把域名解析成选项的注入面）
 */
#include "ctforge.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>
#include <sys/wait.h>

#define LIBVIRT_URI "-c qemu:///system "
#define LIBVIRT_CMD_TIMEOUT 30

/* 动态 JSON 输出缓冲（域数量不可预知，固定缓冲会截断） */
typedef struct {
	char *p;
	size_t n, cap;
} lbuf;

static int lb_init(lbuf *b)
{
	b->cap = 16384;
	b->n = 0;
	b->p = malloc(b->cap);
	if (!b->p)
		return -1;
	b->p[0] = 0;
	return 0;
}

static void lb_put(lbuf *b, const char *fmt, ...)
{
	va_list ap, ap2;
	int need;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	need = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (need < 0) {
		va_end(ap2);
		return;
	}
	if (b->n + (size_t)need + 1 > b->cap) {
		size_t ncap = b->cap * 2 + (size_t)need;
		char *nb = realloc(b->p, ncap);
		if (!nb) {
			va_end(ap2);
			return;
		}
		b->p = nb;
		b->cap = ncap;
	}
	vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap2);
	b->n += (size_t)need;
	va_end(ap2);
}

/*
 * virsh_run - 执行 shell 命令并捕获合并输出与退出码。
 *
 * 返回 malloc 的输出缓冲（stdout+stderr 合并，NUL 结尾），
 * 调用方通过 *rc 拿退出码；rc 为 NULL 时忽略。失败（fork/
 * 分配失败）返回 NULL。
 *
 * 引号转义沿用 sysadmin.c 的写法：命令内单引号改写为 '\''，
 * 再整体包进 sh -c '...'；stderr 重定向到 stdout 合并捕获。
 */
static char *virsh_run(const char *cmd, int *rc)
{
	size_t cap = 8192, n = 0, r;
	char wrapped[16384];
	size_t wn = 0, wcap = sizeof(wrapped);

	wn += (size_t)snprintf(wrapped + wn, wcap - wn,
			       "timeout %d sh -c '", LIBVIRT_CMD_TIMEOUT);
	for (const char *q = cmd; *q && wn + 8 < wcap; q++) {
		if (*q == '\'') {
			wrapped[wn++] = '\'';
			wrapped[wn++] = '\\';
			wrapped[wn++] = '\'';
			wrapped[wn++] = '\'';
		} else {
			wrapped[wn++] = *q;
		}
	}
	wn += (size_t)snprintf(wrapped + wn, wcap - wn, "' 2>&1");

	FILE *f = popen(wrapped, "r");
	if (!f)
		return NULL;

	char *buf = malloc(cap);
	if (!buf) {
		pclose(f);
		return NULL;
	}
	while ((r = fread(buf + n, 1, cap - n - 1, f)) > 0) {
		n += r;
		if (n + 1 >= cap) {
			if (cap > 1024 * 1024) /* 上限 1MB */
				break;
			cap *= 2;
			char *nb = realloc(buf, cap);
			if (!nb)
				break;
			buf = nb;
		}
	}
	int st = pclose(f);
	if (rc)
		*rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
	buf[n] = 0;
	return buf;
}

/* JSON 字符串转义（malloc 结果；控制字符压成空格） */
static char *ljesc(const char *s)
{
	if (!s)
		return strdup("");
	size_t cap = strlen(s) * 2 + 8, n = 0;
	char *out = malloc(cap);
	if (!out)
		return strdup("");
	for (const char *p = s; *p; p++) {
		char tmp[8];
		const char *rep = NULL;
		switch (*p) {
		case '"': rep = "\\\""; break;
		case '\\': rep = "\\\\"; break;
		case '\n': rep = " "; break;
		case '\r': break;
		case '\t': rep = " "; break;
		default:
			if ((unsigned char)*p < 0x20) {
				snprintf(tmp, sizeof(tmp), " ");
				rep = tmp;
			}
		}
		if (rep) {
			size_t rl = strlen(rep);
			if (n + rl + 1 > cap) {
				cap = cap * 2 + rl;
				out = realloc(out, cap);
			}
			memcpy(out + n, rep, rl);
			n += rl;
		} else {
			if (n + 2 > cap) {
				cap = cap * 2;
				out = realloc(out, cap);
			}
			out[n++] = *p;
		}
	}
	out[n] = 0;
	return out;
}

/*
 * libvirt_domain_ok - 域名白名单校验。
 *
 * libvirt 域名规范允许 [A-Za-z0-9._+-]，长度 1..64；首字符
 * 限字母数字（virsh 无 "--" 分隔符，杜绝把域名解析成选项）。
 */
static int libvirt_domain_ok(const char *name)
{
	if (!name || !name[0] || strlen(name) > 64)
		return 0;
	if (!isalnum((unsigned char)name[0]))
		return 0;
	for (const char *p = name; *p; p++) {
		if (!isalnum((unsigned char)*p) &&
		    *p != '.' && *p != '_' && *p != '+' && *p != '-')
			return 0;
	}
	return 1;
}

/* 拼一个 JSON 错误对象（err 已是可嵌入 JSON 的安全文本） */
static char *libvirt_err(const char *msg)
{
	char *e = ljesc(msg);
	if (!e)
		return strdup("{\"ok\":false,\"error\":\"oom\"}");
	char *out = NULL;
	if (asprintf(&out, "{\"ok\":false,\"error\":\"%s\"}", e) < 0)
		out = strdup("{\"ok\":false,\"error\":\"oom\"}");
	free(e);
	return out;
}

/*
 * ctc_libvirt_list_json - 枚举全部虚机（含已关机的）。
 *
 * 一次 `virsh list --all` 表格解析：域名规范不含空格，数据行
 * 以 >=2 连续空格分列是稳定的——[Id, Name, State...]，State 可
 * 含一个空格（shut off / in shutdown / pmsuspended）。
 *
 * 输出：{"ok":true,"libvirt":true,"domains":[
 *   {"name":"vm1","id":1,"state":"running"}, ... ]}
 * libvirtd 不可用时 {"ok":false,"libvirt":false,"error":"..."}，
 * error 带原始失败输出片段供排障。
 */
char *ctc_libvirt_list_json(void)
{
	int rc = -1;
	char cmd[128];

	snprintf(cmd, sizeof(cmd), "virsh %s list --all", LIBVIRT_URI);
	char *out = virsh_run(cmd, &rc);
	if (!out)
		return libvirt_err("内部错误：无法执行 virsh");
	if (rc != 0) {
		/* 常见原因：未装 libvirt-client（sh: virsh: command
		 * not found）或 libvirtd 未运行（连接拒绝/超时）。
		 * 原始输出片段交给上层展示。 */
		char msg[512];
		char first[256] = "";
		for (char *p = out; *p; ) {
			char *nl = strchr(p, '\n');
			size_t len = nl ? (size_t)(nl - p) : strlen(p);
			while (len && (p[len - 1] == '\r' || p[len - 1] == ' '))
				len--;
			if (len) {
				snprintf(first, sizeof(first), "%.*s", (int)len, p);
				break;
			}
			if (!nl)
				break;
			p = nl + 1;
		}
		if (!first[0])
			snprintf(first, sizeof(first), "virsh 退出码 %d", rc);
		snprintf(msg, sizeof(msg),
			 "libvirt 不可用（未安装 libvirt-client 或 libvirtd 未运行）：%s",
			 first);
		free(out);
		return libvirt_err(msg);
	}

	/* 表格解析：跳过表头与分隔线，取数据行 */
	lbuf res;
	if (lb_init(&res) != 0) {
		free(out);
		return libvirt_err("内部错误：内存不足");
	}
	lb_put(&res, "{\"ok\":true,\"libvirt\":true,\"domains\":[");

	int ndomains = 0;
	for (char *p = out; *p; ) {
		char *nl = strchr(p, '\n');
		size_t len = nl ? (size_t)(nl - p) : strlen(p);
		char line[512];

		if (len >= sizeof(line))
			len = sizeof(line) - 1;
		memcpy(line, p, len);
		line[len] = 0;
		/* 去尾部空白 */
		while (len && (line[len - 1] == '\r' || line[len - 1] == ' '))
			line[--len] = 0;

		/* 数据行特征：Id 列为数字或 '-'，且至少三列 */
		if (len && (isdigit((unsigned char)line[0]) || line[0] == '-')) {
			/* 三段切分：id / name / state（state 允许内嵌空格） */
			char *c1 = strstr(line, "  ");
			if (c1) {
				*c1 = 0;
				char *name = c1 + 2;
				while (*name == ' ')
					name++;
				char *c2 = strstr(name, "  ");
				if (c2 && *name) {
					*c2 = 0;
					char *state = c2 + 2;
					while (*state == ' ')
						state++;
					if (*state) {
						char *ename = ljesc(name);
						char *estate = ljesc(state);
						lb_put(&res,
						       "%s{\"name\":\"%s\",\"id\":\"%s\",\"state\":\"%s\"}",
						       ndomains ? "," : "",
						       ename ? ename : "",
						       line,
						       estate ? estate : "");
						free(ename);
						free(estate);
						ndomains++;
					}
				}
			}
		}
		if (!nl)
			break;
		p = nl + 1;
	}

	lb_put(&res, "]}");
	free(out);
	return res.p;
}
