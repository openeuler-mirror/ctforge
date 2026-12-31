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
	/* 循环内单字符最多写 4 字节（引号转义 '\''），收尾 "' 2>&1"
	 * 连 NUL 共 7 字节：进入下一轮前必须同时预留 4+7=11 字节。
	 * 此前只留 8，命令在边界处退出循环时收尾会被截成残缺
	 * 重定向，sh 整条拒绝，virsh 调用直接失败。 */
	for (const char *q = cmd; *q && wn + 11 <= wcap; q++) {
		if (*q == '\'') {
			wrapped[wn++] = '\'';
			wrapped[wn++] = '\\';
			wrapped[wn++] = '\'';
			wrapped[wn++] = '\'';
		} else {
			wrapped[wn++] = *q;
		}
	}
	snprintf(wrapped + wn, wcap - wn, "' 2>&1");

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
				char *np = realloc(out, cap);
				if (!np) { free(out); return strdup(""); } /* 与初始分配失败同一回退语义 */
				out = np;
			}
			memcpy(out + n, rep, rl);
			n += rl;
		} else {
			if (n + 2 > cap) {
				cap = cap * 2;
				char *np = realloc(out, cap);
				if (!np) { free(out); return strdup(""); } /* 同上：先释放原块再回退 */
				out = np;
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

/*
 * lstrip 行首空白：virsh 表格数据行带 1-2 个前导空格（Id/Type
 * 列右对齐缩进），不剥离则首字符判定全部失配。
 */
static char *lstrip(char *s)
{
	while (*s == ' ' || *s == '\t')
		s++;
	return s;
}

/*
 * is_table_rule - virsh 表格分隔线（全 '-'，>=4 字符）。
 * virsh 表格结构固定：表头行 → 分隔线 → 数据行。见到分隔线即
 * 进入数据区——表头的列名行（Type/Device/... 字母开头）与数据
 * 行同形，靠 phase 门控排除，不靠猜列名。
 */
static int is_table_rule(const char *s)
{
	size_t n = 0;

	if (strlen(s) < 4 || s[0] != '-')
		return 0;
	for (const char *p = s; *p; p++, n++)
		if (*p != '-')
			return 0;
	return n >= 4;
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
 * 一次 `virsh list --all` 表格解析：virsh 表格结构固定为
 * 表头 → 全 '-' 分隔线 → 数据行，见到分隔线即进入数据区（表头
 * 列名行与数据行同形，靠 phase 门控排除）；数据行另有 1-2 个
 * 前导空格缩进，先剥离再判定。域名规范不含空格，数据行以
 * >=2 连续空格分列是稳定的——[Id, Name, State...]，State 可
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
	int in_data = 0;
	for (char *p = out; *p; ) {
		char *nl = strchr(p, '\n');
		size_t len = nl ? (size_t)(nl - p) : strlen(p);
		char line[512];

		if (len >= sizeof(line))
			len = sizeof(line) - 1;
		memcpy(line, p, len);
		line[len] = 0;
		/* 去尾部空白；行首 1-2 个空格是 virsh 表格缩进 */
		while (len && (line[len - 1] == '\r' || line[len - 1] == ' '))
			line[--len] = 0;
		char *cols = lstrip(line);

		if (!in_data) {
			/* 表头之后是全 '-' 分隔线；数据区从分隔线之后开始 */
			if (is_table_rule(cols))
				in_data = 1;
		} else if (*cols) {
			/* 数据行：Id 列为数字或 '-'（关机域） */
			if (isdigit((unsigned char)cols[0]) || cols[0] == '-') {
				/* 三段切分：id / name / state（state 允许内嵌空格） */
				char *c1 = strstr(cols, "  ");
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
							       cols,
							       estate ? estate : "");
							free(ename);
							free(estate);
							ndomains++;
						}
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

/*
 * parse_dominfo_field - 解析 virsh dominfo 的 "Key:  value" 行。
 *
 * 找到返回 1，value 经 outbuf 返回（调用方给缓冲，outsz 为容量）。
 * 只剥 value 前导空格与尾部空格/CR（virsh 对齐用），内部空白
 * 原样保留——内部空白是数据的一部分（如含空格的域名）。
 */
static int parse_dominfo_field(const char *out, const char *key,
			       char *outbuf, size_t outsz)
{
	size_t klen = strlen(key);

	for (const char *p = out; *p; ) {
		const char *nl = strchr(p, '\n');
		size_t len = nl ? (size_t)(nl - p) : strlen(p);

		if (len > klen && strncmp(p, key, klen) == 0 &&
		    p[klen] == ':') {
			const char *v = p + klen + 1;
			const char *vend = p + len;
			size_t n = 0;

			while (v < vend && *v == ' ')
				v++;
			while (vend > v && (vend[-1] == ' ' || vend[-1] == '\r'))
				vend--;
			for (const char *q = v; q < vend && n + 1 < outsz; q++)
				outbuf[n++] = *q;
			outbuf[n] = 0;
			return 1;
		}
		if (!nl)
			break;
		p = nl + 1;
	}
	return 0;
}

/* dominfo 布尔字段：yes/enable → 1，其余 → 0 */
static int dominfo_bool(const char *out, const char *key)
{
	char v[32];

	if (!parse_dominfo_field(out, key, v, sizeof(v)))
		return 0;
	return strcmp(v, "yes") == 0 || strcmp(v, "enable") == 0;
}

/*
 * ctc_libvirt_info_json - 单个虚机详情。
 *
 * 三次 virsh 调用合并：dominfo（身份/状态/资源/开机自启）、
 * domblklist --details（磁盘卷）、domiflist（网卡）。
 *
 * 表格均按「表头 → 分隔线 → 数据行」结构门控解析，数据行先
 * 剥离行首缩进。磁盘 Source 列是路径、可能含空格，因此前三列
 * 按空白切、剩余整段作为 source；网卡实际为 5 列（Interface 列
 * 常为 '-' 在前），取 Type/Source/Model/MAC 并以 MAC 含 ':' 作
 * 轻校验。任一次调用失败视为整体失败（错误输出片段透传）。
 */
char *ctc_libvirt_info_json(const char *domain)
{
	if (!libvirt_domain_ok(domain)) {
		char msg[128];
		snprintf(msg, sizeof(msg), "非法域名: %s", domain ? domain : "(空)");
		return libvirt_err(msg);
	}

	int rc = -1;
	char cmd[512];
	char *info_out = NULL, *blk_out = NULL, *if_out = NULL;
	char *ret = NULL;

	/* dominfo：Key: value 行 */
	snprintf(cmd, sizeof(cmd), "virsh %s dominfo '%s'", LIBVIRT_URI, domain);
	info_out = virsh_run(cmd, &rc);
	if (!info_out) {
		return libvirt_err("内部错误：无法执行 virsh");
	}
	if (rc != 0) {
		char msg[600];
		char first[400] = "";
		for (char *p = info_out; *p; ) {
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
		snprintf(msg, sizeof(msg), "读取虚机详情失败：%s", first);
		free(info_out);
		return libvirt_err(msg);
	}

	/* 磁盘与网卡列表：失败不致命，缺省为空数组 */
	snprintf(cmd, sizeof(cmd), "virsh %s domblklist '%s' --details",
		 LIBVIRT_URI, domain);
	blk_out = virsh_run(cmd, &rc);
	snprintf(cmd, sizeof(cmd), "virsh %s domiflist '%s'", LIBVIRT_URI, domain);
	if_out = virsh_run(cmd, &rc);

	/* 基本字段 */
	char id[64] = "", state[64] = "", uuid[128] = "";
	char os[32] = "", cpus[32] = "", maxmem[64] = "", usedmem[64] = "";

	parse_dominfo_field(info_out, "Id", id, sizeof(id));
	parse_dominfo_field(info_out, "State", state, sizeof(state));
	parse_dominfo_field(info_out, "UUID", uuid, sizeof(uuid));
	parse_dominfo_field(info_out, "OS Type", os, sizeof(os));
	parse_dominfo_field(info_out, "CPU(s)", cpus, sizeof(cpus));
	parse_dominfo_field(info_out, "Max memory", maxmem, sizeof(maxmem));
	parse_dominfo_field(info_out, "Used memory", usedmem, sizeof(usedmem));

	/* 内存字段形如 "2097152 KiB"：剥离单位后作纯数字嵌入；
	 * 非数字兜底（旧版 virsh 格式漂移时不产出非法 JSON） */
	{
		char *sp = strstr(maxmem, " KiB");
		if (sp)
			*sp = 0;
		sp = strstr(usedmem, " KiB");
		if (sp)
			*sp = 0;
	}
	if (!maxmem[0])
		snprintf(maxmem, sizeof(maxmem), "0");
	if (!usedmem[0])
		snprintf(usedmem, sizeof(usedmem), "0");
	for (const char *q = maxmem; *q; q++)
		if (!isdigit((unsigned char)*q)) { maxmem[0] = '0'; maxmem[1] = 0; break; }
	for (const char *q = usedmem; *q; q++)
		if (!isdigit((unsigned char)*q)) { usedmem[0] = '0'; usedmem[1] = 0; break; }

	char *eid = ljesc(id), *est = ljesc(state), *euuid = ljesc(uuid);
	char *eos = ljesc(os), *ecpus = ljesc(cpus);
	char *emax = ljesc(maxmem), *eused = ljesc(usedmem);

	lbuf b;
	if (lb_init(&b) != 0) {
		free(info_out); free(blk_out); free(if_out);
		free(eid); free(est); free(euuid); free(eos);
		free(ecpus); free(emax); free(eused);
		return libvirt_err("内部错误：内存不足");
	}
	lb_put(&b,
	       "{\"ok\":true,\"domain\":\"%s\",\"id\":\"%s\",\"state\":\"%s\","
	       "\"uuid\":\"%s\",\"os\":\"%s\",\"cpus\":%s,"
	       "\"max_memory_kib\":%s,\"used_memory_kib\":%s,"
	       "\"autostart\":%s,\"persistent\":%s,"
	       "\"disks\":[",
	       domain, eid ? eid : "", est ? est : "",
	       euuid ? euuid : "", eos ? eos : "",
	       ecpus && ecpus[0] ? ecpus : "0",
	       emax && emax[0] ? emax : "0",
	       eused && eused[0] ? eused : "0",
	       dominfo_bool(info_out, "Autostart") ? "true" : "false",
	       dominfo_bool(info_out, "Persistent") ? "true" : "false");

	/* 磁盘：Type Device Target Source(路径,可含空格→剩余整段)。
	 * 数据区从分隔线之后开始；行首缩进剥离。 */
	int in_data = 0;
	if (blk_out) {
		int ndisk = 0;
		for (char *p = blk_out; *p; ) {
			char *nl = strchr(p, '\n');
			size_t len = nl ? (size_t)(nl - p) : strlen(p);
			char line[1024];

			if (len >= sizeof(line))
				len = sizeof(line) - 1;
			memcpy(line, p, len);
			line[len] = 0;
			while (len && (line[len - 1] == '\r' || line[len - 1] == ' '))
				line[--len] = 0;
			char *cols = lstrip(line);

			if (!in_data) {
				if (is_table_rule(cols))
					in_data = 1;
			} else if (*cols && isalpha((unsigned char)cols[0])) {
				/* 前三列按空白切，source 为剩余整段（路径可含空格） */
				char *sp1 = strchr(cols, ' ');
				if (sp1) {
					*sp1 = 0;
					char *dev = sp1 + 1;
					while (*dev == ' ')
						dev++;
					char *sp2 = strchr(dev, ' ');
					if (sp2) {
						*sp2 = 0;
						char *tgt = sp2 + 1;
						while (*tgt == ' ')
							tgt++;
						char *sp3 = strchr(tgt, ' ');
						if (sp3) {
							*sp3 = 0;
							char *src = sp3 + 1;
							while (*src == ' ')
								src++;
							if (*src && *dev && *tgt) {
								char *etype = ljesc(cols);
								char *edev = ljesc(dev);
								char *etgt = ljesc(tgt);
								char *esrc = ljesc(src);
								lb_put(&b,
								       "%s{\"type\":\"%s\",\"device\":\"%s\",\"target\":\"%s\",\"source\":\"%s\"}",
								       ndisk ? "," : "",
								       etype ? etype : "",
								       edev ? edev : "",
								       etgt ? etgt : "",
								       esrc ? esrc : "");
								free(etype); free(edev);
								free(etgt); free(esrc);
								ndisk++;
							}
						}
					}
				}
			}
			if (!nl)
				break;
			p = nl + 1;
		}
	}

	/* 网卡：Interface Type Source Model MAC（5 列，Interface 常
	 * 为 '-'）。数据区门控 + 行首缩进剥离；MAC 列含 ':' 作轻校验。 */
	lb_put(&b, "],\"ifaces\":[");
	in_data = 0;
	if (if_out) {
		int nif = 0;
		for (char *p = if_out; *p; ) {
			char *nl = strchr(p, '\n');
			size_t len = nl ? (size_t)(nl - p) : strlen(p);
			char line[512];

			if (len >= sizeof(line))
				len = sizeof(line) - 1;
			memcpy(line, p, len);
			line[len] = 0;
			while (len && (line[len - 1] == '\r' || line[len - 1] == ' '))
				line[--len] = 0;
			char *cols = lstrip(line);

			if (!in_data) {
				if (is_table_rule(cols))
					in_data = 1;
			} else if (*cols) {
				char *fields[8];
				int nf = 0;
				char *q = cols;
				while (*q && nf < 8) {
					while (*q == ' ')
						q++;
					if (!*q)
						break;
					fields[nf++] = q;
					while (*q && *q != ' ')
						q++;
					if (*q)
						*q++ = 0;
				}
				/* Interface / Type / Source / Model / MAC */
				if (nf >= 5 && strchr(fields[4], ':')) {
					char *et = ljesc(fields[1]);
					char *esrc = ljesc(fields[2]);
					char *emdl = ljesc(fields[3]);
					char *emac = ljesc(fields[4]);
					lb_put(&b,
					       "%s{\"type\":\"%s\",\"source\":\"%s\",\"model\":\"%s\",\"mac\":\"%s\"}",
					       nif ? "," : "",
					       et ? et : "",
					       esrc ? esrc : "",
					       emdl ? emdl : "",
					       emac ? emac : "");
					free(et); free(esrc); free(emdl); free(emac);
					nif++;
				}
			}
			if (!nl)
				break;
			p = nl + 1;
		}
	}

	lb_put(&b, "]}");
	ret = b.p;

	free(info_out); free(blk_out); free(if_out);
	free(eid); free(est); free(euuid); free(eos);
	free(ecpus); free(emax); free(eused);
	return ret;
}

/*
 * libvirt 动作白名单：libvirt 生命周期原语。
 *
 *   start     开机（已开机时报错，由 virsh 原样返回）
 *   shutdown  优雅关机（ACPI 信号，客户机可拒绝）
 *   destroy   强制断电（数据风险由前端二次确认兜底）
 *   reboot    优雅重启（ACPI）
 *   reset     强制复位（等同硬重启）
 *   suspend   暂停（保留内存映像，不占 CPU；注意 CLI 动词是
 *             suspend——pause 只是 libvirt API 侧的名字）
 *   resume    从暂停恢复
 */
static const char *const libvirt_actions[] = {
	"start", "shutdown", "destroy", "reboot", "reset", "suspend", "resume",
	NULL
};

static int libvirt_action_ok(const char *action)
{
	for (const char *const *a = libvirt_actions; *a; a++)
		if (strcmp(*a, action) == 0)
			return 1;
	return 0;
}

/*
 * ctc_libvirt_action_json - 对虚机执行白名单生命周期动作。
 *
 * 动作成功返回 {"ok":true,"domain":"..","action":".."}；
 * virsh 失败返回 {"ok":false,"error":"<virsh stderr 首行>"}——
 * "domain xxx is already running" 一类语义错误原样透传，
 * 前端据 ok 分支提示。
 */
char *ctc_libvirt_action_json(const char *domain, const char *action)
{
	if (!libvirt_domain_ok(domain)) {
		char msg[128];
		snprintf(msg, sizeof(msg), "非法域名: %s", domain ? domain : "(空)");
		return libvirt_err(msg);
	}
	if (!libvirt_action_ok(action))
		return libvirt_err("不支持的动作（白名单外）");

	char cmd[512];
	int rc = -1;

	/* 全部动作均为 "virsh <action> <domain>" 形态（suspend/resume 同） */
	snprintf(cmd, sizeof(cmd), "virsh %s %s '%s'", LIBVIRT_URI, action, domain);
	char *out = virsh_run(cmd, &rc);
	if (!out)
		return libvirt_err("内部错误：无法执行 virsh");

	if (rc != 0) {
		/* 失败输出（stderr 合并流）首段非空行作为错误信息 */
		char first[400] = "";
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
		char *ret = libvirt_err(first);
		free(out);
		return ret;
	}

	char *ed = ljesc(domain), *ea = ljesc(action);
	char *ret = NULL;
	if (asprintf(&ret, "{\"ok\":true,\"domain\":\"%s\",\"action\":\"%s\"}",
		     ed ? ed : "", ea ? ea : "") < 0)
		ret = libvirt_err("内部错误：内存不足");
	free(ed);
	free(ea);
	free(out);
	return ret;
}
