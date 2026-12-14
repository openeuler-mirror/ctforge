#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <inttypes.h>
#include <time.h>
#include <sys/statvfs.h>

/* /proc/stat 采样差值计算 CPU 使用率（steal 不计入分子分母：
 * 宿主机繁忙时 vCPU 被偷走的时间若算作本机使用率，会让 guest 在
 * 宿主高负载时恒报 100%；steal 单独差分出占用率供上报） */
static int read_cpu(uint64_t *idle_all, uint64_t *total, uint64_t *steal_out) {
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return -1;
    char line[256];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return -1; }
    fclose(f);
    uint64_t user, nice, system, idle, iowait = 0, irq = 0, softirq = 0, steal = 0;
    /* SCNu64：uint64_t 的正确 scanf 转换符（%llu 严格说要求 unsigned long long*，
     * LP64 下布局恰好相同但属未定义行为；/proc/stat 各列以空白分隔） */
    if (sscanf(line, "cpu %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
               " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
               &user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal) < 4)
        return -1;
    *idle_all = idle + iowait;
    /* steal 从总量中剔除：guest 真实可用时间为除掉 steal 的部分 */
    *total = user + nice + system + idle + iowait + irq + softirq;
    if (steal_out)
        *steal_out = steal;
    return 0;
}

/* 采样最小间隔（毫秒）。cpu_percent_sample 的调用方不止一处：主循环心跳、
 * fast 级指标上报、握手/发现都走 cpu 采样。多档间隔若整倍数对齐，会在
 * 同一循环迭代里背靠背触发——第二次采集的差值窗口
 * 塌缩到微秒级，/proc/stat 的 jiffies 在窗口内只前进 0~几个 tick：
 * dt=0 时守卫报 0%，dt>0 而 idle 未走时报精确 100%，CPU 曲线二值化，
 * 服务端告警引擎被单点 100% 反复误触发。
 * 窗口不足时沿用上次结果且不推进基线，保证每个真正发出的样本都来自
 * 干净的多秒窗口。 */
#define CPU_MIN_WINDOW_MS 2000

static double cpu_percent_sample(double *steal_pct_out) {
    static uint64_t p_idle = 0, p_total = 0, p_steal = 0;
    static double last_pct = 0.0, last_steal = 0.0;
    static long long last_ms = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    long long now = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    if (p_total != 0 && last_ms && now - last_ms < CPU_MIN_WINDOW_MS) {
        if (steal_pct_out) *steal_pct_out = last_steal;
        return last_pct; /* 窗口过近：沿用上次结果，基线不动 */
    }
    uint64_t idle, total, steal = 0;
    if (read_cpu(&idle, &total, &steal) < 0) {
        if (steal_pct_out) *steal_pct_out = last_steal;
        return last_pct;
    }
    if (p_total == 0 || total <= p_total) {
        /* 首次采样，或计数器冻结（VM 的 vCPU 被宿主抢占、tick 停走）：
         * 基线对齐后沿用上次结果——冻结期间读数未知，硬回落 0% 会把
         * 曲线打塌成锯齿 */
        p_idle = idle; p_total = total; p_steal = steal; last_ms = now;
        if (steal_pct_out) *steal_pct_out = last_steal;
        return last_pct;
    }
    uint64_t dt = total - p_total, di = idle - p_idle;
    uint64_t steal_dt = steal - p_steal;
    p_idle = idle; p_total = total; p_steal = steal; last_ms = now;
    double pct = 100.0 * (double)(dt - di) / (double)dt;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    last_pct = pct;
    /* steal 占全部 CPU 时间（本机时间 + 被偷走时间）的比例：
     * 虚机/云主机上宿主超卖的直接信号，宿主抢占越重该值越高 */
    double spct = 100.0 * (double)steal_dt / (double)(dt + steal_dt);
    if (spct < 0) spct = 0;
    if (spct > 100) spct = 100;
    last_steal = spct;
    if (steal_pct_out) *steal_pct_out = spct;
    return pct;
}

/* ---- 分级采集：每级只采本级字段（其余保持调用方给定的初值），
 * 供四级上报各自组包；ctc_collect_metrics 组合全量（心跳摘要用）。
 * 子采集器不 memset：同一 ctc_metrics 分级复用时互不冲刷 ---- */

/* host 级：uptime & load & 进程数 */
void ctc_collect_host(ctc_metrics *m) {
    FILE *f = fopen("/proc/uptime", "r");
    if (f) { double up = 0; fscanf(f, "%lf", &up); m->uptime_sec = (uint64_t)up; fclose(f); }
    f = fopen("/proc/loadavg", "r");
    if (f) { fscanf(f, "%lf %lf %lf", &m->load1, &m->load5, &m->load15); fclose(f); }

    DIR *d = opendir("/proc");
    if (d) {
        const struct dirent *e;
        while ((e = readdir(d)) != NULL)
            if (isdigit((unsigned char)e->d_name[0])) m->procs++;
        closedir(d);
    }
}

/* fast 级：meminfo + cpu 使用率（net/disk_io/tcp 扩展数组由各自的
 * json 采集器独立差分，不经过 ctc_metrics） */
void ctc_collect_fast(ctc_metrics *m) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        char key[64]; unsigned long long val; char unit[16];
        uint64_t avail = 0, free_ = 0, buffers = 0, cached = 0, sfree = 0;
        while (fscanf(f, "%63s %llu %15s", key, &val, unit) == 3) {
            if (!strcmp(key, "MemTotal:")) m->mem_total_kb = val;
            else if (!strcmp(key, "MemAvailable:")) avail = val;
            else if (!strcmp(key, "MemFree:")) free_ = val;
            else if (!strcmp(key, "Buffers:")) buffers = val;
            else if (!strcmp(key, "Cached:")) cached = val;
            else if (!strcmp(key, "SwapTotal:")) m->swap_total_kb = val;
            else if (!strcmp(key, "SwapFree:")) sfree = val;
        }
        fclose(f);
        uint64_t used;
        if (avail) used = m->mem_total_kb - avail;
        else used = m->mem_total_kb - free_ - buffers - cached;
        m->mem_used_kb = used;
        if (m->mem_total_kb) m->mem_percent = 100.0 * (double)used / (double)m->mem_total_kb;
        /* 明细随主指标一并上报：available 是判断内存压力的权威值，
         * cached/buffers 能解释「used 高但无压力」的常态；三者缺省 0 */
        m->mem_available_kb = avail;
        m->mem_cached_kb = cached;
        m->mem_buffers_kb = buffers;
        m->swap_used_kb = m->swap_total_kb > sfree ? m->swap_total_kb - sfree : 0;
        if (m->swap_total_kb)
            m->swap_percent = 100.0 * (double)m->swap_used_kb / (double)m->swap_total_kb;
    }

    m->cpu_percent = cpu_percent_sample(&m->cpu_steal_percent);
}

/* disk 级：根分区容量 */
void ctc_collect_disk(ctc_metrics *m) {
    struct statvfs sv;
    if (statvfs("/", &sv) == 0) {
        uint64_t bsize = sv.f_frsize ? sv.f_frsize : sv.f_bsize;
        m->disk_total_kb = (uint64_t)sv.f_blocks * bsize / 1024;
        uint64_t freekb = (uint64_t)sv.f_bavail * bsize / 1024;
        m->disk_used_kb = m->disk_total_kb > freekb ? m->disk_total_kb - freekb : 0;
        if (m->disk_total_kb) m->disk_percent = 100.0 * (double)m->disk_used_kb / (double)m->disk_total_kb;
    }
}

void ctc_collect_metrics(ctc_metrics *m) {
    memset(m, 0, sizeof(*m));
    ctc_collect_host(m);
    ctc_collect_fast(m);
    ctc_collect_disk(m);
}
