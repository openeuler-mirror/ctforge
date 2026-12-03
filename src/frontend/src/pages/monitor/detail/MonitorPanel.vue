<template>
  <div>
    <!-- 活体指示条 + 时间区间切换（pika 同款区间预设） -->
    <div class="live-bar">
      <span class="live-dot"></span>
      <span>自动刷新中</span>
      <span class="live-sub">每 15 秒 · 最近更新 {{ lastUpdateText }}</span>
      <span class="range-pills">
        <button
          v-for="r in RANGES"
          :key="r"
          class="range-pill mono"
          :class="{ active: range === r }"
          :disabled="tsdbDown"
          @click="switchRange(r)"
        >{{ r.toUpperCase() }}</button>
      </span>
      <span v-if="stepSec" class="dim live-sub mono">STEP {{ stepText }}</span>
    </div>

    <!-- 时序库不可用降级提示 -->
    <t-alert v-if="tsdbDown" theme="warning" style="margin-bottom: 12px">
      <template #message>
        时序库未启用或不可达，已回退为 2 小时内存环形数据——仅 CPU/内存/磁盘/负载可用
      </template>
    </t-alert>

    <!-- Hero：主机快照（MetricItem 网格，pika ServerHero 同构） -->
    <div v-if="heroItems.length" class="hero-grid">
      <div v-for="h in heroItems" :key="h.label" class="hero-item">
        <span class="hero-k mono">{{ h.label }}</span>
        <span class="hero-v" :style="{ color: h.color }">{{ h.value }}</span>
        <span class="hero-unit dim">{{ h.unit }}</span>
      </div>
    </div>

    <!-- 图表网格：全量指标族（时序库家族缺失时自动隐卡） -->
    <div class="chart-grid">
      <div v-for="c in chartDefs" :key="c.key" v-show="hasSeries(c)" class="hud-card chart-card">
        <span class="hud-corner-tr"></span>
        <span class="hud-corner-bl"></span>
        <div class="chart-head">
          <span class="chart-title">{{ c.title }}</span>
          <span class="dim chart-sub mono">{{ c.unit }}</span>
        </div>
        <div :ref="setChartEl(c.key)" class="chart-body"></div>
      </div>
    </div>

    <!-- 日志（保留） -->
    <div class="hud-card log-card">
      <span class="hud-corner-tr"></span>
      <span class="hud-corner-bl"></span>
      <div class="chart-head">
        <span class="chart-title">日志</span>
      </div>
      <t-table :data="logs" :columns="logColumns" row-key="timestamp" :loading="loadingLogs" size="small" hover>
        <template #level="{ row }">
          <t-tag :theme="logTheme(row.level)" variant="light" size="small">{{ row.level }}</t-tag>
        </template>
        <template #time="{ row }">
          {{ dayjs(row.timestamp).format('MM-DD HH:mm:ss') }}
        </template>
      </t-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, shallowRef } from 'vue';
import * as echarts from 'echarts';
import dayjs from 'dayjs';

import { getLogs, getTSDb, getMetrics, type Agent, type LogEntry, type TSDbData } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 监控面板（主机详情）：全量时序视图，对标 pika agent 监控页。
 * 数据源两级：VictoriaMetrics（1h~30d 预设区间 + 保峰聚合）为主；
 * tsdb 未启用时回退 getMetrics（2h 内存环形，仅 4 基础图）。
 * Hero 快照取 last_metrics（实时值），图表取时序库。
 */
const props = defineProps<{ agentId: string; meta?: Agent | null }>();

const RANGES = ['1h', '6h', '12h', '24h', '7d', '30d'];
const range = ref('1h');
const stepSec = ref(0);
const tsdbDown = ref(false);

/* ================= Hero 快照（last_metrics 实时值） ================= */

const lm = computed(() => props.meta?.last_metrics || null);

const heroItems = computed(() => {
  if (!lm.value) return [];
  const pct = (v?: number) => (v ?? 0).toFixed(1);
  const warn = (v: number, a: number, b: number) => (v >= b ? '#D9494B' : v >= a ? '#E37318' : '');
  const out = [
    { label: 'CPU', value: pct(lm.value.cpu_percent), unit: '%', color: warn(lm.value.cpu_percent, 75, 90) },
    { label: 'MEM', value: pct(lm.value.mem_percent), unit: '%', color: warn(lm.value.mem_percent, 80, 92) },
    { label: 'DSK', value: pct(lm.value.disk_percent), unit: '%', color: warn(lm.value.disk_percent, 80, 92) },
    { label: 'SWAP', value: pct(lm.value.swap_percent), unit: '%', color: warn(lm.value.swap_percent ?? 0, 40, 80) },
    { label: 'LOAD1', value: (lm.value.load1 ?? 0).toFixed(2), unit: '', color: '' },
  ];
  if ((lm.value.cpu_steal_percent ?? 0) > 0.5)
    out.push({ label: 'STEAL', value: pct(lm.value.cpu_steal_percent), unit: '%', color: '#E37318' });
  if (lm.value.uptime_sec)
    out.push({ label: 'UPTIME', value: upText(lm.value.uptime_sec), unit: '', color: '' });
  return out;
});

function upText(sec: number) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  return d > 0 ? `${d}d ${h}h` : `${h}h ${Math.floor((sec % 3600) / 60)}m`;
}

/* ================= 时序图表 ================= */

type ChartDef = {
  key: string;
  title: string;
  unit: string;
  families: string[];           // 依次叠加的家族（序列来源）
  colors: string[];             // 每家族主色（多序列家族内按序渐变取色）
  yMax?: number;                // 百分比类 100
  bytes?: boolean;              // Y 轴按字节可读化
  stack?: boolean;              // TCP 堆叠观感（未启用，暂留）
};

const MULTI_PALETTE = ['#2563eb', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#06b6d4', '#f97316', '#14b8a6'];

/** 图表布局（pika detail 同序：CPU/内存 → 网络/磁盘 → 连接/温度 → 负载） */
const chartDefs: ChartDef[] = [
  { key: 'cpu', title: 'CPU 使用率', unit: '%', families: ['cpu'], colors: ['#2563eb'], yMax: 100 },
  { key: 'steal', title: 'CPU Steal（宿主抢占）', unit: '%', families: ['steal'], colors: ['#f59e0b'] },
  { key: 'mem', title: '内存 / Swap 使用率', unit: '%', families: ['mem', 'swap'], colors: ['#10b981', '#fbbf24'], yMax: 100 },
  { key: 'mem_avail', title: '内存可用', unit: 'B', families: ['mem_avail'], colors: ['#38bdf8'], bytes: true },
  { key: 'net', title: '网络吞吐', unit: 'B/s', families: ['net_rx', 'net_tx'], colors: ['#2C70F6', '#6FD598'], bytes: true },
  { key: 'disk_io', title: '磁盘 IO', unit: 'B/s', families: ['disk_r', 'disk_w'], colors: ['#2C70F6', '#6FD598'], bytes: true },
  { key: 'disk_util', title: '磁盘忙时占比', unit: '%', families: ['disk_util'], colors: ['#8b5cf6'], yMax: 100 },
  { key: 'tcp', title: 'TCP 连接状态', unit: 'count', families: ['tcp'], colors: MULTI_PALETTE },
  { key: 'temp', title: '硬件温度', unit: '°C', families: ['temp'], colors: MULTI_PALETTE },
  { key: 'load', title: '负载 (1min)', unit: '', families: ['load1'], colors: ['#8b5cf6'] },
  { key: 'disk', title: '磁盘使用率', unit: '%', families: ['disk'], colors: ['#f59e0b'], yMax: 100 },
  { key: 'procs', title: '进程数', unit: '', families: ['procs'], colors: ['#64748b'] },
];

const data = shallowRef<TSDbData | null>(null);

/** 家族里有没有可用序列（决定卡显隐） */
function hasSeries(c: ChartDef): boolean {
  if (tsdbDown.value) return ['cpu', 'mem', 'disk', 'load'].includes(c.key);
  const s = data.value?.series || {};
  return c.families.some((f) => (s[f]?.length ?? 0) > 0);
}

/* ---- DOM refs：按 key 收集图表容器 ---- */
const chartEls = reactive<Record<string, HTMLElement | null>>({});
const charts = new Map<string, echarts.ECharts>();
function setChartEl(key: string) {
  // Vue 函数 ref 签名含组件实例与 null，收 any 后归一为 HTMLElement
  return (el: any) => {
    chartEls[key] = (el as HTMLElement) || null;
  };
}

function bytesFmt(v: number): string {
  if (Math.abs(v) >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(1)}G`;
  if (Math.abs(v) >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)}M`;
  if (Math.abs(v) >= 1024) return `${(v / 1024).toFixed(1)}K`;
  return `${Math.round(v)}`;
}

/** 泛化渲染：一卡一族集合，渐变面积 + 虚线网格 + mono 轴 + 色点 tooltip */
function renderChart(c: ChartDef) {
  const el = chartEls[c.key];
  if (!el) return;
  let chart = charts.get(c.key);
  if (!chart || chart.isDisposed()) {
    chart = echarts.init(el);
    charts.set(c.key, chart);
  }

  const fallback = tsdbDown.value;
  const s = data.value?.series || {};
  const legend: string[] = [];
  const seriesOpts: any[] = [];

  let familyIdx = 0;
  let colorIdx = 0;
  for (const f of c.families) {
    let list = s[f] || [];
    /* 降级：tsdb 未启用时 4 基础图回退内存环形数据 */
    if (fallback) {
      list = legacySeries(c.key) || [];
      if (!list.length) { familyIdx++; continue; }
    }
    for (const one of list) {
      const name = legendName(c.key, f, one.name);
      legend.push(name);
      const color = colorFor(c, familyIdx, colorIdx);
      seriesOpts.push({
        name,
        type: 'line',
        smooth: true,
        showSymbol: false,
        connectNulls: true,
        data: one.points.map((p) => [p.t, p.v]),
        lineStyle: { width: 1.8, color, shadowColor: `${color}66`, shadowBlur: 4 },
        itemStyle: { color },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: `${color}44` },
            { offset: 1, color: `${color}00` },
          ]),
        },
      });
      colorIdx++;
    }
    familyIdx++;
  }

  if (!seriesOpts.length) {
    chart.clear();
    return;
  }

  chart.setOption(
    {
      grid: { left: 46, right: 14, top: 26, bottom: 30 },
      legend: {
        show: legend.length > 1,
        top: 0,
        right: 0,
        icon: 'circle',
        itemWidth: 7,
        itemHeight: 7,
        textStyle: { fontSize: 10, color: 'rgba(148, 163, 184, 0.9)', fontFamily: 'IBM Plex Mono, Menlo, monospace' },
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: 'rgba(15, 23, 42, 0.92)',
        borderColor: 'rgba(148, 163, 184, 0.25)',
        textStyle: { color: '#e2e8f0', fontSize: 11 },
        formatter: (ps: any) => {
          if (!ps?.length) return '';
          const head = `<div style="font-family:monospace;font-size:10px;opacity:.75;margin-bottom:3px">${dayjs(ps[0].data[0]).format('MM-DD HH:mm')}</div>`;
          const rows = ps
            .map((p: any) => {
              const v = c.bytes ? bytesFmt(p.data[1]) : (c.yMax === 100 ? `${Number(p.data[1]).toFixed(1)}%` : p.data[1]);
              return `<div style="display:flex;align-items:center;gap:5px;margin-top:2px"><span style="width:7px;height:7px;border-radius:50%;background:${p.color}"></span><span style="flex:1">${p.seriesName}</span><span style="font-family:monospace">${v}</span></div>`;
            })
            .join('');
          return head + rows;
        },
      },
      xAxis: {
        type: 'time',
        axisLabel: {
          color: 'rgba(148, 163, 184, 0.85)',
          fontFamily: 'IBM Plex Mono, Menlo, monospace',
          fontSize: 10,
          hideOverlap: true,
        },
        axisLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.25)' } },
        splitLine: { show: false },
      },
        yAxis: {
        type: 'value',
        max: c.yMax,
        axisLabel: {
          color: 'rgba(148, 163, 184, 0.85)',
          fontFamily: 'IBM Plex Mono, Menlo, monospace',
          fontSize: 10,
          formatter: (v: number) => (c.bytes ? bytesFmt(v) : v),
        },
        splitLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.12)', type: 'dashed', dashOffset: 4 } },
      },
      series: seriesOpts,
    },
    { notMerge: true },
  );
}

function legendName(chartKey: string, family: string, raw: string): string {
  if (!raw) return chartKey === 'mem' && family === 'swap' ? 'swap' : family;
  if (chartKey === 'net') return `${raw} ${family === 'net_rx' ? '↓' : '↑'}`;
  if (chartKey === 'disk_io') return `${raw} ${family === 'disk_r' ? '读' : '写'}`;
  return raw;
}

function colorFor(c: ChartDef, familyIdx: number, colorIdx: number): string {
  if (c.families.length > 1) return c.colors[familyIdx % c.colors.length];
  if (c.families.length === 1 && c.colors.length === 1) return c.colors[0];
  /* 多序列家族（tcp/temp/disk_util 多盘）：家族色起头，后续调色板 */
  return MULTI_PALETTE[colorIdx % MULTI_PALETTE.length];
}

/* ---- 降级：内存环形 → 伪 TSDb 序列 ---- */
const legacy = ref<Record<string, any[]> | null>(null);
function legacySeries(key: string) {
  if (!legacy.value) return null;
  const map: Record<string, string> = { cpu: 'cpu', mem: 'mem', disk: 'disk', load: 'load1' };
  const f = map[key];
  if (!f) return null;
  return [{ name: '', points: (legacy.value[f] || []).map((p: any) => ({ t: p.timestamp, v: p[f] })) }];
}

/* ================= 数据拉取 ================= */

const logs = ref<LogEntry[]>([]);
const loadingLogs = ref(false);

const logColumns = [
  { colKey: 'time', title: '时间', width: 130 },
  { colKey: 'level', title: '级别', width: 80 },
  { colKey: 'message', title: '内容', ellipsis: true },
];

function logTheme(level: string) {
  switch (level) {
    case 'error': return 'danger';
    case 'warn': return 'warning';
    default: return 'primary';
  }
}

async function fetchAll() {
  if (!props.agentId) return;
  const lPromise = getLogs(props.agentId, 100).catch(() => [] as LogEntry[]);
  const tPromise: Promise<TSDbData | null> = getTSDb(props.agentId, range.value).catch(() => {
    tsdbDown.value = true;
    return null;
  });
  const [t, l] = await Promise.all([tPromise, lPromise]);

  if (t) {
    tsdbDown.value = false;
    data.value = t;
    stepSec.value = t.step_sec;
  } else if (tsdbDown.value && !legacy.value) {
    /* 降级数据源：仅首次拉取（2h 环形，无区间切换） */
    const m = await getMetrics(props.agentId).catch(() => []);
    legacy.value = m as any;
  }
  logs.value = [...l].reverse();
  renderAll();
  /* v-show 卡片从隐藏转显示后容器宽高就绪，下一拍统一 resize */
  requestAnimationFrame(() => charts.forEach((c) => c.resize()));
}

function renderAll() {
  chartDefs.forEach(renderChart);
}

function switchRange(r: string) {
  if (range.value === r) return;
  range.value = r;
  refresh();
}

function onResize() {
  charts.forEach((c) => c.resize());
}

const stepText = computed(() => (stepSec.value >= 3600 ? `${stepSec.value / 3600}h` : stepSec.value >= 60 ? `${stepSec.value / 60}m` : `${stepSec.value}s`));

/** 自动刷新：挂载即拉取，此后每 15s 一轮；后台标签页暂停、切回补刷 */
const { lastRefreshAt, refresh } = useAutoRefresh(fetchAll, 15);

const lastUpdateText = computed(() =>
  lastRefreshAt.value ? dayjs(lastRefreshAt.value).format('HH:mm:ss') : '—');

onMounted(() => window.addEventListener('resize', onResize));
onUnmounted(() => {
  window.removeEventListener('resize', onResize);
  charts.forEach((c) => c.dispose());
  charts.clear();
});
defineExpose({ refresh });
</script>

<style scoped>
/* ---- 区间切换 pills（mono 大写，激活青色填充） ---- */
.live-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 12px;
  color: var(--td-text-color-placeholder);
  font-size: 12px;
  flex-wrap: wrap;
}
.live-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--td-success-color);
  animation: live-pulse 2s ease-in-out infinite;
}
@keyframes live-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.3; }
}
.live-sub {
  margin-left: 4px;
}
.range-pills {
  display: inline-flex;
  gap: 4px;
  margin-left: 12px;
}
.range-pill {
  padding: 2px 10px;
  border-radius: 999px;
  border: 1px solid rgba(148, 163, 184, 0.35);
  background: transparent;
  color: var(--td-text-color-secondary);
  font-size: 11px;
  letter-spacing: 0.08em;
  cursor: pointer;
  transition: all 0.2s ease;
}
.range-pill:hover {
  border-color: var(--td-brand-color);
  color: var(--td-brand-color);
}
.range-pill.active {
  background: var(--td-brand-color);
  border-color: var(--td-brand-color);
  color: #fff;
}

/* ---- Hero 快照网格（pika MetricItem） ---- */
.hero-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
.hero-item {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid rgba(148, 163, 184, 0.18);
  background: var(--td-bg-color-container);
}
:root[theme-mode='dark'] .hero-item {
  background: rgba(0, 0, 0, 0.35);
  border-color: rgba(6, 182, 212, 0.18);
}
.hero-k {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.18em;
  color: var(--td-text-color-secondary);
}
:root[theme-mode='dark'] .hero-k {
  color: var(--ctf-cyan, #06b6d4);
}
.hero-v {
  font-size: 20px;
  font-weight: 800;
  font-variant-numeric: tabular-nums;
  line-height: 1.1;
}
:root[theme-mode='dark'] .hero-v {
  text-shadow: 0 0 10px currentColor;
  opacity: 0.95;
}
.hero-unit {
  font-size: 10px;
}

/* ---- 图表网格：2 列，窄屏单列 ---- */
.chart-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}
@media (max-width: 900px) {
  .chart-grid {
    grid-template-columns: 1fr;
  }
}
.chart-card {
  border-radius: 8px;
  padding: 14px 16px 8px;
}
.chart-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 4px;
}
.chart-title {
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.04em;
}
.chart-sub {
  font-size: 10px;
  letter-spacing: 0.1em;
}
.chart-body {
  height: 180px;
}

.log-card {
  border-radius: 8px;
  padding: 14px 16px;
  margin-top: 14px;
}
</style>
