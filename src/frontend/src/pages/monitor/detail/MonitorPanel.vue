<template>
  <div class="mp-root">
    <!-- 顶条：活体指示（左） + 区间切换（右） -->
    <div class="mp-topbar">
      <div class="live-bar">
        <span class="live-dot"></span>
        <span>自动刷新中</span>
        <span class="live-sub">每 15 秒 · 最近更新 {{ lastUpdateText }}</span>
      </div>
      <div class="range-pills">
        <button
          v-for="r in RANGES"
          :key="r"
          class="range-pill mono"
          :class="{ active: range === r }"
          :disabled="tsdbDown"
          @click="switchRange(r)"
        >{{ r.toUpperCase() }}</button>
      </div>
    </div>

    <!-- 时序库不可用降级提示 -->
    <t-alert v-if="tsdbDown" theme="warning" style="margin-bottom: 12px">
      <template #message>
        时序库未启用或不可达，已回退为 2 小时内存环形数据——仅 CPU/内存可用
      </template>
    </t-alert>

    <!-- Hero：主机快照（数值瓦片 + 阈值进度条 + 次级明细行） -->
    <div class="hud-card mp-hero">
      <span class="hud-corner-tr"></span>
      <span class="hud-corner-bl"></span>
      <div class="mp-tiles">
        <div v-for="t in tiles" :key="t.label" class="mp-tile">
          <span class="mp-tile-k mono">{{ t.label }}</span>
          <span class="mp-tile-v" :style="t.color ? { color: t.color } : {}">
            {{ t.value }}<span v-if="t.unit" class="mp-tile-u">{{ t.unit }}</span>
          </span>
          <div v-if="t.pct != null" class="mp-tile-track">
            <i class="mp-tile-fill" :class="`lv-${t.level}`" :style="{ width: `${Math.min(100, t.pct)}%` }"></i>
          </div>
          <span v-else class="mp-tile-nobar mono"></span>
        </div>
      </div>
      <div v-if="detailLine" class="mp-detail dim">{{ detailLine }}</div>
    </div>

    <!-- 历史趋势：单一大面板，精选六图（2×3） -->
    <div class="hud-card mp-trend">
      <span class="hud-corner-tr"></span>
      <span class="hud-corner-bl"></span>
      <div class="mp-trend-head">
        <span class="mp-trend-title">历史趋势</span>
        <span class="mp-trend-sub mono">{{ range.toUpperCase() }} · STEP {{ stepText || '—' }}</span>
      </div>
      <div class="mp-chart-grid">
        <div v-for="c in chartDefs" v-show="hasSeries(c)" :key="c.key" class="mp-chart">
          <div class="mp-chart-cap">
            <span class="mp-chart-label mono">{{ c.title }}</span>
            <span class="mp-chart-unit mono dim">{{ c.unit }}</span>
          </div>
          <div :ref="setChartEl(c.key)" class="mp-chart-body"></div>
        </div>
      </div>
      <div v-if="!anySeries && !tsdbDown" class="mp-empty dim">暂无时序数据（主机刚接入，稍候自动积累）</div>
    </div>

    <!-- 日志（保留） -->
    <div class="hud-card mp-log">
      <span class="hud-corner-tr"></span>
      <span class="hud-corner-bl"></span>
      <div class="mp-trend-head">
        <span class="mp-trend-title">日志</span>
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
 * 监控面板（主机详情）：Hero 快照 + 单面板精选时序趋势。
 * 精选六图（CPU/内存/网络/磁盘IO/TCP/温度）克制呈现——全量族走
 * Grafana 时序视图；本面板保证一眼优雅。
 * 数据源：VictoriaMetrics（1h~30d 预设 + 保峰聚合）；未启用降级 2h 环形。
 */
const props = defineProps<{ agentId: string; meta?: Agent | null }>();

const RANGES = ['1h', '6h', '12h', '24h', '7d', '30d'];
const range = ref('1h');
const stepSec = ref(0);
const tsdbDown = ref(false);

/* ================= Hero 快照 ================= */

const lm = computed(() => props.meta?.last_metrics || null);

function levelOf(v: number): number {
  if (v >= 90) return 3;
  if (v >= 75) return 2;
  return 0;
}
function levelColor(lv: number): string {
  return lv === 3 ? '#f43f5e' : lv === 2 ? '#f59e0b' : '';
}

type Tile = { label: string; value: string; unit?: string; pct?: number; level?: number; color?: string };

const tiles = computed<Tile[]>(() => {
  const m = lm.value;
  if (!m) return [];
  const f1 = (v: number) => v.toFixed(1);
  const out: Tile[] = [
    { label: 'CPU', value: f1(m.cpu_percent), unit: '%', pct: m.cpu_percent, level: levelOf(m.cpu_percent), color: levelColor(levelOf(m.cpu_percent)) },
    { label: '内存', value: f1(m.mem_percent), unit: '%', pct: m.mem_percent, level: levelOf(m.mem_percent), color: levelColor(levelOf(m.mem_percent)) },
    { label: '磁盘', value: f1(m.disk_percent), unit: '%', pct: m.disk_percent, level: levelOf(m.disk_percent), color: levelColor(levelOf(m.disk_percent)) },
    { label: '负载', value: (m.load1 ?? 0).toFixed(2) },
  ];
  if ((m.swap_total_kb ?? 0) > 0)
    out.push({ label: 'Swap', value: f1(m.swap_percent ?? 0), unit: '%', pct: m.swap_percent ?? 0, level: (m.swap_percent ?? 0) >= 80 ? 3 : 0, color: (m.swap_percent ?? 0) >= 80 ? '#f43f5e' : '' });
  return out;
});

const detailLine = computed(() => {
  const m = lm.value;
  if (!m) return '';
  const parts: string[] = [];
  if (m.mem_available_kb) parts.push(`可用 ${kbText(m.mem_available_kb)}`);
  if (m.mem_cached_kb) parts.push(`缓存 ${kbText(m.mem_cached_kb)}`);
  if ((m.cpu_steal_percent ?? 0) > 0.5) parts.push(`Steal ${m.cpu_steal_percent!.toFixed(1)}%`);
  if (m.uptime_sec) parts.push(`运行 ${upText(m.uptime_sec)}`);
  return parts.join(' · ');
});

function kbText(kb?: number): string {
  if (!kb) return '-';
  if (kb >= 1024 * 1024) return `${(kb / 1024 / 1024).toFixed(1)} GB`;
  return `${Math.round(kb / 1024)} MB`;
}

function upText(sec: number): string {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  return d > 0 ? `${d} 天 ${h} 小时` : `${h} 小时`;
}

/* ================= 时序图表（精选六图） ================= */

type ChartDef = {
  key: string;
  title: string;
  unit: string;
  families: string[];
  colors: string[];
  yMax?: number;
  bytes?: boolean;
};

const MULTI_PALETTE = ['#22d3ee', '#34d399', '#fbbf24', '#fb7185', '#c084fc', '#38bdf8', '#f97316', '#4ade80'];

const chartDefs: ChartDef[] = [
  { key: 'cpu', title: 'CPU 使用率', unit: '%', families: ['cpu'], colors: ['#3b82f6'], yMax: 100 },
  { key: 'mem', title: '内存使用率', unit: '%', families: ['mem'], colors: ['#10b981'], yMax: 100 },
  { key: 'net', title: '网络吞吐', unit: 'B/s', families: ['net_rx', 'net_tx'], colors: ['#3b82f6', '#34d399'], bytes: true },
  { key: 'disk_io', title: '磁盘 IO', unit: 'B/s', families: ['disk_r', 'disk_w'], colors: ['#3b82f6', '#34d399'], bytes: true },
  { key: 'tcp', title: 'TCP 连接状态', unit: 'COUNT', families: ['tcp'], colors: MULTI_PALETTE },
  { key: 'temp', title: '硬件温度', unit: '°C', families: ['temp'], colors: MULTI_PALETTE },
];

const data = shallowRef<TSDbData | null>(null);

function hasSeries(c: ChartDef): boolean {
  if (tsdbDown.value) return ['cpu', 'mem'].includes(c.key);
  const s = data.value?.series || {};
  return c.families.some((f) => (s[f]?.length ?? 0) > 0);
}

const anySeries = computed(() => chartDefs.some(hasSeries));

/* ---- DOM refs ---- */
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

/** 泛化渲染：渐变面积 + 稀疏虚线网格 + mono 轴 + 暗色色点 tooltip */
function renderChart(c: ChartDef) {
  const el = chartEls[c.key];
  if (!el) return;
  let chart = charts.get(c.key);
  if (!chart || chart.isDisposed()) {
    chart = echarts.init(el);
    charts.set(c.key, chart);
  }

  const s = data.value?.series || {};
  const legend: string[] = [];
  const seriesOpts: any[] = [];

  let familyIdx = 0;
  let colorIdx = 0;
  for (const f of c.families) {
    let list = s[f] || [];
    if (tsdbDown.value) {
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
        smooth: 0.4,
        showSymbol: false,
        connectNulls: true,
        sampling: 'lttb',
        data: one.points.map((p) => [p.t, p.v]),
        lineStyle: { width: 2, color, shadowColor: `${color}55`, shadowBlur: 5 },
        itemStyle: { color },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: `${color}3A` },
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
      grid: { left: 40, right: 8, top: legend.length > 1 && legend.length <= 4 ? 22 : 10, bottom: 22 },
      legend: {
        show: legend.length > 1 && legend.length <= 4,
        top: 0,
        right: 0,
        icon: 'circle',
        itemWidth: 6,
        itemHeight: 6,
        itemGap: 10,
        textStyle: { fontSize: 10, color: 'rgba(148, 163, 184, 0.9)', fontFamily: 'IBM Plex Mono, Menlo, monospace' },
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: 'rgba(10, 14, 24, 0.92)',
        borderColor: 'rgba(148, 163, 184, 0.2)',
        padding: [8, 10],
        textStyle: { color: '#e2e8f0', fontSize: 11 },
        formatter: (ps: any) => {
          if (!ps?.length) return '';
          const head = `<div style="font-family:monospace;font-size:10px;opacity:.65;margin-bottom:3px">${dayjs(ps[0].data[0]).format('MM-DD HH:mm')}</div>`;
          const rows = ps
            .map((p: any) => {
              const v = c.bytes ? bytesFmt(p.data[1]) : (c.yMax === 100 ? `${Number(p.data[1]).toFixed(1)}%` : p.data[1]);
              return `<div style="display:flex;align-items:center;gap:6px;margin-top:2px"><span style="width:6px;height:6px;border-radius:50%;background:${p.color}"></span><span style="flex:1">${p.seriesName}</span><span style="font-family:monospace">${v}</span></div>`;
            })
            .join('');
          return head + rows;
        },
      },
      xAxis: {
        type: 'time',
        axisLabel: {
          color: 'rgba(148, 163, 184, 0.8)',
          fontFamily: 'IBM Plex Mono, Menlo, monospace',
          fontSize: 10,
          hideOverlap: true,
        },
        axisLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.2)' } },
        axisTick: { show: false },
        splitLine: { show: false },
      },
      yAxis: {
        type: 'value',
        max: c.yMax,
        splitNumber: 2,
        axisLabel: {
          color: 'rgba(148, 163, 184, 0.8)',
          fontFamily: 'IBM Plex Mono, Menlo, monospace',
          fontSize: 10,
          formatter: (v: number) => (c.bytes ? bytesFmt(v) : v),
        },
        splitLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.1)', type: [3, 5] } },
      },
      series: seriesOpts,
    },
    { notMerge: true },
  );
}

function legendName(chartKey: string, family: string, raw: string): string {
  if (!raw) {
    return chartKey === 'cpu' ? 'CPU' : chartKey === 'mem' ? '内存' : family;
  }
  if (chartKey === 'net') return `${raw} ${family === 'net_rx' ? '↓' : '↑'}`;
  if (chartKey === 'disk_io') return `${raw} ${family === 'disk_r' ? '读' : '写'}`;
  return raw;
}

function colorFor(c: ChartDef, familyIdx: number, colorIdx: number): string {
  if (c.families.length > 1) return c.colors[familyIdx % c.colors.length];
  if (c.colors.length === 1) return c.colors[0];
  return MULTI_PALETTE[colorIdx % MULTI_PALETTE.length];
}

/* ---- 降级：内存环形 → 伪 TSDb 序列 ---- */
const legacy = ref<Record<string, any[]> | null>(null);
function legacySeries(key: string) {
  if (!legacy.value) return null;
  const map: Record<string, string> = { cpu: 'cpu', mem: 'mem' };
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
  requestAnimationFrame(() => charts.forEach((ch) => ch.resize()));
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

const stepText = computed(() => (stepSec.value >= 3600 ? `${stepSec.value / 3600}h` : stepSec.value >= 60 ? `${stepSec.value / 60}m` : stepSec.value ? `${stepSec.value}s` : ''));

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
/* ---- 顶条 ---- */
.mp-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 14px;
}
.live-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  color: var(--td-text-color-placeholder);
  font-size: 12px;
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
}
.range-pill {
  padding: 2px 11px;
  border-radius: 999px;
  border: 1px solid rgba(148, 163, 184, 0.35);
  background: transparent;
  color: var(--td-text-color-secondary);
  font-size: 11px;
  letter-spacing: 0.08em;
  cursor: pointer;
  transition: all 0.2s ease;
}
.range-pill:hover:not(:disabled) {
  border-color: var(--td-brand-color);
  color: var(--td-brand-color);
}
.range-pill.active {
  background: var(--td-brand-color);
  border-color: var(--td-brand-color);
  color: #fff;
}
.range-pill:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

/* ---- Hero 快照 ---- */
.mp-hero {
  border-radius: 10px;
  padding: 18px 22px 14px;
  margin-bottom: 14px;
}
.mp-tiles {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 18px 26px;
}
.mp-tile {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.mp-tile-k {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.2em;
  text-transform: uppercase;
  color: var(--td-text-color-secondary);
}
:root[theme-mode='dark'] .mp-tile-k {
  color: var(--ctf-cyan, #06b6d4);
  opacity: 0.85;
}
.mp-tile-v {
  font-size: 26px;
  font-weight: 800;
  letter-spacing: -0.01em;
  line-height: 1.15;
  font-variant-numeric: tabular-nums;
  color: var(--td-text-color-primary);
}
:root[theme-mode='dark'] .mp-tile-v {
  text-shadow: 0 0 10px currentColor;
  opacity: 0.95;
}
.mp-tile-u {
  font-size: 12px;
  font-weight: 600;
  margin-left: 2px;
  opacity: 0.55;
}
.mp-tile-track {
  height: 5px;
  border-radius: 999px;
  overflow: hidden;
  background: rgba(148, 163, 184, 0.18);
  margin-top: 2px;
}
.mp-tile-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  transition: width 0.6s ease;
  background: linear-gradient(90deg, #06b6d4, #3b82f6);
}
.mp-tile-fill.lv-2 { background: linear-gradient(90deg, #f59e0b, #fbbf24); }
.mp-tile-fill.lv-3 { background: linear-gradient(90deg, #e11d48, #f43f5e); }
.mp-tile-nobar {
  height: 5px;
  margin-top: 2px;
}
.mp-detail {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid rgba(148, 163, 184, 0.12);
  font-size: 12px;
  letter-spacing: 0.02em;
}

/* ---- 趋势大面板 ---- */
.mp-trend {
  border-radius: 10px;
  padding: 18px 22px 20px;
}
.mp-trend-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 14px;
}
.mp-trend-title {
  font-size: 14px;
  font-weight: 700;
  letter-spacing: 0.05em;
}
.mp-trend-sub {
  font-size: 10px;
  letter-spacing: 0.14em;
  color: var(--td-text-color-placeholder);
}
.mp-chart-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 20px 28px;
}
@media (max-width: 900px) {
  .mp-chart-grid {
    grid-template-columns: 1fr;
  }
}
.mp-chart-cap {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 2px;
}
.mp-chart-label {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: var(--td-text-color-secondary);
}
:root[theme-mode='dark'] .mp-chart-label {
  color: var(--ctf-cyan, #06b6d4);
  opacity: 0.8;
}
.mp-chart-unit {
  font-size: 10px;
  letter-spacing: 0.1em;
}
.mp-chart-body {
  height: 168px;
}
.mp-empty {
  text-align: center;
  padding: 30px 0;
  font-size: 12px;
}

/* ---- 日志 ---- */
.mp-log {
  border-radius: 10px;
  padding: 18px 22px;
  margin-top: 14px;
}
</style>
