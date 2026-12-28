<template>
  <div>
    <!-- 顶条：活体指示 -->
    <div class="mp-livebar">
      <span class="live-dot"></span>
      <span>自动刷新中</span>
      <span class="dim">快照每秒 · {{ trendRateText }} · 最近更新 {{ lastUpdateText }}</span>
    </div>

    <!-- 时序库不可用降级提示 -->
    <t-alert v-if="tsdbDown" theme="warning" style="margin-bottom: 12px">
      <template #message> 时序库未启用或不可达，已回退为 4 分钟内存环形数据——仅 CPU/内存可用 </template>
    </t-alert>

    <!-- 实时快照：数值瓦片 + 迷你进度条 -->
    <t-card title="实时快照" :bordered="false" :loading="!lm">
      <div class="mp-tiles">
        <div v-for="t in tiles" :key="t.label" class="mp-tile">
          <span class="mp-tile-k">{{ t.label }}</span>
          <span class="mp-tile-v" :style="t.color ? { color: t.color } : {}">
            {{ t.value }}<span v-if="t.unit" class="mp-tile-u">{{ t.unit }}</span>
          </span>
          <div v-if="t.pct != null" class="mp-tile-track">
            <i class="mp-tile-fill" :class="`lv-${t.level}`" :style="{ width: `${Math.min(100, t.pct)}%` }"></i>
          </div>
          <div v-else class="mp-tile-nobar"></div>
        </div>
      </div>
      <div v-if="detailLine" class="mp-detail dim">{{ detailLine }}</div>
    </t-card>

    <!-- 历史趋势：六图独立板块，全宽纵排；每板块独立时间粒度下拉（实时/预设/自定义事件区间） -->
    <t-card v-for="c in chartDefs" :key="c.key" :title="c.title" :bordered="false" class="mp-trend-card">
      <template #actions>
        <div class="mp-range-bar">
          <t-select
            :value="chartRange[c.key]"
            size="small"
            class="mp-range-select"
            :disabled="tsdbDown"
            @change="(v: any) => switchRange(c.key, v)"
          >
            <t-option v-for="r in RANGES" :key="r" :value="r" :label="RANGE_LABELS[r] || r" />
            <t-option value="custom" label="自定义区间" />
          </t-select>
          <t-date-range-picker
            v-if="chartRange[c.key] === 'custom'"
            :value="pickerValue(c.key)"
            size="small"
            class="mp-range-picker"
            value-type="time-stamp"
            enable-time-picker
            :clearable="false"
            :allow-input="true"
            @change="(v: any) => applyCustom(c.key, v)"
          />
          <span class="dim mp-unit">{{ c.unit }}</span>
          <span v-if="stepTextOf(c.key)" class="dim mp-step">{{ stepTextOf(c.key) }} 粒度</span>
        </div>
      </template>
      <div v-show="hasSeries(c)" :ref="setChartEl(c.key)" class="mp-chart-body"></div>
      <div v-if="!hasSeries(c)" class="mp-empty dim">
        {{ tsdbDown ? '降级模式：本指标不可用' : '暂无数据（主机刚接入，稍候自动积累）' }}
      </div>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue';
import * as echarts from 'echarts';
import dayjs from 'dayjs';

import { getTSDb, getMetrics, getAgent, type Agent, type TSDbData } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 监控面板（主机详情）：实时快照 + 历史趋势。
 * 容器与详情页其余页签统一（标准 t-card）；六图（CPU/内存/网络/磁盘IO/
 * TCP/温度）各自独立板块全宽纵排，板块右上粒度下拉按图独立切换区间
 * （预设 1m~30d + 实时档（range=live，服务端内存快照环直出、零落库
 * 延迟的 60s 滑动窗口），默认 3 分钟；或"自定义区间"选任意事件窗口
 * 回看），同区间请求去重合并——全量族走 Grafana 时序页签。
 * 数据源：实时档为服务端内存环形（不经 VM）；历史预设/自定义窗口为
 * VictoriaMetrics（按跨度归档步长 + 保峰聚合）；
 * 未启用降级内存环形（fast 族 1s 上报下 4 分钟窗口）。
 */
const props = defineProps<{ agentId: string; meta?: Agent | null }>();

/* 切主机时作废 tsdb 降级环形数据：legacy 只在为空时拉取（见 fetchAll
 * 降级分支），不作废则旧主机的降级序列会持续渲染在新主机的图表上 */
watch(
  () => props.agentId,
  () => {
    legacy.value = null;
  },
);

const RANGES = ['live', '1m', '3m', '5m', '10m', '1h', '6h', '12h', '24h', '7d', '30d'];
const RANGE_LABELS: Record<string, string> = {
  live: '实时',
  '1m': '1 分钟',
  '3m': '3 分钟',
  '5m': '5 分钟',
  '10m': '10 分钟',
  '1h': '1 小时',
  '6h': '6 小时',
  '12h': '12 小时',
  '24h': '24 小时',
  '7d': '7 天',
  '30d': '30 天',
};
const DEFAULT_RANGE = '3m';
const tsdbDown = ref(false);

/* ================= 实时快照 ================= */

/* 快照秒级鲜活：父组件 meta 15s 一刷，fast 级 1s 上报下瓦片会显得"卡半分钟"。
 * 面板自拉单主机详情（含全字段 last_metrics，仅几 KB）每秒一拍；失败沿用上次值 */
const freshMeta = ref<Agent | null>(null);
async function fetchSnap() {
  try {
    freshMeta.value = await getAgent(props.agentId);
  } catch {
    /* 离线/抖动：保留上一次快照 */
  }
}
const { lastRefreshAt: snapAt } = useAutoRefresh(fetchSnap, 1);

const lm = computed(() => freshMeta.value?.last_metrics || props.meta?.last_metrics || null);

function levelOf(v: number): number {
  if (v >= 90) return 3;
  if (v >= 75) return 2;
  return 0;
}
function levelColor(lv: number): string {
  return lv === 3 ? '#D9494B' : lv === 2 ? '#E37318' : '';
}

type Tile = { label: string; value: string; unit?: string; pct?: number; level?: number; color?: string };

const tiles = computed<Tile[]>(() => {
  const m = lm.value;
  if (!m) return [];
  const f1 = (v: number) => v.toFixed(1);
  const out: Tile[] = [
    {
      label: 'CPU',
      value: f1(m.cpu_percent),
      unit: '%',
      pct: m.cpu_percent,
      level: levelOf(m.cpu_percent),
      color: levelColor(levelOf(m.cpu_percent)),
    },
    {
      label: '内存',
      value: f1(m.mem_percent),
      unit: '%',
      pct: m.mem_percent,
      level: levelOf(m.mem_percent),
      color: levelColor(levelOf(m.mem_percent)),
    },
    {
      label: '磁盘',
      value: f1(m.disk_percent),
      unit: '%',
      pct: m.disk_percent,
      level: levelOf(m.disk_percent),
      color: levelColor(levelOf(m.disk_percent)),
    },
    { label: '负载', value: (m.load1 ?? 0).toFixed(2) },
  ];
  if ((m.swap_total_kb ?? 0) > 0)
    out.push({
      label: 'Swap',
      value: f1(m.swap_percent ?? 0),
      unit: '%',
      pct: m.swap_percent ?? 0,
      level: (m.swap_percent ?? 0) >= 80 ? 3 : 0,
      color: (m.swap_percent ?? 0) >= 80 ? '#D9494B' : '',
    });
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

const MULTI_PALETTE = ['#0594FA', '#00A870', '#E37318', '#D9494B', '#834EC2', '#0594FA', '#ED7B2F', '#00A870'];

const chartDefs: ChartDef[] = [
  { key: 'cpu', title: 'CPU 使用率', unit: '%', families: ['cpu'], colors: ['#0052D9'], yMax: 100 },
  { key: 'mem', title: '内存使用率', unit: '%', families: ['mem'], colors: ['#00A870'], yMax: 100 },
  {
    key: 'net',
    title: '网络吞吐',
    unit: 'B/s',
    families: ['net_rx', 'net_tx'],
    colors: ['#0052D9', '#00A870'],
    bytes: true,
  },
  {
    key: 'disk_io',
    title: '磁盘 IO',
    unit: 'B/s',
    families: ['disk_r', 'disk_w'],
    colors: ['#0052D9', '#00A870'],
    bytes: true,
  },
  { key: 'tcp', title: 'TCP 连接状态', unit: '个', families: ['tcp'], colors: MULTI_PALETTE },
  { key: 'temp', title: '硬件温度', unit: '°C', families: ['temp'], colors: MULTI_PALETTE },
];

/* 每板块独立区间与数据：六图拆板后各带粒度下拉；同区间的请求在
 * 每轮拉取内去重合并（默认全部 3m 时仍是一次请求）。除预设外支持
 * 自定义事件区间（chartCustom，epoch 毫秒固定窗口，不随刷新滑动） */
const chartRange = reactive<Record<string, string>>({});
const chartCustom = reactive<Record<string, { start: number; end: number }>>({});
const chartData = reactive<Record<string, TSDbData | null>>({});
const chartStep = reactive<Record<string, number>>({});
chartDefs.forEach((c) => {
  chartRange[c.key] = DEFAULT_RANGE;
  chartData[c.key] = null;
  chartStep[c.key] = 0;
});

/* 板块 → 查询描述：q 为去重键（预设名或 custom:start-end 秒）。
 * 同预设 / 完全相同的自定义窗口在本轮内只发一次请求。
 * live 档走服务端 range=live：内存快照环直出（agent 上报即写入，
 * 零落库延迟——VM 摄入缓冲对新样本有几秒查询不可见），窗口由
 * 服务端固定 60s 滑动，前端不传 start/end */
type RangeReq = { q: string; preset?: string; custom?: { start: number; end: number } };
function rangeReqOf(key: string): RangeReq {
  if (chartRange[key] === 'live') {
    return { q: 'live', preset: 'live' };
  }
  const w = chartCustom[key];
  if (chartRange[key] === 'custom' && w) {
    const start = Math.floor(w.start / 1000);
    const end = Math.floor(w.end / 1000);
    return { q: `custom:${start}-${end}`, custom: { start, end } };
  }
  return { q: chartRange[key], preset: chartRange[key] };
}

function hasSeries(c: ChartDef): boolean {
  if (tsdbDown.value) return ['cpu', 'mem'].includes(c.key);
  const s = chartData[c.key]?.series || {};
  return c.families.some((f) => (s[f]?.length ?? 0) > 0);
}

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

/** 整秒槽位化（实时档）：把毫秒抖动的样本归到整秒槽位。点与定界轴
 *  网格逐像素对齐后，每拍曲线整格向左平移，末点不再呼吸摆动。
 *  输入按 t 升序：同槽后写覆盖前写 → 保留最新样本 */
function binToSlots(points: { t: number; v: number }[]): { t: number; v: number }[] {
  const out: { t: number; v: number }[] = [];
  for (const p of points) {
    const t = Math.floor(p.t / 1000) * 1000;
    if (out.length && out[out.length - 1].t === t) out[out.length - 1].v = p.v;
    else out.push({ t, v: p.v });
  }
  return out;
}

/** 泛化渲染：渐变面积 + 稀疏虚线网格 + 色点 tooltip（配色与全站图表一致） */ function renderChart(c: ChartDef) {
  const el = chartEls[c.key];
  if (!el) return;
  let chart = charts.get(c.key);
  if (!chart || chart.isDisposed()) {
    chart = echarts.init(el);
    charts.set(c.key, chart);
  }

  /* 逐秒刻度窗口（实时/1m/短自定义，≤90s 且秒级步长）：time 轴默认
   * splitNumber≈5 会选 5s/10s 整刻度，与 1s 数据粒度脱节——逐秒看
   * 实时曲线时轴标必须 1s 一格，由 splitNumber=窗口秒数逼出 1s 档 */
  const stepSec = chartStep[c.key] || 0;
  const spanSec = spanSecOf(c.key);
  const secTicks = stepSec > 0 && stepSec <= 5 && spanSec > 0 && spanSec <= 90;

  const s = chartData[c.key]?.series || {};
  const legend: string[] = [];
  const seriesOpts: any[] = [];

  /* 实时档轴定界 + 槽位对齐：轴钉在整秒边界的固定窗口（右端 = 秒级
   * ceil(当下)，新样本永不落右缘之外），每拍恰好推进 1s。数据点重采
   * 样到同样的整秒槽位（同槽取最新值），点与轴网格逐像素对齐——
   * 每拍曲线整格向左平移（Grafana 式步进平移）。
   * 若轴随数据自适应：上报/轮询的毫秒抖动会令轴端与末点每拍漂移
   * 不等量，视觉上就是"抖一下再左移" */
  let axisBounds: { min?: number; max?: number } = {};
  if (chartRange[c.key] === 'live' && spanSec > 0) {
    const endMs = Math.ceil(Date.now() / 1000) * 1000;
    axisBounds = { min: endMs - spanSec * 1000, max: endMs };
  }

  let familyIdx = 0;
  let colorIdx = 0;
  const live = chartRange[c.key] === 'live';
  for (const f of c.families) {
    let list = s[f] || [];
    if (tsdbDown.value) {
      list = legacySeries(c.key) || [];
      if (!list.length) {
        familyIdx++;
        continue;
      }
    }
    for (const one of list) {
      const name = legendName(c.key, f, one.name);
      legend.push(name);
      const color = colorFor(c, familyIdx, colorIdx);
      /* 实时档样本整秒槽位化：与定界轴网格对齐，消除毫秒抖动 */
      const pts = live ? binToSlots(one.points) : one.points;
      seriesOpts.push({
        name,
        type: 'line',
        smooth: 0.4,
        showSymbol: false,
        connectNulls: true,
        sampling: 'lttb',
        data: pts.map((p) => [p.t, p.v]),
        lineStyle: { width: 2, color },
        itemStyle: { color },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: `${color}33` },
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
      /* 周期刷新面板禁用动画：每拍整包替换数据，任何形变/进入动画都会
       * 被看成参数在抖。关掉后每拍瞬时落位，配合实时档定界轴 → 干净
       * 的步进平移（Grafana 同款行为） */
      animation: false,
      grid: { left: 46, right: 12, top: legend.length > 1 && legend.length <= 8 ? 26 : 12, bottom: 26 },
      legend: {
        show: legend.length > 1 && legend.length <= 8,
        top: 0,
        right: 0,
        icon: 'circle',
        itemWidth: 6,
        itemHeight: 6,
        itemGap: 10,
        textStyle: { fontSize: 10, color: 'rgba(148, 163, 184, 0.9)', fontFamily: 'Menlo, Consolas, monospace' },
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: 'rgba(20, 20, 26, 0.92)',
        borderColor: 'rgba(148, 163, 184, 0.2)',
        padding: [8, 10],
        textStyle: { color: '#e2e8f0', fontSize: 11 },
        formatter: (ps: any) => {
          if (!ps?.length) return '';
          const head = `<div style="font-family:monospace;font-size:10px;opacity:.65;margin-bottom:3px">${dayjs(ps[0].data[0] as number).format(tipTimeFmt(c))}</div>`;
          const rows = ps
            .map((p: any) => {
              const v = c.bytes ? bytesFmt(p.data[1]) : c.yMax === 100 ? `${Number(p.data[1]).toFixed(1)}%` : p.data[1];
              return `<div style="display:flex;align-items:center;gap:6px;margin-top:2px"><span style="width:6px;height:6px;border-radius:50%;background:${p.color}"></span><span style="flex:1">${p.seriesName}</span><span style="font-family:monospace">${v}</span></div>`;
            })
            .join('');
          return head + rows;
        },
      },
      xAxis: {
        type: 'time',
        ...(axisBounds.min !== undefined ? { min: axisBounds.min, max: axisBounds.max } : {}),
        /* 逐秒刻度窗口：splitNumber=跨度秒数 → 逼 time 轴取 1s 档刻度 */
        splitNumber: secTicks ? Math.max(2, Math.round(spanSec)) : 5,
        axisLabel: {
          color: 'rgba(148, 163, 184, 0.8)',
          fontFamily: 'Menlo, Consolas, monospace',
          fontSize: 10,
          hideOverlap: true,
          /* 秒级步长轴标带秒：time 轴默认只到分钟，肉眼看不出 1s 粒度；
           * 大区间只标日期，中档带分钟，避免轴标拥挤。逐秒刻度窗口
           * 标签见 secAxisLabel（紧凑秒数 + 整分锚点） */
          formatter: (v: number, i: number) => (secTicks ? secAxisLabel(v, i) : dayjs(v).format(axisTimeFmt(c))),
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
          fontFamily: 'Menlo, Consolas, monospace',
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

/* 慢窗口节流缓存：详见 fetchAll 内注释。key 前缀主机 ID —— 缓存随组件
 * 实例走（切主机组件复用），不带主机维度会让新主机命中旧主机 4s 内的
 * 慢窗口缓存，图表跨主机串数据 */
const queryCache = new Map<string, { at: number; data: TSDbData | null }>();
const SLOW_QUERY_MIN_AGE_MS = 4000;
const cacheKeyOf = (q: string) => `${props.agentId}|${q}`;

async function fetchAll() {
  if (!props.agentId) return;
  /* 同查询去重：默认全部 3m 时仅一次请求；不同板块切到不同粒度/不同
   * 自定义窗口后按去重结果数请求。live 档全部板块同 key（一次请求），
   * 服务端从内存快照环直出，右端天然跟随服务端时钟 */
  const uniq = [...new Set(chartDefs.map((c) => rangeReqOf(c.key).q))].map((q) =>
    chartDefs.map((c) => rangeReqOf(c.key)).find((r) => r.q === q)!,
  );
  const tPromises = uniq.map((rq) => {
    /* 慢窗口节流：live 节奏（1s 一拍）下，非 live 查询沿用 ≤4s 的新鲜
     * 缓存，避免大区间窗口（如 30d）跟着 1Hz 空转；live 本身每拍必须
     * 新数据（窗口在服务端滑动），不读也不写缓存 */
    if (rq.preset && rq.preset !== 'live') {
      const hit = queryCache.get(cacheKeyOf(rq.q));
      if (hit && Date.now() - hit.at < SLOW_QUERY_MIN_AGE_MS) {
        return Promise.resolve({ q: rq.q, t: hit.data });
      }
    }
    return getTSDb(props.agentId, rq.preset || '', rq.custom)
      .then((t: TSDbData) => ({ q: rq.q, t }))
      .catch(() => ({ q: rq.q, t: null as TSDbData | null }))
      .then((p) => {
        if (rq.preset && rq.preset !== 'live') {
          queryCache.set(cacheKeyOf(rq.q), { at: Date.now(), data: p.t });
        }
        return p;
      });
  });
  const pairs = await Promise.all(tPromises);

  const byQuery = new Map(pairs.map((p) => [p.q, p.t]));
  const anyOk = pairs.some((p) => p.t);
  if (anyOk) {
    tsdbDown.value = false;
    chartDefs.forEach((c) => {
      const t = byQuery.get(rangeReqOf(c.key).q) || null;
      chartData[c.key] = t;
      chartStep[c.key] = t?.step_sec || 0;
    });
  } else {
    /* 全部查询失败 → 时序库不可用，降级内存环形（fast 族 1s 上报，
     * 环形 4 分钟窗口，无区间切换）。step 置 1：环形本就 1s 一点，
     * 轴标/tooltip 走秒级格式 */
    tsdbDown.value = true;
    if (!legacy.value) {
      const m = await getMetrics(props.agentId).catch(() => []);
      legacy.value = m as any;
    }
    chartDefs.forEach((c) => {
      chartStep[c.key] = 1;
    });
  }
  renderAll();
  /* v-show 卡片从隐藏转显示后容器宽高就绪，下一拍统一 resize */
  requestAnimationFrame(() => charts.forEach((ch) => ch.resize()));
}

function renderAll() {
  chartDefs.forEach(renderChart);
}

function switchRange(key: string, r: string) {
  if (r === 'custom') {
    /* 初切自定义：默认给最近 1 小时的固定窗口（不随刷新滑动），
     * 选完立即出图，再用范围选择器精调到目标事件区间 */
    if (!chartCustom[key]) {
      const end = Date.now();
      chartCustom[key] = { start: end - 3600_000, end };
    }
    if (chartRange[key] === 'custom') return;
    chartRange[key] = 'custom';
    refresh();
    return;
  }
  if (r === 'live') {
    /* 实时档：服务端 range=live 固定 60s 滑动窗口，无需前端窗口态 */
    if (chartRange[key] === 'live') return;
    chartRange[key] = 'live';
    refresh();
    return;
  }
  if (chartRange[key] === r) return;
  chartRange[key] = r;
  refresh();
}

/** 范围选择器受控值（epoch 毫秒对）；窗口未定时不渲染选择器 */
function pickerValue(key: string): [number, number] | undefined {
  const w = chartCustom[key];
  return w ? [w.start, w.end] : undefined;
}

/** 应用自选事件区间：valueType=time-stamp 回传毫秒对；清空/半选忽略 */
function applyCustom(key: string, v: unknown) {
  const arr = Array.isArray(v) ? (v as unknown[]) : [];
  if (arr.length !== 2) return;
  const [s, e] = arr.map((x) => Number(x));
  if (!s || !e || e <= s) return;
  chartCustom[key] = { start: s, end: e };
  refresh();
}

function stepTextOf(key: string): string {
  const sec = chartStep[key] || 0;
  if (!sec) return '';
  return sec >= 3600 ? `${Math.round(sec / 3600)}h` : sec >= 60 ? `${Math.round(sec / 60)}m` : `${sec}s`;
}

function onResize() {
  charts.forEach((c) => c.resize());
}

/** 预设跨度（秒）：轴标格式按窗口跨度选紧凑程度用 */
const PRESET_SPAN_SEC: Record<string, number> = {
  live: 60,
  '1m': 60,
  '3m': 180,
  '5m': 300,
  '10m': 600,
  '1h': 3600,
  '6h': 21600,
  '12h': 43200,
  '24h': 86400,
  '7d': 604800,
  '30d': 2592000,
};

/** 板块窗口跨度（秒）：live/自定义取实际窗口，预设查表；未知返回 0 */
function spanSecOf(key: string): number {
  if (chartRange[key] === 'live') return PRESET_SPAN_SEC.live;
  const w = chartCustom[key];
  if (chartRange[key] === 'custom' && w) {
    return (w.end - w.start) / 1000;
  }
  return PRESET_SPAN_SEC[chartRange[key]] || 0;
}

/** 轴标时间格式：秒级步长且窗口 ≤5 分钟（实时/1m/3m/5m）只标 HH:mm:ss——
 * 60s 视图里每个刻度都顶着同一个日期与小时前缀，全是重复噪声且挤压
 * 刻度密度；秒级步长的更大窗口保留完整 MM-DD HH:mm:ss；跨度 ≥7 天
 * 只标日期；其余带日期到分钟 */
function axisTimeFmt(c: ChartDef): string {
  const step = chartStep[c.key] || 0;
  const span = spanSecOf(c.key);
  if (step > 0 && step <= 5) {
    return span > 0 && span <= 300 ? 'HH:mm:ss' : 'MM-DD HH:mm:ss';
  }
  if (span >= 7 * 86400) return 'MM-DD';
  return 'MM-DD HH:mm';
}

/** tooltip 时间格式：单条完整时间戳（悬停看全量上下文，不随轴标紧凑化） */
function tipTimeFmt(c: ChartDef): string {
  const step = chartStep[c.key] || 0;
  return step > 0 && step <= 5 ? 'MM-DD HH:mm:ss' : axisTimeFmt(c);
}

/** 逐秒刻度标签：非整分标裸秒数（1-2 字符，60 个刻度全放得下——
 * "23s" 这类 3 字符在 10px 等宽字体下与刻度间距同宽，必然触发
 * hideOverlap 折半）；整分与首刻度回退完整 HH:mm:ss 锚定分钟上下文 */
function secAxisLabel(v: number, index: number): string {
  const d = dayjs(v);
  if (index === 0 || d.second() === 0) return d.format('HH:mm:ss');
  return String(d.second());
}

/** 自动刷新节奏：任一板块在实时档 → 1s 一拍（live 曲线逐秒推进）；
 * 其余回 5s。useAutoRefresh 对 Ref 间隔自带 watch 重建定时器 */
const trendIntervalSec = computed(() => (chartDefs.some((c) => chartRange[c.key] === 'live') ? 1 : 5));

/** 自动刷新：挂载即拉取，此后按上面的节奏轮询（fast 族 1s 采样、3m 视图 1s 步长，
 * 5s 轮询保证新点落库即上屏；live 档提到 1s；后台标签页暂停、切回补刷；
 * 上轮未完成自动跳过，不堆积） */
const { lastRefreshAt, refresh } = useAutoRefresh(fetchAll, trendIntervalSec);

/** 顶条趋势节奏文案：实时档 1s，其余 5s */
const trendRateText = computed(() => (trendIntervalSec.value === 1 ? '趋势每秒' : '趋势每 5 秒'));

const lastUpdateText = computed(() =>
  snapAt.value || lastRefreshAt.value ? dayjs(snapAt.value || lastRefreshAt.value).format('HH:mm:ss') : '—',
);

onMounted(() => window.addEventListener('resize', onResize));
onUnmounted(() => {
  window.removeEventListener('resize', onResize);
  charts.forEach((c) => c.dispose());
  charts.clear();
});
defineExpose({ refresh });
</script>

<style scoped>
/* ---- 活体指示条 ---- */
.mp-livebar {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 12px;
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
  0%,
  100% {
    opacity: 1;
  }
  50% {
    opacity: 0.3;
  }
}

/* ---- 快照瓦片 ---- */
.mp-tiles {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 18px 28px;
}
.mp-tile {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.mp-tile-k {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.mp-tile-v {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.2;
  font-variant-numeric: tabular-nums;
  color: var(--td-text-color-primary);
}
.mp-tile-u {
  font-size: 12px;
  font-weight: 500;
  margin-left: 2px;
  opacity: 0.55;
}
.mp-tile-track {
  height: 5px;
  border-radius: 999px;
  overflow: hidden;
  background: var(--td-bg-color-component, rgba(148, 163, 184, 0.15));
  margin-top: 2px;
}
.mp-tile-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  transition: width 0.6s ease;
  background: var(--td-brand-color);
}
.mp-tile-fill.lv-2 {
  background: var(--td-warning-color);
}
.mp-tile-fill.lv-3 {
  background: var(--td-error-color);
}
.mp-tile-nobar {
  height: 5px;
  margin-top: 2px;
}
.mp-detail {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--td-component-stroke, rgba(148, 163, 184, 0.15));
  font-size: 12px;
}

/* ---- 趋势板块：全宽纵排，每板块独立粒度下拉 ---- */
.mp-trend-card {
  margin-top: 12px;
}
.mp-range-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  /* 手机端：区间选择 + 自定义日期区间（330px）一行放不下时换行 */
  flex-wrap: wrap;
}
.mp-range-select {
  width: 118px;
}
.mp-range-picker {
  width: 330px;
}
.mp-unit {
  font-size: 10px;
}
.mp-step {
  font-size: 10px;
  margin-left: 0;
}
.mp-chart-body {
  height: 260px;
}
.mp-empty {
  text-align: center;
  padding: 60px 0;
  font-size: 12px;
}
</style>
