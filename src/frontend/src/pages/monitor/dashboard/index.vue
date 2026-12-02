<template>
  <div class="dash-root">
    <!-- 顶部主视觉横幅：问候/标题/健康总览 + 刷新控制 -->
    <div class="hero" :class="`hero-${health.level}`">
      <div class="hero-grid"></div>
      <div class="hero-body">
        <div class="hero-main">
          <div class="hero-eyebrow">CTForge · 主机运维平台</div>
          <div class="hero-title-row">
            <span class="hero-title">仪表盘</span>
            <span class="hero-chip">可见范围内 {{ agents.length }} 台</span>
          </div>
          <div class="hero-meta">{{ greeting }} · {{ heroClock }}</div>
          <div v-if="!firstLoad && agents.length" class="hero-health">
            <span class="hero-dot"></span>
            <span class="hero-text">{{ health.text }}</span>
            <span class="hero-hsub">{{ health.sub }}</span>
          </div>
        </div>
        <div class="hero-actions">
          <span v-if="loading" class="hero-refreshing">刷新中…</span>
          <t-tooltip v-else :content="lastRefreshAbs" placement="bottom">
            <span class="hero-last">最近刷新 {{ lastRefreshRel }}</span>
          </t-tooltip>
          <t-select v-model="refreshSec" size="small" class="hero-select">
            <t-option :value="30" label="30 秒自动" />
            <t-option :value="60" label="1 分钟自动" />
            <t-option :value="300" label="5 分钟自动" />
            <t-option :value="0" label="手动刷新" />
          </t-select>
          <t-button theme="primary" :loading="loading" @click="fetchAll">刷新</t-button>
        </div>
      </div>
    </div>

    <!-- 刷新失败横幅：保留旧快照，可就地重试 -->
    <t-alert v-if="refreshFailed && !firstLoad" class="refresh-alert" theme="error">
      <template #message>
        仪表盘刷新失败，当前展示的可能是历史数据
        <span v-if="refreshError" class="refresh-err">{{ refreshError }}</span>
        <t-link theme="primary" hover="color" class="refresh-retry" @click="fetchAll">立即重试</t-link>
      </template>
    </t-alert>

    <!-- 空态：无可见主机 → 三步上手引导 -->
    <t-card v-if="!firstLoad && !loading && agents.length === 0" :bordered="false" class="empty-card">
      <div class="empty-guide">
        <div class="empty-title">还没有可见主机</div>
        <div class="dim empty-desc">按以下三步接入，或联系管理员把已有主机分配给您（责任人）或归属您的部门</div>
        <t-row :gutter="16" class="empty-steps">
          <t-col v-for="(s, i) in emptySteps" :key="i" :span="4">
            <div class="empty-step">
              <div class="empty-step-no">{{ i + 1 }}</div>
              <div class="empty-step-title">{{ s.title }}</div>
              <div class="dim empty-step-desc">{{ s.desc }}</div>
            </div>
          </t-col>
        </t-row>
        <t-button theme="primary" variant="outline" :loading="loading" @click="fetchAll">我已操作，刷新看看</t-button>
      </div>
    </t-card>

    <!-- 首屏骨架屏：镜像真实布局，避免内容突兀弹入 -->
    <div v-if="firstLoad" class="dash-skeleton">
      <t-row :gutter="12">
        <t-col v-for="i in 6" :key="`sk-stat-${i}`" :span="2">
          <t-card :bordered="false">
            <t-skeleton :row-col="[{ width: '55%', height: '30px' }, { width: '70%' }]" animation="gradient" />
          </t-card>
        </t-col>
      </t-row>
      <t-row :gutter="12" style="margin-top: 12px">
        <t-col v-for="i in 4" :key="`sk-res-${i}`" :span="3">
          <t-card :bordered="false">
            <t-skeleton :row-col="[{ width: '42%', size: 'small' }, { width: '100%', height: '10px' }, { width: '28%', size: 'small' }]" animation="gradient" />
          </t-card>
        </t-col>
      </t-row>
      <t-card :bordered="false" style="margin-top: 12px">
        <t-skeleton :row-col="[{ width: '100%', height: '224px' }]" animation="gradient" />
      </t-card>
    </div>

    <!-- Row1：统计卡片 -->
    <t-row v-if="!firstLoad && agents.length" :gutter="12" style="margin-top: 12px">
      <t-col v-for="c in statCards" :key="c.label" :span="2">
        <t-card :bordered="false" class="stat-card" :style="{ '--card-accent': c.color }">
          <div v-if="c.ring != null" class="stat-ring-wrap">
            <div class="stat-ring" :style="{ '--ring-pct': c.ring, '--ring-color': c.color }">
              <span class="stat-ring-num" :style="{ color: c.color }">{{ displayValue(c) }}</span>
            </div>
          </div>
          <div v-else class="stat-num" :style="{ color: c.color }">{{ displayValue(c) }}</div>
          <div class="stat-label">{{ c.label }}</div>
          <div class="stat-sub dim">{{ c.sub }}</div>
        </t-card>
      </t-col>
    </t-row>

    <!-- 未恢复告警明细：数据已在手，此前统计卡只给计数；行可点进主机详情 -->
    <t-card v-if="!firstLoad && alertsList.length" :bordered="false" class="alert-panel" style="margin-top: 12px">
      <template #title>
        <t-space :size="8" align="center">
          <span>未恢复告警</span>
          <t-tag theme="danger" variant="light" size="small">{{ alertsList.length }} 条待处理</t-tag>
        </t-space>
      </template>
      <div v-for="(a, i) in alertsList.slice(0, 6)" :key="a.id || i" class="alert-row" @click="goDetail({ agent_id: a.agent_id })">
        <t-tag :theme="alertTheme(a.level)" variant="light" size="small" class="alert-kind">{{ a.kind }}</t-tag>
        <span class="alert-host">{{ hostName(a.agent_id) }}</span>
        <span class="alert-title">{{ a.title }}</span>
        <span class="dim alert-at">{{ fmtTime(a.created_at) }}</span>
      </div>
      <div v-if="alertsList.length > 6" class="dim alert-more">还有 {{ alertsList.length - 6 }} 条未展示，主机侧处理后将自动消失</div>
    </t-card>

    <!-- Row2：资源聚合 -->
    <t-row v-if="!firstLoad && agents.length" :gutter="12" style="margin-top: 12px">
      <t-col v-for="r in resourceCards" :key="r.label" :span="3">
        <t-card :bordered="false" class="res-card" :style="{ '--card-accent': r.color }">
          <div class="res-head">
            <span class="res-title">{{ r.label }}</span>
            <span class="res-val" :style="{ color: r.color }">{{ r.text }}</span>
          </div>
          <t-progress :percentage="r.pct" :color="r.color" :label="false" :stroke-width="8" style="margin-top: 14px" />
          <div class="dim res-sub">{{ r.sub }}</div>
        </t-card>
      </t-col>
    </t-row>

    <!-- Row3：分布环形图 -->
    <t-row v-if="!firstLoad && agents.length" :gutter="12" style="margin-top: 12px">
      <t-col v-for="d in distCharts" :key="d.key" :span="3">
        <t-card :bordered="false" :title="d.title">
          <div :ref="(el: any) => (chartEls[d.key] = el)" class="dist-chart"></div>
        </t-card>
      </t-col>
    </t-row>

    <!-- Row4：Top 资源 + 最近动态 -->
    <t-row v-if="!firstLoad && agents.length" :gutter="12" style="margin-top: 12px">
      <t-col :span="6">
        <t-card :bordered="false" :title="`资源占用 Top 5（按${topSortLabel}）`">
          <template #actions>
            <t-space :size="12" align="center">
              <t-radio-group v-model="topSort" size="small">
                <t-radio-button value="cpu">CPU</t-radio-button>
                <t-radio-button value="mem">内存</t-radio-button>
                <t-radio-button value="disk">磁盘</t-radio-button>
              </t-radio-group>
              <t-link theme="primary" hover="color" @click="$router.push('/monitor/agents')">主机列表</t-link>
            </t-space>
          </template>
          <t-table :data="topAgents" :columns="topColumns" row-key="agent_id" size="small" hover @row-click="goDetail">
            <template #host="{ row }">
              <span class="top-host">{{ row.remark || row.hostname }}</span>
            </template>
            <template #cpu="{ row }">
              <t-progress :percentage="Math.min(100, Math.round(row.last_metrics?.cpu_percent || 0))" :color="pctColor(row.last_metrics?.cpu_percent)" size="small" :label="false" style="width: 90px" />
              <span class="mono" style="margin-left: 6px">{{ (row.last_metrics?.cpu_percent ?? 0).toFixed(1) }}</span>
            </template>
            <template #mem="{ row }">
              <t-progress :percentage="Math.min(100, Math.round(row.last_metrics?.mem_percent || 0))" :color="pctColor(row.last_metrics?.mem_percent)" size="small" :label="false" style="width: 90px" />
              <span class="mono" style="margin-left: 6px">{{ (row.last_metrics?.mem_percent ?? 0).toFixed(1) }}</span>
            </template>
            <template #disk="{ row }">
              <t-progress :percentage="Math.min(100, Math.round(row.last_metrics?.disk_percent || 0))" :color="pctColor(row.last_metrics?.disk_percent)" size="small" :label="false" style="width: 90px" />
              <span class="mono" style="margin-left: 6px">{{ (row.last_metrics?.disk_percent ?? 0).toFixed(1) }}</span>
            </template>
          </t-table>
        </t-card>
      </t-col>
      <t-col :span="6">
        <t-card :bordered="false" title="最近上下线动态">
          <template #actions>
            <t-tag v-if="history.length" variant="outline" size="small">累计离线 {{ ov.offline_total || 0 }} 次</t-tag>
          </template>
          <t-timeline v-if="history.length" class="hist-timeline">
            <t-timeline-item
              v-for="(h, i) in history.slice(0, 10)"
              :key="i"
              :dot-color="h.kind === 'online' ? 'var(--td-success-color)' : 'var(--td-error-color)'"
            >
              <div class="hist-line">
                <t-tag :theme="h.kind === 'online' ? 'success' : 'danger'" variant="light" size="small" style="width: 44px; text-align: center">
                  {{ h.kind === 'online' ? '上线' : '离线' }}
                </t-tag>
                <span class="hist-host">{{ h.hostname }}</span>
                <t-tooltip :content="dayjs(h.at).format('YYYY-MM-DD HH:mm:ss')" placement="top">
                  <span class="dim hist-at">{{ dayjs(h.at).fromNow() }}</span>
                </t-tooltip>
                <span v-if="h.kind === 'offline' && h.duration_s" class="dim hist-dur">· 在线 {{ fmtDuration(h.duration_s) }}</span>
              </div>
            </t-timeline-item>
          </t-timeline>
          <t-empty v-else description="暂无上下线记录" />
        </t-card>
      </t-col>
    </t-row>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, reactive, nextTick, watch } from 'vue';
import { useRouter } from 'vue-router';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import * as echarts from 'echarts';
import dayjs from 'dayjs';
import relativeTime from 'dayjs/plugin/relativeTime';
import 'dayjs/locale/zh-cn';

import {
  listAgents, listAlerts, listHistory, listOrgs, getStatsOverview,
  type Agent, type AlertItem, type HistEvent, type OrgUnit,
} from '@/api/agent';

const router = useRouter();
const agents = ref<Agent[]>([]);
const ov = ref<Record<string, number>>({});
const history = ref<HistEvent[]>([]);
const alertsOpen = ref(0);
const alertsList = ref<AlertItem[]>([]); // 未恢复告警明细（此前只用了计数）
const orgs = ref<OrgUnit[]>([]);
const loading = ref(false);
const lastRefresh = ref('-');
const lastRefreshAt = ref(0); // 最近一次成功刷新的时刻（0 = 尚无）
const nowTick = ref(Date.now()); // 让相对时间每 15s 走一格
dayjs.extend(relativeTime);
dayjs.locale('zh-cn');
const refreshSec = ref(30); // 自动刷新间隔（秒）；0 = 手动
const firstLoad = ref(true); // 首屏骨架：仅在首次拉取完成前为 true
const refreshFailed = ref(false); // 拉取失败：保留旧快照 + 横幅提示
const refreshError = ref('');
let timer: number | undefined;

const PALETTE = ['#0052D9', '#2BA471', '#E37318', '#8E4EC6', '#D9494B', '#029CD4', '#BBB813', '#4A3B7B'];

const orgName = (id?: string) => (id ? orgs.value.find((o) => o.id === id)?.name || id : '');

// ---------- 告警明细 ----------
const hostName = (id: string) => {
  const a = agents.value.find((x) => x.agent_id === id);
  return a ? (a.remark || a.hostname || id) : id;
};
function alertTheme(level?: string): 'danger' | 'warning' {
  return level === 'warn' || level === 'warning' ? 'warning' : 'danger';
}

async function fetchAll() {
  loading.value = true;
  try {
    const [as, o, hi, al, os] = await Promise.all([
      listAgents(),
      getStatsOverview().catch(() => ({} as Record<string, number>)),
      listHistory('', 30).catch(() => [] as HistEvent[]),
      listAlerts().catch(() => [] as any[]),
      listOrgs().catch(() => [] as OrgUnit[]),
    ]);
    agents.value = as || [];
    ov.value = o || {};
    history.value = hi || [];
    alertsList.value = (al as AlertItem[]) || [];
    alertsOpen.value = alertsList.value.length;
    orgs.value = os || [];
    lastRefresh.value = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    lastRefreshAt.value = Date.now();
    refreshFailed.value = false;
    animateStats();
    firstLoad.value = false; // 先解除首屏骨架，图表行进入 DOM 后再初始化（否则首轮空图，需等下一轮刷新）
    await nextTick();
    renderCharts();
  } catch (e: any) {
    refreshFailed.value = true;
    refreshError.value = e?.message || '加载仪表盘失败';
  } finally {
    loading.value = false;
    firstLoad.value = false;
  }
}

// ---------- 空态三步引导 ----------
const emptySteps = [
  { title: '安装 agent', desc: '在目标主机安装 ctforge agent，装完自动发现上报' },
  { title: '管理员分配', desc: '在「资产管理」把主机分配给您（责任人）或归属您的部门' },
  { title: '回到仪表盘', desc: '主机首次心跳上线后，这里就能看到全部数据' },
];

// ---------- 健康总览 ----------
const health = computed(() => {
  const o = ov.value || {};
  const online = o.online ?? agents.value.filter((a) => a.online && !a.discovered).length;
  const offline = o.offline ?? agents.value.filter((a) => !a.online && !a.discovered).length;
  const pending = o.pending ?? agents.value.filter((a) => !!a.discovered).length;
  const avail = o.availability ?? 0;
  if (alertsList.value.length > 0) {
    return {
      level: 'danger' as const,
      text: `${alertsList.value.length} 条告警未恢复`,
      sub: `在线 ${online} 台 · 离线 ${offline} 台 · 可用率 ${avail}%`,
    };
  }
  if (offline > 0) {
    return {
      level: 'warning' as const,
      text: `${offline} 台主机离线`,
      sub: `在线 ${online} 台 · 可用率 ${avail}% · 累计离线 ${o.offline_total || 0} 次`,
    };
  }
  return {
    level: 'success' as const,
    text: pending > 0 ? `全部在线，${pending} 台待接入` : '全部主机在线，无未恢复告警',
    sub: `共 ${agents.value.length} 台 · 可用率 ${avail}%`,
  };
});

// ---------- Hero 问候与时钟（随 nowTick 每 15s 走格） ----------
const greeting = computed(() => {
  const h = new Date(nowTick.value).getHours();
  if (h < 5) return '凌晨好';
  if (h < 9) return '早上好';
  if (h < 12) return '上午好';
  if (h < 14) return '中午好';
  if (h < 18) return '下午好';
  return '晚上好';
});
const heroClock = computed(() => dayjs(nowTick.value).format('M月D日 dddd HH:mm'));

// ---------- 自动刷新：间隔可调；后台标签页暂停，回来立即补一次 ----------
function restartTimer() {
  if (timer) window.clearInterval(timer);
  timer = refreshSec.value > 0
    ? window.setInterval(() => {
        if (document.hidden) return; // 后台标签页不刷，省服务端与本机开销
        fetchAll();
      }, refreshSec.value * 1000)
    : undefined;
}
function onVisible() {
  if (!document.hidden && refreshSec.value > 0 && lastRefreshAt.value
      && Date.now() - lastRefreshAt.value > refreshSec.value * 1000) {
    fetchAll(); // 切回来时数据已过期 → 立即补一次
  }
}
watch(refreshSec, restartTimer);

// ---------- 相对刷新时间 ----------
const lastRefreshRel = computed(() =>
  lastRefreshAt.value ? dayjs(lastRefreshAt.value).fromNow() : '-');
const lastRefreshAbs = computed(() =>
  lastRefreshAt.value ? dayjs(lastRefreshAt.value).format('YYYY-MM-DD HH:mm:ss') : '');

// ---------- 统计卡 ----------
type StatCard = { label: string; value: number | string; color: string; sub: string; ring?: number };
const statCards = computed<StatCard[]>(() => {
  const o = ov.value || {};
  const online = o.online ?? agents.value.filter((a) => a.online && !a.discovered).length;
  const offline = o.offline ?? agents.value.filter((a) => !a.online && !a.discovered).length;
  const pending = o.pending ?? agents.value.filter((a) => !!a.discovered).length;
  const avail = o.availability ?? 0;
  return [
    { label: '主机总数', value: agents.value.length, color: 'var(--td-brand-color)', sub: `已接入 ${agents.value.length - pending} 台` },
    { label: '在线', value: online, color: '#2BA471', sub: online + offline > 0 ? `占比 ${Math.round((online / (online + offline)) * 100)}%` : '-' },
    { label: '离线', value: offline, color: '#D9494B', sub: `累计离线 ${o.offline_total || 0} 次` },
    { label: '待接入', value: pending, color: '#E37318', sub: pending ? '等待 agent 连接' : '无待接入' },
    { label: '未恢复告警', value: alertsOpen.value, color: alertsOpen.value > 0 ? '#D9494B' : '#2BA471', sub: alertsOpen.value > 0 ? '需关注' : '一切正常' },
    { label: '可用率', value: `${avail}%`, ring: avail, color: avail >= 99 ? '#2BA471' : avail >= 90 ? '#E37318' : '#D9494B', sub: '在线 / 已接入' },
  ];
});

// ---------- 统计卡数字 count-up ----------
const reducedMotion = typeof matchMedia !== 'undefined'
  && matchMedia('(prefers-reduced-motion: reduce)').matches;
const shown = reactive<Record<string, number>>({});
let animFrame = 0;
function animateStats() {
  if (animFrame) cancelAnimationFrame(animFrame);
  const targets = statCards.value.filter((c) => typeof c.value === 'number')
    .map((c) => ({ label: c.label as string, to: c.value as number }));
  if (!targets.length || reducedMotion) {
    targets.forEach((t) => (shown[t.label] = t.to));
    return;
  }
  const from = Object.fromEntries(targets.map((t) => [t.label, shown[t.label] ?? 0]));
  const start = performance.now();
  const DUR = 600;
  const step = (now: number) => {
    const p = Math.min(1, (now - start) / DUR);
    const ease = 1 - (1 - p) ** 3; // ease-out cubic
    targets.forEach((t) => (shown[t.label] = Math.round(from[t.label] + (t.to - from[t.label]) * ease)));
    if (p < 1) animFrame = requestAnimationFrame(step);
    else animFrame = 0;
  };
  animFrame = requestAnimationFrame(step);
}
function displayValue(c: { label: string; value: number | string }) {
  return typeof c.value === 'number' ? (shown[c.label] ?? c.value) : c.value;
}

// ---------- 资源聚合 ----------
function pctColor(v?: number): string {
  if (v == null) return 'var(--td-brand-color)';
  if (v >= 85) return '#D9494B';
  if (v >= 70) return '#E37318';
  return '#2BA471';
}
const resourceCards = computed(() => {
  const o = ov.value || {};
  const online = agents.value.filter((a) => a.online && !a.discovered);
  const mk = (label: string, key: string, unit = '') => {
    const v = Number(o[key] || 0);
    const isPct = !unit;
    return {
      label,
      pct: isPct ? Math.min(100, Math.round(v)) : 0,
      text: isPct ? `${v.toFixed(1)}%` : `${v.toFixed(0)}${unit}`,
      color: isPct ? pctColor(v) : 'var(--td-brand-color)',
      sub: `在线主机 ${online.length} 台·平均值`,
    };
  };
  return [
    mk('平均 CPU 使用率', 'avg_cpu'),
    mk('平均内存使用率', 'avg_mem'),
    mk('平均磁盘使用率', 'avg_disk'),
    mk('平均网络延迟', 'avg_latency', 'ms'),
  ];
});

// ---------- 分布图 ----------
const distCharts = [
  { key: 'os', title: '系统分布' },
  { key: 'ver', title: 'Agent 版本分布' },
  { key: 'env', title: '环境分布（CMDB）' },
  { key: 'owner', title: '责任人分布（CMDB）' },
];
// 函数 ref 收集图表容器（v-for 字符串 ref 会填充数组，故用函数式）
const chartEls: Record<string, HTMLElement | undefined> = {};

function distData(pick: (a: Agent) => string | undefined): { name: string; value: number }[] {
  const m = new Map<string, number>();
  for (const a of agents.value) {
    const k = pick(a) || '未标注';
    m.set(k, (m.get(k) || 0) + 1);
  }
  return Array.from(m, ([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value);
}

const chartInstances: echarts.ECharts[] = [];
// 容器尺寸变化（侧栏收起、窗口缩放）时同步重排图表
let chartObserver: ResizeObserver | undefined;
function observeCharts() {
  if (typeof ResizeObserver === 'undefined') return;
  chartObserver?.disconnect();
  chartObserver = new ResizeObserver(() => {
    chartInstances.forEach((c) => c.resize());
  });
  Object.values(chartEls).forEach((el) => el && chartObserver!.observe(el));
}
function renderCharts() {
  const data: Record<string, { name: string; value: number }[]> = {
    os: distData((a) => a.os_version || a.os),
    ver: distData((a) => `v${a.version}`),
    env: distData((a) => a.asset?.env),
    owner: distData((a) => a.asset?.owner || 'admin'),
  };
  for (const key of Object.keys(data)) {
    const el = chartEls[key];
    if (!el) continue;
    let inst: echarts.ECharts | undefined = (el as any).__ec;
    if (!inst) {
      inst = echarts.init(el);
      (el as any).__ec = inst;
      chartInstances.push(inst);
    }
    // 主题适配：环心文字与分段留白取自当前配色（明暗模式各自成立）
    const total = data[key].reduce((s, d) => s + d.value, 0);
    const primary = getComputedStyle(el).color || '#333';
    const secondary = getComputedStyle(document.documentElement)
      .getPropertyValue('--td-text-color-placeholder').trim() || '#999';
    const cardEl = el.closest('.t-card') as HTMLElement | null;
    const cardBg = cardEl ? getComputedStyle(cardEl).backgroundColor : '';
    const seg = cardBg && cardBg !== 'rgba(0, 0, 0, 0)'
      ? { borderColor: cardBg, borderWidth: 2, borderRadius: 4 }
      : { borderRadius: 4 };
    inst.setOption({
      tooltip: { trigger: 'item', formatter: '{b}: {c} 台（{d}%）' },
      legend: { bottom: 0, type: 'scroll', icon: 'circle', itemWidth: 8, itemHeight: 8, textStyle: { fontSize: 11 } },
      color: PALETTE,
      title: {
        text: String(total),
        subtext: '台',
        left: 'center',
        top: '38%',
        textStyle: { fontSize: 20, fontWeight: 650, color: primary },
        subtextStyle: { fontSize: 11, color: secondary },
      },
      series: [{
        type: 'pie',
        radius: ['46%', '66%'],
        center: ['50%', '44%'],
        label: { show: false },
        emphasis: { label: { show: true, formatter: '{b}\n{c} 台', fontSize: 12 } },
        itemStyle: seg,
        data: data[key],
      }],
    });
  }
  observeCharts();
}

// ---------- Top 资源 ----------
const topSort = ref<'cpu' | 'mem' | 'disk'>('cpu');
const topSortLabel = computed(() => ({ cpu: 'CPU', mem: '内存', disk: '磁盘' })[topSort.value]);
const topAgents = computed(() => {
  const key = topSort.value === 'cpu' ? 'cpu_percent' : topSort.value === 'mem' ? 'mem_percent' : 'disk_percent';
  return [...agents.value]
    .filter((a) => a.online && !a.discovered)
    .sort((x, y) => (y.last_metrics?.[key] || 0) - (x.last_metrics?.[key] || 0))
    .slice(0, 5);
});
const topColumns: PrimaryTableCol[] = [
  { colKey: 'host', title: '主机', width: 150, ellipsis: true },
  { colKey: 'cpu', title: 'CPU %', width: 170 },
  { colKey: 'mem', title: '内存 %', width: 170 },
  { colKey: 'disk', title: '磁盘 %', width: 170 },
];
function goDetail(row: any) {
  router.push(`/monitor/detail/${encodeURIComponent(row.agent_id)}`);
}

// ---------- 时间格式 ----------
function fmtTime(at: number): string {
  const d = new Date(at);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
}
function fmtDuration(s: number): string {
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  return `${(s / 3600).toFixed(1)}h`;
}

let tickTimer: number | undefined;
onMounted(() => {
  fetchAll();
  restartTimer();
  tickTimer = window.setInterval(() => (nowTick.value = Date.now()), 15000);
  document.addEventListener('visibilitychange', onVisible);
});
onUnmounted(() => {
  if (timer) window.clearInterval(timer);
  if (tickTimer) window.clearInterval(tickTimer);
  document.removeEventListener('visibilitychange', onVisible);
  chartObserver?.disconnect();
  chartInstances.forEach((c) => c.dispose());
});
</script>

<style scoped>
.dim {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}
.refresh-alert {
  margin-top: 12px;
}
.refresh-err {
  margin-left: 8px;
  font-size: 12px;
  opacity: 0.85;
}
.refresh-retry {
  margin-left: 12px;
}
.alert-panel :global(.t-card__body) {
  padding-top: 6px;
  padding-bottom: 6px;
}
.alert-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 0;
  cursor: pointer;
}
.alert-row + .alert-row {
  border-top: 1px solid var(--td-component-stroke);
}
.alert-row:hover .alert-host {
  color: var(--td-brand-color);
}
.alert-kind {
  width: 64px;
  text-align: center;
  flex-shrink: 0;
}
.alert-host {
  font-size: 13px;
  min-width: 120px;
  color: var(--td-text-color-primary);
}
.alert-title {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13px;
}
.alert-at {
  white-space: nowrap;
}
.alert-more {
  margin-top: 8px;
}
/* 顶部主视觉横幅：深蓝渐变 + 网格装饰 + 状态胶囊 + 玻璃质感控件 */
.hero {
  position: relative;
  overflow: hidden;
  border-radius: var(--td-radius-large);
  padding: 22px 26px 20px;
  color: #fff;
  background:
    radial-gradient(1100px 420px at 90% -60%, rgba(0, 168, 255, 0.3), transparent 62%),
    radial-gradient(900px 400px at -10% 130%, rgba(130, 100, 255, 0.22), transparent 60%),
    linear-gradient(118deg, #101f42 0%, #12295f 34%, #0d3383 70%, #0a44b0 100%);
}
.hero-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(255, 255, 255, 0.05) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255, 255, 255, 0.05) 1px, transparent 1px);
  background-size: 26px 26px;
  -webkit-mask-image: linear-gradient(115deg, transparent 32%, #000 78%);
  mask-image: linear-gradient(115deg, transparent 32%, #000 78%);
  pointer-events: none;
}
.hero-body {
  position: relative;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-wrap: wrap;
}
.hero-main {
  flex: 1;
  min-width: 280px;
}
.hero-eyebrow {
  font-size: 12px;
  letter-spacing: 3px;
  color: rgba(255, 255, 255, 0.62);
}
.hero-title-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 6px;
}
.hero-title {
  font-size: 24px;
  font-weight: 600;
  letter-spacing: 1px;
}
.hero-chip {
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 12px;
  color: rgba(255, 255, 255, 0.85);
  background: rgba(255, 255, 255, 0.14);
  border: 1px solid rgba(255, 255, 255, 0.22);
  white-space: nowrap;
}
.hero-meta {
  margin-top: 8px;
  font-size: 13px;
  color: rgba(255, 255, 255, 0.78);
  font-variant-numeric: tabular-nums;
}
.hero-health {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-top: 14px;
  padding: 8px 14px;
  width: fit-content;
  border-radius: var(--td-radius-medium);
  background: rgba(255, 255, 255, 0.1);
  border: 1px solid rgba(255, 255, 255, 0.16);
}
.hero-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--td-success-color);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--td-success-color) 35%, transparent);
}
.hero-warning .hero-dot {
  background: var(--td-warning-color);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--td-warning-color) 35%, transparent);
}
.hero-danger .hero-dot {
  background: var(--td-error-color);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--td-error-color) 35%, transparent);
}
.hero-text {
  font-size: 13px;
  font-weight: 600;
}
.hero-hsub {
  font-size: 12px;
  color: rgba(255, 255, 255, 0.62);
  white-space: nowrap;
}
.hero-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.hero-last,
.hero-refreshing {
  font-size: 12px;
  color: rgba(255, 255, 255, 0.72);
  cursor: default;
  white-space: nowrap;
}
.hero-refreshing::before {
  content: '';
  display: inline-block;
  width: 6px;
  height: 6px;
  margin-right: 6px;
  border-radius: 50%;
  background: #fff;
  vertical-align: 1px;
  animation: refresh-pulse 1.2s ease-in-out infinite;
}
@keyframes refresh-pulse {
  0%, 100% { opacity: 0.35; }
  50% { opacity: 1; }
}
.hero-select {
  width: 110px;
}
.hero-actions :global(.t-input) {
  background: rgba(255, 255, 255, 0.13);
  border-color: rgba(255, 255, 255, 0.32);
}
.hero-actions :global(.t-input:hover),
.hero-actions :global(.t-input:focus) {
  border-color: rgba(255, 255, 255, 0.55);
}
.hero-actions :global(.t-input__inner),
.hero-actions :global(.t-input__placeholder) {
  color: rgba(255, 255, 255, 0.92);
}
.hero-actions :global(.t-fake-arrow),
.hero-actions :global(.t-fake-arrow::before) {
  border-color: rgba(255, 255, 255, 0.75);
  background-color: rgba(255, 255, 255, 0.75);
}
.empty-card {
  margin-top: 12px;
}
.stat-ring-wrap {
  display: flex;
  align-items: center;
  height: 34px;
}
.stat-ring {
  --ring-pct: 0;
  --ring-color: var(--td-brand-color);
  width: 32px;
  height: 32px;
  border-radius: 50%;
  background: conic-gradient(var(--ring-color) calc(var(--ring-pct) * 1%), var(--td-bg-color-component) 0);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.stat-ring::before {
  content: '';
  position: absolute;
  width: 24px;
  height: 24px;
  border-radius: 50%;
  background: var(--td-bg-color-container);
}
.stat-ring-num {
  position: relative;
  font-size: 11px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.empty-guide {
  padding: 26px 8px 10px;
  text-align: center;
}
.empty-title {
  font-size: 16px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.empty-desc {
  margin-top: 6px;
}
.empty-steps {
  margin: 22px 12px;
  text-align: left;
}
.empty-step {
  padding: 14px 16px;
  border: 1px solid var(--td-component-stroke);
  border-radius: var(--td-radius-medium);
  background: var(--td-bg-color-specialcomponent);
}
.empty-step-no {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: var(--td-brand-color);
  color: #fff;
  font-size: 12px;
  font-weight: 600;
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 10px;
}
.empty-step-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--td-text-color-primary);
  margin-bottom: 4px;
}
.empty-step-desc {
  line-height: 1.6;
}
.dash-root > * {
  animation: dash-rise 0.4s ease both;
}
.dash-root > *:nth-child(2) { animation-delay: 0.04s; }
.dash-root > *:nth-child(3) { animation-delay: 0.08s; }
.dash-root > *:nth-child(4) { animation-delay: 0.12s; }
.dash-root > *:nth-child(5) { animation-delay: 0.16s; }
.dash-root > *:nth-child(6) { animation-delay: 0.2s; }
@media (prefers-reduced-motion: reduce) {
  .dash-root > * {
    animation: none;
  }
}
@keyframes dash-rise {
  from {
    opacity: 0;
    transform: translateY(8px);
  }
  to {
    opacity: 1;
    transform: none;
  }
}
.stat-card {
  position: relative;
  overflow: hidden;
  transition: transform 0.2s ease, box-shadow 0.2s ease;
}
.stat-card::before {
  content: '';
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 3px;
  background: linear-gradient(90deg, var(--card-accent, var(--td-brand-color)), transparent 72%);
  opacity: 0.85;
}
.stat-card:hover,
.res-card:hover {
  transform: translateY(-2px);
  box-shadow: 0 8px 22px rgba(8, 30, 64, 0.12);
}
.stat-card :global(.t-card__body) {
  padding: 16px 18px 14px;
}
.stat-num {
  font-size: 30px;
  font-weight: 650;
  line-height: 36px;
  font-variant-numeric: tabular-nums;
}
.stat-label {
  font-size: 13px;
  margin-top: 4px;
  color: var(--td-text-color-primary);
}
.stat-sub {
  margin-top: 2px;
}
.res-card {
  position: relative;
  overflow: hidden;
  transition: transform 0.2s ease, box-shadow 0.2s ease;
}
.res-card::before {
  content: '';
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 3px;
  background: linear-gradient(90deg, var(--card-accent, var(--td-brand-color)), transparent 72%);
  opacity: 0.85;
}
.res-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
}
.res-title {
  font-size: 13px;
  color: var(--td-text-color-primary);
}
.res-val {
  font-size: 22px;
  font-weight: 650;
  font-variant-numeric: tabular-nums;
}
.res-sub {
  margin-top: 6px;
}
.dist-chart {
  height: 220px;
}
.top-host {
  cursor: pointer;
  color: var(--td-brand-color);
}
.hist-timeline {
  margin-top: 4px;
}
.hist-line {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 2px 0;
  line-height: 20px;
}
.hist-host {
  font-size: 13px;
  min-width: 90px;
}
.hist-at {
  cursor: default;
}
.hist-dur {
  white-space: nowrap;
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
</style>
