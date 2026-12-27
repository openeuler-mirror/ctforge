<template>
  <div class="dash-root">
    <!-- 顶部操作 -->
    <t-card :bordered="false">
      <template #title>
        <t-space :size="10" align="center">
          <span>仪表盘</span>
          <t-tag variant="light" size="small" theme="primary">可见范围内 {{ agents.length }} 台</t-tag>
        </t-space>
      </template>
      <template #actions>
        <t-space :size="12" align="center">
          <span v-if="loading" class="refresh-dot dim" style="font-size: 12px">刷新中…</span>
          <t-tooltip v-else :content="lastRefreshAbs" placement="bottom">
            <span class="dim" style="font-size: 12px; cursor: default">最近刷新 {{ lastRefreshRel }}</span>
          </t-tooltip>
          <t-select v-model="refreshSec" size="small" class="refresh-select">
            <t-option :value="30" label="30 秒自动" />
            <t-option :value="60" label="1 分钟自动" />
            <t-option :value="300" label="5 分钟自动" />
            <t-option :value="0" label="手动刷新" />
          </t-select>
          <t-button theme="primary" :loading="loading" @click="fetchAll">刷新</t-button>
        </t-space>
      </template>

      <!-- 空态：无可见主机 → 三步上手引导。拉取失败 ≠ 没有主机：
           错误态下不渲染引导，否则首拉失败会出现两条矛盾的表述 -->
      <div v-if="!firstLoad && !loading && agents.length === 0 && !refreshFailed" class="empty-guide">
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

    <!-- 刷新失败横幅：保留旧快照，可就地重试 -->
    <t-alert v-if="refreshFailed && !firstLoad" class="refresh-alert" theme="error">
      <template #message>
        {{ lastRefreshAt ? '仪表盘刷新失败，当前展示的可能是历史数据' : '仪表盘加载失败，尚无数据可展示' }}
        <span v-if="refreshError" class="refresh-err">{{ refreshError }}</span>
        <t-link theme="primary" hover="color" class="refresh-retry" @click="fetchAll">立即重试</t-link>
      </template>
    </t-alert>

    <!-- 健康总览横幅：一眼看清全局状态，色点 + 主句 + 概要 -->
    <div v-if="!firstLoad && agents.length" class="health-strip" :class="`health-${health.level}`">
      <span class="health-dot"></span>
      <span class="health-text">{{ health.text }}</span>
      <span class="dim health-sub">{{ health.sub }}</span>
    </div>

    <!-- 首屏骨架屏：镜像真实布局，避免内容突兀弹入 -->
    <div v-if="firstLoad" class="dash-skeleton">
      <div class="stat-row">
        <div v-for="i in 5" :key="`sk-stat-${i}`" class="stat-card">
          <t-skeleton :row-col="[{ width: '55%', height: '30px' }, { width: '70%' }]" animation="gradient" />
        </div>
      </div>
      <t-row :gutter="12" style="margin-top: 12px">
        <t-col v-for="i in 4" :key="`sk-res-${i}`" :span="3">
          <t-card :bordered="false">
            <t-skeleton
              :row-col="[
                { width: '42%', size: 'small' },
                { width: '100%', height: '10px' },
                { width: '28%', size: 'small' },
              ]"
              animation="gradient"
            />
          </t-card>
        </t-col>
      </t-row>
      <div class="dist-row">
        <t-card v-for="i in 4" :key="`sk-dist-${i}`" :bordered="false" class="dist-card">
          <t-skeleton
            :row-col="[
              { width: '42%', size: 'small' },
              { width: '100%', height: '6px' },
              { width: '70%', height: '6px' },
            ]"
            animation="gradient"
          />
        </t-card>
      </div>
    </div>

    <!-- Row1：统计卡片（StatBlock 风格：幽灵图标 + 等宽大写标签 + 霓虹数字） -->
    <div v-if="!firstLoad && agents.length" class="stat-row">
      <div v-for="c in statCards" :key="c.label" class="stat-card" :class="`tone-${c.tone}`">
        <div class="stat-ghost"><t-icon :name="c.icon" /></div>
        <div class="stat-head">
          <div>
            <div class="stat-label mono">{{ c.label }}</div>
            <div class="stat-num" :style="{ color: c.color }">{{ displayValue(c) }}</div>
          </div>
          <div class="stat-chip"><t-icon :name="c.icon" /></div>
        </div>
        <div class="stat-sub dim">{{ c.sub }}</div>
      </div>
    </div>

    <!-- 未恢复告警明细：数据已在手，此前统计卡只给计数；行可点进主机详情 -->
    <t-card v-if="!firstLoad && alertsList.length" :bordered="false" class="alert-panel" style="margin-top: 12px">
      <template #title>
        <t-space :size="8" align="center">
          <span>未恢复告警</span>
          <t-tag theme="danger" variant="light" size="small">{{ alertsList.length }} 条待处理</t-tag>
        </t-space>
      </template>
      <div
        v-for="(a, i) in alertsList.slice(0, 6)"
        :key="a.id || i"
        class="alert-row"
        @click="goDetail({ agent_id: a.agent_id })"
      >
        <t-tag :theme="alertTheme(a.level)" variant="light" size="small" class="alert-kind">{{ a.kind }}</t-tag>
        <span class="alert-host">{{ hostName(a.agent_id) }}</span>
        <span class="alert-title">{{ a.title }}</span>
        <span class="dim alert-at">{{ fmtTime(a.created_at) }}</span>
      </div>
      <div v-if="alertsList.length > 6" class="dim alert-more">
        还有 {{ alertsList.length - 6 }} 条未展示，主机侧处理后将自动消失
      </div>
    </t-card>

    <!-- Row2：资源聚合（4 卡等高 flex；延迟卡无进度条） -->
    <div v-if="!firstLoad && agents.length" class="res-row">
      <t-card v-for="r in resourceCards" :key="r.label" :bordered="false" class="res-card">
        <div class="res-head">
          <span class="res-title">{{ r.label }}</span>
          <span class="res-val" :style="{ color: r.color }">{{ r.text }}</span>
        </div>
        <t-progress
          v-if="r.pct != null"
          :percentage="r.pct"
          :color="r.color"
          :label="false"
          :stroke-width="8"
          style="margin-top: 14px"
        />
        <div class="dim res-sub">{{ r.sub }}</div>
      </t-card>
    </div>

    <!-- Row3：分布卡（类目条形；环形图在单类目场景只是一圈色环，条形对退化数据依然直观） -->
    <div v-if="!firstLoad && agents.length" class="dist-row">
      <t-card v-for="d in distCards" :key="d.key" :bordered="false" class="dist-card">
        <template #title>{{ d.title }}</template>
        <template #actions>
          <span class="dim">{{ d.total }} 台</span>
        </template>
        <div class="dist-list">
          <div v-for="(item, i) in d.items" :key="item.name" class="dist-item">
            <div class="dist-line">
              <span class="dist-dot" :style="{ background: distColor(i) }"></span>
              <span class="dist-name" :title="item.name">{{ item.name }}</span>
              <span class="dim dist-pct">{{ item.pct }}%</span>
              <span class="dist-count">{{ item.value }}</span>
            </div>
            <div class="dist-bar-track">
              <div class="dist-bar" :style="{ width: `${item.pct}%`, background: distColor(i) }"></div>
            </div>
          </div>
          <div v-if="!d.items.length" class="dim dist-empty">暂无数据</div>
        </div>
      </t-card>
    </div>

    <!-- Row4：资源占用 Top 5（整行卡） -->
    <t-card
      v-if="!firstLoad && agents.length"
      :bordered="false"
      class="top-card"
      :title="`资源占用 Top 5（按${topSortLabel}）`"
    >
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
          <div class="top-usage">
            <t-progress
              class="top-usage-bar"
              :percentage="Math.min(100, Math.round(row.last_metrics?.cpu_percent || 0))"
              :color="pctColor(row.last_metrics?.cpu_percent)"
              size="small"
              :label="false"
            />
            <span class="mono top-usage-val">{{ (row.last_metrics?.cpu_percent ?? 0).toFixed(1) }}</span>
          </div>
        </template>
        <template #mem="{ row }">
          <div class="top-usage">
            <t-progress
              class="top-usage-bar"
              :percentage="Math.min(100, Math.round(row.last_metrics?.mem_percent || 0))"
              :color="pctColor(row.last_metrics?.mem_percent)"
              size="small"
              :label="false"
            />
            <span class="mono top-usage-val">{{ (row.last_metrics?.mem_percent ?? 0).toFixed(1) }}</span>
          </div>
        </template>
        <template #disk="{ row }">
          <div class="top-usage">
            <t-progress
              class="top-usage-bar"
              :percentage="Math.min(100, Math.round(row.last_metrics?.disk_percent || 0))"
              :color="pctColor(row.last_metrics?.disk_percent)"
              size="small"
              :label="false"
            />
            <span class="mono top-usage-val">{{ (row.last_metrics?.disk_percent ?? 0).toFixed(1) }}</span>
          </div>
        </template>
      </t-table>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, reactive, watch } from 'vue';
import { useRouter } from 'vue-router';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';
import relativeTime from 'dayjs/plugin/relativeTime';
import 'dayjs/locale/zh-cn';

import {
  listAgents,
  listAlerts,
  listOrgs,
  getStatsOverview,
  type Agent,
  type AlertItem,
  type OrgUnit,
} from '@/api/agent';

const router = useRouter();
const agents = ref<Agent[]>([]);
const ov = ref<Record<string, number>>({});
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
  return a ? a.remark || a.hostname || id : id;
};
function alertTheme(level?: string): 'danger' | 'warning' {
  return level === 'warn' || level === 'warning' ? 'warning' : 'danger';
}

async function fetchAll() {
  // 单飞守卫：timer/onVisible/重试链在上一拉取在飞时不得叠加触发，
  // 否则先发后到的旧响应会覆盖新数据（统计数字倒退一个周期）
  if (loading.value) return;
  loading.value = true;
  try {
    const [as, o, al, os] = await Promise.all([
      listAgents(),
      getStatsOverview().catch(() => ({}) as Record<string, number>),
      listAlerts().catch(() => [] as any[]),
      listOrgs().catch(() => [] as OrgUnit[]),
    ]);
    agents.value = as || [];
    ov.value = o || {};
    alertsList.value = (al as AlertItem[]) || [];
    alertsOpen.value = alertsList.value.length;
    orgs.value = os || [];
    lastRefresh.value = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    lastRefreshAt.value = Date.now();
    refreshFailed.value = false;
    animateStats();
    firstLoad.value = false; // 先解除首屏骨架，行进入 DOM 后即随 computed 渲染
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

// ---------- 自动刷新：间隔可调；后台标签页暂停，回来立即补一次 ----------
function restartTimer() {
  if (timer) window.clearInterval(timer);
  timer =
    refreshSec.value > 0
      ? window.setInterval(() => {
          if (document.hidden) return; // 后台标签页不刷，省服务端与本机开销
          fetchAll();
        }, refreshSec.value * 1000)
      : undefined;
}
function onVisible() {
  if (
    !document.hidden &&
    refreshSec.value > 0 &&
    lastRefreshAt.value &&
    Date.now() - lastRefreshAt.value > refreshSec.value * 1000
  ) {
    fetchAll(); // 切回来时数据已过期 → 立即补一次
  }
}
watch(refreshSec, restartTimer);

// ---------- 相对刷新时间 ----------
// 读取 nowTick 建立依赖：相对时间随 15s tick 走格。手动刷新模式下
// lastRefreshAt 不再变化，不读 tick 的话标签会永远停在「刚刚」
const lastRefreshRel = computed(() => {
  void nowTick.value;
  return lastRefreshAt.value ? dayjs(lastRefreshAt.value).fromNow() : '-';
});
const lastRefreshAbs = computed(() =>
  lastRefreshAt.value ? dayjs(lastRefreshAt.value).format('YYYY-MM-DD HH:mm:ss') : '',
);

// ---------- 统计卡 ----------
type StatCard = {
  label: string;
  value: number | string;
  color: string;
  sub: string;
  icon: string;
  tone: 'cyan' | 'emerald' | 'rose' | 'amber';
};
const statCards = computed<StatCard[]>(() => {
  const o = ov.value || {};
  const online = o.online ?? agents.value.filter((a) => a.online && !a.discovered).length;
  const offline = o.offline ?? agents.value.filter((a) => !a.online && !a.discovered).length;
  const pending = o.pending ?? agents.value.filter((a) => !!a.discovered).length;
  const avail = o.availability ?? 0;
  return [
    {
      label: '主机总数',
      value: agents.value.length,
      color: 'var(--td-brand-color)',
      sub: `已接入 ${agents.value.length - pending} 台`,
      icon: 'server',
      tone: 'cyan',
    },
    {
      label: '在线',
      value: online,
      color: '#2BA471',
      sub: online + offline > 0 ? `占比 ${Math.round((online / (online + offline)) * 100)}%` : '-',
      icon: 'check-circle',
      tone: 'emerald',
    },
    {
      label: '离线',
      value: offline,
      color: '#D9494B',
      sub: `累计离线 ${o.offline_total || 0} 次`,
      icon: 'poweroff',
      tone: 'rose',
    },
    {
      label: '未恢复告警',
      value: alertsOpen.value,
      color: alertsOpen.value > 0 ? '#D9494B' : '#2BA471',
      sub: alertsOpen.value > 0 ? '需关注' : '一切正常',
      icon: 'error-circle',
      tone: alertsOpen.value > 0 ? 'rose' : 'emerald',
    },
    {
      label: '可用率',
      value: `${avail}%`,
      color: avail >= 99 ? '#2BA471' : avail >= 90 ? '#E37318' : '#D9494B',
      sub: '在线 / 已接入',
      icon: 'chart-pie',
      tone: avail >= 99 ? 'emerald' : 'amber',
    },
  ];
});

// ---------- 统计卡数字 count-up ----------
const reducedMotion = typeof matchMedia !== 'undefined' && matchMedia('(prefers-reduced-motion: reduce)').matches;
const shown = reactive<Record<string, number>>({});
let animFrame = 0;
function animateStats() {
  if (animFrame) cancelAnimationFrame(animFrame);
  const targets = statCards.value
    .filter((c) => typeof c.value === 'number')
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
      // 延迟不是百分比：无进度条可画（null），只给数值
      pct: isPct ? Math.min(100, Math.round(v)) : null,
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

// ---------- 分布卡（类目条形） ----------
const distDefs = [
  { key: 'os', title: '系统分布', pick: (a: Agent) => a.os_version || a.os },
  { key: 'ver', title: 'Agent 版本分布', pick: (a: Agent) => `v${a.version}` },
  { key: 'env', title: '环境分布（CMDB）', pick: (a: Agent) => a.asset?.env },
  { key: 'owner', title: '责任人分布（CMDB）', pick: (a: Agent) => a.asset?.owner || 'admin' },
];

function distCount(pick: (a: Agent) => string | undefined): { name: string; value: number }[] {
  const m = new Map<string, number>();
  for (const a of agents.value) {
    const k = pick(a) || '未标注';
    m.set(k, (m.get(k) || 0) + 1);
  }
  return Array.from(m, ([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value);
}

const distCards = computed(() =>
  distDefs.map((d) => {
    const all = distCount(d.pick);
    const total = all.reduce((s, x) => s + x.value, 0);
    // 类目过多时收敛为 Top 5 + 其他
    const items = all.slice(0, 5);
    const rest = all.slice(5).reduce((s, x) => s + x.value, 0);
    if (rest > 0) items.push({ name: '其他', value: rest });
    return {
      ...d,
      total,
      items: items.map((x) => ({ ...x, pct: total ? Math.round((x.value / total) * 100) : 0 })),
    };
  }),
);

function distColor(i: number): string {
  return PALETTE[i % PALETTE.length];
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
  { colKey: 'host', title: '主机', width: 180, ellipsis: true },
  // 占用三列不定宽：均分剩余宽度，进度条随之撑满
  { colKey: 'cpu', title: 'CPU %' },
  { colKey: 'mem', title: '内存 %' },
  { colKey: 'disk', title: '磁盘 %' },
];
/* TDesign 表格 row-click 回调参数是 context（{row, ...}）而非行本身：
 * 直接把 context 当行用会取到 undefined agent_id，跳转落空——
 * 详情页拉不到主机（信息残缺），监控面板全部请求 404（打不开） */
function goDetail(ctx: any) {
  const row = (ctx?.row ?? ctx) as Agent;
  router.push({ path: '/monitor/detail', query: { agent: row.agent_id, hostname: row.hostname } });
}

// ---------- 时间格式 ----------
function fmtTime(at: number): string {
  const d = new Date(at);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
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
.health-strip {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-top: 12px;
  padding: 10px 16px;
  border-radius: var(--td-radius-medium);
  background: var(--td-bg-color-container);
  border-left: 3px solid;
}
.health-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
  animation: health-pulse 2s ease-out infinite;
}
@keyframes health-pulse {
  0% {
    box-shadow: 0 0 0 0 currentColor;
    opacity: 1;
  }
  70% {
    box-shadow: 0 0 0 6px transparent;
    opacity: 0.85;
  }
  100% {
    box-shadow: 0 0 0 0 transparent;
    opacity: 1;
  }
}
/* 暗色：健康条微光面 + 状态色辉光 */
:root[theme-mode='dark'] .health-strip {
  box-shadow: inset 0 0 24px rgba(6, 182, 212, 0.03);
}
.health-success {
  border-left-color: var(--td-success-color);
}
.health-success .health-dot {
  background: var(--td-success-color);
  color: var(--td-success-color);
}
.health-success .health-text {
  color: var(--td-success-color);
}
.health-warning {
  border-left-color: var(--td-warning-color);
}
.health-warning .health-dot {
  background: var(--td-warning-color);
  color: var(--td-warning-color);
}
.health-warning .health-text {
  color: var(--td-warning-color);
}
.health-danger {
  border-left-color: var(--td-error-color);
}
.health-danger .health-dot {
  background: var(--td-error-color);
  color: var(--td-error-color);
}
.health-danger .health-text {
  color: var(--td-error-color);
}
.health-text {
  font-size: 13px;
  font-weight: 600;
}
.refresh-dot::before {
  content: '';
  display: inline-block;
  width: 6px;
  height: 6px;
  margin-right: 6px;
  border-radius: 50%;
  background: var(--td-brand-color);
  vertical-align: 1px;
  animation: refresh-pulse 1.2s ease-in-out infinite;
}
@keyframes refresh-pulse {
  0%,
  100% {
    opacity: 0.35;
  }
  50% {
    opacity: 1;
  }
}
.refresh-select {
  width: 110px;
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
.dash-root > *:nth-child(2) {
  animation-delay: 0.04s;
}
.dash-root > *:nth-child(3) {
  animation-delay: 0.08s;
}
.dash-root > *:nth-child(4) {
  animation-delay: 0.12s;
}
.dash-root > *:nth-child(5) {
  animation-delay: 0.16s;
}
.dash-root > *:nth-child(6) {
  animation-delay: 0.2s;
}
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
/* 手机/窄屏：统计卡从 flex 等分改 auto-fit 网格（minmax 150px →
 * 手机两列、PC 列数与等分宽度不变），不再挤成一条条窄带 */
.stat-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-top: 12px;
}
/* StatBlock：色系 tint 描边 + 幽灵图标 + 玻璃面 */
.stat-row .stat-card {
  position: relative;
  min-width: 0;
  overflow: hidden;
  border-radius: 10px;
  padding: 18px 18px 14px;
  border: 1px solid rgba(148, 163, 184, 0.25);
  background: rgba(255, 255, 255, 0.85);
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
  box-shadow: 0 1px 4px rgba(15, 23, 42, 0.05);
  transition:
    border-color 0.3s ease,
    box-shadow 0.3s ease,
    transform 0.3s ease;
}
.stat-row .stat-card:hover {
  transform: translateY(-2px);
}

:root[theme-mode='dark'] .stat-row .stat-card {
  background: rgba(15, 16, 22, 0.7);
  border-color: rgba(6, 182, 212, 0.18);
  box-shadow: 0 0 15px rgba(6, 182, 212, 0.04);
}

/* 色系族：亮色中性 tint，暗色荧光 tint（cyan/emerald/rose/amber） */
.stat-card.tone-cyan {
  border-color: rgba(6, 182, 212, 0.35);
}
.stat-card.tone-emerald {
  border-color: rgba(16, 185, 129, 0.35);
}
.stat-card.tone-rose {
  border-color: rgba(244, 63, 94, 0.35);
}
.stat-card.tone-amber {
  border-color: rgba(245, 158, 11, 0.35);
}
:root[theme-mode='dark'] .stat-card.tone-cyan {
  border-color: rgba(6, 182, 212, 0.3);
  background: rgba(6, 182, 212, 0.04);
}
:root[theme-mode='dark'] .stat-card.tone-emerald {
  border-color: rgba(52, 211, 153, 0.3);
  background: rgba(52, 211, 153, 0.04);
}
:root[theme-mode='dark'] .stat-card.tone-rose {
  border-color: rgba(251, 113, 133, 0.3);
  background: rgba(251, 113, 133, 0.04);
}
:root[theme-mode='dark'] .stat-card.tone-amber {
  border-color: rgba(251, 191, 36, 0.3);
  background: rgba(251, 191, 36, 0.04);
}

/* 幽灵图标：右下角大图标低透明度斜置 */
.stat-ghost {
  position: absolute;
  right: -12px;
  bottom: -14px;
  font-size: 88px;
  opacity: 0.07;
  transform: rotate(-15deg);
  pointer-events: none;
  color: currentColor;
}
:root[theme-mode='dark'] .stat-ghost {
  opacity: 0.1;
}

.stat-head {
  position: relative;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}

/* 图标 chip：小方形 tint 面 */
.stat-chip {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 8px;
  font-size: 17px;
}
.tone-cyan .stat-chip {
  color: #06b6d4;
  background: rgba(6, 182, 212, 0.1);
}
.tone-emerald .stat-chip {
  color: #10b981;
  background: rgba(16, 185, 129, 0.1);
}
.tone-rose .stat-chip {
  color: #f43f5e;
  background: rgba(244, 63, 94, 0.1);
}
.tone-amber .stat-chip {
  color: #f59e0b;
  background: rgba(245, 158, 11, 0.1);
}

.stat-num {
  font-size: 30px;
  font-weight: 800;
  line-height: 36px;
  letter-spacing: -0.01em;
  font-variant-numeric: tabular-nums;
  margin-top: 6px;
}
/* 暗色霓虹：数字按卡色发光 */
:root[theme-mode='dark'] .stat-num {
  text-shadow: 0 0 12px currentColor;
}
.stat-label {
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--td-text-color-secondary);
}
.stat-sub {
  margin-top: 8px;
}
/* 资源卡等高：网格行拉伸（t-row 不拉伸子项），延迟卡无进度条也齐平 */
.res-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  margin-top: 12px;
}
.res-row .res-card {
  min-width: 0;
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
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.res-sub {
  margin-top: 6px;
}
.dist-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 12px;
  margin-top: 12px;
}
.dist-row .dist-card {
  min-width: 0;
}
.dist-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.dist-line {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.dist-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.dist-name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13px;
  color: var(--td-text-color-primary);
}
.dist-pct {
  white-space: nowrap;
}
.dist-count {
  font-size: 13px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  color: var(--td-text-color-primary);
  min-width: 20px;
  text-align: right;
}
.dist-bar-track {
  height: 6px;
  border-radius: 3px;
  background: var(--td-bg-color-component);
  overflow: hidden;
}
.dist-bar {
  height: 100%;
  border-radius: 3px;
  min-width: 2px;
  transition: width 0.3s ease;
}
.dist-empty {
  padding: 8px 0;
}
.top-host {
  cursor: pointer;
  color: var(--td-brand-color);
}
.top-card {
  margin-top: 12px;
}
/* 占用展示：进度条左到右撑满单元格，数值定宽右对齐保证各行条尾对齐 */
.top-usage {
  display: flex;
  align-items: center;
  gap: 8px;
}
.top-usage-bar {
  flex: 1;
  min-width: 0;
}
.top-usage-val {
  width: 42px;
  text-align: right;
  white-space: nowrap;
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}

/* 手机端：告警行拆两行（标签+主机+时间一行，标题满宽一行）；
 * 健康横幅允许换行；空态三步与骨架栅格列改满宽顺排 */
@media (max-width: 639px) {
  .alert-row {
    flex-wrap: wrap;
    row-gap: 2px;
  }
  .alert-host {
    min-width: 0;
    flex: 1;
  }
  .alert-title {
    flex: 1 1 100%;
    order: 3;
    white-space: normal;
  }
  .health-strip {
    flex-wrap: wrap;
  }
  .empty-steps :deep(.t-col),
  .dash-skeleton :deep(.t-col) {
    flex: 0 0 100% !important;
    max-width: 100% !important;
  }
}
</style>
