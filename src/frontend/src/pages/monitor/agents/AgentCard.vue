<template>
  <div class="hud-card agent-card" @click="$emit('open')">
    <span class="hud-corner-tr"></span>
    <span class="hud-corner-bl"></span>
    <div class="hud-scan"></div>

    <!-- 头部：图标 chip + 名称/备注 + 状态点 -->
    <div class="ac-head">
      <div class="ac-icon-chip" :class="agent.online ? 'is-up' : 'is-down'">
        <t-icon name="server" />
      </div>
      <div class="ac-title">
        <div class="ac-name" :title="agent.hostname">{{ agent.remark || agent.hostname }}</div>
        <div class="ac-sub mono">{{ agent.ip || agent.hostname }}</div>
      </div>
      <span class="ac-status" :class="agent.online ? 'up' : agent.discovered ? 'pending' : 'down'">
        <span class="ac-status-dot"></span>{{ statusText }}
      </span>
    </div>

    <!-- 资源条：CPU / 内存 / 磁盘（工业条纹 + 发光前缘） -->
    <div class="ac-meters">
      <div v-for="m in meters" :key="m.label" class="ac-meter">
        <span class="ac-meter-label mono">{{ m.label }}</span>
        <div class="ac-bar">
          <div class="ac-bar-ruler"></div>
          <div class="ac-bar-fill" :class="`lv-${m.level}`" :style="{ width: `${Math.min(100, m.pct)}%` }"></div>
        </div>
        <span class="ac-meter-val mono">{{ m.text }}</span>
      </div>
    </div>

    <!-- CPU 走势（2h）+ 元信息 -->
    <div class="ac-foot">
      <div ref="chartEl" class="ac-spark"></div>
      <div class="ac-meta">
        <div class="ac-meta-item">
          <span class="ac-meta-k mono">SYS</span>
          <span class="ac-meta-v" :title="`${agent.os || ''} ${agent.os_version || ''}`">{{ osShort }}</span>
        </div>
        <div class="ac-meta-item">
          <span class="ac-meta-k mono">VER</span>
          <span class="ac-meta-v mono">{{ agent.version || '—' }}</span>
        </div>
        <div class="ac-meta-item">
          <span class="ac-meta-k mono">SEEN</span>
          <span class="ac-meta-v mono">{{ seenText }}</span>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import * as echarts from 'echarts/core';
import { LineChart } from 'echarts/charts';
import { GridComponent, TooltipComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import dayjs from 'dayjs';

import { getMetrics, type Agent, type MetricPoint } from '@/api/agent';

echarts.use([LineChart, GridComponent, TooltipComponent, CanvasRenderer]);

const props = defineProps<{ agent: Agent }>();
defineEmits<{ (e: 'open'): void }>();

/* ================= 状态 ================= */

const statusText = computed(() => {
  if (props.agent.online) return '在线';
  if (props.agent.discovered) return '待接入';
  return '离线';
});

/* ================= 资源条 ================= */

const metrics = computed(() => props.agent.last_metrics);

function levelOf(pct: number): number {
  if (pct >= 90) return 3;
  if (pct >= 75) return 2;
  if (pct >= 50) return 1;
  return 0;
}

const meters = computed(() => [
  {
    label: 'CPU',
    pct: metrics.value?.cpu_percent ?? 0,
    text: `${(metrics.value?.cpu_percent ?? 0).toFixed(1)}`,
    level: levelOf(metrics.value?.cpu_percent ?? 0),
  },
  {
    label: 'MEM',
    pct: metrics.value?.mem_percent ?? 0,
    text: `${(metrics.value?.mem_percent ?? 0).toFixed(1)}`,
    level: levelOf(metrics.value?.mem_percent ?? 0),
  },
  {
    label: 'DSK',
    pct: metrics.value?.disk_percent ?? 0,
    text: `${(metrics.value?.disk_percent ?? 0).toFixed(1)}`,
    level: levelOf(metrics.value?.disk_percent ?? 0),
  },
]);

/* ================= 元信息 ================= */

const osShort = computed(() => {
  const os = props.agent.os || '—';
  const ver = (props.agent.os_version || '').split('.')[0];
  return ver ? `${os} ${ver}` : os;
});

const seenText = computed(() => {
  const t = props.agent.last_seen;
  if (!t) return '—';
  // last_seen 是服务端 time.Time（RFC3339 字符串）：Number() 算术会得 NaN，
  // 直接 dayjs 解析（与 agents 表格/HostHeader/OverviewPanel 同法）
  return dayjs(t).format('MM-DD HH:mm');
});

/* ================= CPU 迷你走势（2h 历史） ================= */

const chartEl = ref<HTMLElement>();
let chart: echarts.ECharts | null = null;
let timer: number | undefined;
const history = ref<MetricPoint[]>([]);

async function loadHistory() {
  if (!props.agent.online) return;
  try {
    history.value = await getMetrics(props.agent.agent_id);
  } catch {
    /* 静默：走势图缺数据不致命 */
  }
  render();
}

function render() {
  if (!chart) return;
  const pts = (history.value || []).slice(-240);
  if (!pts.length) {
    chart.clear();
    return;
  }
  chart.setOption({
    grid: { left: 0, right: 0, top: 4, bottom: 0 },
    tooltip: {
      trigger: 'axis',
      formatter: (ps: any) => {
        const p = ps?.[0];
        if (!p) return '';
        return `${dayjs(p.data[0]).format('HH:mm')} · CPU ${Number(p.data[1]).toFixed(1)}%`;
      },
    },
    xAxis: { type: 'time', show: false },
    yAxis: { show: false, max: 100 },
    series: [
      {
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: pts.map((p) => [p.timestamp, p.cpu]),
        lineStyle: { width: 1.5, color: '#22d3ee', shadowColor: 'rgba(34,211,238,0.45)', shadowBlur: 6 },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: 'rgba(34,211,238,0.28)' },
            { offset: 1, color: 'rgba(34,211,238,0)' },
          ]),
        },
      },
    ],
  });
}

function resize() {
  chart?.resize();
}

onMounted(() => {
  if (chartEl.value) {
    chart = echarts.init(chartEl.value);
  }
  loadHistory();
  // 后台标签页不刷（与主机列表页同法）：隐藏 tab 里每卡 60s 的走势拉取是纯服务端开销
  timer = window.setInterval(() => {
    if (document.hidden) return;
    loadHistory();
  }, 60_000);
  window.addEventListener('resize', resize, false);
});

onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer);
  window.removeEventListener('resize', resize, false);
  chart?.dispose();
  chart = null;
});

watch(() => props.agent.agent_id, loadHistory);
</script>

<style scoped lang="less">
.agent-card {
  padding: 18px 18px 14px;
  cursor: pointer;
  overflow: hidden;
  border-radius: 8px;
}

/* ---------- 头部 ---------- */
.ac-head {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 14px;
}

.ac-icon-chip {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 40px;
  height: 40px;
  border-radius: 8px;
  flex-shrink: 0;
  font-size: 18px;
  color: var(--ctf-cyan-hi, #22d3ee);
  background: rgba(6, 182, 212, 0.08);
  border: 1px solid rgba(6, 182, 212, 0.25);

  &.is-down {
    color: #94a3b8;
    background: rgba(148, 163, 184, 0.08);
    border-color: rgba(148, 163, 184, 0.25);
  }
}

.ac-title {
  flex: 1;
  min-width: 0;
}

.ac-name {
  font-size: 15px;
  font-weight: 700;
  letter-spacing: 0.02em;
  color: var(--td-text-color-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  transition: color 0.3s ease;

  .hud-card:hover & {
    color: var(--ctf-cyan-hi, #22d3ee);
  }
}

.ac-sub {
  font-size: 12px;
  color: var(--ctf-cyan, #06b6d4);
  opacity: 0.8;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-top: 2px;
}

/* 状态徽标：点 + 文本 */
.ac-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 500;
  border: 1px solid;

  &.up {
    color: var(--ctf-emerald, #34d399);
    border-color: rgba(52, 211, 153, 0.4);
    background: rgba(52, 211, 153, 0.08);
  }
  &.down {
    color: var(--ctf-rose, #fb7185);
    border-color: rgba(251, 113, 133, 0.4);
    background: rgba(251, 113, 133, 0.08);
  }
  &.pending {
    color: var(--ctf-amber, #fbbf24);
    border-color: rgba(251, 191, 36, 0.4);
    background: rgba(251, 191, 36, 0.08);
  }

  .ac-status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
  }
  &.up .ac-status-dot {
    animation: ac-pulse 2s ease-out infinite;
  }
}

@keyframes ac-pulse {
  0% {
    box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.5);
  }
  70% {
    box-shadow: 0 0 0 5px rgba(52, 211, 153, 0);
  }
  100% {
    box-shadow: 0 0 0 0 rgba(52, 211, 153, 0);
  }
}

/* ---------- 资源条 ---------- */
.ac-meters {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 12px;
}

.ac-meter {
  display: flex;
  align-items: center;
  gap: 10px;
}

.ac-meter-label {
  width: 30px;
  font-size: 11px;
  letter-spacing: 0.08em;
  color: var(--td-text-color-secondary);
}

.ac-meter-val {
  width: 42px;
  text-align: right;
  font-size: 11px;
  color: var(--td-text-color-primary);
}

/* 工业条纹资源条：轨道 + 刻度 + 条纹填充 + 发光前缘 */
.ac-bar {
  position: relative;
  flex: 1;
  height: 8px;
  border-radius: 2px;
  overflow: hidden;
  background: rgba(148, 163, 184, 0.15);
  border: 1px solid rgba(148, 163, 184, 0.12);
}

.ac-bar-ruler {
  position: absolute;
  inset: 0;
  opacity: 0.25;
  background-image: linear-gradient(90deg, rgba(148, 163, 184, 0.9) 1px, transparent 1px);
  background-size: 10% 100%;
  z-index: 0;
}

.ac-bar-fill {
  position: relative;
  height: 100%;
  transition: width 0.5s ease-out;
  z-index: 1;
  background-color: #2563eb;
  background-image: linear-gradient(
    45deg,
    rgba(0, 0, 0, 0.18) 25%,
    transparent 25%,
    transparent 50%,
    rgba(0, 0, 0, 0.18) 50%,
    rgba(0, 0, 0, 0.18) 75%,
    transparent 75%,
    transparent
  );
  background-size: 4px 4px;

  &.lv-0 {
    background-color: #2563eb;
  }
  &.lv-1 {
    background-color: #8b5cf6;
  }
  &.lv-2 {
    background-color: #f59e0b;
  }
  &.lv-3 {
    background-color: #f43f5e;
  }

  /* 发光前缘（暗色下白光、亮色下红光） */
  &::after {
    content: '';
    position: absolute;
    right: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: currentColor;
  }
  &.lv-0::after {
    color: #93c5fd;
  }
  &.lv-1::after {
    color: #c4b5fd;
  }
  &.lv-2::after {
    color: #fcd34d;
  }
  &.lv-3::after {
    color: #fecdd3;
  }
}

:root[theme-mode='dark'] .ac-bar-fill::after {
  background: #fff;
  box-shadow: 0 0 8px rgba(255, 255, 255, 0.8);
}

/* ---------- 走势 + 元信息 ---------- */
.ac-foot {
  display: flex;
  gap: 14px;
  align-items: stretch;
  border-top: 1px solid rgba(148, 163, 184, 0.12);
  padding-top: 10px;
}

.ac-spark {
  flex: 1.2;
  height: 44px;
  min-width: 0;
}

.ac-meta {
  flex: 1;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 4px;
  min-width: 0;
}

.ac-meta-item {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
}

.ac-meta-k {
  font-size: 10px;
  letter-spacing: 0.14em;
  color: var(--td-text-color-secondary);
  opacity: 0.75;
}

.ac-meta-v {
  font-size: 11px;
  color: var(--td-text-color-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
/* 手机端单列卡：走势线与元信息上下堆叠——元信息三行不再被 spark 挤压，
 * SYS/VER/SEEN 横排平铺一列放不下时自动换行 */
@media (max-width: 639px) {
  .ac-foot {
    flex-direction: column;
    gap: 10px;
  }
  .ac-meta {
    flex-direction: row;
    flex-wrap: wrap;
    gap: 4px 16px;
  }
}
</style>
