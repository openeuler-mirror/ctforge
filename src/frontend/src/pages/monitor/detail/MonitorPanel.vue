<template>
  <div>
    <div class="live-bar">
      <span class="live-dot"></span>
      <span>自动刷新中</span>
      <span class="live-sub">每 15 秒 · 最近更新 {{ lastUpdateText }}</span>
    </div>
    <t-row :gutter="16">
      <t-col :span="6">
        <t-card title="CPU 使用率" :bordered="false">
          <div ref="cpuChart" class="chart"></div>
          <div v-if="stealPct > 0.5" class="metric-detail">
            宿主抢占 {{ stealPct.toFixed(1) }}%（steal，vCPU 被宿主机偷走）
          </div>
        </t-card>
      </t-col>
      <t-col :span="6">
        <t-card title="内存使用率" :bordered="false">
          <div ref="memChart" class="chart"></div>
          <div v-if="lm" class="metric-detail">
            可用 {{ kbText(lm.mem_available_kb) }} · 缓存 {{ kbText(lm.mem_cached_kb) }} · Swap {{ lm.swap_percent?.toFixed(1) ?? '0' }}%
          </div>
        </t-card>
      </t-col>
    </t-row>
    <t-row :gutter="16" style="margin-top: 16px">
      <t-col :span="6">
        <t-card title="磁盘使用率" :bordered="false">
          <div ref="diskChart" class="chart"></div>
        </t-card>
      </t-col>
      <t-col :span="6">
        <t-card title="负载 (1min)" :bordered="false">
          <div ref="loadChart" class="chart"></div>
        </t-card>
      </t-col>
    </t-row>

    <t-card title="日志" :bordered="false" style="margin-top: 16px">
      <t-table :data="logs" :columns="logColumns" row-key="timestamp" :loading="loadingLogs" size="small" hover>
        <template #level="{ row }">
          <t-tag :theme="logTheme(row.level)" variant="light" size="small">{{ row.level }}</t-tag>
        </template>
        <template #time="{ row }">
          {{ dayjs(row.timestamp).format('MM-DD HH:mm:ss') }}
        </template>
      </t-table>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue';
import * as echarts from 'echarts';
import dayjs from 'dayjs';

import { getLogs, getMetrics, type Agent, type LogEntry, type MetricPoint } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 监控面板（CPU/内存/磁盘/负载曲线 + 最近日志）。
 * 主机详情页功能视图与旧「监控」页签共用；自带轮询与图表生命周期。
 * meta 可选：传入时在图表下方展示内存明细与 CPU steal。
 */
const props = defineProps<{ agentId: string; meta?: Agent | null }>();

const lm = computed(() => props.meta?.last_metrics || null);
const stealPct = computed(() => lm.value?.cpu_steal_percent ?? 0);

/** KB → 人类可读 */
function kbText(kb?: number): string {
  if (!kb) return '-';
  if (kb >= 1024 * 1024) return `${(kb / 1024 / 1024).toFixed(1)} GB`;
  return `${Math.round(kb / 1024)} MB`;
}

const logs = ref<LogEntry[]>([]);
const series = ref<MetricPoint[]>([]);
const loadingLogs = ref(false);

const cpuChart = ref<HTMLElement>();
const memChart = ref<HTMLElement>();
const diskChart = ref<HTMLElement>();
const loadChart = ref<HTMLElement>();
const charts = shallowRef<echarts.ECharts[]>([]);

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

function renderChart(el: HTMLElement | undefined, name: string, data: MetricPoint[], key: keyof MetricPoint, color: string) {
  if (!el) return;
  let chart = echarts.getInstanceByDom(el);
  if (!chart) {
    chart = echarts.init(el);
    charts.value.push(chart);
  }
  chart.setOption({
    grid: { left: 42, right: 12, top: 16, bottom: 24 },
    tooltip: { trigger: 'axis' },
    xAxis: {
      type: 'category',
      data: data.map((p) => dayjs(p.timestamp).format('HH:mm:ss')),
      axisLabel: { hideOverlap: true, color: 'rgba(148, 163, 184, 0.9)', fontFamily: 'IBM Plex Mono, Menlo, monospace' },
      axisLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.3)' } },
    },
    yAxis: {
      type: 'value',
      max: key === 'load1' ? undefined : 100,
      axisLabel: { color: 'rgba(148, 163, 184, 0.9)', fontFamily: 'IBM Plex Mono, Menlo, monospace' },
      splitLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.15)' } },
    },
    series: [{
      name,
      type: 'line',
      data: data.map((p) => Math.round((p[key] as number) * 100) / 100),
      smooth: true,
      showSymbol: false,
      /* 渐变面积 + 线光晕（暗色荧光质感） */
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: `${color}55` },
          { offset: 1, color: `${color}00` },
        ]),
      },
      lineStyle: { color, width: 2, shadowColor: `${color}80`, shadowBlur: 6 },
      itemStyle: { color },
    }],
  });
}

function renderAll() {
  const d = series.value;
  renderChart(cpuChart.value, 'CPU %', d, 'cpu', '#2563eb');
  renderChart(memChart.value, '内存 %', d, 'mem', '#10b981');
  renderChart(diskChart.value, '磁盘 %', d, 'disk', '#f59e0b');
  renderChart(loadChart.value, 'Load1', d, 'load1', '#8b5cf6');
}

async function fetchAll() {
  if (!props.agentId) return;
  const [m, l] = await Promise.all([
    getMetrics(props.agentId),
    getLogs(props.agentId, 100),
  ]);
  series.value = m;
  logs.value = [...l].reverse();
  renderAll();
}

function onResize() {
  charts.value.forEach((c) => c.resize());
}

/** 自动刷新：挂载即拉取，此后每 15s 一轮；后台标签页暂停、切回补刷 */
const { lastRefreshAt, refresh } = useAutoRefresh(fetchAll, 15);

const lastUpdateText = computed(() =>
  lastRefreshAt.value ? dayjs(lastRefreshAt.value).format('HH:mm:ss') : '—');

onMounted(() => window.addEventListener('resize', onResize));
onUnmounted(() => {
  window.removeEventListener('resize', onResize);
  charts.value.forEach((c) => c.dispose());
});
defineExpose({ refresh });
</script>

<style scoped>
.chart {
  height: 200px;
}

.metric-detail {
  margin-top: 8px;
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.live-bar {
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
  0%, 100% { opacity: 1; }
  50% { opacity: 0.3; }
}

.live-sub {
  margin-left: 4px;
}
</style>
