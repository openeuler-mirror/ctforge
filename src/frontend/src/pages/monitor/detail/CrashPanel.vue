<template>
  <t-loading :loading="loading">
    <div class="crash">
      <!-- 采集概览：内核版本 / 采集时间 / 缓存回放提示 + 重新采集 -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="crash" />
            <span>宕机采集</span>
            <t-tag v-if="res?.stale" theme="warning" variant="outline" size="small">缓存回放（主机离线）</t-tag>
          </t-space>
        </template>
        <template #actions>
          <t-button theme="primary" :loading="loading" @click="fetchLog">重新采集</t-button>
        </template>
        <div v-if="res" class="summary">
          <span class="sum-item">内核：<span class="mono">{{ res.kernel || '-' }}</span></span>
          <span class="sum-item">采集时间：<span class="mono">{{ formatMs(res.collected_at) }}</span></span>
          <span class="sum-item">崩溃现场：<span class="strong">{{ res.total }}</span> 处</span>
        </div>
        <t-alert v-else-if="!loading" theme="info" :close="false">
          点击「重新采集」从目标主机提取崩溃现场（kdump 转储 / 上一次启动 / 当前启动三源）。
        </t-alert>
      </t-card>

      <!-- 现场列表：每处崩溃一张满宽卡 -->
      <t-card v-for="(e, i) in entries" :key="i" :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-tag :theme="sourceTheme(e.source)" variant="light" size="small">{{ sourceLabel(e.source) }}</t-tag>
            <span class="mono">{{ formatTime(e.crash_time) }}</span>
          </t-space>
        </template>
        <div v-if="e.panic" class="panic-line mono">{{ e.panic }}</div>
        <div v-else class="empty-hint">未提取到 panic 原因行</div>
        <div v-if="e.path" class="path-line mono">崩溃文件：{{ e.path }}</div>

        <!-- Call Trace 帧序列（终端风格） -->
        <div v-if="e.frames && e.frames.length" class="trace-block">
          <div class="block-title">Call Trace（{{ e.frames.length }} 帧）</div>
          <div class="frames mono">
            <div v-for="(f, j) in e.frames" :key="j" class="frame-row">
              <span class="frame-idx">#{{ j }}</span>
              <span class="frame-func">{{ f.func }}</span>
              <span class="frame-raw">{{ f.raw.slice(f.func.length) }}</span>
              <t-tag v-if="f.module" theme="primary" variant="outline" size="small">{{ f.module }}</t-tag>
            </div>
          </div>
        </div>
        <div v-else-if="e.frames === null" class="empty-hint">Call Trace 需升级 Agent 后可见</div>

        <!-- 伴生事件 + 污染标志 -->
        <div v-if="e.events && e.events.length" class="events">
          <t-tag
            v-for="(ev, j) in e.events"
            :key="j"
            :theme="eventTheme(ev.kind)"
            variant="light"
            size="small"
            class="event-tag"
          >
            {{ eventLabel(ev.kind) }}：{{ ev.line }}
          </t-tag>
        </div>
        <div v-if="e.tainted" class="taint-line mono">内核污染：{{ e.tainted }}</div>

        <!-- 原文尾巴（终端风格，可折叠） -->
        <div v-if="e.raw_tail" class="trace-block">
          <div class="block-title" @click="toggleTail(i)">
            原文尾巴（{{ e.raw_tail.split('\n').length }} 行）
            <t-icon :name="openTails[i] ? 'chevron-up' : 'chevron-down'" />
          </div>
          <pre v-show="openTails[i]" class="raw-tail mono">{{ e.raw_tail }}</pre>
        </div>
      </t-card>

      <t-empty
        v-if="!loading && !entries.length"
        description="未采集到崩溃现场（目标主机可能没有宕机记录）"
        style="padding: 40px 0"
      />
    </div>
  </t-loading>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getCrashLog, type CrashLogEntry, type CrashLogResult } from '@/api/agent';

/**
 * 主机详情「宕机分析」：agent 三源采集（kdump vmcore / journalctl 上次启动 /
 * 当前启动）提取 panic 原因与 Call Trace；知识库匹配与大模型分析在后续
 * 卡片区落位。采集链路昂贵（journalctl 双查询），不做自动轮询、只显式采集。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const res = ref<CrashLogResult | null>(null);

const entries = computed<CrashLogEntry[]>(() => res.value?.entries || []);

function formatTime(sec: number): string {
  return sec > 0 ? dayjs(sec * 1000).format('YYYY-MM-DD HH:mm:ss') : '时间不可得';
}

function formatMs(ms: number): string {
  return ms > 0 ? dayjs(ms).format('YYYY-MM-DD HH:mm:ss') : '-';
}

function sourceLabel(s: string): string {
  if (s === 'vmcore') return 'kdump 转储';
  if (s === 'journal_prev') return '上次启动日志';
  if (s === 'journal_current') return '当前启动日志';
  return s;
}

function sourceTheme(s: string): 'danger' | 'warning' | 'primary' {
  if (s === 'vmcore') return 'danger';
  if (s === 'journal_prev') return 'warning';
  return 'primary';
}

/** 伴生事件的中文标签与主题 */
const EVENT_META: Record<string, { label: string; theme: 'danger' | 'warning' | 'primary' | 'default' }> = {
  oom: { label: '内存耗尽', theme: 'danger' },
  soft_lockup: { label: '软锁死', theme: 'warning' },
  hard_lockup: { label: '硬锁死', theme: 'danger' },
  hung_task: { label: '任务阻塞', theme: 'warning' },
  rcu_stall: { label: 'RCU 停滞', theme: 'warning' },
  fs_error: { label: '文件系统错误', theme: 'danger' },
  io_error: { label: 'IO 错误', theme: 'danger' },
  hw_error: { label: '硬件错误', theme: 'danger' },
  segfault: { label: '段错误', theme: 'default' },
};

function eventLabel(kind: string): string {
  return EVENT_META[kind]?.label || kind;
}

function eventTheme(kind: string): 'danger' | 'warning' | 'primary' | 'default' {
  return EVENT_META[kind]?.theme || 'default';
}

/** 原文尾巴折叠态（默认收起，第一现场默认展开） */
const openTails = ref<Record<number, boolean>>({});

function toggleTail(i: number) {
  openTails.value = { ...openTails.value, [i]: !openTails.value[i] };
}

function resetTails(n: number) {
  const map: Record<number, boolean> = {};
  for (let i = 0; i < n; i++) map[i] = i === 0;
  openTails.value = map;
}

async function fetchLog() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份丢弃 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const r = await getCrashLog(aid);
    if (aid !== props.agentId) return;
    res.value = r;
    resetTails(r.entries?.length || 0);
  } catch {
    /* 拉取失败保留现有展示，由下一次显式采集重试 */
  } finally {
    if (aid === props.agentId) loading.value = false;
  }
}

watch(
  () => props.agentId,
  () => {
    res.value = null;
    fetchLog();
  },
);
onMounted(() => fetchLog());
</script>

<style scoped>
.crash > * {
  margin-bottom: 16px;
}
.crash > :last-child {
  margin-bottom: 0;
}
.summary {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 24px;
  align-items: center;
}
.sum-item {
  font-size: 13px;
  color: var(--td-text-color-secondary);
}
.strong {
  font-weight: 600;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
.panic-line {
  font-size: 13px;
  color: var(--td-error-color);
  word-break: break-all;
}
.path-line {
  margin-top: 8px;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  word-break: break-all;
}
.trace-block {
  margin-top: 12px;
}
.block-title {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-bottom: 6px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.frames {
  background: var(--td-bg-color-component, #1e1e1e);
  border-radius: var(--td-radius-medium, 6px);
  padding: 10px 12px;
  overflow-x: auto;
}
.frame-row {
  display: flex;
  align-items: center;
  gap: 8px;
  white-space: nowrap;
  line-height: 1.8;
  color: #d4d4d4;
}
.frame-idx {
  color: #858585;
  min-width: 34px;
}
.frame-func {
  color: #d7ba7d;
}
.frame-raw {
  color: #9cdcfe;
}
.events {
  margin-top: 12px;
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.event-tag {
  max-width: 100%;
  white-space: normal;
}
.taint-line {
  margin-top: 10px;
  font-size: 12px;
  color: var(--td-warning-color);
}
.raw-tail {
  background: var(--td-bg-color-component, #1e1e1e);
  color: #d4d4d4;
  border-radius: var(--td-radius-medium, 6px);
  padding: 10px 12px;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 360px;
  overflow-y: auto;
  margin: 0;
}
.empty-hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
</style>
