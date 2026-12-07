<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLog">刷新</t-button>
    </template>

    <!-- 当前开机状态 -->
    <div v-if="current" class="rb-now">
      <div class="rb-now-item">
        <span class="rb-k">本次开机</span>
        <b>{{ formatTime(current.boot_time) }}</b>
      </div>
      <div class="rb-now-item">
        <span class="rb-k">已运行</span>
        <b>{{ humanDur(current.uptime_sec) }}</b>
      </div>
      <div class="rb-now-item">
        <span class="rb-k">历史重启</span>
        <b>{{ boots.length }} 次</b>
      </div>
    </div>

    <t-table :data="boots" :columns="columns" :loading="loading" row-key="boot_time" hover size="small" :max-height="560">
      <template #boot="{ row }"><span class="mono">{{ formatTime(row.boot_time) }}</span></template>
      <template #shutdown="{ row }"><span class="mono">{{ row.shutdown_time ? formatTime(row.shutdown_time) : '-' }}</span></template>
      <template #duration="{ row }">{{ humanDur(row.duration_sec) || '-' }}</template>
      <template #state="{ row }">
        <t-tag :theme="stateTheme(row.state)" variant="light" size="small">{{ stateText(row.state) }}</t-tag>
      </template>
      <template #kernel="{ row }"><span class="mono">{{ row.kernel || '-' }}</span></template>
    </t-table>

    <t-empty v-if="!loading && !boots.length" description="暂无重启记录（wtmp 无 BOOT_TIME 条目）" style="padding: 32px 0" />
  </t-card>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getRebootLog, type RebootBoot, type RebootCurrent } from '@/api/agent';

/**
 * 主机详情「重启日志」：开关机历史（wtmp 配对）与当前开机状态（procfs）。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const boots = ref<RebootBoot[]>([]);
const current = ref<RebootCurrent | null>(null);

const columns = [
  { colKey: 'boot', title: '开机时间', width: 170 },
  { colKey: 'shutdown', title: '关机时间', width: 170 },
  { colKey: 'duration', title: '运行时长', width: 130 },
  { colKey: 'state', title: '方式', width: 110 },
  { colKey: 'kernel', title: '内核', ellipsis: true },
];

function stateText(s: string): string {
  return ({ running: '运行中', clean: '正常关机', crash: '异常断电' } as Record<string, string>)[s] || s;
}
function stateTheme(s: string): 'primary' | 'success' | 'danger' | 'default' {
  return ({ running: 'primary', clean: 'success', crash: 'danger' } as const)[s as 'running'] || 'default';
}

function formatTime(ts: number): string {
  return ts > 0 ? dayjs(ts * 1000).format('YYYY-MM-DD HH:mm:ss') : '-';
}

/** 秒数 → 可读时长（如 3 天 5 时 20 分） */
function humanDur(sec?: number): string {
  if (!sec || sec <= 0) return '';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d} 天 ${h} 时` : h > 0 ? `${h} 时 ${m} 分` : `${m} 分`;
}

async function fetchLog() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份丢弃 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await getRebootLog(aid);
    if (aid !== props.agentId) return;
    boots.value = res.boots || [];
    current.value = res.current || null;
  } catch {
    /* 拉取失败保留现有展示，由下一次显式刷新重试 */
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

watch(() => props.agentId, () => {
  /* 切换即清空：旧主机开机状态与重启历史不滞留 */
  boots.value = [];
  current.value = null;
  fetchLog();
});
onMounted(() => fetchLog());
</script>

<style scoped>
.rb-now { display: flex; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
.rb-now-item {
  border: 1px solid var(--td-component-border); border-radius: 6px; padding: 8px 14px;
  display: flex; flex-direction: column; gap: 4px; min-width: 150px;
}
.rb-k { font-size: 12px; color: var(--td-text-color-secondary); }
.rb-now-item b { font-size: 14px; }
.mono { font-family: 'SF Mono', Consolas, monospace; font-size: 12px; }
</style>
