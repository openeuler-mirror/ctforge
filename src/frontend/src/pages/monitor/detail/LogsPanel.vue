<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="() => fetchLogs()">刷新</t-button>
    </template>

    <!-- 统计卡片 -->
    <t-row :gutter="16" style="margin-bottom: 16px">
      <t-col :span="3" v-for="(item, key) in statCards" :key="key">
        <t-card :bordered="false" class="stat-card" :class="`stat-${key}`">
          <div class="stat-num">{{ item.count }}</div>
          <div class="stat-label">{{ item.label }}</div>
        </t-card>
      </t-col>
    </t-row>

    <!-- 搜索过滤 -->
    <t-form layout="inline" style="margin-bottom: 16px">
      <t-form-item label="级别">
        <t-select v-model="filterLevel" style="width: 120px" @change="() => fetchLogs()">
          <t-option value="" label="全部" />
          <t-option value="debug" label="debug" />
          <t-option value="info" label="info" />
          <t-option value="warn" label="warn" />
          <t-option value="error" label="error" />
        </t-select>
      </t-form-item>
      <t-form-item label="关键字">
        <t-input
          v-model="filterKeyword"
          placeholder="搜索日志内容"
          style="width: 260px"
          clearable
          @enter="() => fetchLogs()"
        />
      </t-form-item>
      <t-form-item>
        <t-button theme="primary" @click="() => fetchLogs()">搜索</t-button>
        <t-button theme="default" style="margin-left: 8px" @click="resetFilter">重置</t-button>
      </t-form-item>
    </t-form>

    <!-- 日志表格 -->
    <t-table
      :data="logs"
      :columns="columns"
      :loading="loading"
      row-key="timestamp"
      hover
      size="small"
      :max-height="600"
    >
      <template #level="{ row }">
        <t-tag :theme="levelTheme(row.level)" variant="light" size="small">{{ row.level }}</t-tag>
      </template>
      <template #time="{ row }">
        <span class="time">{{ formatTime(row.timestamp) }}</span>
      </template>
      <template #message="{ row }">
        <span class="msg" :class="`msg-${row.level}`">{{ row.message }}</span>
      </template>
    </t-table>
  </t-card>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { analyzeLogs, type LogEntry } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 主机详情「日志分析」页签：agent 日志按级别/关键字过滤，
 * 附带级别统计聚类；15s 静默轮询自刷新（遮罩仅首轮与手动刷新，
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const logs = ref<LogEntry[]>([]);
const stats = ref<Record<string, number>>({});
const filterLevel = ref('');
const filterKeyword = ref('');

let fetched = false; // 首轮标记：遮罩只盖第一次加载，此后轮询静默换数据

const statCards = computed(() => ({
  total: { label: '总计', count: stats.value.total ?? 0 },
  info: { label: 'Info', count: stats.value.info ?? 0 },
  warn: { label: 'Warn', count: stats.value.warn ?? 0 },
  error: { label: 'Error', count: stats.value.error ?? 0 },
}));

const columns = [
  { colKey: 'time', title: '时间', width: 160 },
  { colKey: 'level', title: '级别', width: 80 },
  { colKey: 'message', title: '内容', ellipsis: true },
];

function levelTheme(level: string) {
  switch (level) {
    case 'error':
      return 'danger';
    case 'warn':
      return 'warning';
    case 'debug':
      return 'default';
    default:
      return 'primary';
  }
}

function formatTime(ts: number) {
  return dayjs(ts).format('YYYY-MM-DD HH:mm:ss.SSS');
}

/**
 * 拉取日志。silent=true（轮询通道）：不转 loading、数据原位静默更新，
 * 表格不再每 15s 闪一次遮罩；手动刷新/改过滤/切主机走非静默通道，保留按钮反馈。
 */
async function fetchLogs(silent = false) {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换（含 15s 轮询在飞拍），迟到的
   * 旧主机响应整份丢弃，否则会把新主机的日志打回旧主机数据 */
  const aid = props.agentId;
  const first = !fetched;
  if (first || !silent) loading.value = true;
  try {
    const res = await analyzeLogs(aid, filterKeyword.value, filterLevel.value, 200);
    if (aid !== props.agentId) return;
    logs.value = res.entries;
    stats.value = res.stats;
  } catch {
    /* 拉取失败保留现有展示：轮询通道静默重试，手动通道由下一次刷新重试 */
  } finally {
    fetched = true; // 首次尝试即计（含失败）：持续失败时不每拍闪遮罩，静默重试
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId && (first || !silent)) loading.value = false;
  }
}

/** 轮询通道：静默；共享 hook 管节拍（在飞跳拍/后台标签页暂停/失败保留旧数据） */
useAutoRefresh(() => fetchLogs(true), 15);

function resetFilter() {
  filterKeyword.value = '';
  filterLevel.value = '';
  fetchLogs();
}

watch(
  () => props.agentId,
  () => {
    /* 切换即清空：旧主机日志与统计不滞留在表格里 */
    logs.value = [];
    stats.value = {};
    fetchLogs();
  },
);
</script>

<style scoped>
.stat-card {
  text-align: center;
  padding: 16px 8px;
}
.stat-num {
  font-size: 28px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.stat-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-top: 4px;
}
.stat-total .stat-num {
  color: #0052d9;
}
.stat-info .stat-num {
  color: #0594fa;
}
.stat-warn .stat-num {
  color: #ed7b2f;
}
.stat-error .stat-num {
  color: #e34d59;
}
.time {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  font-family: monospace;
}
.msg {
  font-family: monospace;
  font-size: 12px;
}
.msg-error {
  color: #e34d59;
}
.msg-warn {
  color: #ed7b2f;
}
</style>
