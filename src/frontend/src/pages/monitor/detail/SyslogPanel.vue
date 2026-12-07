<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLogs">查询</t-button>
    </template>

    <t-form layout="inline" style="margin-bottom: 16px">
      <t-form-item label="级别">
        <t-select v-model="query.priority" style="width: 120px" clearable>
          <t-option value="err" label="错误" />
          <t-option value="warning" label="警告" />
          <t-option value="info" label="信息" />
          <t-option value="debug" label="调试" />
        </t-select>
      </t-form-item>
      <t-form-item label="服务">
        <t-input v-model="query.unit" placeholder="如 sshd.service" style="width: 160px" clearable />
      </t-form-item>
      <t-form-item label="关键字">
        <t-input v-model="query.keyword" placeholder="搜索日志内容" style="width: 200px" clearable @enter="fetchLogs" />
      </t-form-item>
      <t-form-item label="条数">
        <t-select v-model="query.lines" style="width: 100px">
          <t-option :value="50" label="50" />
          <t-option :value="100" label="100" />
          <t-option :value="200" label="200" />
          <t-option :value="500" label="500" />
        </t-select>
      </t-form-item>
    </t-form>

    <div class="log-count">共 {{ total }} 条</div>

    <t-table :data="logs" :columns="columns" :loading="loading" row-key="timestamp" hover size="small" :max-height="600">
      <template #time="{ row }">
        <span class="time">{{ formatTime(row.timestamp) }}</span>
      </template>
      <template #priority="{ row }">
        <t-tag :theme="prioTheme(row.priority)" variant="light" size="small">{{ row.priority }}</t-tag>
      </template>
      <template #unit="{ row }">
        <span class="unit">{{ row.unit || '-' }}</span>
      </template>
      <template #message="{ row }">
        <span class="msg">{{ row.message }}</span>
      </template>
    </t-table>
  </t-card>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { querySysLog, type SysLogEntry, type SysLogQuery } from '@/api/agent';

/**
 * 主机详情「系统日志」页签：syslog/journal 按级别/服务/关键字/条数查询。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const logs = ref<SysLogEntry[]>([]);
const total = ref(0);
const query = ref<SysLogQuery>({ priority: '', unit: '', keyword: '', lines: 100 });

const columns = [
  { colKey: 'time', title: '时间', width: 160 },
  { colKey: 'priority', title: '级别', width: 80 },
  { colKey: 'unit', title: '服务', width: 180, ellipsis: true },
  { colKey: 'message', title: '内容', ellipsis: true },
];

function prioTheme(p: string) {
  switch (p) {
    case 'err': case 'error': return 'danger';
    case 'warning': case 'warn': return 'warning';
    case 'debug': return 'default';
    default: return 'primary';
  }
}

function formatTime(ts: number) {
  return ts > 0 ? dayjs(ts).format('MM-DD HH:mm:ss') : '-';
}

async function fetchLogs() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份
   * 丢弃，否则会把新主机的查询结果打回旧主机数据 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await querySysLog(aid, query.value);
    if (aid !== props.agentId) return;
    logs.value = res.entries;
    total.value = res.total;
  } catch {
    /* 拉取失败保留现有展示，由下一次显式查询重试 */
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

watch(() => props.agentId, () => {
  /* 切换即清空：旧主机记录与计数不滞留在表格里 */
  logs.value = [];
  total.value = 0;
  fetchLogs();
});

onMounted(() => fetchLogs());
</script>

<style scoped>
.log-count {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-bottom: 8px;
}
.time {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  font-family: monospace;
}
.unit {
  font-family: monospace;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
.msg {
  font-family: monospace;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
