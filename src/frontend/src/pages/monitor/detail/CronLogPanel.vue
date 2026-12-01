<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLog">刷新</t-button>
    </template>

    <t-form layout="inline" style="margin-bottom: 12px">
      <t-form-item label="用户">
        <t-input v-model="filter.user" placeholder="按执行用户过滤" style="width: 160px" clearable />
      </t-form-item>
      <t-form-item label="命令">
        <t-input v-model="filter.command" placeholder="按命令内容过滤" style="width: 220px" clearable />
      </t-form-item>
    </t-form>

    <t-table :data="shown" :columns="columns" :loading="loading" row-key="time" hover size="small" :max-height="560">
      <template #time="{ row }"><span class="mono">{{ formatTime(row.time) }}</span></template>
      <template #command="{ row }"><span class="mono">{{ row.command }}</span></template>
    </t-table>

    <t-empty v-if="!loading && !recent.length" description="暂无定时任务执行记录（journal/cron 无 CMD 行）" style="padding: 32px 0" />
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getCronLog, type CronLogEntry } from '@/api/agent';

/**
 * 主机详情「定时任务日志」：cron/crond 的 (user) CMD (command) 执行记录，
 * journalctl _COMM=cron 精确匹配，文件兜底。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const recent = ref<CronLogEntry[]>([]);
const filter = ref({ user: '', command: '' });

const columns = [
  { colKey: 'time', title: '时间', width: 170 },
  { colKey: 'user', title: '用户', width: 140 },
  { colKey: 'command', title: '命令', ellipsis: true },
];

const shown = computed(() => recent.value.filter((e) => {
  if (filter.value.user && !(e.user || '').includes(filter.value.user)) return false;
  const kw = filter.value.command.trim().toLowerCase();
  if (kw && !(e.command || '').toLowerCase().includes(kw)) return false;
  return true;
}));

function formatTime(ts: number): string {
  return ts > 0 ? dayjs(ts * 1000).format('YYYY-MM-DD HH:mm:ss') : '-';
}

async function fetchLog() {
  if (!props.agentId) return;
  loading.value = true;
  try {
    const res = await getCronLog(props.agentId);
    recent.value = res.entries || [];
  } finally {
    loading.value = false;
  }
}

watch(() => props.agentId, () => fetchLog());
onMounted(() => fetchLog());
</script>

<style scoped>
.mono { font-family: 'SF Mono', Consolas, monospace; font-size: 12px; }
</style>
