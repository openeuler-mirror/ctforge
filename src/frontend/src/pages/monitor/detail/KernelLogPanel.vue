<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLog">刷新</t-button>
    </template>

    <t-form layout="inline" style="margin-bottom: 12px">
      <t-form-item label="级别">
        <t-select v-model="filter.level" style="width: 120px" clearable>
          <t-option value="err" label="错误及以下" />
          <t-option value="warning" label="警告及以下" />
          <t-option value="notice" label="注意及以下" />
        </t-select>
      </t-form-item>
      <t-form-item label="关键字">
        <t-input v-model="filter.keyword" placeholder="如 oom、I/O error、segfault" style="width: 220px" clearable />
      </t-form-item>
    </t-form>

    <t-table :data="shown" :columns="columns" :loading="loading" row-key="time" hover size="small" :max-height="560">
      <template #time="{ row }"><span class="mono">{{ formatTime(row.time) }}</span></template>
      <template #level="{ row }">
        <t-tag :theme="levelTheme(row.level)" variant="light" size="small">{{ row.level_name }}</t-tag>
      </template>
      <template #message="{ row }"><span class="mono">{{ row.message }}</span></template>
    </t-table>

    <t-empty v-if="!loading && !recent.length" description="暂无内核日志（环形缓冲为空）" style="padding: 32px 0" />
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getKernelLog, type KernelLogEntry } from '@/api/agent';

/**
 * 主机详情「内核日志」：/dev/kmsg 环形缓冲最近 300 条（agent 原生读取，
 * 墙钟时间 = 开机时刻 + 记录偏移）。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const recent = ref<KernelLogEntry[]>([]);
const filter = ref({ level: '', keyword: '' });

/** syslog 级别序号：0 emerg … 7 debug；「及以下」= 序号 ≤ 阈值 */
const LEVEL_RANK: Record<string, number> = { err: 3, warning: 4, notice: 5 };

const columns = [
  { colKey: 'time', title: '时间', width: 170 },
  { colKey: 'level', title: '级别', width: 100 },
  { colKey: 'message', title: '内容', ellipsis: true },
];

function levelTheme(lv: number): 'danger' | 'warning' | 'default' {
  if (lv <= 3) return 'danger';
  if (lv === 4) return 'warning';
  return 'default';
}

const shown = computed(() => recent.value.filter((e) => {
  if (filter.value.level && e.level > (LEVEL_RANK[filter.value.level] ?? 7)) return false;
  const kw = filter.value.keyword.trim().toLowerCase();
  if (kw && !e.message.toLowerCase().includes(kw)) return false;
  return true;
}));

function formatTime(ts: number): string {
  return ts > 0 ? dayjs(ts * 1000).format('YYYY-MM-DD HH:mm:ss') : '-';
}

async function fetchLog() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份
   * 丢弃，否则会把新主机的记录打回旧主机数据 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await getKernelLog(aid);
    if (aid !== props.agentId) return;
    recent.value = res.entries || [];
  } catch {
    /* 拉取失败保留现有展示，由下一次显式刷新重试 */
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

watch(() => props.agentId, () => {
  /* 切换即清空：旧主机记录不滞留在表格里 */
  recent.value = [];
  fetchLog();
});
onMounted(() => fetchLog());
</script>

<style scoped>
.mono { font-family: 'SF Mono', Consolas, monospace; font-size: 12px; }
</style>
