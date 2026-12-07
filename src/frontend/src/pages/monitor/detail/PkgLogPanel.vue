<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLog">刷新</t-button>
    </template>

    <t-form layout="inline" style="margin-bottom: 12px">
      <t-form-item label="动作">
        <t-select v-model="filter.action" style="width: 120px" clearable>
          <t-option value="install" label="安装" />
          <t-option value="upgrade" label="升级" />
          <t-option value="remove" label="卸载" />
          <t-option value="purge" label="清除" />
        </t-select>
      </t-form-item>
      <t-form-item label="软件包">
        <t-input v-model="filter.package" placeholder="按包名过滤" style="width: 200px" clearable />
      </t-form-item>
    </t-form>

    <t-table :data="shown" :columns="columns" :loading="loading" row-key="time" hover size="small" :max-height="560">
      <template #time="{ row }"><span class="mono">{{ formatTime(row.time) }}</span></template>
      <template #action="{ row }">
        <t-tag :theme="actionTheme(row.action)" variant="light" size="small">{{ ACTION_LABEL[row.action] || row.action }}</t-tag>
      </template>
      <template #package="{ row }"><span class="mono">{{ row.package }}</span></template>
      <template #version="{ row }">
        <span class="mono">
          <template v-if="row.old_version">{{ row.old_version }} → {{ row.version || '?' }}</template>
          <template v-else>{{ row.version || '-' }}</template>
        </span>
      </template>
    </t-table>

    <t-empty v-if="!loading && !recent.length" description="暂无软件包流水（dpkg.log/yum.log 无记录）" style="padding: 32px 0" />
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getPkgLog, type PkgLogEntry } from '@/api/agent';

/**
 * 主机详情「软件包日志」：dpkg.log / yum.log 安装、升级、卸载流水（含轮转文件）。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const recent = ref<PkgLogEntry[]>([]);
const filter = ref({ action: '', package: '' });

const ACTION_LABEL: Record<string, string> = {
  install: '安装',
  upgrade: '升级',
  remove: '卸载',
  purge: '清除',
};

const columns = [
  { colKey: 'time', title: '时间', width: 170 },
  { colKey: 'action', title: '动作', width: 90 },
  { colKey: 'package', title: '软件包', width: 260 },
  { colKey: 'version', title: '版本变化', ellipsis: true },
];

function actionTheme(action: string): 'success' | 'primary' | 'danger' | 'default' {
  if (action === 'install') return 'success';
  if (action === 'upgrade') return 'primary';
  if (action === 'remove' || action === 'purge') return 'danger';
  return 'default';
}

const shown = computed(() => recent.value.filter((e) => {
  if (filter.value.action && e.action !== filter.value.action) return false;
  if (filter.value.package && !e.package.includes(filter.value.package)) return false;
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
    const res = await getPkgLog(aid);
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
