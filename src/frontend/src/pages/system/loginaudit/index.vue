<template>
  <t-card :bordered="false">
    <template #title>登录审计{{ isAdmin ? '（全局）' : '（本人）' }}</template>
    <template #actions>
      <t-select
        v-model="eventFilter"
        :options="eventOptions"
        style="width: 130px"
        @change="applyFilter"
      />
      <t-button theme="primary" :loading="loading" @click="fetchLogins">刷新</t-button>
    </template>

    <t-table :data="filtered" :columns="columns" :loading="loading" row-key="time" hover size="small" :max-height="640">
      <template #time="{ row }">{{ formatTime(row.time) }}</template>
      <template #user="{ row }"><t-tag variant="outline" size="small">{{ row.user }}</t-tag></template>
      <template #event="{ row }">
        <t-tag :theme="row.event === 'login' ? 'primary' : 'default'" variant="light" size="small">
          {{ row.event === 'login' ? '登录' : '登出' }}
        </t-tag>
      </template>
      <template #ok="{ row }">
        <t-tag :theme="row.ok ? 'success' : 'danger'" variant="light" size="small">{{ row.ok ? '成功' : '失败' }}</t-tag>
      </template>
      <template #ip="{ row }"><span class="mono">{{ row.ip }}</span></template>
      <template #ua="{ row }"><span class="ua" :title="row.ua">{{ row.ua || '-' }}</span></template>
    </t-table>
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import { listLoginAudit } from '@/api/agent';
import type { LoginAuditEntry } from '@/api/agent';
import { getRole } from '@/utils/auth';

const entries = ref<LoginAuditEntry[]>([]);
const loading = ref(false);
const eventFilter = ref('all');

const isAdmin = computed(() => getRole() === 'admin');

const eventOptions = [
  { label: '全部事件', value: 'all' },
  { label: '登录', value: 'login' },
  { label: '登出', value: 'logout' },
];

const filtered = computed(() =>
  eventFilter.value === 'all' ? entries.value : entries.value.filter((e) => e.event === eventFilter.value),
);

const columns: PrimaryTableCol[] = [
  { colKey: 'time', title: '时间', width: 180 },
  { colKey: 'user', title: '用户', width: 140 },
  { colKey: 'event', title: '事件', width: 90 },
  { colKey: 'ok', title: '结果', width: 90 },
  { colKey: 'reason', title: '失败原因', width: 160, ellipsis: true },
  { colKey: 'ip', title: '来源 IP', width: 150 },
  { colKey: 'ua', title: '浏览器 / 客户端', ellipsis: true },
];

function formatTime(t: string) {
  return t ? dayjs(t).format('YYYY-MM-DD HH:mm:ss') : '-';
}

function applyFilter() {
  /* computed 自动感应对筛选项无额外动作 */
}

async function fetchLogins() {
  loading.value = true;
  try {
    entries.value = await listLoginAudit(300);
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载失败');
  } finally {
    loading.value = false;
  }
}

onMounted(fetchLogins);
</script>

<style scoped>
.mono {
  font-family: monospace;
  font-size: 12px;
}

.ua {
  font-family: monospace;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
</style>
