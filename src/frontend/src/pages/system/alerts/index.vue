<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>告警中心</span>
          <t-badge v-if="unresolvedCount > 0" :count="unresolvedCount" color="red" />
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-checkbox v-model="includeResolved">显示已解决</t-checkbox>
          <t-button theme="primary" :loading="loading" @click="fetchAlerts">刷新</t-button>
        </t-space>
      </template>

      <t-alert v-if="loaded && !alerts.length" theme="success" style="margin-bottom: 16px">
        当前无告警，一切正常。
      </t-alert>

      <t-table v-else :data="alerts" :columns="columns" :loading="loading" row-key="id" hover>
        <template #level="{ row }">
          <t-tag :theme="levelTheme(row.level)" variant="light" size="small">{{ levelText(row.level) }}</t-tag>
        </template>
        <template #kind="{ row }">
          <span class="kind">{{ kindText(row.kind) }}</span>
        </template>
        <template #time="{ row }">{{ formatMs(row.created_at) }}</template>
        <template #status="{ row }">
          <t-tag v-if="row.resolved" theme="default" variant="outline" size="small">已解决</t-tag>
          <t-tag v-else theme="warning" variant="light" size="small">未解决</t-tag>
        </template>
        <template #op="{ row }">
          <t-link v-if="!row.resolved" theme="success" hover="color" @click="onResolve(row)">标记解决</t-link>
          <span v-else>-</span>
        </template>
      </t-table>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import { listAlerts, resolveAlert, type AlertItem } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

const alerts = ref<AlertItem[]>([]);
const loading = ref(false);
const includeResolved = ref(false);
/* 数据到达旗标：空声明（“当前无告警”）只能在拉取成功后出现，
 * 首载在飞/失败时 alerts 恒为空数组，不得假报一切正常 */
const loaded = ref(false);

const unresolvedCount = computed(() => alerts.value.filter((a) => !a.resolved).length);

const columns: PrimaryTableCol[] = [
  { colKey: 'level', title: '级别', width: 80 },
  { colKey: 'kind', title: '类型', width: 120 },
  { colKey: 'title', title: '标题', ellipsis: true },
  { colKey: 'agent_id', title: '主机', width: 160 },
  { colKey: 'time', title: '时间', width: 160 },
  { colKey: 'status', title: '状态', width: 90 },
  { colKey: 'op', title: '操作', width: 100, fixed: 'right' },
];

function levelTheme(l: string): 'danger' | 'warning' | 'primary' | 'default' {
  const m: Record<string, 'danger' | 'warning' | 'primary'> = { critical: 'danger', warning: 'warning', info: 'primary' };
  return m[l] ?? 'default';
}

function levelText(l: string) {
  return { critical: '严重', warning: '警告', info: '信息' }[l] || l;
}

function kindText(k: string) {
  return {
    offline: '离线',
    high_cpu: 'CPU 过高',
    high_mem: '内存过高',
    high_swap: 'Swap 过高',
    high_disk: '磁盘过高',
    net_spike: '流量异常',
    ssh_brute: 'SSH 爆破',
    custom: '自定义',
  }[k] || k;
}

function formatMs(ms: number) {
  return ms ? dayjs(ms).format('MM-DD HH:mm:ss') : '-';
}

/* 操作成功后立即刷新：必须「新替旧」——在飞的旧响应（解决动作前发出）
 * 后到会把刚解决的行放回未解决列表，token 丢弃过期响应 */
let fetchToken = 0;

async function doFetch(myToken = ++fetchToken) {
  loading.value = true;
  try {
    const list = await listAlerts(includeResolved.value);
    if (myToken !== fetchToken) return;
    alerts.value = list;
    loaded.value = true;
  } catch {
    // 拉取失败保留旧快照：下次轮询自动重试；不吞成 unhandled rejection
  } finally {
    loading.value = false;
  }
}

async function fetchAlerts() {
  // 单飞守卫：15s 轮询在上一拉取在飞时不再叠加（慢后端下先发后到的
  // 旧响应会把列表数据回退一个周期，请求也会越积越多）
  if (loading.value) return;
  await doFetch();
}

async function fetchLatest() {
  const myToken = ++fetchToken;
  await doFetch(myToken);
}

async function onResolve(row: AlertItem) {
  try {
    await resolveAlert(row.agent_id, row.kind);
    MessagePlugin.success('已标记解决');
    fetchLatest();
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

/** 数据轮询：共享 hook —— 挂载即拉取、上一轮未结束自动跳过、
 * 后台标签页暂停（切回时数据过期立即补拉）、单次失败不断流 */
useAutoRefresh(fetchAlerts, 15);
</script>

<style scoped>
.kind { font-size: 12px; color: var(--td-text-color-secondary); }
</style>
