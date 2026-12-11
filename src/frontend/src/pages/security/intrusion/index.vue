<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>入侵检测</span>
          <span class="dim">CTForge 守护状态 · 安全事件流（各主机上报）</span>
        </t-space>
      </template>
      <template #actions>
        <t-button theme="primary" :loading="loading" @click="fetchAll">刷新</t-button>
      </template>

      <t-loading :loading="loading && !loaded">
        <!-- ctforged 状态板 -->
        <div class="sum-row">
          <div class="sum-cell"><span class="sum-num green">{{ daemonCount('running') }}</span><span class="sum-label">运行中</span></div>
          <div class="sum-cell"><span class="sum-num orange">{{ daemonCount('started') }}</span><span class="sum-label">启动中</span></div>
          <div class="sum-cell"><span class="sum-num red">{{ daemonCount('failed') }}</span><span class="sum-label">失败</span></div>
          <div class="sum-cell"><span class="sum-num">{{ daemonCount('not_installed') }}</span><span class="sum-label">未安装</span></div>
          <div class="sum-cell"><span class="sum-num">{{ unresolvedCount }}</span><span class="sum-label">未恢复事件</span></div>
        </div>

        <t-card :bordered="false" class="sub-card" header="CTForge 守护状态">
          <t-table :data="agents" :columns="daemonColumns" row-key="agent_id" size="small" hover @row-click="goIntrusion">
            <template #host="{ row }">
              <span class="host-name">{{ hostname(row.agent_id) }}</span>
            </template>
            <template #state="{ row }">
              <t-tag :theme="daemonTheme(row.ctforge_state)" variant="light" size="small">{{ daemonText(row.ctforge_state) }}</t-tag>
            </template>
            <template #online="{ row }">
              <t-tag v-if="row.online" theme="success" variant="light" size="small">在线</t-tag>
              <t-tag v-else theme="danger" variant="light" size="small">离线</t-tag>
            </template>
          </t-table>
        </t-card>

        <!-- 安全事件流 -->
        <t-card :bordered="false" class="sub-card">
          <template #title>
            <t-space align="center">
              <span>安全事件流</span>
              <t-radio-group v-model="stateFilter" variant="default-filled" size="small" @change="fetchAll">
                <t-radio-button value="all">全部</t-radio-button>
                <t-radio-button value="open">未恢复</t-radio-button>
                <t-radio-button value="resolved">已恢复</t-radio-button>
              </t-radio-group>
            </t-space>
          </template>

          <t-alert v-if="!events.length" theme="success">
            近期无安全事件（SSH 爆破 / 流量异常 / 客户端异常）。
          </t-alert>
          <t-table v-else :data="events" :columns="eventColumns" row-key="id" size="small" hover>
            <template #kind="{ row }">
              <t-tag :theme="kindTheme(row.kind)" variant="light" size="small">{{ kindText(row.kind) }}</t-tag>
            </template>
            <template #level="{ row }">
              <t-tag :theme="levelTheme(row.level)" variant="light" size="small">{{ levelText(row.level) }}</t-tag>
            </template>
            <template #host="{ row }">
              <span class="host-name">{{ hostname(row.agent_id) }}</span>
            </template>
            <template #title="{ row }">
              <t-tooltip :content="row.detail || row.title" placement="top">
                <span class="evt-title">{{ row.title }}</span>
              </t-tooltip>
            </template>
            <template #st="{ row }">
              <t-tag v-if="row.resolved" theme="success" variant="light" size="small">已恢复</t-tag>
              <t-button v-else size="small" variant="text" theme="primary" @click.stop="onResolve(row)">标记恢复</t-button>
            </template>
            <template #time="{ row }">{{ formatMs(row.created_at) }}</template>
          </t-table>
        </t-card>
      </t-loading>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';
import { useRouter } from 'vue-router';

import { listAgents, listAlerts, resolveAlert, type Agent, type AlertItem } from '@/api/agent';

const router = useRouter();
const agents = ref<Agent[]>([]);
const alerts = ref<AlertItem[]>([]);
const loading = ref(false);
const loaded = ref(false);
const stateFilter = ref<'all' | 'open' | 'resolved'>('all');
let timer: number | null = null;

// 安全类异常（agent MsgAnomaly 上报：SSH 爆破 / 流量异常 / 客户端异常）
const SEC_KINDS = ['ssh_brute', 'net_spike', 'custom'];

const hostMap = computed(() => {
  const m: Record<string, string> = {};
  for (const a of agents.value) m[a.agent_id] = a.hostname || a.agent_id;
  return m;
});

const events = computed(() => {
  let list = alerts.value.filter((a) => SEC_KINDS.includes(a.kind));
  if (stateFilter.value === 'open') list = list.filter((a) => !a.resolved);
  if (stateFilter.value === 'resolved') list = list.filter((a) => a.resolved);
  return list.sort((a, b) => b.created_at - a.created_at);
});

const unresolvedCount = computed(() =>
  alerts.value.filter((a) => SEC_KINDS.includes(a.kind) && !a.resolved).length);

function daemonCount(state: string) {
  return agents.value.filter((a) => a.ctforge_state === state).length;
}
function daemonTheme(s?: string): 'success' | 'warning' | 'danger' | 'default' {
  return ({ running: 'success', started: 'warning', failed: 'danger' } as const)[s as 'running'] ?? 'default';
}
function daemonText(s?: string) {
  return ({ running: '运行中', started: '启动中', failed: '失败', not_installed: '未安装' } as Record<string, string>)[s || ''] || '未知';
}
function kindText(k: string) {
  return ({ ssh_brute: 'SSH 爆破', net_spike: '流量异常', custom: '客户端异常' } as Record<string, string>)[k] || k;
}
function kindTheme(k: string): 'danger' | 'warning' | 'default' {
  return ({ ssh_brute: 'danger', net_spike: 'warning' } as const)[k as 'ssh_brute'] ?? 'default';
}
function levelTheme(l: string): 'danger' | 'warning' | 'default' {
  return ({ error: 'danger', warn: 'warning' } as const)[l as 'error'] ?? 'default';
}
function levelText(l: string) {
  return ({ error: '严重', warn: '警告', info: '提示' } as Record<string, string>)[l] || l;
}
function hostname(id: string) {
  return hostMap.value[id] || id;
}
function formatMs(ms: number) {
  return dayjs(ms).format('MM-DD HH:mm:ss');
}

const daemonColumns: PrimaryTableCol[] = [
  { colKey: 'host', title: '主机', width: 200, ellipsis: true },
  { colKey: 'state', title: 'CTForge', width: 110 },
  { colKey: 'online', title: '在线状态', width: 100 },
];
const eventColumns: PrimaryTableCol[] = [
  { colKey: 'time', title: '时间', width: 150 },
  { colKey: 'host', title: '主机', width: 160, ellipsis: true },
  { colKey: 'kind', title: '类型', width: 110 },
  { colKey: 'level', title: '级别', width: 90 },
  { colKey: 'title', title: '事件', ellipsis: true },
  { colKey: 'st', title: '状态', width: 110 },
];

/* 操作成功后立即刷新：必须「新替旧」——在飞的旧响应（恢复动作前发出）后到
 * 会把刚恢复的告警放回未解决列表，token 丢弃过期响应 */
let fetchToken = 0;

async function doFetch(myToken = ++fetchToken) {
  loading.value = true;
  try {
    const [as_, als] = await Promise.all([listAgents(), listAlerts(true)]);
    if (myToken !== fetchToken) return;
    agents.value = as_;
    alerts.value = als;
    loaded.value = true;
  } catch {
    // 拉取失败保留旧快照：下次轮询自动重试；瞬时失败每 15s 弹 toast 只会成为噪音
  } finally {
    loading.value = false;
  }
}

async function fetchAll() {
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
    MessagePlugin.success('已标记恢复');
    fetchLatest();
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

function goIntrusion(ctx: any) {
  const row = (ctx?.row ?? ctx) as Agent;
  router.push({ path: '/monitor/detail', query: { agent: row.agent_id, hostname: hostname(row.agent_id), view: 'intrusion' } });
}

onMounted(() => {
  fetchAll();
  timer = window.setInterval(fetchAll, 15000);
});
onUnmounted(() => {
  if (timer) window.clearInterval(timer);
});
</script>

<style scoped>
.dim { font-size: 12px; color: var(--td-text-color-secondary); }
.green { color: var(--td-success-color); }
.orange { color: var(--td-warning-color); }
.red { color: var(--td-error-color); }
.host-name { font-weight: 500; }
.evt-title { cursor: default; }

.sum-row {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 16px;
}
.sum-cell {
  flex: 1;
  min-width: 100px;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 12px 8px;
  background: var(--td-bg-color-container);
  border-radius: var(--td-radius-medium);
}
.sum-num { font-size: 22px; line-height: 30px; font-weight: 600; }
.sum-label { font-size: 12px; color: var(--td-text-color-secondary); }

.sub-card { margin-top: 12px; }
</style>
