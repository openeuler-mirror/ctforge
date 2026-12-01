<template>
  <div>
    <!-- 主机详情首页：基本信息 + 功能罗列 -->
    <template v-if="view === 'home'">
      <t-card :bordered="false" class="detail-head">
        <template #title>
          <t-space align="center">
            <span>{{ agent?.remark || query.hostname || query.agent }}</span>
            <t-tag v-if="agent" :theme="agent.online ? 'success' : 'default'" variant="light">
              {{ agent.online ? '在线' : '离线' }}
            </t-tag>
          </t-space>
        </template>
        <template #actions>
          <t-space>
            <t-button v-if="canEditConfig" theme="warning" size="small" @click="onChangeIP">改IP</t-button>
            <t-button v-if="canUpgrade" theme="success" size="small" @click="onRemoteUpgrade">升级</t-button>
            <t-button v-if="canUpgrade" theme="danger" size="small" @click="onRemoteUninstall">卸载</t-button>
            <t-button theme="default" size="small" @click="onSetRemark">备注</t-button>
            <t-button theme="primary" :loading="loadingAgent" @click="fetchAgent">刷新</t-button>
          </t-space>
        </template>
        <t-descriptions v-if="agent" :column="4">
          <!-- agent_id 默认回退 machineid（显式配置 > machineid > hostname/IP 兜底），
              两者相同时合并展示，不同（自定义 agent_id）才分两行 -->
          <t-descriptions-item
            :label="agent.machineid && agent.machineid !== agent.agent_id ? 'Agent ID' : 'Agent ID（主机唯一标识）'"
          >
            <span :title="agent.agent_id">{{ agent.agent_id }}</span>
          </t-descriptions-item>
          <t-descriptions-item
            v-if="agent.machineid && agent.machineid !== agent.agent_id"
            label="主机唯一标识"
          >
            <span :title="agent.machineid">{{ agent.machineid }}</span>
          </t-descriptions-item>
          <t-descriptions-item label="IP">{{ agent.ip }}</t-descriptions-item>
          <t-descriptions-item label="连接来源">{{ agent.source_ip || '—' }}</t-descriptions-item>
          <t-descriptions-item label="系统">{{ agent.os }} / {{ agent.arch }}</t-descriptions-item>
          <t-descriptions-item label="版本">{{ agent.version }}</t-descriptions-item>
          <t-descriptions-item label="上线时间">{{ formatTime(agent.online_at) }}</t-descriptions-item>
          <t-descriptions-item label="离线时间">{{ formatTime(agent.offline_at) }}</t-descriptions-item>
          <t-descriptions-item label="最后在线">{{ formatTime(agent.last_seen) }}</t-descriptions-item>
          <t-descriptions-item label="运行时长">{{ formatUptime(agent.last_metrics?.uptime_sec) }}</t-descriptions-item>
          <t-descriptions-item label="进程数">{{ agent.last_metrics?.procs ?? '-' }}</t-descriptions-item>
          <t-descriptions-item label="内存">
            {{ formatKB(agent.last_metrics?.mem_used_kb) }} / {{ formatKB(agent.last_metrics?.mem_total_kb) }}
          </t-descriptions-item>
          <t-descriptions-item label="磁盘">
            {{ formatKB(agent.last_metrics?.disk_used_kb) }} / {{ formatKB(agent.last_metrics?.disk_total_kb) }}
          </t-descriptions-item>
          <t-descriptions-item label="ctforged 状态">
            <t-tag v-if="!agent.ctforge_state" theme="default" variant="light">未知</t-tag>
            <t-tag v-else-if="agent.ctforge_state === 'running'" theme="success" variant="light">运行中</t-tag>
            <t-tag v-else-if="agent.ctforge_state === 'started'" theme="success" variant="light">已拉起</t-tag>
            <t-tag v-else-if="agent.ctforge_state === 'failed'" theme="danger" variant="light">拉起失败</t-tag>
            <t-tag v-else-if="agent.ctforge_state === 'not_installed'" theme="warning" variant="light">未安装</t-tag>
            <t-tag v-else theme="default" variant="light">{{ agent.ctforge_state }}</t-tag>
          </t-descriptions-item>
          <t-descriptions-item v-if="agent.ctforge_message" label="状态详情" :span="2">
            {{ agent.ctforge_message }}
          </t-descriptions-item>
        </t-descriptions>
      </t-card>

      <!-- 功能罗列：选定后进入页内功能视图，可返回 -->
      <div class="func-hub">
        <div v-for="g in visibleGroups" :key="g.title" class="func-group">
          <div class="func-group-title">{{ g.title }}</div>
          <div class="func-grid">
            <div
              v-for="f in g.items"
              :key="f.value"
              class="func-card"
              @click="enterView(f)"
            >
              <div class="func-icon"><t-icon :name="f.icon" size="22px" /></div>
              <div class="func-body">
                <div class="func-name">
                  {{ f.label }}
                  <span v-if="f.external" class="func-badge">新标签页</span>
                </div>
                <div class="func-desc">{{ f.desc }}</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </template>

    <!-- 功能视图：页内切换，返回不跳转 -->
    <template v-else>
      <div class="view-head">
        <t-button variant="text" theme="primary" @click="goHome">
          <template #icon><t-icon name="chevron-left" /></template>
          返回主机详情
        </t-button>
        <span class="view-title">{{ viewTitle }}</span>
        <span class="view-agent">{{ agent?.remark || query.hostname || query.agent }}</span>
        <t-tag v-if="agent" :theme="agent.online ? 'success' : 'default'" variant="light" size="small">
          {{ agent.online ? '在线' : '离线' }}
        </t-tag>
      </div>

      <div class="view-body">
        <OverviewPanel v-if="view === 'overview'" :agent-id="query.agent" :meta="agent" />
        <MonitorPanel v-else-if="view === 'monitor'" :agent-id="query.agent" />
        <HardwarePanel v-else-if="view === 'hardware'" :agent-id="query.agent" :meta="agent" />
        <NetworkPanel v-else-if="view === 'network'" :agent-id="query.agent" />
        <LogsPanel v-else-if="view === 'logs'" :agent-id="query.agent" />
        <SyslogPanel v-else-if="view === 'syslog'" :agent-id="query.agent" />
        <ServicesPanel v-else-if="view === 'services'" :agent-id="query.agent" />
        <PackagesPanel v-else-if="view === 'packages'" :agent-id="query.agent" />
        <DockerPanel v-else-if="view === 'docker'" :agent-id="query.agent" />
        <PortFwdPanel v-else-if="view === 'portfwd'" :agent-id="query.agent" />
        <SysUsersPanel v-else-if="view === 'sysusers'" :agent-id="query.agent" />
        <ExecPanel v-else-if="view === 'exec'" :agent-id="query.agent" />
        <ConfigPanel v-else-if="view === 'config'" :agent-id="query.agent" />
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { DialogPlugin, MessagePlugin } from 'tdesign-vue-next';
import { useRoute, useRouter } from 'vue-router';

import { getAgent, http, type Agent } from '@/api/agent';
import { hasPerm } from '@/utils/auth';
import ConfigPanel from './ConfigPanel.vue';
import DockerPanel from './DockerPanel.vue';
import ExecPanel from './ExecPanel.vue';
import HardwarePanel from './HardwarePanel.vue';
import LogsPanel from './LogsPanel.vue';
import MonitorPanel from './MonitorPanel.vue';
import NetworkPanel from './NetworkPanel.vue';
import OverviewPanel from './OverviewPanel.vue';
import PackagesPanel from './PackagesPanel.vue';
import PortFwdPanel from './PortFwdPanel.vue';
import ServicesPanel from './ServicesPanel.vue';
import SysUsersPanel from './SysUsersPanel.vue';
import SyslogPanel from './SyslogPanel.vue';

const route = useRoute();
const router = useRouter();
const query = computed(() => route.query as { agent: string; hostname?: string });

const agent = ref<Agent | null>(null);
const loadingAgent = ref(false);

/* ==== 功能罗列（hub → 功能视图，页内切换不跳转） ==== */
interface FuncItem {
  value: string;
  label: string;
  desc: string;
  icon: string;
  perm?: string;
  external?: boolean;
}
const FUNC_GROUPS: { title: string; items: FuncItem[] }[] = [
  {
    title: '主机信息',
    items: [
      { value: 'overview', label: '总览', desc: '磁盘 IO、最近任务、快速命令、AI 分析', icon: 'dashboard' },
      { value: 'monitor', label: '监控', desc: 'CPU/内存/磁盘/负载曲线与日志', icon: 'chart-bar' },
      { value: 'hardware', label: '硬件信息', desc: 'CPU/内存/平台/磁盘/网卡', icon: 'cpu' },
      { value: 'network', label: '网络监控', desc: '速率、接口、TCP 状态、TOP 远端', icon: 'internet' },
    ],
  },
  {
    title: '日志',
    items: [
      { value: 'logs', label: '日志分析', desc: '关键字/级别过滤与统计', icon: 'file-paste', perm: 'agent.logs' },
      { value: 'syslog', label: '系统日志', desc: 'syslog/journal 查询', icon: 'computer', perm: 'agent.syslog' },
    ],
  },
  {
    title: '运维',
    items: [
      // 终端/文件管理是多窗格全屏应用，新标签页打开（其余功能页内切换）
      { value: 'terminal', label: '远程终端', desc: 'xterm 全双工持久会话、多标签', icon: 'terminal', perm: 'agent.terminal', external: true },
      { value: 'files', label: '文件管理', desc: '浏览/上传/下载/删除/重命名', icon: 'folder-open', perm: 'agent.file.view', external: true },
      { value: 'services', label: '系统服务', desc: 'systemd unit 启停/过滤', icon: 'desktop', perm: 'agent.service' },
      { value: 'packages', label: '软件包更新', desc: '检查更新、升级、更新历史', icon: 'app', perm: 'agent.pkg' },
      { value: 'docker', label: 'Docker', desc: '容器/镜像/Compose/日志', icon: 'layers', perm: 'agent.view' },
      { value: 'portfwd', label: '端口转发', desc: '该主机的转发规则管理', icon: 'link', perm: 'agent.portfwd' },
      { value: 'sysusers', label: '系统账户', desc: '账户列表/改密/锁定解锁', icon: 'user', perm: 'agent.sysuser' },
      { value: 'exec', label: '命令执行', desc: '命令/快捷命令/输出与历史', icon: 'code', perm: 'agent.cmd.exec' },
      { value: 'config', label: '客户端配置', desc: '在线修改 agent 配置并下发', icon: 'setting', perm: 'agent.file.edit' },
    ],
  },
];
const VIEW_KEYS = FUNC_GROUPS.flatMap((g) => g.items.map((f) => f.value));

// ?view= 直达功能视图；旧 ?tab= 链接同样兼容
const initView = (route.query.view as string) || (route.query.tab as string) || 'home';
const view = ref<string>(VIEW_KEYS.includes(initView) ? initView : 'home');

const visibleGroups = computed(() =>
  FUNC_GROUPS.map((g) => ({ title: g.title, items: g.items.filter((f) => !f.perm || hasPerm(f.perm)) }))
    .filter((g) => g.items.length > 0)
);

const viewTitle = computed(() => {
  const f = FUNC_GROUPS.flatMap((g) => g.items).find((x) => x.value === view.value);
  return f?.label || view.value;
});

function enterView(f: FuncItem) {
  if (f.external) {
    openExternal(f.value === 'terminal' ? '/ops/terminal' : '/ops/files');
    return;
  }
  view.value = f.value;
  router.replace({ query: { ...route.query, view: f.value, tab: undefined } });
}

function goHome() {
  view.value = 'home';
  router.replace({ query: { ...route.query, view: undefined, tab: undefined } });
}

/** 全屏应用（终端/文件管理）新标签页打开，带 agent 预选 */
function openExternal(path: string) {
  if (!agent.value?.online) {
    MessagePlugin.warning('主机离线');
    return;
  }
  window.open(`${path}?agent=${encodeURIComponent(query.value.agent)}`, '_blank');
}

// 动作按钮权限：改IP 属配置变更（agent.file.edit）；升级/卸载需 agent.upgrade
const canEditConfig = hasPerm('agent.file.edit');
const canUpgrade = hasPerm('agent.upgrade');

function formatTime(v?: number | string) {
  if (!v) return '-';
  let d: Date;
  if (typeof v === 'number') {
    // 毫秒时间戳（13 位）或秒时间戳（10 位）
    d = new Date(v > 1e12 ? v : v * 1000);
  } else {
    d = new Date(v);
  }
  if (isNaN(d.getTime())) return '-';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function formatUptime(sec?: number) {
  if (!sec) return '-';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d}天${h}时` : h ? `${h}时${m}分` : `${m}分`;
}

function formatKB(kb?: number) {
  if (kb == null) return '-';
  if (kb > 1024 * 1024) return (kb / 1024 / 1024).toFixed(1) + ' GB';
  if (kb > 1024) return (kb / 1024).toFixed(0) + ' MB';
  return kb + ' KB';
}

async function fetchAgent() {
  loadingAgent.value = true;
  try {
    agent.value = await getAgent(query.value.agent);
  } finally {
    loadingAgent.value = false;
  }
}

/** 设置主机备注名 */
async function onSetRemark() {
  if (!agent.value) return;
  const name = window.prompt('主机备注名（留空清除备注）：', agent.value.remark || '');
  if (name === null) return;
  try {
    const { setAgentRemark } = await import('@/api/agent');
    await setAgentRemark(agent.value.agent_id, name.trim());
    MessagePlugin.success(name.trim() ? '已设置备注' : '已清除备注');
    fetchAgent();
  } catch (e: any) {
    MessagePlugin.error(e.message || '设置备注失败');
  }
}

/** 修改服务端 IP */
async function onChangeIP() {
  const curIP = agent.value?.ip || '';
  const newIP = window.prompt(
    `修改服务端 IP\n当前 IP：${curIP}\n输入新的服务端地址：`,
    curIP,
  );
  if (!newIP || newIP === curIP) return;
  try {
    await http.post(`/agents/${query.value.agent}/server-ip`, {
      server_host: newIP.trim(),
      server_port: 9000,
    });
    MessagePlugin.success(`已通知客户端切换到 ${newIP.trim()}，重连后生效`);
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

/** 远程升级 */
async function onRemoteUpgrade() {
  const dlg = DialogPlugin.confirm({
    header: `远程升级 · ${query.value.hostname || query.value.agent}`,
    body: '将从服务端拉取最新版本的 agent 并替换，升级后客户端会自动重启。',
    onConfirm: async () => {
      try {
        await http.post(`/agents/${query.value.agent}/upgrade`, {});
        MessagePlugin.success('升级命令已下发');
        fetchAgent();
      } catch (e: any) {
        MessagePlugin.error(e.message || '升级失败');
      }
      dlg.destroy();
    },
  });
}

/** 远程卸载（从列表删除并清理客户端文件） */
async function onRemoteUninstall() {
  const dlg = DialogPlugin.confirm({
    header: `远程卸载 · ${query.value.hostname || query.value.agent}`,
    body: '将彻底卸载该客户端：\n1. 从主机列表删除\n2. 在客户端主机删除 agent 二进制与配置文件\n此操作不可恢复！',
    theme: 'danger',
    onConfirm: async () => {
      try {
        await http.post(`/agents/${query.value.agent}/remote-uninstall`, {});
        MessagePlugin.success('卸载命令已下发，客户端将被清除');
        setTimeout(() => window.history.back(), 2000);
      } catch (e: any) {
        MessagePlugin.error(e.message || '卸载失败');
      }
      dlg.destroy();
    },
  });
}

let timer: number | undefined;

onMounted(() => {
  fetchAgent();
  timer = window.setInterval(fetchAgent, 15000);
});
onUnmounted(() => window.clearInterval(timer));
</script>

<style scoped>
.func-hub {
  margin-top: 16px;
}
.func-group {
  margin-bottom: 20px;
}
.func-group-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--td-text-color-primary);
  margin-bottom: 12px;
}
.func-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 12px;
}
.func-card {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 14px 16px;
  border: 1px solid var(--td-component-stroke);
  border-radius: 8px;
  background: var(--td-bg-color-container);
  cursor: pointer;
  transition: all 0.2s;
}
.func-card:hover {
  border-color: var(--td-brand-color);
  box-shadow: 0 2px 12px rgba(0, 82, 217, 0.1);
  transform: translateY(-1px);
}
.func-icon {
  width: 44px;
  height: 44px;
  border-radius: 8px;
  background: var(--td-brand-color-light);
  color: var(--td-brand-color);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.func-name {
  font-size: 14px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.func-badge {
  font-size: 10px;
  font-weight: 400;
  color: var(--td-brand-color);
  background: var(--td-brand-color-light);
  border-radius: 8px;
  padding: 1px 6px;
  margin-left: 6px;
}
.func-desc {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-top: 2px;
}
.view-head {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 6px 0 12px;
  border-bottom: 1px solid var(--td-component-stroke);
}
.view-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.view-agent {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.view-body {
  margin-top: 16px;
}
</style>
