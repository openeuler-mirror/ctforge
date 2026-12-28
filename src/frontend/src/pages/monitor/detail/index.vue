<template>
  <div>
    <!-- 主机详情首页：基本信息 + 功能罗列 -->
    <template v-if="view === 'home'">
      <HostHeader
        :agent="agent"
        :loading="loadingAgent"
        :fallback-name="query.hostname"
        @refresh="fetchAgent"
        @remark="onSetRemark"
      />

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
        <t-button class="view-back" variant="text" theme="primary" @click="goHome">
          <template #icon><t-icon name="chevron-left" /></template>
          返回主机详情
        </t-button>
        <span class="view-divider"></span>
        <span class="view-title">{{ viewTitle }}</span>
        <!-- 机器上下文（备注名 + 状态）推到最右：不再挤在返回/标题旁边 -->
        <span class="view-agent">{{ agent?.remark || agent?.hostname || query.hostname || shortId(query.agent) }}</span>
        <t-tag v-if="agent && agent.online" theme="success" variant="light" size="small">在线</t-tag>
        <t-tooltip v-else-if="agent && agent.discovered" content="局域网发现的主机，尚未接入控制通道">
          <t-tag theme="warning" variant="light" size="small">待接入</t-tag>
        </t-tooltip>
        <t-tag v-else-if="agent" theme="default" variant="light" size="small">离线</t-tag>
      </div>

      <div class="view-body">
        <OverviewPanel v-if="view === 'overview'" :agent-id="query.agent" :meta="agent" @view="switchView" />
        <MonitorPanel v-else-if="view === 'monitor'" :agent-id="query.agent" :meta="agent" />
        <TrafficAlertPanel v-else-if="view === 'alert-traffic'" :agent-id="query.agent" :meta="agent" />
        <SSHAlertPanel v-else-if="view === 'alert-ssh'" :agent-id="query.agent" />
        <GrafanaPanel v-else-if="view === 'tsdb'" :agent-id="query.agent" />
        <HardwarePanel v-else-if="view === 'hardware'" :agent-id="query.agent" :meta="agent" />
        <CmdbPanel v-else-if="view === 'cmdb'" :agent-id="query.agent" :meta="agent" @refresh="fetchAgent" />
        <DiskSmartPanel v-else-if="view === 'disks'" :agent-id="query.agent" :meta="agent" />
        <NetworkPanel v-else-if="view === 'network'" :agent-id="query.agent" />
        <LogsPanel v-else-if="view === 'logs'" :agent-id="query.agent" />
        <SyslogPanel v-else-if="view === 'syslog'" :agent-id="query.agent" />
        <LoginLogPanel v-else-if="view === 'login-log'" :agent-id="query.agent" />
        <RebootPanel v-else-if="view === 'reboot-log'" :agent-id="query.agent" />
        <AuthLogPanel v-else-if="view === 'auth-log'" :agent-id="query.agent" />
        <KernelLogPanel v-else-if="view === 'kernel-log'" :agent-id="query.agent" />
        <CrashPanel v-else-if="view === 'crash'" :agent-id="query.agent" />
        <CronLogPanel v-else-if="view === 'cron-log'" :agent-id="query.agent" />
        <PkgLogPanel v-else-if="view === 'pkg-log'" :agent-id="query.agent" />
        <ServicesPanel v-else-if="view === 'services'" :agent-id="query.agent" />
        <PackagesPanel v-else-if="view === 'packages'" :agent-id="query.agent" />
        <DockerPanel v-else-if="view === 'docker'" :agent-id="query.agent" />
        <LibvirtPanel v-else-if="view === 'libvirt'" :agent-id="query.agent" />
        <PortFwdPanel v-else-if="view === 'portfwd'" :agent-id="query.agent" />
        <SysUsersPanel v-else-if="view === 'sysusers'" :agent-id="query.agent" />
        <ExecPanel v-else-if="view === 'exec'" :agent-id="query.agent" />
        <ConfigPanel v-else-if="view === 'config'" :agent-id="query.agent" />
        <!-- 终端/文件管理：多窗格全屏应用，页内按需加载嵌入；主机离线时明确提示而非静默失败 -->
        <template v-else-if="view === 'terminal' || view === 'files'">
          <t-alert v-if="agent && !agent.online" theme="warning" style="margin-bottom: 12px">
            <template #icon><t-icon name="error-circle" /></template>
            主机离线，无法打开{{ view === 'terminal' ? '终端' : '文件管理' }}；请确认客户端运行与网络连通后重试。
          </t-alert>
          <template v-else>
            <TerminalApp v-if="view === 'terminal'" :agent-id="query.agent" embedded />
            <FilesApp v-else :agent-id="query.agent" />
          </template>
        </template>
        <!-- 入侵检测/主机加固/自定义扫描：页内按需加载嵌入 -->
        <IntrusionApp v-else-if="view === 'intrusion'" :agent-id="query.agent" />
        <SecurityApp v-else-if="view === 'security'" :agent-id="query.agent" />
        <HardeningApp v-else-if="view === 'hardening'" :agent-id="query.agent" />
        <ScanApp v-else-if="view === 'scan'" :agent-id="query.agent" />
        <!-- Agent 管理：远程升级/卸载 -->
        <AgentManagePanel v-else-if="view === 'agent-mgr'" :agent-id="query.agent" :meta="agent" @refresh="fetchAgent" />
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import { useRoute, useRouter } from 'vue-router';

import { getAgent, type Agent } from '@/api/agent';
import { hasPerm } from '@/utils/auth';
import { useAutoRefresh } from '@/hooks';
import AgentManagePanel from './AgentManagePanel.vue';
import CmdbPanel from './CmdbPanel.vue';
import ConfigPanel from './ConfigPanel.vue';
import DiskSmartPanel from './DiskSmartPanel.vue';
import DockerPanel from './DockerPanel.vue';
import LibvirtPanel from './LibvirtPanel.vue';
import ExecPanel from './ExecPanel.vue';
import HardwarePanel from './HardwarePanel.vue';
import HostHeader from './HostHeader.vue';
import LogsPanel from './LogsPanel.vue';
import MonitorPanel from './MonitorPanel.vue';
import GrafanaPanel from './GrafanaPanel.vue';
import NetworkPanel from './NetworkPanel.vue';
import OverviewPanel from './OverviewPanel.vue';
import SSHAlertPanel from './SSHAlertPanel.vue';
import TrafficAlertPanel from './TrafficAlertPanel.vue';
import PackagesPanel from './PackagesPanel.vue';
import PortFwdPanel from './PortFwdPanel.vue';
import ServicesPanel from './ServicesPanel.vue';
import SysUsersPanel from './SysUsersPanel.vue';
import AuthLogPanel from './AuthLogPanel.vue';
import CrashPanel from './CrashPanel.vue';
import CronLogPanel from './CronLogPanel.vue';
import KernelLogPanel from './KernelLogPanel.vue';
import LoginLogPanel from './LoginLogPanel.vue';
import PkgLogPanel from './PkgLogPanel.vue';
import RebootPanel from './RebootPanel.vue';
import SyslogPanel from './SyslogPanel.vue';
// 终端/文件管理体量大，按需加载
const TerminalApp = defineAsyncComponent(() => import('../terminal/index.vue'));
const FilesApp = defineAsyncComponent(() => import('../files/index.vue'));
// 入侵检测/主机加固/自定义扫描页同样整页复用，按需加载
const IntrusionApp = defineAsyncComponent(() => import('../ctforge/index.vue'));
const SecurityApp = defineAsyncComponent(() => import('../security/index.vue'));
const HardeningApp = defineAsyncComponent(() => import('../hardening/index.vue'));
const ScanApp = defineAsyncComponent(() => import('../hardening/custom.vue'));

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
}
const FUNC_GROUPS: { title: string; items: FuncItem[] }[] = [
  {
    title: '主机信息',
    items: [
      { value: 'overview', label: '总览', desc: '资源状态、系统信息、告警动态、SSH 安全、AI 分析', icon: 'dashboard' },
      { value: 'monitor', label: '监控', desc: 'CPU/内存/磁盘/负载曲线与日志', icon: 'chart-bar' },
      { value: 'tsdb', label: '时序图表', desc: 'Grafana 全量指标：30 天回溯、任意区间', icon: 'chart-line' },
      { value: 'hardware', label: '硬件信息', desc: 'CPU/内存/磁盘/网卡/PCI/USB', icon: 'cpu' },
      { value: 'disks', label: '磁盘监控', desc: '磁盘清单与 SMART 健康状态', icon: 'hard-drive' },
      { value: 'network', label: '网络监控', desc: '速率、接口、TCP 状态、TOP 远端', icon: 'internet' },
      { value: 'cmdb', label: '资产信息(CMDB)', desc: '所属部门/组织/架构/项目登记', icon: 'server' },
    ],
  },
  {
    title: '告警',
    items: [
      { value: 'alert-traffic', label: '流量告警', desc: '速率阈值、持续窗口与告警记录', icon: 'chart-bubble' },
      { value: 'alert-ssh', label: 'SSH 登录告警', desc: '失败窗口、登录事件与告警记录', icon: 'lock-on' },
    ],
  },
  {
    title: '日志',
    items: [
      { value: 'logs', label: '日志分析', desc: '关键字/级别过滤与统计', icon: 'file-paste', perm: 'agent.logs' },
      { value: 'syslog', label: '系统日志', desc: 'syslog/journal 查询', icon: 'root-list', perm: 'agent.syslog' },
      { value: 'login-log', label: '登录日志', desc: '登录成功/失败记录与来源', icon: 'login', perm: 'agent.syslog' },
      { value: 'reboot-log', label: '重启日志', desc: '开关机历史、时长与异常断电', icon: 'rotate', perm: 'agent.syslog' },
      { value: 'auth-log', label: '认证日志', desc: 'sudo/su/SSH 登录与失败明细', icon: 'usergroup', perm: 'agent.syslog' },
      { value: 'kernel-log', label: '内核日志', desc: 'dmesg 环形缓冲：OOM/IO 错误等', icon: 'server', perm: 'agent.syslog' },
      { value: 'crash', label: '宕机分析', desc: '崩溃现场采集与堆栈知识库匹配', icon: 'crash', perm: 'agent.syslog' },
      { value: 'cron-log', label: '定时任务日志', desc: 'cron 执行的用户与命令', icon: 'task', perm: 'agent.syslog' },
      { value: 'pkg-log', label: '软件包日志', desc: '安装/升级/卸载流水与版本变化', icon: 'cart', perm: 'agent.syslog' },
    ],
  },
  {
    title: '运维',
    items: [
      { value: 'terminal', label: '远程终端', desc: 'xterm 全双工持久会话、多标签', icon: 'terminal', perm: 'agent.terminal' },
      { value: 'files', label: '文件管理', desc: '浏览/上传/下载/删除/重命名', icon: 'folder-open', perm: 'agent.file.view' },
      { value: 'services', label: '系统服务', desc: 'systemd unit 启停/过滤', icon: 'desktop', perm: 'agent.service' },
      { value: 'packages', label: '软件包更新', desc: '检查更新、升级、更新历史', icon: 'app', perm: 'agent.pkg' },
      { value: 'docker', label: 'Docker', desc: '容器/镜像/Compose/日志', icon: 'layers', perm: 'agent.view' },
      { value: 'libvirt', label: '虚拟机管理', desc: 'KVM 虚机检测与生命周期管控', icon: 'cloud', perm: 'agent.view' },
      { value: 'portfwd', label: '端口转发', desc: '该主机的转发规则管理', icon: 'link', perm: 'agent.portfwd' },
      { value: 'sysusers', label: '系统账户', desc: '账户列表/改密/锁定解锁', icon: 'user', perm: 'agent.sysuser' },
      { value: 'exec', label: '命令执行', desc: '命令/快捷命令/输出与历史', icon: 'code', perm: 'agent.cmd.exec' },
      { value: 'config', label: '客户端配置', desc: '在线修改 agent 配置并下发', icon: 'setting', perm: 'agent.file.edit' },
      { value: 'agent-mgr', label: 'Agent 管理', desc: '远程升级/卸载客户端', icon: 'control-platform', perm: 'agent.upgrade' },
    ],
  },
  {
    title: '安全',
    items: [
      { value: 'intrusion', label: '入侵检测', desc: 'CTForge 模块加载/卸载、实时事件流', icon: 'layers', perm: 'agent.view' },
      { value: 'security', label: '安全审计', desc: '合规检查/防火墙/SSH/监听端口', icon: 'check-circle', perm: 'agent.security' },
      { value: 'hardening', label: '主机加固', desc: '基线检查/一键加固、实时扫描', icon: 'secured', perm: 'agent.cmd.exec' },
      { value: 'scan', label: '自定义扫描', desc: '勾选探测项、按需扫描与报告下载', icon: 'search', perm: 'agent.cmd.exec' },
    ],
  },
];
const VIEW_KEYS = FUNC_GROUPS.flatMap((g) => g.items.map((f) => f.value));

/* 视图 → 所需权限点（复用 hub 的 perm 表，单一事实源）。hub 卡片靠
 * visibleGroups 按 hasPerm 隐藏，但 ?view= 直达、旧链接重定向与
 * switchView 都不经过 hub 过滤——缺权限的直达必须回退 home，否则
 * 终端/命令执行/系统账户等管理面板整页渲染、每个操作都吃 403。 */
const VIEW_PERM: Record<string, string> = Object.fromEntries(
  FUNC_GROUPS.flatMap((g) => g.items.filter((f) => f.perm).map((f) => [f.value, f.perm as string]))
);
/** 视图准入：非法 key 或缺少所需权限点时回退 home */
function allowedView(v: string): string {
  const target = VIEW_KEYS.includes(v) ? v : 'home';
  if (target !== 'home' && VIEW_PERM[target] && !hasPerm(VIEW_PERM[target])) return 'home';
  return target;
}

// ?view= 直达功能视图；旧 ?tab= 链接同样兼容
const initView = (route.query.view as string) || (route.query.tab as string) || 'home';
const view = ref<string>(allowedView(initView));

/* 路由驱动同步：同路径换 query（另一台主机 / 直达视图）时组件复用、
 * 不重新挂载，view 与 agent 若不跟随 query 会停留在上一台的视图与数据。
 * enterView/goHome 的 replace 也会触发：读回的值与本地一致 → 无操作 */
watch(
  () => ({
    agent: route.query.agent as string | undefined,
    v: (route.query.view as string) || (route.query.tab as string) || 'home',
  }),
  (nv, ov) => {
    if (nv.agent && nv.agent !== ov.agent) fetchAgent();
    const target = allowedView(nv.v);
    if (target !== view.value) view.value = target;
  },
);

const visibleGroups = computed(() =>
  FUNC_GROUPS.map((g) => ({ title: g.title, items: g.items.filter((f) => !f.perm || hasPerm(f.perm)) }))
    .filter((g) => g.items.length > 0)
);

const viewTitle = computed(() => {
  const f = FUNC_GROUPS.flatMap((g) => g.items).find((x) => x.value === view.value);
  return f?.label || view.value;
});

function enterView(f: FuncItem) {
  switchView(f.value);
}

/** 页内视图切换（hub 卡片与总览面板跳转共用）；缺权限的目标回退 home */
function switchView(v: string) {
  const target = allowedView(v);
  view.value = target;
  router.replace({ query: { ...route.query, view: target === 'home' ? undefined : target, tab: undefined } });
}

function goHome() {
  view.value = 'home';
  router.replace({ query: { ...route.query, view: undefined, tab: undefined } });
}

// 动作按钮与头部展示迁入 HostHeader；此处仅保留视图头用到的 id 截断
/** 长标识截断显示：前 10 + … + 后 6 */
function shortId(id?: string) {
  if (!id) return '-';
  return id.length > 24 ? `${id.slice(0, 10)}…${id.slice(-6)}` : id;
}

async function fetchAgent() {
  /* 捕获发起时的主机：迟到响应（已切主机）直接丢弃——不覆盖新主机身份、
   * 不提前关掉新主机的加载态 */
  const aid = query.value.agent;
  loadingAgent.value = true;
  try {
    const res = await getAgent(aid);
    if (aid !== query.value.agent) return;
    agent.value = res;
  } catch (e: any) {
    if (aid !== query.value.agent) return;
    /* 当前主机拉取失败：若头部还挂着别的主机的旧数据则清掉并提示，
     * 避免对这台主机谎报上一台的身份；同主机的过期数据保留
     * （与自动刷新「单次失败保留旧数据」约定一致） */
    if (agent.value && agent.value.agent_id !== aid) {
      agent.value = null;
      MessagePlugin.error(e.message || '主机信息获取失败');
    }
  } finally {
    if (aid === query.value.agent) loadingAgent.value = false;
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

/** 远程升级/卸载已迁入 AgentManagePanel（Agent 管理功能视图） */

/** 主机信息自动刷新（15s）：后台标签页暂停、切回补刷；供面板 meta 展示最新明细 */
useAutoRefresh(fetchAgent, 15);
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
.func-desc {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-top: 2px;
}
.view-head {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 6px 0 12px;
  border-bottom: 1px solid var(--td-component-stroke);
}
/* 返回链接：去内边距与内容左缘对齐（与首页 back-row 同一视觉语言） */
.view-back {
  flex: none;
  padding-left: 0;
}
/* 返回与标题间的显式分隔：导航归导航、内容归内容 */
.view-divider {
  flex: none;
  width: 1px;
  height: 14px;
  background: var(--td-component-stroke);
}
.view-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
/* 机器上下文推到最右（与状态标签自然成组） */
.view-agent {
  margin-left: auto;
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.view-body {
  margin-top: 16px;
}
</style>
