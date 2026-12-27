<template>
  <t-card :bordered="false">
    <template #title>
      <t-space :size="10" align="center">
        <span>主机列表</span>
        <t-tag v-if="searching" variant="light" size="small" theme="primary">
          {{ filteredAgents.length }}/{{ agents.length }} 台
        </t-tag>
      </t-space>
    </template>
    <template #actions>
      <t-space :size="8" align="center" break-line>
        <!-- 视图切换：卡片（默认）/ 表格 -->
        <t-radio-group v-model="viewMode" variant="default-filled" size="medium">
          <t-radio-button value="card"
            ><template #label><t-icon name="view-list" style="vertical-align: -2px" /> 卡片</template></t-radio-button
          >
          <t-radio-button value="table"
            ><template #label><t-icon name="table" style="vertical-align: -2px" /> 表格</template></t-radio-button
          >
        </t-radio-group>
        <!-- 多维度检索：维度选择 + 关键字 -->
        <t-select v-model="searchField" class="search-field" :borderless="false">
          <t-option value="all" label="全部" />
          <t-option value="hostname" label="主机名" />
          <t-option value="ip" label="IP" />
          <t-option value="machineid" label="MachineID" />
          <t-option value="os" label="系统" />
          <t-option value="arch" label="架构" />
          <t-option value="version" label="版本" />
          <t-option value="owner" label="责任人" />
          <t-option value="env" label="环境" />
        </t-select>
        <t-input
          v-model="keyword"
          clearable
          :placeholder="searchPlaceholder"
          class="search-input"
          @clear="keyword = ''"
        >
          <template #suffix>
            <t-icon name="search" style="color: var(--td-text-color-placeholder)" />
          </template>
        </t-input>
        <t-button theme="primary" :loading="loading" @click="fetchData">刷新</t-button>
      </t-space>
    </template>

    <!-- 状态筛选：数字+标签行内 chips，点击过滤；配色与表格状态 tag 一致 -->
    <div class="filter-chips">
      <button
        v-for="st in statCards"
        :key="st.value"
        class="filter-chip"
        :class="{ active: statusFilter === st.value }"
        :style="{ '--chip-color': st.color }"
        @click="statusFilter = st.value"
      >
        <span class="chip-num">{{ st.count }}</span>
        <span class="chip-label">{{ st.label }}</span>
      </button>
    </div>
    <!-- 卡片视图：HUD 卡网格（默认；点击进详情） -->
    <div v-if="viewMode === 'card'" class="card-grid">
      <AgentCard v-for="a in filteredAgents" :key="a.agent_id" :agent="a" @open="goDetail(a)" />
      <div v-if="!loading && !filteredAgents.length" class="dim" style="padding: 40px; text-align: center">
        没有符合条件的主机
      </div>
    </div>

    <t-table
      v-else
      :data="filteredAgents"
      :columns="columns"
      :loading="loading"
      row-key="agent_id"
      hover
      stripe
      :row-class-name="rowClassName"
      :expanded-row-keys="expandedKeys"
      @expand-change="onExpandChange"
      @row-click="onRowClick"
    >
      <template #hostname="{ row }">
        <div class="host-cell">
          <span v-if="row.remark" class="host-remark" :title="row.hostname">{{ row.remark }}</span>
          <span v-else class="host-plain">{{ row.hostname }}</span>
          <span v-if="row.remark" class="host-real">{{ row.hostname }}</span>
        </div>
      </template>
      <template #os="{ row }">
        <t-tooltip :content="osTooltip(row)">
          <span class="os-cell">{{ osDisplay(row) }}</span>
        </t-tooltip>
      </template>
      <template #ip="{ row }">
        <t-tooltip :content="`连接来源 ${row.source_ip || '—'}（agent 自报 ${row.ip || '—'}）`">
          <span v-if="row.ip" class="copy-cell" title="点击复制" @click.stop="copyText(row.ip, 'IP')"
            >{{ row.ip }}<t-icon name="copy" size="12px" class="copy-icon"
          /></span>
          <span v-else class="dim">-</span>
        </t-tooltip>
      </template>
      <template #machineid="{ row }">
        <span v-if="row.machineid" class="machineid copy-cell" :title="row.machineid" @click.stop="copyMachineid(row)"
          >{{ shortMachineid(row) }}<t-icon name="copy" size="12px" class="copy-icon"
        /></span>
        <span v-else class="dim">-</span>
      </template>
      <template #online="{ row }">
        <t-tag v-if="row.online" theme="success" variant="light">在线</t-tag>
        <t-tooltip v-else-if="row.discovered" content="局域网发现的主机，尚未接入控制通道">
          <t-tag theme="warning" variant="light">待接入</t-tag>
        </t-tooltip>
        <t-tooltip v-else :content="`最后在线 ${formatTime(row.last_seen)}`">
          <t-tag theme="default" variant="light">离线</t-tag>
        </t-tooltip>
      </template>
      <template #load="{ row }">
        {{ row.last_heartbeat ? row.last_heartbeat.load1.toFixed(2) : '-' }}
      </template>
      <template #hb="{ row }">
        <div class="hb-bar" :title="hbTitle(row)">
          <span v-for="(state, i) in hbStates(row)" :key="i" class="hb-cell" :class="state"></span>
        </div>
      </template>
      <template #op="{ row }">
        <t-space v-if="row.discovered && !row.online" break-line>
          <span class="discover-hint">等待 agent 连接</span>
        </t-space>
        <t-space v-else :size="8" break-line>
          <!-- 行级操作收敛到主机详情页（改IP/升级/卸载/备注在头部，功能在罗列） -->
          <t-link theme="primary" hover="color" @click.stop="goDetail(row)">查看详情</t-link>
        </t-space>
      </template>

      <!-- 行内展开：统一描述列表（标识/系统/资产/运行），键值对阅读替代旧堆叠 -->
      <template #expanded-row="{ row }">
        <div class="expand-panel" @click.stop>
          <t-descriptions :column="3" layout="horizontal" size="small" class="expand-desc">
            <t-descriptions-item label="MachineID">
              <span class="expand-mid" :title="row.machineid">{{ row.machineid || '-' }}</span>
              <t-link
                v-if="row.machineid"
                theme="primary"
                hover="color"
                size="small"
                style="margin-left: 6px"
                @click.stop="copyText(row.machineid, 'MachineID')"
                >复制</t-link
              >
            </t-descriptions-item>
            <t-descriptions-item v-if="row.agent_id && row.agent_id !== row.machineid" label="AgentID">
              <span class="expand-mid">{{ row.agent_id }}</span>
            </t-descriptions-item>
            <t-descriptions-item label="架构">{{ row.arch || '-' }}</t-descriptions-item>
            <t-descriptions-item label="Agent 版本">{{ row.version || '-' }}</t-descriptions-item>
            <t-descriptions-item label="操作系统" :span="2">{{ osTooltip(row) || '-' }}</t-descriptions-item>
            <t-descriptions-item label="责任人">
              <t-tag :theme="assetOwner(row) === 'admin' ? 'warning' : 'primary'" variant="light" size="small">{{
                assetOwner(row)
              }}</t-tag>
            </t-descriptions-item>
            <t-descriptions-item label="归属部门">{{ assetOrg(row) || '-' }}</t-descriptions-item>
            <t-descriptions-item label="环境">{{ row.asset?.env || '-' }}</t-descriptions-item>
            <t-descriptions-item label="延迟">{{
              row.online && row.latency_ms != null ? row.latency_ms.toFixed(0) + 'ms' : '-'
            }}</t-descriptions-item>
            <t-descriptions-item label="网络">{{ netSummary(row) }}</t-descriptions-item>
            <t-descriptions-item label="心跳">{{ hbTitle(row) }}</t-descriptions-item>
            <t-descriptions-item label="最后在线">{{ formatTime(row.last_seen) }}</t-descriptions-item>
          </t-descriptions>
          <div v-if="isAdmin" class="dim expand-hint">资产归属在「资产管理」页维护</div>
          <div v-if="row.discovered && !row.online" class="discover-hint">等待 agent 连接后可操作</div>
        </div>
      </template>
      <!-- 空态区分：过滤无结果 vs 尚无主机 -->
      <template #empty>
        <t-empty v-if="searching" description="没有匹配的主机：调整状态筛选或检索关键字试试" />
        <t-empty v-else description="暂无主机，等待 agent 接入后自动出现" />
      </template>
    </t-table>
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import AgentCard from './AgentCard.vue';
import { listAgents, listOrgs, type Agent, type OrgUnit } from '@/api/agent';
import { getRole } from '@/utils/auth';

const router = useRouter();
const isAdmin = computed(() => getRole() === 'admin');

/** ==================== 视图模式（卡片/表格） ==================== */
const VIEW_KEY = 'ctf-agent-view';
const viewMode = ref<'card' | 'table'>((localStorage.getItem(VIEW_KEY) as 'card' | 'table') || 'card');
watch(viewMode, (v) => localStorage.setItem(VIEW_KEY, v));

// 组织架构（资产归属部门名称展示）
const orgs = ref<OrgUnit[]>([]);
function assetOrg(row: Agent): string {
  const id = row.asset?.org_id;
  if (!id) return '';
  return orgs.value.find((o) => o.id === id)?.name || id;
}
function assetOwner(row: Agent): string {
  return row.asset?.owner || 'admin';
}

const agents = ref<Agent[]>([]);
const loading = ref(false);
let timer: number | undefined;
let lastFetchAt = 0;

/** ==================== 多维度检索 ==================== */

// 在线状态快捷筛选：all/online/offline（discovered 主机极少且无常驻入口，
// 仍以「待接入」tag 呈现在全部列表中，不设独立筛选）
const statusFilter = ref('all');
// 检索维度与关键字
const searchField = ref('all');
const keyword = ref('');

const SEARCH_FIELDS: Record<string, string> = {
  all: '主机名 / IP / MachineID / 系统 / 责任人',
  hostname: '主机名或备注',
  ip: 'IP 地址',
  machineid: 'MachineID（全量或片段）',
  os: '操作系统',
  arch: 'CPU 架构',
  version: 'agent 版本',
  owner: '责任人（CMDB）',
  env: '环境（CMDB）',
};
const searchPlaceholder = computed(() => `搜索${SEARCH_FIELDS[searchField.value] || ''}`);

const countBy = computed(() => ({
  all: agents.value.length,
  online: agents.value.filter((a) => a.online).length,
  offline: agents.value.filter((a) => !a.online && !a.discovered).length,
}));

/** 状态筛选 chips（点击即筛）：数字概览 + 激活态描边 */
const statCards = computed(() => [
  { value: 'all', label: '全部主机', count: countBy.value.all, color: 'var(--td-brand-color)' },
  { value: 'online', label: '在线', count: countBy.value.online, color: '#2ba471' },
  { value: 'offline', label: '离线', count: countBy.value.offline, color: 'var(--td-text-color-secondary)' },
]);

/** 维度匹配（大小写不敏感，MachineID 支持 hex 片段） */
function fieldMatch(a: Agent, field: string, kw: string): boolean {
  const k = kw.toLowerCase();
  const has = (v?: string) => !!v && v.toLowerCase().includes(k);
  switch (field) {
    case 'hostname':
      return has(a.hostname) || has(a.remark) || has(a.name);
    case 'ip':
      return has(a.ip);
    case 'machineid':
      return has(a.machineid) || has(a.agent_id);
    case 'os':
      return has(a.os) || has(a.os_version) || has(a.kernel);
    case 'arch':
      return has(a.arch);
    case 'version':
      return has(a.version);
    case 'owner':
      return has(a.asset?.owner);
    case 'env':
      return has(a.asset?.env);
    // 全部：常用维度一次搜
    case 'all':
    default:
      return (
        has(a.hostname) ||
        has(a.remark) ||
        has(a.name) ||
        has(a.ip) ||
        has(a.machineid) ||
        has(a.agent_id) ||
        has(a.os) ||
        has(a.os_version) ||
        has(a.arch) ||
        has(a.version) ||
        has(a.asset?.owner) ||
        has(a.asset?.env)
      );
  }
}

/** 是否处于检索状态（过滤是否生效） */
const searching = computed(() => statusFilter.value !== 'all' || keyword.value.trim() !== '');

// 检索条件变化时清理被过滤掉的展开行
watch([keyword, searchField, statusFilter], () => {
  const visible = new Set(filteredAgents.value.map((a) => a.agent_id));
  expandedKeys.value = expandedKeys.value.filter((k) => visible.has(String(k)));
});

/** 检索结果：状态筛选 + 维度关键字（前端过滤，10s 轮询数据自动刷新结果） */
const filteredAgents = computed<Agent[]>(() => {
  let out = agents.value;
  const st = statusFilter.value;
  if (st === 'online') out = out.filter((a) => a.online);
  else if (st === 'offline') out = out.filter((a) => !a.online && !a.discovered);
  const kw = keyword.value.trim();
  if (kw) out = out.filter((a) => fieldMatch(a, searchField.value, kw));
  return out;
});

/** ==================== 表格与展开 ==================== */

/** 固定精简列（次要信息折叠进行内展开面板：架构/延迟/网络/版本/最后在线等） */
const columns: PrimaryTableCol[] = [
  { colKey: 'online', title: '状态', width: 88 },
  { colKey: 'hostname', title: '主机名/备注', width: 210, ellipsis: true },
  { colKey: 'machineid', title: 'MachineID', width: 150 },
  { colKey: 'ip', title: 'IP', width: 140 },
  { colKey: 'os', title: '系统', minWidth: 200, ellipsis: true },
  { colKey: 'load', title: '负载', width: 76 },
  { colKey: 'hb', title: '心跳', width: 116 },
  { colKey: 'op', title: '操作', width: 92, fixed: 'right' },
];

/** 行内展开（解锁/折叠）：当前展开的行 */
const expandedKeys = ref<Array<string | number>>([]);

/** 离线行整体淡出（tag 保持原色，仅文本变灰，一眼区分可用性） */
function rowClassName({ row }: { row: Agent }): string {
  return row.online || row.discovered ? '' : 'row-offline';
}

function onExpandChange(keys: Array<string | number>) {
  expandedKeys.value = keys;
}

function round(v: number) {
  return Math.round(v * 10) / 10;
}

/** 心跳图形：把最近心跳时间戳转成状态格 */
function hbStates(row: any): string[] {
  const hist: number[] = row.hb_history || [];
  const now = Date.now();
  const interval = 10000; // 期望 10s 一次
  const result: string[] = [];
  // 16 槽 × (5px 槽 + 2px 间隔) ≈ 110px，恰好嵌入 116px 列宽（cell 不收缩，见样式）
  const slots = 16;
  // 以 now 为终点，向前推 slots 个时间槽
  for (let i = slots - 1; i >= 0; i--) {
    const slotStart = now - (i + 1) * interval;
    const slotEnd = now - i * interval;
    const hit = hist.some((t) => t >= slotStart && t < slotEnd);
    if (hit) result.push('ok');
    else if (i === 0) result.push('pending');
    else result.push('miss');
  }
  return result;
}

function hbTitle(row: any) {
  if (!row.online) return '离线';
  const hist = row.hb_history || [];
  if (!hist.length) return '无心跳记录';
  const last = hist[hist.length - 1];
  const ago = Math.round((Date.now() - last) / 1000);
  return `${ago}s 前 · 共 ${hist.length} 条`;
}

function formatRate(bps?: number) {
  if (bps == null || bps === 0) return '0';
  if (bps > 1024 * 1024) return (bps / 1024 / 1024).toFixed(1) + 'M/s';
  if (bps > 1024) return (bps / 1024).toFixed(1) + 'K/s';
  return bps.toFixed(0) + 'B/s';
}

/** 系统显示：优先详细版本，否则降级 */
/** MachineID：主机唯一标识（机器级，重装 agent/改名不变），缩略展示点击复制 */
function shortMachineid(row: any): string {
  const m = row.machineid || '';
  return m.length > 12 ? `${m.slice(0, 6)}…${m.slice(-4)}` : m;
}

function copyMachineid(row: any) {
  copyText(row.machineid || '', 'MachineID');
}

/** 复制到剪贴板（展开面板/列内共用） */
function copyText(text: string, label: string) {
  if (!text) return;
  // http 非安全上下文没有 navigator.clipboard，退化到隐藏 textarea 复制
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(
      () => MessagePlugin.success(`${label} 已复制`),
      () => fallbackCopy(text, label),
    );
  } else {
    fallbackCopy(text, label);
  }
}

function fallbackCopy(text: string, label: string) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.cssText = 'position:fixed;opacity:0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(ta);
  if (ok) MessagePlugin.success(`${label} 已复制`);
  else MessagePlugin.error('复制失败');
}

/** 展开面板「网络」摘要：↓上行 ↑下行 · 连接数 */
function netSummary(row: any): string {
  if (!row.online) return '-';
  const parts: string[] = [];
  if (row.net_rx_rate || row.net_tx_rate) {
    parts.push(`↓${formatRate(row.net_rx_rate)} ↑${formatRate(row.net_tx_rate)}`);
  }
  if (row.net_conns) parts.push(`${row.net_conns} 连接`);
  return parts.join(' · ') || '-';
}

function osDisplay(row: any): string {
  const full = row.os_version;
  if (full) {
    // 从 "Fedora Linux 44 (Server Edition)" 提取 "Fedora 44 Server"
    // openEuler（本项目主打系统）此前漏收，走短格式失败只能粗暴截断
    const m = full.match(
      /^(Fedora|Ubuntu|CTyunOS|CentOS|Rocky|AlmaLinux|Debian|openSUSE|SLES|Alpine|Kylin|UOS|openEuler|EulerOS|Anolis|OpenCloudOS)(?:\s+Linux)?\s*([\d.]+)?/i,
    );
    if (m) {
      const distro = m[1];
      const ver = m[2] || '';
      const short = (distro + ' ' + ver).trim();
      return short.length > 24 ? short.slice(0, 21) + '...' : short;
    }
    return full.length > 24 ? full.slice(0, 21) + '...' : full;
  }
  return row.os || '-';
}

function osTooltip(row: any): string {
  const parts = [row.os_version, row.kernel ? `内核 ${row.kernel}` : ''].filter(Boolean);
  return parts.join(' · ') || row.os || '-';
}

function formatTime(t: string) {
  return t ? dayjs(t).format('MM-DD HH:mm:ss') : '-';
}

async function fetchData() {
  // 单飞守卫：10s 轮询在上一拉取在飞时不再叠加（慢后端下先发后到的
  // 旧响应会把列表数据回退一个周期，请求也会越积越多）
  if (loading.value) return;
  loading.value = true;
  try {
    agents.value = await listAgents();
    lastFetchAt = Date.now(); // 切回标签页的补拉依据（0 = 尚无成功拉取）
  } catch {
    // 拉取失败保留旧快照：下次轮询自动重试；不吞成 unhandled rejection
  } finally {
    loading.value = false;
  }
}

function withAgent(path: string, row: Agent) {
  router.push({ path, query: { agent: row.agent_id, hostname: row.hostname } });
}

const onRowClick = (context: any) => {
  // 点击操作列按钮不重复进入详情
  const target = context.e?.target as HTMLElement | null;
  if (target?.closest('.t-dropdown, .t-button, .t-link, .t-icon')) return;
  goDetail(context.row as Agent);
};
const goDetail = (row: Agent) => withAgent('/monitor/detail', row);

// 后台标签页不刷（与仪表盘同法）：隐藏 tab 里 10s 轮询是纯服务端开销
function onVisible() {
  // 切回来时数据已过期（超过一个轮询周期）→ 立即补一次
  if (!document.hidden && lastFetchAt && Date.now() - lastFetchAt > 10000) fetchData();
}

onMounted(() => {
  fetchData();
  timer = window.setInterval(() => {
    if (document.hidden) return;
    fetchData();
  }, 10000);
  document.addEventListener('visibilitychange', onVisible);
  // 组织架构：资产归属部门名称展示（失败静默——展示降级为 ID）
  listOrgs()
    .then((os) => {
      orgs.value = os;
    })
    .catch(() => {});
});
onUnmounted(() => {
  if (timer) window.clearInterval(timer);
  document.removeEventListener('visibilitychange', onVisible);
});
</script>

<style scoped>
/* ---- 卡片网格：响应式 4/3/2 列（xl/lg/md） ---- */
.card-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
  gap: 14px;
  padding: 4px 0 8px;
}

/* ---- 状态筛选 chips（配色与表格状态 tag 一致） ---- */
.filter-chips {
  display: flex;
  gap: 8px;
  margin-bottom: 16px;
  flex-wrap: wrap;
}
.filter-chip {
  --chip-color: var(--td-brand-color);
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 12px;
  border: 1px solid var(--td-component-border);
  border-radius: 6px;
  background: transparent;
  cursor: pointer;
  transition: border-color 0.2s;
  user-select: none;
}
.filter-chip:hover {
  border-color: var(--chip-color);
}
.filter-chip.active {
  border-color: var(--chip-color);
}
.chip-num {
  font-size: 16px;
  font-weight: 600;
  line-height: 20px;
  color: var(--chip-color);
  font-variant-numeric: tabular-nums;
}
.chip-label {
  font-size: 12px;
  line-height: 20px;
  color: var(--td-text-color-secondary);
}
.filter-chip.active .chip-label {
  color: var(--chip-color);
}
.filter-chip:focus-visible {
  outline: none;
  border-color: var(--td-brand-color);
}
.danger-item {
  color: var(--td-error-color) !important;
}
.os-cell {
  font-size: 12px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  display: block;
}
.host-cell {
  display: flex;
  flex-direction: column;
  line-height: 1.3;
}
.host-remark {
  font-weight: 600;
}
.host-plain {
  font-weight: 600;
}
.host-real {
  font-size: 11px;
  color: var(--td-text-color-secondary);
}
/* 离线行：文本淡出（tag/进度条等组件保持原色） */
:deep(.row-offline) td {
  color: var(--td-text-color-placeholder);
}
:deep(.row-offline) .host-remark,
:deep(.row-offline) .host-plain,
:deep(.row-offline) .host-real {
  color: var(--td-text-color-placeholder);
}
.discover-hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
.hb-bar {
  display: flex;
  gap: 2px;
  align-items: center;
}
.hb-cell {
  width: 5px;
  height: 16px;
  border-radius: 2px;
  background: #e5e5e5;
  flex: none; /* 不被列宽挤压收缩（16 槽 × 7px 已按列宽预排） */
}
.hb-cell.ok {
  background: #2ba471;
}
.hb-cell.miss {
  background: #e34d59;
}
.hb-cell.pending {
  background: #dcdcdc;
}
/* ---- 行内展开面板（解锁折叠信息 + 快捷操作） ---- */
.expand-panel {
  padding: 4px 12px 8px;
}
/* 描述列表撑满展开行，长值（MachineID/OS）不换行以 ellipsis 收尾 */
.expand-desc {
  width: 100%;
}
.expand-desc :deep(.t-descriptions__item-label) {
  white-space: nowrap;
}
.expand-hint {
  margin-top: 6px;
  font-size: 12px;
}
/* 展开面板中的 ID 值：字号/颜色随描述列表默认值（不再缩小变灰），
   仅保留 break-all——长十六进制串无断点，防溢出 */
.expand-mid {
  word-break: break-all;
}
/* machineid 单元格无专属样式：与 IP 等单元格同字体/字号/颜色，
   类名仅作行定位钩子保留；复制交互由 copy-cell 承担 */
/* 可复制单元格：hover 才亮出复制图标，避免常态噪音 */
.copy-cell {
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.copy-icon {
  color: var(--td-text-color-placeholder);
  opacity: 0;
  transition: opacity 0.15s;
}
.copy-cell:hover .copy-icon {
  opacity: 1;
  color: var(--td-brand-color);
}
.search-input {
  width: 320px;
}
.search-field {
  width: 108px;
}
.dim {
  color: var(--td-text-color-placeholder);
}

/* 手机端：检索输入收窄（320px 定宽撑破窄屏），卡片网格改单列满宽
 * （PC auto-fill 320px 起步的视觉不变；卡片内部设计不动） */
@media (max-width: 639px) {
  .search-input {
    width: 180px;
  }
  .search-field {
    width: 92px;
  }
  .card-grid {
    grid-template-columns: 1fr;
  }
}
</style>
