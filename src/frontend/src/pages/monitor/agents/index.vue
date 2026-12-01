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

    <!-- 状态统计卡：点击即筛选（替代原 radio-group，数字概览更直观） -->
    <div class="stat-cards">
      <div
        v-for="st in statCards"
        :key="st.value"
        class="stat-card"
        :class="{ active: statusFilter === st.value }"
        @click="statusFilter = st.value"
      >
        <div class="stat-num" :style="{ color: st.color }">{{ st.count }}</div>
        <div class="stat-label">{{ st.label }}</div>
      </div>
    </div>
    <t-table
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
          <span
            v-if="row.ip"
            class="copy-cell mono"
            title="点击复制"
            @click.stop="copyText(row.ip, 'IP')"
          >{{ row.ip }}<t-icon name="copy" size="12px" class="copy-icon" /></span>
          <span v-else class="mono">-</span>
        </t-tooltip>
      </template>
      <template #machineid="{ row }">
        <span
          v-if="row.machineid"
          class="mono machineid copy-cell"
          :title="row.machineid"
          @click.stop="copyMachineid(row)"
        >{{ shortMachineid(row) }}<t-icon name="copy" size="12px" class="copy-icon" /></span>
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
      <template #metrics="{ row }">
        <template v-if="row.last_heartbeat">
          <div class="metric-cell">
            <span>内存</span>
            <t-progress :percentage="round(row.last_heartbeat.mem_percent)" :color="percentColor(row.last_heartbeat.mem_percent)" size="small" :label="false" style="width:80px" />
            <span class="metric-num">{{ round(row.last_heartbeat.mem_percent) }}%</span>
          </div>
          <div class="metric-cell">
            <span>磁盘</span>
            <t-progress :percentage="round(row.last_heartbeat.disk_percent)" :color="percentColor(row.last_heartbeat.disk_percent)" size="small" :label="false" style="width:80px" />
            <span class="metric-num">{{ round(row.last_heartbeat.disk_percent) }}%</span>
          </div>
        </template>
        <span v-else-if="row.discovered" class="discover-hint">已通过局域网发现</span>
        <span v-else>-</span>
      </template>
      <template #load="{ row }">
        {{ row.last_heartbeat ? row.last_heartbeat.load1.toFixed(2) : '-' }}
      </template>
      <template #hb="{ row }">
        <div class="hb-bar" :title="hbTitle(row)">
          <span
            v-for="(state, i) in hbStates(row)"
            :key="i"
            class="hb-cell"
            :class="state"
          ></span>
        </div>
      </template>
      <template #op="{ row }">
        <t-space v-if="row.discovered && !row.online" break-line>
          <span class="discover-hint">等待 agent 连接</span>
        </t-space>
        <t-space v-else :size="8" break-line>
          <!-- 终端是最高频动作，从下拉提为常驻按钮（离线禁用） -->
          <t-button
            v-if="perm.terminal"
            size="small"
            variant="outline"
            theme="default"
            :disabled="!row.online"
            :title="row.online ? '打开远程终端' : '主机离线'"
            @click.stop="goTerminal(row)"
          >终端</t-button>
          <!-- 运维直达：选定主机后进入对应运维功能（?agent= 预选） -->
          <t-dropdown
            v-if="opsMenuOptions().length"
            trigger="click"
            :options="opsMenuOptions()"
            @click="(v: any) => onOpsMenuClick(v, row)"
          >
            <t-button size="small" variant="outline" theme="default" @click.stop>
              运维 <t-icon name="chevron-down" size="12px" />
            </t-button>
          </t-dropdown>
          <t-dropdown trigger="click" :options="opMenuOptions(row)" @click="(v: any) => onOpMenuClick(v, row)">
            <t-button size="small" variant="outline" theme="primary" @click.stop>
              管理 <t-icon name="chevron-down" size="12px" />
            </t-button>
          </t-dropdown>
        </t-space>
      </template>

      <!-- 行内展开：解锁被折叠的信息（标识/系统/运行）+ 常见快捷操作 -->
      <template #expanded-row="{ row }">
        <div class="expand-panel" @click.stop>
          <div class="expand-row">
            <div class="expand-label">标识</div>
            <div class="expand-content">
              <span class="expand-item">
                <span class="expand-k">MachineID</span>
                <span class="mono expand-mid" :title="row.machineid">{{ row.machineid || '-' }}</span>
                <t-link v-if="row.machineid" theme="primary" hover="color" size="small" @click.stop="copyText(row.machineid, 'MachineID')">复制</t-link>
              </span>
              <span v-if="row.agent_id && row.agent_id !== row.machineid" class="expand-item"><span class="expand-k">AgentID</span><span class="mono expand-mid">{{ row.agent_id }}</span></span>
              <span class="expand-item"><span class="expand-k">架构</span>{{ row.arch || '-' }}</span>
              <span class="expand-item"><span class="expand-k">版本</span>{{ row.version || '-' }}</span>
            </div>
          </div>
          <div class="expand-row">
            <div class="expand-label">系统</div>
            <div class="expand-content">
              <span class="expand-item">{{ osTooltip(row) || '-' }}</span>
            </div>
          </div>
          <div class="expand-row">
            <div class="expand-label">资产</div>
            <div class="expand-content">
              <span class="expand-item">
                <span class="expand-k">责任人</span>
                <t-tag
                  :theme="assetOwner(row) === 'admin' ? 'warning' : 'primary'"
                  variant="light"
                  size="small"
                >{{ assetOwner(row) }}</t-tag>
              </span>
              <span class="expand-item">
                <span class="expand-k">归属部门</span>{{ assetOrg(row) || '-' }}
              </span>
              <span class="expand-item">
                <span class="expand-k">环境</span>{{ row.asset?.env || '-' }}
              </span>
              <span v-if="isAdmin" class="expand-item dim" style="margin-left: auto">资产归属在「资产管理」页维护</span>
            </div>
          </div>
          <div class="expand-row">
            <div class="expand-label">运行</div>
            <div class="expand-content">
              <span class="expand-item"><span class="expand-k">延迟</span>{{ row.online && row.latency_ms != null ? row.latency_ms.toFixed(0) + 'ms' : '-' }}</span>
              <span class="expand-item"><span class="expand-k">网络</span>{{ netSummary(row) }}</span>
              <span class="expand-item"><span class="expand-k">心跳</span>{{ hbTitle(row) }}</span>
              <span class="expand-item"><span class="expand-k">最后在线</span>{{ formatTime(row.last_seen) }}</span>
            </div>
          </div>
          <div v-if="!(row.discovered && !row.online)" class="expand-row">
            <div class="expand-label">操作</div>
            <div class="expand-content">
              <t-space :size="4" :break-line="false">
                <t-button size="small" variant="text" theme="primary" @click.stop="goDetail(row)">详情</t-button>
                <t-button v-if="perm.terminal" size="small" variant="text" theme="primary" :disabled="!row.online" title="主机离线" @click.stop="goTerminal(row)">终端</t-button>
                <t-button v-if="perm.files" size="small" variant="text" theme="primary" :disabled="!row.online" title="主机离线" @click.stop="goFiles(row)">文件</t-button>
                <t-button v-if="perm.config" size="small" variant="text" theme="primary" :disabled="!row.online" title="主机离线" @click.stop="goConfig(row)">配置</t-button>
                <t-button size="small" variant="text" theme="primary" @click.stop="onSetRemark(row)">备注</t-button>
                <t-button v-if="perm.upgrade" size="small" variant="text" theme="primary" :disabled="!row.online" title="主机离线" @click.stop="onRemoteUpgrade(row)">升级</t-button>
                <t-dropdown
                  v-if="moreMenuOptions(row).length"
                  trigger="click"
                  :options="moreMenuOptions(row)"
                  @click="(v: any) => onOpMenuClick(v, row)"
                >
                  <t-button size="small" variant="text" theme="default" @click.stop>更多<t-icon name="chevron-down" size="12px" /></t-button>
                </t-dropdown>
              </t-space>
            </div>
          </div>
          <div v-else class="expand-row">
            <div class="expand-label">操作</div>
            <div class="expand-content"><span class="discover-hint">等待 agent 连接后可操作</span></div>
          </div>
        </div>
      </template>
      <!-- 空态区分：过滤无结果 vs 尚无主机 -->
      <template #empty>
        <t-empty
          v-if="searching"
          description="没有匹配的主机：调整状态筛选或检索关键字试试"
        />
        <t-empty v-else description="暂无主机，等待 agent 接入后自动出现" />
      </template>
    </t-table>
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { DialogPlugin, MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import { http, listAgents, listOrgs, type Agent, type OrgUnit } from '@/api/agent';
import { getRole, hasPerm } from '@/utils/auth';

const router = useRouter();
const isAdmin = computed(() => getRole() === 'admin');
// 行内操作权限点：终端/文件/配置+改IP/升级+卸载/删除（离线主机移除仅管理员）
// 运维入口权限：服务/软件包/Docker/端口转发/系统账户/命令执行
const perm = {
  terminal: hasPerm('agent.terminal'),
  files: hasPerm('agent.file.view'),
  config: hasPerm('agent.file.edit'),
  upgrade: hasPerm('agent.upgrade'),
  delete: hasPerm('system.all'),
  services: hasPerm('agent.service'),
  packages: hasPerm('agent.pkg'),
  docker: hasPerm('agent.view'),
  portfwd: hasPerm('agent.portfwd'),
  sysusers: hasPerm('agent.sysuser'),
  exec: hasPerm('agent.cmd.exec'),
};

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

/** ==================== 多维度检索 ==================== */

// 在线状态快捷筛选：all/online/offline/discovered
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
  discovered: agents.value.filter((a) => !!a.discovered).length,
}));

/** 状态统计卡（点击即筛选）：数字概览 + 激活态描边 */
const statCards = computed(() => [
  { value: 'all', label: '全部主机', count: countBy.value.all, color: 'var(--td-brand-color)' },
  { value: 'online', label: '在线', count: countBy.value.online, color: '#2ba471' },
  { value: 'offline', label: '离线', count: countBy.value.offline, color: '#e37318' },
  { value: 'discovered', label: '待接入', count: countBy.value.discovered, color: '#ed7b2f' },
]);

/** 维度匹配（大小写不敏感，MachineID 支持 hex 片段） */
function fieldMatch(a: Agent, field: string, kw: string): boolean {
  const k = kw.toLowerCase();
  const has = (v?: string) => !!v && v.toLowerCase().includes(k);
  switch (field) {
    case 'hostname': return has(a.hostname) || has(a.remark) || has(a.name);
    case 'ip': return has(a.ip);
    case 'machineid': return has(a.machineid) || has(a.agent_id);
    case 'os': return has(a.os) || has(a.os_version) || has(a.kernel);
    case 'arch': return has(a.arch);
    case 'version': return has(a.version);
    case 'owner': return has(a.asset?.owner);
    case 'env': return has(a.asset?.env);
    // 全部：常用维度一次搜
    case 'all':
    default:
      return has(a.hostname) || has(a.remark) || has(a.name) || has(a.ip)
        || has(a.machineid) || has(a.agent_id) || has(a.os) || has(a.os_version)
        || has(a.arch) || has(a.version) || has(a.asset?.owner) || has(a.asset?.env);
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
  else if (st === 'discovered') out = out.filter((a) => !!a.discovered);
  const kw = keyword.value.trim();
  if (kw) out = out.filter((a) => fieldMatch(a, searchField.value, kw));
  return out;
});

/** ==================== 表格与展开 ==================== */

/** 固定精简列（次要信息折叠进行内展开面板：架构/延迟/网络/版本/最后在线等） */
const columns: PrimaryTableCol[] = [  { colKey: 'online', title: '状态', width: 80 },
  { colKey: 'hostname', title: '主机名/备注', width: 200, ellipsis: true },
  { colKey: 'machineid', title: 'MachineID', width: 150 },
  { colKey: 'ip', title: 'IP', width: 130 },
  { colKey: 'os', title: '系统', width: 200, ellipsis: true },
  { colKey: 'metrics', title: '资源', width: 200 },
  { colKey: 'load', title: '负载(1m)', width: 90 },
  { colKey: 'hb', title: '心跳', width: 110 },
  { colKey: 'op', title: '操作', width: 170, fixed: 'right' },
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

/** 展开面板「更多」菜单：主操作之外的补充（改IP/卸载/删除按在线状态过滤） */
function moreMenuOptions(row: any) {
  const more: { content: string; value: string }[] = [];
  if (row.online) {
    if (perm.config) more.push({ content: '改IP', value: 'changeIP' });
    if (perm.upgrade) more.push({ content: '卸载', value: 'uninstall' });
  } else {
    if (perm.delete) more.push({ content: '删除', value: 'delete' });
  }
  return more;
}

/** 操作菜单选项（按当前用户权限点过滤：终端/文件/配置/改IP/升级/卸载/删除） */
/** 运维直达菜单：跳转主机监控组下的运维功能页（?agent= 预选主机） */
const OPS_PATHS = {
  files: '/monitor/files',
  services: '/monitor/services',
  packages: '/monitor/packages',
  docker: '/monitor/docker',
  portfwd: '/monitor/portfwd',
  sysusers: '/monitor/sysusers',
  exec: '/monitor/exec',
  config: '/monitor/config',
} as const;

function opsMenuOptions() {
  const items: { content: string; value: string }[] = [];
  if (perm.files) items.push({ content: '文件管理', value: 'files' });
  if (perm.services) items.push({ content: '系统服务', value: 'services' });
  if (perm.packages) items.push({ content: '软件包更新', value: 'packages' });
  if (perm.docker) items.push({ content: 'Docker 管理', value: 'docker' });
  if (perm.portfwd) items.push({ content: '端口转发', value: 'portfwd' });
  if (perm.sysusers) items.push({ content: '系统账户', value: 'sysusers' });
  if (perm.exec) items.push({ content: '命令执行', value: 'exec' });
  if (perm.config) items.push({ content: '客户端配置', value: 'config' });
  return items;
}

function onOpsMenuClick(v: any, row: Agent) {
  const act = v?.value || v;
  const path = OPS_PATHS[act as keyof typeof OPS_PATHS];
  if (path) router.push({ path, query: { agent: row.agent_id, hostname: row.hostname } });
}

function opMenuOptions(row: any) {
  const base = [
    { content: '详情', value: 'detail' },
    { content: '备注', value: 'remark' },
  ];
  if (perm.config) base.push({ content: '改IP', value: 'changeIP' });
  if (perm.upgrade) base.push({ content: '升级', value: 'upgrade' });
  if (perm.upgrade) base.push({ content: '卸载', value: 'uninstall' });
  // 离线主机支持直接删除（从服务端移除，不再出现在列表中）
  if (!row.online) {
    if (perm.delete) base.push({ content: '删除', value: 'delete' });
  }
  return base;
}

/** 操作菜单点击 */
function onOpMenuClick(v: any, row: any) {
  const act = v?.value || v;
  switch (act) {
    case 'detail': goDetail(row); break;
    case 'remark': onSetRemark(row); break;
    case 'changeIP': onChangeIP(row); break;
    case 'upgrade': onRemoteUpgrade(row); break;
    case 'uninstall': onRemoteUninstall(row); break;
    case 'delete': onDeleteOffline(row); break;
  }
}

/** 设置主机备注名 */
async function onSetRemark(row: Agent) {
  const name = window.prompt('主机备注名（留空清除备注）：', row.remark || '');
  if (name === null) return;
  try {
    const { setAgentRemark } = await import('@/api/agent');
    await setAgentRemark(row.agent_id, name.trim());
    MessagePlugin.success(name.trim() ? '已设置备注' : '已清除备注');
    fetchData();
  } catch (e: any) {
    MessagePlugin.error(e.message || '设置备注失败');
  }
}

/** 删除离线主机（从服务端移除） */
async function onDeleteOffline(row: Agent) {
  const { DialogPlugin } = await import('tdesign-vue-next');
  const dlg = DialogPlugin.confirm({
    header: '删除离线主机',
    body: `确定从服务端删除 ${row.hostname} (${row.ip}) 吗？此操作不可恢复，该主机将不再出现在列表中。`,
    confirmBtn: '删除', cancelBtn: '取消',
    onConfirm: async () => {
      dlg.destroy();
      try {
        await fetch(`/api/agents/${encodeURIComponent(row.agent_id)}`, {
          method: 'DELETE',
          headers: { Authorization: 'Bearer ' + localStorage.getItem('ctc_token') },
        });
        MessagePlugin.success('已删除');
        fetchData();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
    },
    onCancel: () => { dlg.destroy(); },
  });
}

function round(v: number) {
  return Math.round(v * 10) / 10;
}

function percentColor(v: number) {
  if (v >= 90) return '#e34d59';
  if (v >= 70) return '#ed7b2f';
  return '#0594fa';
}

/** 心跳图形：把最近心跳时间戳转成状态格 */
function hbStates(row: any): string[] {
  const hist: number[] = row.hb_history || [];
  const now = Date.now();
  const interval = 10000; // 期望 10s 一次
  const result: string[] = [];
  const slots = 20;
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
  return `最近心跳 ${ago}s 前，共 ${hist.length} 条记录`;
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
  navigator.clipboard?.writeText(text).then(
    () => MessagePlugin.success(`${label} 已复制`),
    () => MessagePlugin.error('复制失败'),
  );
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

function osDisplay(row: any): string {  const full = row.os_version;
  if (full) {
    // 从 "Fedora Linux 44 (Server Edition)" 提取 "Fedora 44 Server"
    const m = full.match(/^(Fedora|Ubuntu|CTyunOS|CentOS|Rocky|AlmaLinux|Debian|openSUSE|SLES|Alpine|Kylin|UOS|EulerOS|Anolis|OpenCloudOS)(?:\s+Linux)?\s*([\d.]+)?/i);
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
  loading.value = true;
  try {
    agents.value = await listAgents();
  } finally {
    loading.value = false;
  }
}

function withAgent(path: string, row: Agent) {
  router.push({ path, query: { agent: row.agent_id, hostname: row.hostname } });
}

const onRowClick = (context: any) => {
  // 点击操作列（按钮/下拉）不进入详情
  const target = context.e?.target as HTMLElement | null;
  if (target?.closest('.t-dropdown, .t-button, .t-link, .t-icon')) return;
  goDetail(context.row as Agent);
};
const goDetail = (row: Agent) => withAgent('/monitor/detail', row);
// 运维直达统一走主机监控组下的拷贝路由（/ops 待下线）
const goTerminal = (row: Agent) => withAgent('/monitor/terminal', row);
const goFiles = (row: Agent) => withAgent('/monitor/files', row);
const goConfig = (row: Agent) => withAgent('/monitor/config', row);

/** 修改服务端 IP（让客户端连到新地址） */
async function onChangeIP(row: Agent) {
  const curIP = row.ip || '';
  const newIP = window.prompt(
    `修改服务端 IP · ${row.hostname}\n当前 IP：${curIP}\n输入新的服务端地址：`,
    curIP,
  );
  if (!newIP || newIP === curIP) return;
  try {
    await http.post(`/agents/${row.agent_id}/server-ip`, {
      server_host: newIP.trim(),
      server_port: 9000,
    });
    MessagePlugin.success(`已通知客户端切换到 ${newIP.trim()}，重连后生效`);
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

/** 远程升级（从服务端拉取新版本） */
async function onRemoteUpgrade(row: Agent) {
  const dlg = DialogPlugin.confirm({
    header: `远程升级 · ${row.hostname}`,
    body: '将从服务端拉取最新版本的 agent 并替换，升级后客户端会自动重启。',
    onConfirm: async () => {
      try {
        await http.post(`/agents/${row.agent_id}/upgrade`, {});
        MessagePlugin.success('升级命令已下发');
        fetchData();
      } catch (e: any) {
        MessagePlugin.error(e.message || '升级失败');
      }
      dlg.destroy();
    },
  });
}

/** 远程卸载（从列表删除并清理客户端文件） */
async function onRemoteUninstall(row: Agent) {
  const dlg = DialogPlugin.confirm({
    header: `远程卸载 · ${row.hostname}`,
    body: `将彻底卸载该客户端：\n1. 从主机列表删除\n2. 在客户端主机删除 agent 二进制与配置文件\n此操作不可恢复！`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        await http.post(`/agents/${row.agent_id}/remote-uninstall`, {});
        MessagePlugin.success('卸载命令已下发，客户端将被清除');
        setTimeout(fetchData, 3000);
      } catch (e: any) {
        MessagePlugin.error(e.message || '卸载失败');
      }
      dlg.destroy();
    },
  });
}

onMounted(() => {
  fetchData();
  timer = window.setInterval(fetchData, 10000);
  // 组织架构：资产归属部门名称展示（失败静默——展示降级为 ID）
  listOrgs().then((os) => { orgs.value = os; }).catch(() => {});
});
onUnmounted(() => window.clearInterval(timer));
</script>

<style scoped>
/* ---- 状态统计卡 ---- */
.stat-cards {
  display: flex;
  gap: 12px;
  margin-bottom: 16px;
}
.stat-card {
  flex: 1;
  max-width: 180px;
  padding: 10px 16px;
  border: 1px solid var(--td-component-border);
  border-radius: 6px;
  cursor: pointer;
  transition: border-color 0.2s, background-color 0.2s, transform 0.1s;
  user-select: none;
}
.stat-card:hover {
  border-color: var(--td-brand-color);
}
.stat-card:active {
  transform: scale(0.98);
}
.stat-card.active {
  border-color: var(--td-brand-color);
  background: var(--td-brand-color-1, rgba(0, 82, 217, 0.05));
}
.stat-num {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.2;
}
.stat-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-top: 2px;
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
.metric-cell {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  line-height: 20px;
}
.metric-num {
  color: var(--td-text-color-secondary);
  width: 44px;
}
.host-cell { display: flex; flex-direction: column; line-height: 1.3; }
.host-remark { font-weight: 600; }
.host-plain { font-weight: 600; }
.host-real { font-size: 11px; color: var(--td-text-color-secondary); }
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
  gap: 1px;
  align-items: center;
}
.hb-cell {
  width: 4px;
  height: 14px;
  border-radius: 1px;
  background: #e5e5e5;
}
.hb-cell.ok { background: #2ba471; }
.hb-cell.miss { background: #e34d59; }
.hb-cell.pending { background: #dcdcdc; }
/* ---- 行内展开面板（解锁折叠信息 + 快捷操作） ---- */
.expand-panel {
  padding: 6px 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.expand-row {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}
.expand-label {
  flex: none;
  width: 40px;
  text-align: right;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  padding-top: 4px;
  line-height: 20px;
}
.expand-content {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 20px;
  font-size: 13px;
  min-width: 0;
  line-height: 24px;
}
.expand-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.expand-k {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  white-space: nowrap;
}
.expand-mid {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  word-break: break-all;
}
.machineid {
  font-family: 'JetBrains Mono', Menlo, Consolas, monospace;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  cursor: pointer;
  user-select: none;
}
.machineid:hover {
  color: var(--td-brand-color);
}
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
</style>
