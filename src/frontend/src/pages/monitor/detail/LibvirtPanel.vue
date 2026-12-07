<template>
  <div>
    <t-space align="center" style="margin-bottom: 12px">
      <t-tag v-if="available" theme="success" variant="light">libvirt 可用</t-tag>
      <t-tag v-else-if="checked" theme="default" variant="light">libvirt 不可用</t-tag>
      <span class="hint">KVM 虚机（含已关机）</span>
      <t-button size="small" theme="default" :loading="loading" @click="fetchList">刷新</t-button>
    </t-space>

    <t-alert v-if="checked && !available" theme="warning" style="margin-bottom: 16px">
      {{ listError || '该主机未安装 libvirt-client，或 libvirtd 未运行。' }}
    </t-alert>

    <t-alert v-else-if="checked && available && !domains.length" theme="info" style="margin-bottom: 16px">
      libvirtd 在运行，但尚未定义任何虚机。
    </t-alert>

    <t-table
      :data="domains"
      :columns="columns"
      :loading="loading"
      row-key="name"
      hover
      size="small"
    >
      <template #name="{ row }">
        <span class="mono">{{ row.name }}</span>
      </template>
      <template #state="{ row }">
        <t-tag :theme="stateTheme(row.state)" variant="light" size="small">{{ row.state }}</t-tag>
      </template>
      <template #op="{ row }">
        <t-space break-line :size="4">
          <t-link
            v-if="canOperate && row.state === 'shut off'"
            theme="success" hover="color"
            :disabled="isPending(row.name)"
            @click="doAction(row, 'start', false)"
          >开机</t-link>
          <t-link
            v-if="canOperate && row.state === 'running'"
            theme="warning" hover="color"
            :disabled="isPending(row.name)"
            @click="doAction(row, 'shutdown', false)"
          >关机</t-link>
          <t-link
            v-if="canOperate && row.state === 'running'"
            theme="primary" hover="color"
            :disabled="isPending(row.name)"
            @click="doAction(row, 'reboot', true)"
          >重启</t-link>
          <t-link
            v-if="canOperate && row.state === 'running'"
            theme="warning" hover="color"
            :disabled="isPending(row.name)"
            @click="doAction(row, 'suspend', false)"
          >暂停</t-link>
          <t-link
            v-if="canOperate && row.state === 'paused'"
            theme="primary" hover="color"
            :disabled="isPending(row.name)"
            @click="doAction(row, 'resume', false)"
          >恢复</t-link>
          <t-link
            v-if="canOperate && row.state !== 'shut off'"
            theme="danger" hover="color"
            :disabled="isPending(row.name)"
            @click="doAction(row, 'destroy', true)"
          >强制断电</t-link>
          <t-link theme="primary" hover="color" @click="openInfo(row)">详情</t-link>
        </t-space>
      </template>
    </t-table>

    <!-- 单机详情：dominfo + 磁盘 + 网卡 -->
    <t-drawer
      v-model:visible="showInfo"
      :header="`虚机详情：${infoName}`"
      size="560px"
      :footer="false"
    >
      <t-loading :loading="infoLoading">
        <template v-if="info">
          <t-descriptions :column="1" size="small" bordered>
            <t-descriptions-item label="名称">{{ info.domain || '-' }}</t-descriptions-item>
            <t-descriptions-item label="状态">
              <t-tag :theme="stateTheme(info.state)" variant="light" size="small">{{ info.state || '-' }}</t-tag>
            </t-descriptions-item>
            <t-descriptions-item label="域 ID">{{ info.id || '-' }}</t-descriptions-item>
            <t-descriptions-item label="UUID">
              <span class="mono">{{ info.uuid || '-' }}</span>
            </t-descriptions-item>
            <t-descriptions-item label="操作系统类型">{{ info.os || '-' }}</t-descriptions-item>
            <t-descriptions-item label="vCPU">{{ info.cpus || 0 }}</t-descriptions-item>
            <t-descriptions-item label="内存（最大 / 已用）">
              {{ kibToHuman(info.max_memory_kib) }} / {{ kibToHuman(info.used_memory_kib) }}
            </t-descriptions-item>
            <t-descriptions-item label="开机自启">{{ info.autostart ? '是' : '否' }}</t-descriptions-item>
            <t-descriptions-item label="持久化定义">{{ info.persistent ? '是' : '否' }}</t-descriptions-item>
          </t-descriptions>

          <h4>磁盘（{{ info.disks?.length || 0 }}）</h4>
          <t-table
            v-if="info.disks?.length"
            :data="info.disks"
            :columns="diskCols"
            row-key="target"
            size="small"
          />
          <div v-else class="empty-hint">无磁盘</div>

          <h4>网卡（{{ info.ifaces?.length || 0 }}）</h4>
          <t-table
            v-if="info.ifaces?.length"
            :data="info.ifaces"
            :columns="ifaceCols"
            row-key="mac"
            size="small"
          />
          <div v-else class="empty-hint">无网卡</div>
        </template>
      </t-loading>
    </t-drawer>
  </div>
</template>

<script setup lang="ts">
/**
 * 虚拟机管理面板（libvirt）：检测宿主机虚机、生命周期管控、单机详情。
 * 壳页面与主机详情「运维」页签共用。读接口走 agent.view；
 * 生命周期动作需 agent.libvirt（服务端二次校验，agent 白名单第三道）。
 */
import { ref, watch } from 'vue';
import { DialogPlugin, MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import {
  getLibvirtInfo,
  libvirtAction,
  listLibvirtDomains,
  type LibvirtAction,
  type LibvirtDomain,
  type LibvirtInfoResult,
} from '@/api/libvirt';
import { hasPerm } from '@/utils/auth';

const props = defineProps<{ agentId: string }>();

// 虚机生命周期动作（开机/关机/强制断电/重启/暂停/恢复）需 agent.libvirt
const canOperate = hasPerm('agent.libvirt');

const loading = ref(false);
const checked = ref(false);
const available = ref(false);
const listError = ref('');
const domains = ref<LibvirtDomain[]>([]);

/* 行级动作执行中（domain:action），避免重复触发 */
const pending = ref('');
function isPending(name: string): boolean {
  return pending.value.startsWith(`${name}:`);
}

/* 详情抽屉 */
const showInfo = ref(false);
const infoLoading = ref(false);
const infoName = ref('');
const info = ref<LibvirtInfoResult | null>(null);

const actionLabel: Record<LibvirtAction, string> = {
  start: '开机',
  shutdown: '关机',
  destroy: '强制断电',
  reboot: '重启',
  reset: '强制复位',
  suspend: '暂停',
  resume: '恢复',
};

const columns: PrimaryTableCol[] = [
  { colKey: 'name', title: '名称', width: 200 },
  { colKey: 'id', title: '域 ID', width: 90 },
  { colKey: 'state', title: '状态', width: 120 },
  { colKey: 'op', title: '操作', width: 300 },
];

const diskCols: PrimaryTableCol[] = [
  { colKey: 'target', title: '设备', width: 70 },
  { colKey: 'device', title: '类型', width: 70 },
  { colKey: 'source', title: '卷路径', ellipsis: true },
];

const ifaceCols: PrimaryTableCol[] = [
  { colKey: 'mac', title: 'MAC', width: 150 },
  { colKey: 'type', title: '接入', width: 80 },
  { colKey: 'source', title: '来源', width: 110, ellipsis: true },
  { colKey: 'model', title: '型号', width: 90 },
];

function stateTheme(state: string): 'success' | 'default' | 'warning' {
  switch (state) {
    case 'running':
      return 'success';
    case 'shut off':
      return 'default';
    case 'paused':
      return 'warning';
    default:
      return 'warning';
  }
}

/** KiB → 人类可读（GiB / MiB） */
function kibToHuman(kib?: number): string {
  if (!kib) return '-';
  if (kib >= 1024 * 1024) return `${(kib / 1024 / 1024).toFixed(1)} GiB`;
  return `${Math.round(kib / 1024)} MiB`;
}

async function fetchList(): Promise<void> {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份丢弃，
   * 否则会把新主机的虚机表打回旧主机数据（available/checked 同样
   * 是主机态，一并按捕获目标落地） */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await listLibvirtDomains(aid);
    if (aid !== props.agentId) return;
    available.value = !!res.libvirt;
    domains.value = res.domains || [];
    listError.value = res.error || '';
    checked.value = true;
  } catch (e: unknown) {
    if (aid !== props.agentId) return; // 迟到的失败同样丢弃，不打扰新主机
    MessagePlugin.error(`读取虚机列表失败: ${(e as Error).message}`);
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

/**
 * 生命周期动作。forceful 动作（强制断电等数据有风险的操作）弹
 * danger 确认；优雅动作（关机/重启）弹普通确认——虚机电源操作
 * 影响面大，全部二次确认，比 docker 面板更谨慎一档。
 */
function doAction(row: LibvirtDomain, action: LibvirtAction, forceful: boolean): void {
  const label = actionLabel[action];
  /* 动作锚定打开对话框时的主机：强制断电类操作有数据风险，确认前
   * 切换主机也不把电源命令发到当前选中的另一台主机上 */
  const aid = props.agentId;
  const dlg = DialogPlugin.confirm({
    header: `${label}虚机`,
    body: forceful
      ? `确定对虚机「${row.name}」执行${label}吗？该操作不等客户机配合，未落盘数据可能丢失。`
      : `确定${label}虚机「${row.name}」吗？`,
    theme: forceful ? ('danger' as const) : undefined,
    onConfirm: async () => {
      pending.value = `${row.name}:${action}`;
      try {
        const res = await libvirtAction(aid, row.name, action);
        if (res.ok) {
          MessagePlugin.success(`${label}指令已下发`);
        } else {
          MessagePlugin.error(res.error || `${label}失败`);
        }
        fetchList();
        // 详情开着时同步刷新
        if (showInfo.value && infoName.value === row.name) openInfo(row, true);
      } catch (e: unknown) {
        MessagePlugin.error(`${label}失败: ${(e as Error).message}`);
      } finally {
        pending.value = '';
      }
      dlg.destroy();
    },
  });
}

async function openInfo(row: LibvirtDomain, silent = false): Promise<void> {
  /* 目标捕获（主机＋域）：详情请求落地前主机可能切换、抽屉可能已切到
   * 其他虚机；迟到的旧详情不写入当前抽屉 */
  const aid = props.agentId;
  infoName.value = row.name;
  showInfo.value = true;
  infoLoading.value = !silent;
  if (!silent) info.value = null;
  try {
    const res = await getLibvirtInfo(aid, row.name);
    if (aid !== props.agentId || infoName.value !== row.name) return;
    info.value = res;
    if (info.value.error) {
      MessagePlugin.warning(info.value.error);
    }
  } catch (e: unknown) {
    if (aid !== props.agentId || infoName.value !== row.name) return;
    if (!silent) MessagePlugin.error(`读取详情失败: ${(e as Error).message}`);
  } finally {
    if (aid === props.agentId && infoName.value === row.name) infoLoading.value = false;
  }
}

/* 此前列表只在挂载时拉一次，切主机后旧主机的虚机行会一直留在表格里，
 * 对着旧行下电源命令会打到新选中的主机上；改为切换即清空并重拉 */
watch(() => props.agentId, () => {
  domains.value = [];
  available.value = false;
  checked.value = false;
  listError.value = '';
  showInfo.value = false;
  infoName.value = '';
  info.value = null;
  pending.value = '';
  fetchList();
}, { immediate: true });
</script>

<style scoped>
.mono {
  font-family: var(--td-font-family-mono, monospace);
}

.hint {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.empty-hint {
  color: var(--td-text-color-placeholder);
  padding: 8px 0;
}
</style>
