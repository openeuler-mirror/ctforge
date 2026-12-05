<template>
  <t-loading :loading="loading">
    <template v-if="hw">
      <!-- 总线概览：PCI/USB 设备计数 + 关键状态 -->
      <div v-if="hw.pci || hw.usb" class="bus-strip">
        <div class="bus-cell">
          <div class="bus-num">{{ hw.pci?.length ?? '-' }}</div>
          <div class="bus-label">PCI 设备</div>
        </div>
        <div v-if="pciMissingCount" class="bus-cell warn">
          <div class="bus-num">{{ pciMissingCount }}</div>
          <div class="bus-label">未绑定驱动</div>
        </div>
        <div class="bus-cell">
          <div class="bus-num">{{ hw.usb?.length ?? '-' }}</div>
          <div class="bus-label">USB 设备</div>
        </div>
        <div class="bus-cell">
          <div class="bus-num">{{ usbSerialCount }}</div>
          <div class="bus-label">USB 带序列号</div>
        </div>
        <div v-if="!busSupported" class="bus-note">Agent 版本过旧，PCI/USB 信息需升级后上报</div>
      </div>

      <!-- CPU / 内存 / 平台 -->
      <t-row :gutter="12">
        <t-col :span="4">
          <t-card :bordered="false" class="hw-card"><template #title><t-icon name="cpu" style="margin-right:4px" /> CPU</template>
            <div class="hw-model">{{ hw.cpu_model || '-' }}</div>
            <div class="hw-kv"><span>物理核</span><b>{{ hw.cpu_cores }}</b></div>
            <div class="hw-kv"><span>线程</span><b>{{ hw.cpu_threads }}</b></div>
            <div class="hw-kv" v-if="hw.cpu_mhz"><span>频率</span><b>{{ hw.cpu_mhz.toFixed(0) }} MHz</b></div>
            <div class="usage" v-if="metrics">
              <div class="usage-head"><span class="dim">当前使用率</span><b :style="{ color: pctColor(metrics.cpu_percent) }">{{ metrics.cpu_percent.toFixed(1) }}%</b></div>
              <t-progress :percentage="Math.min(100, Math.round(metrics.cpu_percent))" :color="pctColor(metrics.cpu_percent)" :label="false" :stroke-width="6" />
            </div>
          </t-card>
        </t-col>
        <t-col :span="4">
          <t-card :bordered="false" class="hw-card"><template #title><t-icon name="laptop" style="margin-right:4px" /> 内存</template>
            <div class="hw-model">{{ formatKB(hw.mem_total_kb) }}</div>
            <div class="hw-kv"><span>Swap</span><b>{{ formatKB(hw.swap_total_kb) }}</b></div>
            <div class="usage" v-if="metrics">
              <div class="usage-head">
                <span class="dim">当前使用</span>
                <b :style="{ color: pctColor(metrics.mem_percent) }">{{ metrics.mem_percent.toFixed(1) }}%</b>
              </div>
              <t-progress :percentage="Math.min(100, Math.round(metrics.mem_percent))" :color="pctColor(metrics.mem_percent)" :label="false" :stroke-width="6" />
              <div class="dim" style="margin-top: 4px">已用 {{ formatKB(metrics.mem_used_kb) }} / {{ formatKB(metrics.mem_total_kb) }}</div>
            </div>
          </t-card>
        </t-col>
        <t-col :span="4">
          <t-card :bordered="false" class="hw-card"><template #title><t-icon name="desktop" style="margin-right:4px" /> 平台</template>
            <div class="hw-kv"><span>虚拟化</span><b>{{ hw.virtualization || '物理机' }}</b></div>
            <div class="hw-kv" v-if="hw.bios_vendor"><span>BIOS</span><b>{{ hw.bios_vendor }}</b></div>
            <div class="hw-kv" v-if="hw.board_name"><span>主板</span><b>{{ hw.board_name }}</b></div>
            <div class="hw-kv" v-if="hw.machine_id">
              <span>MachineID</span>
              <b class="mono mid" :title="hw.machine_id">{{ hw.machine_id }}</b>
              <t-link theme="primary" hover="color" size="small" style="margin-left: 6px" @click="copyText(hw.machine_id, 'MachineID')">复制</t-link>
            </div>
          </t-card>
        </t-col>
      </t-row>

      <!-- 磁盘 -->
      <t-card :bordered="false" style="margin-top: 12px">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="folder-open" />
            <span>磁盘（{{ hw.disks?.length || 0 }}）</span>
            <t-tag v-if="metrics" variant="outline" size="small">总体使用 {{ metrics.disk_percent.toFixed(1) }}%</t-tag>
          </t-space>
        </template>
        <t-table :data="hw.disks" :columns="diskColumns" row-key="name" size="small">
          <template #type="{ row }">
            <t-tag :theme="row.type === 'ssd' ? 'primary' : 'warning'" variant="outline" size="small">
              {{ row.type.toUpperCase() }}
            </t-tag>
          </template>
          <template #size="{ row }">{{ row.size_gb.toFixed(0) }} GB</template>
          <template #mount="{ row }">{{ row.mount_on || '-' }}</template>
        </t-table>
      </t-card>

      <!-- 网卡 -->
      <t-card :bordered="false" style="margin-top: 12px">
        <template #title><t-icon name="internet" style="margin-right:4px" /> 网卡（{{ hw.net_cards?.length || 0 }}）</template>
        <t-table :data="hw.net_cards" :columns="nicColumns" row-key="name" size="small">
          <template #mac="{ row }">
            <span class="mono serial-cell">{{ row.mac }}
              <t-link theme="primary" hover="color" size="small" style="margin-left: 6px" @click="copyText(row.mac, 'MAC')">复制</t-link>
            </span>
          </template>
          <template #speed="{ row }">{{ row.speed ? row.speed + ' Mb/s' : '-' }}</template>
        </t-table>
      </t-card>

      <!-- PCI 设备 -->
      <t-card :bordered="false" style="margin-top: 12px">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="server" />
            <span>PCI 设备（{{ pciCountLabel }}）</span>
            <t-tag v-if="pciStats" variant="outline" size="small" theme="primary">{{ pciStats }}</t-tag>
            <t-tag v-if="pciMissingCount" theme="danger" variant="light" size="small">{{ pciMissingCount }} 未绑定驱动</t-tag>
          </t-space>
        </template>
        <template #actions>
          <t-input
            v-if="hw.pci && hw.pci.length > 4" v-model="pciKeyword" class="hw-search"
            placeholder="搜索 地址 / 名称 / 驱动" clearable
          >
            <template #prefix-icon><t-icon name="search" /></template>
          </t-input>
        </template>
        <t-table
          v-if="hw.pci && hw.pci.length" :data="pciRows" :columns="pciColumns" row-key="addr"
          size="small" :max-height="420"
        >
          <template #device="{ row }">
            <span v-if="row.device">{{ row.device }}</span>
            <span v-else class="dim">{{ pciBareId(row) }}</span>
          </template>
          <template #addr="{ row }"><span class="mono">{{ row.addr }}</span></template>
          <template #class="{ row }">
            <span v-if="row.class" :title="row.class">{{ row.class }}</span>
            <span v-else class="dim mono">{{ row.vendor_id ? 'cls ?' : '-' }}</span>
          </template>
          <template #revision="{ row }">
            <span v-if="row.revision" class="mono">{{ row.revision }}</span>
            <span v-else class="dim">-</span>
          </template>
          <template #vendor="{ row }">
            <span v-if="row.vendor">{{ row.vendor }}</span>
            <span v-else class="dim mono">{{ row.vendor_id }}</span>
          </template>
          <template #driver="{ row }">
            <t-tag v-if="row.driver" variant="outline" size="small">{{ row.driver }}</t-tag>
            <t-tag v-else-if="pciDriverMissing(row)" theme="danger" variant="light" size="small">未绑定</t-tag>
            <span v-else class="dim">无驱动</span>
          </template>
          <template #subsystem="{ row }">
            <span v-if="row.subsystem">{{ row.subsystem }}</span>
            <span v-else class="dim">-</span>
          </template>
          <template #empty><t-empty description="无匹配设备" /></template>
        </t-table>
        <t-empty v-else-if="hw.pci" description="无 PCI 设备" />
        <t-alert v-else theme="info">当前 Agent 版本不支持 PCI 信息上报，升级后可见。</t-alert>
      </t-card>

      <!-- USB 设备 -->
      <t-card :bordered="false" style="margin-top: 12px">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="usb" />
            <span>USB 设备（{{ usbCountLabel }}）</span>
          </t-space>
        </template>
        <template #actions>
          <t-input
            v-if="hw.usb && hw.usb.length > 4" v-model="usbKeyword" class="hw-search"
            placeholder="搜索 设备 / 序列号" clearable
          >
            <template #prefix-icon><t-icon name="search" /></template>
          </t-input>
        </template>
        <t-table
          v-if="hw.usb && hw.usb.length" :data="usbRows" :columns="usbColumns"
          size="small" :max-height="320"
        >
          <template #busdev="{ row }"><span class="mono">{{ row.bus }}-{{ row.dev }}</span></template>
          <template #vendor="{ row }">
            <span v-if="row.vendor">{{ row.vendor }}</span>
            <span v-else class="dim mono">{{ row.vendor_id }}</span>
          </template>
          <template #product="{ row }">
            <span v-if="row.product">{{ row.product }}</span>
            <span v-else class="dim mono">{{ row.product_id }}</span>
          </template>
          <template #serial="{ row }">
            <span v-if="row.serial" class="mono serial-cell">
              {{ row.serial }}
              <t-link theme="primary" hover="color" size="small" style="margin-left: 6px" @click="copyText(row.serial, '序列号')">复制</t-link>
            </span>
            <span v-else class="dim">-</span>
          </template>
          <template #class="{ row }">
            <span v-if="row.class">{{ row.class }}</span>
            <span v-else class="dim">-</span>
          </template>
          <template #speed="{ row }">{{ row.speed ? row.speed + ' Mbps' : '-' }}</template>
          <template #empty><t-empty description="无匹配设备" /></template>
        </t-table>
        <t-empty v-else-if="hw.usb" description="无 USB 设备" />
        <t-alert v-else theme="info">当前 Agent 版本不支持 USB 信息上报，升级后可见。</t-alert>
      </t-card>

    </template>
    <t-empty v-else-if="!loading" :description="offline ? '主机离线，硬件信息需在线实时采集' : '暂无硬件信息'" />
  </t-loading>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { getHardware, type Agent, type Hardware, type PCIDevice } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 单机硬件信息面板：CPU/内存/平台卡片 + 磁盘 + 网卡 + PCI/USB 总线清单。
 * 总线数据 agent 在线实时采集（hwdata 解析名称），过旧 agent 上报 null
 * → 前端明示需升级；集成于主机详情页「硬件信息」页签。
 * 主机选择与头部信息由详情页承担；数据 60s 低频轮询刷新。
 */
const props = defineProps<{
  agentId: string;
  /** 详情页已加载的主机对象（在线状态与实时指标） */
  meta?: Agent | null;
}>();

const loading = ref(false);
const hw = ref<Hardware | null>(null);

const metrics = computed(() => props.meta?.last_metrics);
const offline = computed(() => props.meta ? !props.meta.online : false);

const diskColumns: PrimaryTableCol[] = [
  { colKey: 'name', title: '设备', width: 100 },
  { colKey: 'model', title: '型号', ellipsis: true },
  { colKey: 'size', title: '容量', width: 100 },
  { colKey: 'type', title: '类型', width: 80 },
  { colKey: 'mount', title: '挂载点', width: 140 },
  { colKey: 'fs_type', title: '文件系统', width: 100 },
];
const nicColumns: PrimaryTableCol[] = [
  { colKey: 'name', title: '接口', width: 120 },
  { colKey: 'mac', title: 'MAC', width: 180 },
  { colKey: 'speed', title: '速率', width: 120 },
  { colKey: 'driver', title: '驱动', width: 160 },
];
const pciColumns: PrimaryTableCol[] = [
  { colKey: 'addr', title: '地址', width: 130 },
  { colKey: 'vendor', title: '厂商', width: 150, ellipsis: true },
  { colKey: 'device', title: '设备', ellipsis: true },
  { colKey: 'class', title: '类别', width: 160, ellipsis: true },
  { colKey: 'revision', title: '版本', width: 70 },
  { colKey: 'subsystem', title: '板卡', width: 160, ellipsis: true },
  { colKey: 'driver', title: '驱动', width: 110 },
];

/** 未见解析名时回显裸 ID（hex 小写） */
function pciBareId(row: PCIDevice): string {
  return `${row.vendor_id}:${row.device_id}`;
}

/** 无驱动且属功能类（非桥/非未分类）→ 视为缺驱动：网络/存储等控制器未绑定驱动多为故障态 */
const PCI_FUNC_CLASS_PREFIXES = ['Ethernet', 'Network', 'SATA', 'IDE', 'NVMe', 'Serial bus', 'USB controller', 'Display', 'VGA', '3D', 'Audio', 'Multimedia'];
function pciDriverMissing(row: PCIDevice): boolean {
  if (row.driver) return false;
  const c = row.class || '';
  return PCI_FUNC_CLASS_PREFIXES.some((p) => c.startsWith(p));
}

/* PCI 实时过滤：地址/厂商/设备/板卡/驱动/裸 ID 全字段匹配（大小写不敏感） */
const pciKeyword = ref('');
const pciRows = computed(() => {
  const list = hw.value?.pci;
  if (!list || !list.length) return list || [];
  const kw = pciKeyword.value.trim().toLowerCase();
  if (!kw) return list;
  return list.filter((p) =>
    [p.addr, p.vendor, p.device, p.subsystem, p.driver, pciBareId(p)]
      .some((v) => v && v.toLowerCase().includes(kw)),
  );
});
const pciCountLabel = computed(() => {
  const all = hw.value?.pci?.length || 0;
  const shown = pciRows.value.length;
  return all === shown ? `${all}` : `${shown}/${all}`;
});
/** 功能类设备缺驱动计数（同 pciDriverMissing 口径） */
const pciMissingCount = computed(() => {
  const list = hw.value?.pci;
  if (!list) return 0;
  return list.filter((p) => pciDriverMissing(p)).length;
});
/** USB 带序列号设备数（可唯一标识的物理设备） */
const usbSerialCount = computed(() => {
  const list = hw.value?.usb;
  if (!list) return '-';
  return list.filter((u) => u.serial).length;
});
/** 任一总线字段为 null → agent 过旧 */
const busSupported = computed(() => hw.value?.pci != null || hw.value?.usb != null);
const usbColumns: PrimaryTableCol[] = [
  { colKey: 'busdev', title: '总线', width: 80 },
  { colKey: 'vendor', title: '厂商', width: 170, ellipsis: true },
  { colKey: 'product', title: '设备', ellipsis: true },
  { colKey: 'class', title: '类别', width: 130, ellipsis: true },
  { colKey: 'serial', title: '序列号', width: 150, ellipsis: true },
  { colKey: 'speed', title: '速率', width: 100 },
];

/* USB 实时过滤：厂商/设备/类别/序列号/裸 ID 全字段匹配（大小写不敏感） */
const usbKeyword = ref('');
const usbRows = computed(() => {
  const list = hw.value?.usb;
  if (!list || !list.length) return list || [];
  const kw = usbKeyword.value.trim().toLowerCase();
  if (!kw) return list;
  return list.filter((u) =>
    [u.vendor, u.product, u.class, u.serial, `${u.vendor_id}:${u.product_id}`]
      .some((v) => v && v.toLowerCase().includes(kw)),
  );
});
const usbCountLabel = computed(() => {
  const all = hw.value?.usb?.length || 0;
  const shown = usbRows.value.length;
  return all === shown ? `${all}` : `${shown}/${all}`;
});

/** 类别统计摘要：如「网络 2 · 存储 4」；无类别数据返回空串 */
const pciStats = computed(() => {
  const list = hw.value?.pci;
  if (!list || !list.length) return '';
  const byClass = new Map<string, number>();
  for (const p of list) {
    if (!p.class) continue;
    byClass.set(p.class, (byClass.get(p.class) || 0) + 1);
  }
  const parts = [...byClass.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([c, n]) => `${c} ${n}`);
  return parts.join(' · ');
});

function pctColor(v?: number): string {
  if (v == null) return 'var(--td-brand-color)';
  if (v >= 85) return '#D9494B';
  if (v >= 70) return '#E37318';
  return '#2BA471';
}

function formatKB(kb?: number) {
  if (!kb) return '-';
  if (kb >= 1024 * 1024) return (kb / 1024 / 1024).toFixed(1) + ' GB';
  if (kb >= 1024) return (kb / 1024).toFixed(0) + ' MB';
  return kb + ' KB';
}

async function copyText(text: string, label: string) {
  // http 非安全上下文没有 navigator.clipboard，退化到隐藏 textarea 复制
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      MessagePlugin.success(`${label} 已复制`);
      return;
    } catch {
      // 走下方兜底
    }
  }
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

async function fetchHw(): Promise<void> {
  if (!props.agentId || offline.value) {
    hw.value = null;
    return;
  }
  const first = !hw.value && !loading.value;
  if (first) loading.value = true;
  try {
    hw.value = await getHardware(props.agentId);
  } catch (e: any) {
    /* 单轮失败保留上一份数据，不打断轮询；首轮失败才提示 */
    if (first) MessagePlugin.error(e.message || '硬件信息获取失败');
  } finally {
    if (first) loading.value = false;
  }
}

watch(() => props.agentId, () => { hw.value = null; void fetchHw(); });

/** 在线期间低频轮询刷新（60s：硬件拓扑变化稀疏，避免频繁打扰 agent） */
useAutoRefresh(fetchHw, 60);
</script>

<style scoped>
.hw-card { min-height: 170px; }
.hw-model { font-size: 13px; font-weight: 600; margin-bottom: 12px; line-height: 1.4; }
.hw-kv { display: flex; justify-content: space-between; padding: 4px 0; font-size: 12px; align-items: center; gap: 8px; }
.hw-kv span { color: var(--td-text-color-secondary); flex-shrink: 0; }
.hw-kv b { color: var(--td-text-color-primary); text-align: right; word-break: break-all; }
.mid { font-size: 11px; }
.hw-search { width: 220px; }
/* 总线概览条 */
.bus-strip { display: flex; align-items: center; gap: 28px; padding: 10px 4px 14px; flex-wrap: wrap; }
.bus-cell { min-width: 72px; }
.bus-num { font-size: 20px; font-weight: 600; line-height: 1.2; color: var(--td-text-color-primary); }
.bus-cell.warn .bus-num { color: var(--td-error-color); }
.bus-label { font-size: 12px; color: var(--td-text-color-placeholder); margin-top: 2px; }
.bus-note { margin-left: auto; font-size: 12px; color: var(--td-warning-color); }
/* 序列号/MAC 复制单元格：值 + 复制链接同行 */
.serial-cell { display: inline-flex; align-items: center; }
.usage { margin-top: 10px; border-top: 1px solid var(--td-component-border); padding-top: 10px; }
.usage-head { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 6px; font-size: 12px; }
.usage-head b { font-size: 14px; }
.dim { color: var(--td-text-color-placeholder); font-size: 12px; }
.mono { font-family: 'SF Mono', Consolas, monospace; font-size: 12px; }
</style>
