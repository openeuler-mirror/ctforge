<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center" :size="10">
          <span>硬件信息</span>
          <t-radio-group v-model="view" variant="default-filled" size="small">
            <t-radio-button value="summary">主机汇总</t-radio-button>
            <t-radio-button value="detail">单机详情</t-radio-button>
          </t-radio-group>
          <t-select
            v-if="view === 'detail'"
            v-model="currentAgent"
            :options="agentOptions"
            placeholder="选择主机"
            style="width: 260px"
            filterable
            :loading="loadingAgents"
            @change="fetchHw"
          />
        </t-space>
      </template>
      <template #actions>
        <t-button theme="primary" :loading="view === 'summary' ? loadingSummary : loading" @click="view === 'summary' ? fetchSummary() : fetchHw()">
          刷新
        </t-button>
      </template>

      <!-- ==================== 主机汇总（fleet 视角） ==================== -->
      <template v-if="view === 'summary'">
        <t-alert theme="info" style="margin-bottom: 12px">
          汇总视图：自动并发采集在线主机硬件信息（离线主机无法采集），点击行查看单机详情。
        </t-alert>
        <t-table
          :data="summaryRows"
          :columns="summaryColumns"
          row-key="agent_id"
          size="small"
          hover
          :loading="loadingSummary"
          @row-click="onSummaryRowClick"
        >
          <template #host="{ row }">
            <div class="host-cell">
              <span class="host-main">{{ row.remark || row.hostname }}</span>
              <span class="host-sub mono">{{ row.ip }}<template v-if="row.remark"> · {{ row.hostname }}</template></span>
            </div>
          </template>
          <template #status="{ row }">
            <t-tag :theme="row.online ? 'success' : 'danger'" variant="light" size="small">
              {{ row.online ? '在线' : '离线' }}
            </t-tag>
          </template>
          <template #cpu="{ row }">
            <div v-if="row.hw">
              <div class="ellipsis" :title="row.hw.cpu_model">{{ row.hw.cpu_model || '-' }}</div>
              <span class="dim">{{ row.hw.cpu_cores }} 核 × {{ row.hw.cpu_threads }} 线程</span>
            </div>
            <span v-else-if="row.err" class="err-text">采集失败</span>
            <span v-else class="dim">加载中…</span>
          </template>
          <template #mem="{ row }">
            <span v-if="row.hw">{{ formatKB(row.hw.mem_total_kb) }}</span>
            <span v-else class="dim">-</span>
          </template>
          <template #disk="{ row }">
            <span v-if="row.hw">{{ sumDisk(row.hw) }} GB <span class="dim">（{{ row.hw.disks?.length || 0 }} 块）</span></span>
            <span v-else class="dim">-</span>
          </template>
          <template #nic="{ row }">
            <span v-if="row.hw">{{ row.hw.net_cards?.length || 0 }} 个</span>
            <span v-else class="dim">-</span>
          </template>
          <template #virt="{ row }">
            <t-tag v-if="row.hw" :theme="row.hw.virtualization ? 'warning' : 'success'" variant="outline" size="small">
              {{ row.hw.virtualization ? row.hw.virtualization : '物理机' }}
            </t-tag>
            <span v-else class="dim">-</span>
          </template>
        </t-table>
      </template>

      <!-- ==================== 单机详情 ==================== -->
      <template v-else>
        <t-loading :loading="loading">
        <template v-if="hw">
          <!-- 主机头：标识 + 实时状态 -->
          <t-card :bordered="false" class="host-head" :class="{ 'host-offline': !meta?.online }">
            <div class="head-row">
              <div class="head-main">
                <span class="head-hostname">{{ meta?.remark || meta?.hostname || '-' }}</span>
                <t-tag :theme="meta?.online ? 'success' : 'danger'" variant="light" size="small">
                  {{ meta?.online ? '在线' : '离线' }}
                </t-tag>
                <span class="head-ip mono">{{ meta?.ip }}</span>
              </div>
              <div class="head-sys">
                <span>{{ meta?.os_version || meta?.os || '-' }}</span>
                <span class="dim">{{ meta?.arch }} · 内核 {{ meta?.kernel || '-' }}</span>
                <span class="dim">agent v{{ meta?.version }}</span>
                <span class="dim">运行 {{ fmtUptime(metrics?.uptime_sec) }}</span>
              </div>
            </div>
          </t-card>

          <!-- CPU / 内存 / 平台 -->
          <t-row :gutter="12" style="margin-top: 12px">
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
              <template #mac="{ row }"><span class="mono">{{ row.mac }}</span></template>
              <template #speed="{ row }">{{ row.speed ? row.speed + ' Mb/s' : '-' }}</template>
            </t-table>
          </t-card>
        </template>
        <t-empty v-else-if="!loading" description="选择主机查看硬件信息" />
        </t-loading>
      </template>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { getHardware, listAgents, type Agent, type Hardware } from '@/api/agent';

const route = useRoute();
const currentAgent = ref<string>((route.query.agent as string) || '');
const agents = ref<Agent[]>([]);
const loadingAgents = ref(false);
const loading = ref(false);
const hw = ref<Hardware | null>(null);

// 视图切换：summary=主机汇总（fleet） / detail=单机详情
const view = ref<'summary' | 'detail'>('summary');

// ---------- 主机选择 ----------
const agentOptions = computed(() =>
  agents.value
    .filter((a) => a.approval === 'approved')
    .map((a) => ({
      label: `${a.remark || a.hostname} (${a.ip})${a.online ? '' : ' [离线]'}`,
      value: a.agent_id,
    })),
);
/** 当前选中主机的列表数据（头信息 + 实时指标） */
const meta = computed(() => agents.value.find((a) => a.agent_id === currentAgent.value));
const metrics = computed(() => meta.value?.last_metrics);

// ---------- 汇总视图 ----------
interface SummaryRow {
  agent_id: string;
  hostname: string;
  remark?: string;
  ip: string;
  online: boolean;
  hw?: Hardware;
  err?: string;
}
const summaryRows = ref<SummaryRow[]>([]);
const loadingSummary = ref(false);

const summaryColumns: PrimaryTableCol[] = [
  { colKey: 'host', title: '主机', width: 210 },
  { colKey: 'status', title: '状态', width: 80 },
  { colKey: 'cpu', title: 'CPU', ellipsis: true },
  { colKey: 'mem', title: '内存', width: 100 },
  { colKey: 'disk', title: '磁盘', width: 160 },
  { colKey: 'nic', title: '网卡', width: 90 },
  { colKey: 'virt', title: '平台', width: 100 },
];

function sumDisk(h: Hardware): number {
  return (h.disks || []).reduce((s, d) => s + (d.size_gb || 0), 0);
}

async function fetchSummary() {
  const online = agents.value.filter((a) => a.approval === 'approved' && a.online);
  summaryRows.value = online.map((a) => ({
    agent_id: a.agent_id, hostname: a.hostname, remark: a.remark, ip: a.ip, online: true,
  }));
  if (!summaryRows.value.length) return;
  loadingSummary.value = true;
  try {
    // 并发采集在线主机硬件（allSettled 容错：单台失败不影响其它）
    const results = await Promise.allSettled(
      summaryRows.value.map((row) => getHardware(row.agent_id)),
    );
    results.forEach((r, i) => {
      if (r.status === 'fulfilled') summaryRows.value[i].hw = r.value;
      else summaryRows.value[i].err = String((r.reason as any)?.message || r.reason);
    });
  } finally {
    loadingSummary.value = false;
  }
}

function onSummaryRowClick(context: any) {
  const row = context?.row as SummaryRow;
  if (!row?.agent_id) return;
  currentAgent.value = row.agent_id;
  view.value = 'detail';
  fetchHw();
}

// ---------- 单机详情 ----------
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

function fmtUptime(sec?: number): string {
  if (!sec) return '-';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  if (d > 0) return `${d} 天 ${h} 小时`;
  if (h > 0) return `${h} 小时 ${Math.floor((sec % 3600) / 60)} 分`;
  return `${Math.floor(sec / 60)} 分钟`;
}

async function copyText(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text);
    MessagePlugin.success(`${label} 已复制`);
  } catch {
    MessagePlugin.error('复制失败');
  }
}

async function loadAgents() {
  loadingAgents.value = true;
  try {
    agents.value = await listAgents();
    if (!currentAgent.value && agents.value.length) {
      const first = agents.value.find((a) => a.approval === 'approved');
      if (first) currentAgent.value = first.agent_id;
    }
  } finally {
    loadingAgents.value = false;
  }
}

async function fetchHw() {
  if (!currentAgent.value) return;
  // 离线主机：硬件信息需 agent 在线实时采集
  const m = agents.value.find((a) => a.agent_id === currentAgent.value);
  if (m && !m.online) {
    hw.value = null;
    MessagePlugin.warning(`主机 ${m.remark || m.hostname} 离线，硬件信息不可用`);
    return;
  }
  loading.value = true;
  try {
    hw.value = await getHardware(currentAgent.value);
  } catch (e: any) {
    hw.value = null;
    MessagePlugin.error(e.message || '获取失败');
  } finally {
    loading.value = false;
  }
}

onMounted(async () => {
  await loadAgents();
  if (route.query.agent) {
    // 从其它页跳转指定主机 → 直达单机详情
    view.value = 'detail';
    fetchHw();
  } else {
    fetchSummary();
  }
});
</script>

<style scoped>
.host-cell {
  display: flex;
  flex-direction: column;
  line-height: 18px;
}
.host-main {
  font-weight: 500;
}
.host-sub {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.hw-card { min-height: 170px; }
.hw-model { font-size: 13px; font-weight: 600; margin-bottom: 12px; line-height: 1.4; }
.hw-kv { display: flex; justify-content: space-between; padding: 4px 0; font-size: 12px; align-items: center; }
.hw-kv span { color: var(--td-text-color-secondary); flex-shrink: 0; }
.hw-kv b { color: var(--td-text-color-primary); text-align: right; word-break: break-all; }
.mid { font-size: 11px; }
.usage { margin-top: 10px; border-top: 1px solid var(--td-component-border); padding-top: 10px; }
.usage-head { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 6px; font-size: 12px; }
.usage-head b { font-size: 14px; }
.host-head :global(.t-card__body) { padding: 14px 18px; }
.head-row { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
.head-main { display: flex; align-items: center; gap: 10px; }
.head-hostname { font-size: 16px; font-weight: 600; }
.head-ip { color: var(--td-text-color-secondary); font-size: 13px; }
.head-sys { display: flex; gap: 14px; font-size: 12px; align-items: center; flex-wrap: wrap; }
.host-offline { background: var(--td-error-color-1); }
.dim { color: var(--td-text-color-placeholder); font-size: 12px; }
.err-text { color: var(--td-error-color); font-size: 12px; }
.ellipsis { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 240px; }
.mono { font-family: 'SF Mono', Consolas, monospace; font-size: 12px; }
</style>
