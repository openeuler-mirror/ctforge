<template>
  <t-loading :loading="loading">
    <div class="net">
      <!-- 实时吞吐：总接收/发送大数字 + 各接口分速率点（总览横带语言） -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="swap" />
            <span>实时吞吐</span>
          </t-space>
        </template>
        <div class="io-band">
          <div class="io-cell">
            <div class="io-value">
              <t-icon name="download" size="18px" class="io-icon" />
              {{ formatRate(traffic?.rx_rate) }}
            </div>
            <div class="io-label">总接收速率</div>
          </div>
          <div class="io-cell">
            <div class="io-value">
              <t-icon name="upload" size="18px" class="io-icon" />
              {{ formatRate(traffic?.tx_rate) }}
            </div>
            <div class="io-label">总发送速率</div>
          </div>
          <div v-for="nic in ifaceRateList" :key="nic.name" class="io-cell">
            <div class="io-value io-value-sm">{{ formatRate(nic.rate) }}</div>
            <div class="io-label" :title="nic.name">{{ nic.name }}</div>
          </div>
        </div>
      </t-card>

      <!-- TCP 状态分布：总数大数字 + 全宽占比条 + 图例（总览 TCP 卡同款） -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="link" />
            <span>TCP 状态分布</span>
          </t-space>
        </template>
        <div class="tcp-band">
          <div class="tcp-total">
            <span class="tcp-num">{{ conn?.total_tcp ?? 0 }}</span>
            <span class="tcp-unit">TCP · {{ conn?.udp_count ?? 0 }} UDP 端口</span>
          </div>
          <template v-if="tcpSegs.length">
            <div class="tcp-bar">
              <span
                v-for="s in tcpSegs"
                :key="s.key"
                class="tcp-seg"
                :class="'seg-' + s.key"
                :style="{ flexGrow: s.value }"
                :title="`${s.label} ${s.value}`"
              />
            </div>
            <div class="tcp-legend">
              <span v-for="s in tcpSegs" :key="s.key" class="legend-item">
                <i class="dot" :class="'dot-' + s.key" />{{ s.label }} <b>{{ s.value }}</b>
              </span>
            </div>
          </template>
          <div v-else class="empty-hint">暂无连接数据</div>
        </div>
      </t-card>

      <!-- 接口流量：满宽表格（收发分组列头 + UP/DOWN 状态 + 错包提示） -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="internet" />
            <span>接口流量（{{ traffic?.interfaces?.length || 0 }}）</span>
          </t-space>
        </template>
        <t-table
          :data="traffic?.interfaces"
          :columns="ifaceColumns"
          row-key="name"
          hover
          size="small"
          :max-height="320"
        >
          <template #up="{ row }">
            <t-tag :theme="row.up ? 'success' : 'default'" variant="light" size="small">{{
              row.up ? 'UP' : 'DOWN'
            }}</t-tag>
          </template>
          <template #rx_bytes="{ row }">
            <span class="table-num">{{ formatBytes(row.rx_bytes) }}</span>
            <span v-if="row.rx_errs > 0" class="err-badge" :title="`${row.rx_errs} 个错误包`"
              >错 {{ row.rx_errs }}</span
            >
          </template>
          <template #rx_packets="{ row }">
            <span class="table-num">{{ formatBytes(row.rx_packets) }}</span>
          </template>
          <template #tx_bytes="{ row }">
            <span class="table-num">{{ formatBytes(row.tx_bytes) }}</span>
            <span v-if="row.tx_errs > 0" class="err-badge" :title="`${row.tx_errs} 个错误包`"
              >错 {{ row.tx_errs }}</span
            >
          </template>
          <template #tx_packets="{ row }">
            <span class="table-num">{{ formatBytes(row.tx_packets) }}</span>
          </template>
        </t-table>
      </t-card>

      <!-- 连接数 TOP 远端：满宽表格（近实时抓取的连接端点聚合） -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="user-circle" />
            <span>连接数 TOP 远端</span>
          </t-space>
        </template>
        <t-table
          :data="conn?.top_remotes"
          :columns="remoteColumns"
          row-key="address"
          hover
          size="small"
          :max-height="320"
        >
          <template #addr="{ row }"
            ><span class="mono">{{ row.address }}</span></template
          >
        </t-table>
      </t-card>
    </div>
  </t-loading>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue';

import { getNetTraffic, getNetConn, type NetConn } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 单机网络监控面板：实时吞吐 + TCP 状态分布 + 接口流量 + TOP 远端，
 * 全部功能卡满宽上下罗列（与总览/硬件页同构，无左右并排）。
 * 集成于主机详情页「网络监控」页签；挂载后每秒自刷新（共享 hook：
 * 上一轮未结束跳过、后台标签页暂停、失败保留上次数据），卸载即停。
 * 加载遮罩仅首轮显示——轮询刷新不再整页闪烁。
 * 接口分速率由前端相邻快照差分（服务端只算总速率）；
 * TCP 状态分布沿用总览「总数 + 占比条 + 图例」横带语言，不再用饼图。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const traffic = ref<any>(null);
const conn = ref<NetConn | null>(null);

/* 分组列头：接收/发送各拆流量与包数，满宽摊开后信息密度更高 */
const ifaceColumns = [
  { colKey: 'name', title: '接口', ellipsis: true },
  { colKey: 'up', title: '状态', width: 80 },
  {
    colKey: 'rx',
    title: '接收',
    children: [
      { colKey: 'rx_bytes', title: '流量' },
      { colKey: 'rx_packets', title: '包' },
    ],
  },
  {
    colKey: 'tx',
    title: '发送',
    children: [
      { colKey: 'tx_bytes', title: '流量' },
      { colKey: 'tx_packets', title: '包' },
    ],
  },
];

const remoteColumns = [
  { colKey: 'addr', title: '远端地址', ellipsis: true },
  { colKey: 'count', title: '连接数', width: 120 },
];

/** TCP 状态分段：五大类沿用总览配色（已建立/监听/TIME_WAIT/CLOSE_WAIT/SYN 合并） */
const tcpSegs = computed(() => {
  const st = conn.value?.tcp_states || {};
  return [
    { key: 'est', label: '已建立', value: st.ESTABLISHED ?? 0 },
    { key: 'lis', label: '监听', value: st.LISTEN ?? 0 },
    { key: 'tw', label: 'TIME_WAIT', value: st.TIME_WAIT ?? 0 },
    { key: 'cw', label: 'CLOSE_WAIT', value: st.CLOSE_WAIT ?? 0 },
    { key: 'syn', label: 'SYN', value: (st.SYN_RECV ?? 0) + (st.SYN_SENT ?? 0) },
  ];
});

/** 接口分速率：相邻快照字节差 / 间隔秒（首轮无基线为 0；回绕/重建按 0） */
const ifaceRates = ref<Record<string, number>>({});
let prevSnap: { at: number; bytes: Record<string, number> } | null = null;

/** 吞吐横带的接口分速率点：仅 UP 接口，DOWN 的不进横带 */
const ifaceRateList = computed(() => {
  const list: any[] = traffic.value?.interfaces || [];
  return list.filter((n) => n.up).map((n) => ({ name: n.name, rate: ifaceRates.value[n.name] ?? 0 }));
});

function computeIfaceRates(list: any[]) {
  const now = Date.now();
  const bytes: Record<string, number> = {};
  for (const n of list) bytes[n.name] = (n.rx_bytes || 0) + (n.tx_bytes || 0);
  const next: Record<string, number> = {};
  if (prevSnap) {
    const dt = (now - prevSnap.at) / 1000;
    if (dt > 0.2) {
      for (const [name, b] of Object.entries(bytes)) {
        const d = b - (prevSnap.bytes[name] ?? b);
        next[name] = d >= 0 ? d / dt : 0;
      }
    }
  }
  prevSnap = { at: now, bytes };
  ifaceRates.value = next;
}

function formatBytes(n: number) {
  if (n > 1024 * 1024 * 1024) return (n / 1024 / 1024 / 1024).toFixed(1) + 'G';
  if (n > 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + 'M';
  if (n > 1024) return (n / 1024).toFixed(1) + 'K';
  return n + 'B';
}

function formatRate(bps?: number) {
  if (bps == null) return '-';
  if (bps > 1024 * 1024) return (bps / 1024 / 1024).toFixed(1) + ' MB/s';
  if (bps > 1024) return (bps / 1024).toFixed(1) + ' KB/s';
  return bps.toFixed(0) + ' B/s';
}

async function fetchAll() {
  if (!props.agentId) return;
  const first = !traffic.value && !loading.value;
  if (first) loading.value = true;
  try {
    const [t, c] = await Promise.all([getNetTraffic(props.agentId), getNetConn(props.agentId)]);
    traffic.value = t;
    conn.value = c;
    computeIfaceRates(t.interfaces || []);
  } finally {
    /* 单轮失败不清数据（保留上一次）；首轮结束撤下遮罩 */
    if (first) loading.value = false;
  }
}

/** 每秒轮询：共享 hook 管理节拍/后台暂停/失败续流 */
useAutoRefresh(fetchAll, 1);
</script>

<style scoped>
/* 整页垂直节奏：块间统一 16px，末块贴底（与总览/硬件页一致） */
.net > * {
  margin-bottom: 16px;
}
.net > :last-child {
  margin-bottom: 0;
}
/* 实时吞吐横带：总速率大数字领跑，各接口分速率点随行（总览负载带同款） */
.io-band {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px 28px;
}
.io-cell {
  min-width: 72px;
}
.io-value {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 22px;
  font-weight: 700;
  line-height: 1.2;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.io-value-sm {
  font-size: 16px;
  font-weight: 600;
  color: var(--td-text-color-secondary);
}
.io-icon {
  color: var(--td-text-color-placeholder);
}
.io-label {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  margin-top: 2px;
  max-width: 140px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
/* TCP 状态分布卡：总览 TCP 连接卡同款（总数 + 占比条 + 图例一条横带） */
.tcp-band {
  display: flex;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
}
.tcp-total {
  display: flex;
  align-items: baseline;
  gap: 6px;
  flex: none;
}
.tcp-num {
  font-size: 22px;
  font-weight: 700;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
}
.tcp-unit {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  white-space: nowrap;
}
.tcp-bar {
  display: flex;
  height: 8px;
  border-radius: 4px;
  overflow: hidden;
  background: var(--td-bg-color-component);
  flex: 1;
  min-width: 160px;
  max-width: 420px;
}
.tcp-seg {
  flex-basis: 0;
  min-width: 0;
}
.seg-est {
  background: var(--td-brand-color);
}
.seg-lis {
  background: var(--td-success-color);
}
.seg-tw {
  background: var(--td-warning-color);
}
.seg-cw {
  background: var(--td-error-color);
}
.seg-syn {
  background: var(--td-gray-color-6, #909699);
}
.tcp-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-left: auto;
}
.legend-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.legend-item b {
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
}
.dot-est {
  background: var(--td-brand-color);
}
.dot-lis {
  background: var(--td-success-color);
}
.dot-tw {
  background: var(--td-warning-color);
}
.dot-cw {
  background: var(--td-error-color);
}
.dot-syn {
  background: var(--td-gray-color-6, #909699);
}
.empty-hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
/* 接口流量表：数值等宽 + 错包徽标 */
.table-num {
  font-variant-numeric: tabular-nums;
}
.err-badge {
  margin-left: 6px;
  font-size: 11px;
  color: var(--td-error-color);
  background: var(--td-error-color-1);
  border-radius: 3px;
  padding: 0 4px;
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
</style>
