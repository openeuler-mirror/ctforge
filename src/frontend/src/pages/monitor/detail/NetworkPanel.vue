<template>
  <t-loading :loading="loading">
    <div class="net">
      <!-- 实时吞吐：双格大数字 + 60s 走势线（agent 源端采样，无中继差分抖动） -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="swap" />
            <span>实时吞吐</span>
            <span class="card-note">近 60 秒走势</span>
          </t-space>
        </template>
        <template v-if="netReady">
          <div class="io-total">
            <div class="io-total-cell">
              <div class="io-value">
                <t-icon name="download" size="18px" class="io-icon io-icon-rx" />
                {{ formatRate(totalRx) }}
              </div>
              <svg class="io-spark" viewBox="0 0 120 28" preserveAspectRatio="none">
                <polyline v-if="totalRxSpark" :points="totalRxSpark" class="spark-rx" />
              </svg>
              <div class="io-label">总接收 · 峰值 {{ formatRate(rxPeak) }}</div>
            </div>
            <div class="io-total-cell">
              <div class="io-value">
                <t-icon name="upload" size="18px" class="io-icon io-icon-tx" />
                {{ formatRate(totalTx) }}
              </div>
              <svg class="io-spark" viewBox="0 0 120 28" preserveAspectRatio="none">
                <polyline v-if="totalTxSpark" :points="totalTxSpark" class="spark-tx" />
              </svg>
              <div class="io-label">总发送 · 峰值 {{ formatRate(txPeak) }}</div>
            </div>
          </div>
        </template>
        <div v-else class="empty-hint">等待实时采样（agent 心跳约 1 秒内开始上报）…</div>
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

      <!-- 接口速率：每 UP 接口满宽一行，双色分段条（rx 品牌蓝 / tx 成功绿）
           按窗口内最大接口速率等比伸缩；下方累计流量表保留不动 -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="chart-bar" />
            <span>接口速率</span>
          </t-space>
        </template>
        <div v-if="ifaceRateRows.length" class="iface-rates">
          <div v-for="row in ifaceRateRows" :key="row.name" class="iface-rate-row">
            <span class="ir-name" :title="row.name">{{ row.name }}</span>
            <div class="ir-bar">
              <div class="ir-seg ir-rx" :style="{ width: row.rxCss }" />
              <div class="ir-seg ir-tx" :style="{ width: row.txCss }" />
            </div>
            <span class="ir-vals mono"
              >↓{{ formatRate(row.rx) }} <span class="ir-txv">↑{{ formatRate(row.tx) }}</span></span
            >
          </div>
        </div>
        <div v-else class="empty-hint">暂无 UP 接口</div>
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
import { computed, ref, watch } from 'vue';

import { getNetTraffic, getNetConn, getTSDb, type NetConn, type TSDbData } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 单机网络监控面板：实时吞吐 + TCP 状态分布 + 接口速率 + 接口流量 + TOP 远端，
 * 全部功能卡满宽上下罗列（与总览/硬件页同构，无左右并排）。
 * 集成于主机详情页「网络监控」页签；卸载即停轮询，后台标签页暂停。
 *
 * 速率数据源（此前为前端相邻快照差分，HTTP 往返时延抖动导致数字跳变）：
 * - 实时吞吐卡走 tsdb live 档（内存快照环直出）——agent 心跳在源端按
 *   1s 窗口算好的每接口 RxBps/TxBps，服务端零差分、零落库延迟；
 * - 总速率为各接口按时间戳对齐求和，走势线取环内 60s 窗口；
 * - 接口计数器表降为 5s 轮询（慢变量不再占用 1s 节拍的 agent 往返）。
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

/* ===== 实时吞吐数据源：tsdb live 档（内存环直出，agent 源端 1s 窗口速率） ===== */
const SPARK_W = 120;
const SPARK_H = 28;
const live = ref<TSDbData | null>(null);

const rxSeries = computed(() => live.value?.series?.net_rx || []);
const txSeries = computed(() => live.value?.series?.net_tx || []);
const netReady = computed(() => rxSeries.value.length > 0 || txSeries.value.length > 0);

/** 走势线点位：与总览资源面板同款 SVG 语言（viewBox 120×28） */
function sparkPoints(vals: number[]): string {
  if (!vals || vals.length < 2) return '';
  const max = Math.max(...vals, 1);
  const step = SPARK_W / (vals.length - 1);
  return vals
    .map((v, i) => `${(i * step).toFixed(1)},${(SPARK_H - 2 - (v / max) * (SPARK_H - 4)).toFixed(1)}`)
    .join(' ');
}

/** 按时间戳对齐各接口采样求和：同一心跳报文时间戳一致，接口中途
 * 上下线也只影响各自样本点，不会错位相加 */
function sumByTimestamp(series: { name: string; points: { t: number; v: number }[] }[]): number[] {
  const byT = new Map<number, number>();
  for (const s of series) {
    for (const p of s.points) byT.set(p.t, (byT.get(p.t) || 0) + p.v);
  }
  return [...byT.entries()].sort((a, b) => a[0] - b[0]).map(([, v]) => v);
}

const totalRxHist = computed(() => sumByTimestamp(rxSeries.value));
const totalTxHist = computed(() => sumByTimestamp(txSeries.value));
const totalRx = computed(() => totalRxHist.value.at(-1) ?? 0);
const totalTx = computed(() => totalTxHist.value.at(-1) ?? 0);
const totalRxSpark = computed(() => sparkPoints(totalRxHist.value));
const totalTxSpark = computed(() => sparkPoints(totalTxHist.value));
const rxPeak = computed(() => (totalRxHist.value.length ? Math.max(...totalRxHist.value) : 0));
const txPeak = computed(() => (totalTxHist.value.length ? Math.max(...totalTxHist.value) : 0));

/** 接口速率行：当前速率取各序列末样本；双色条按窗口内最大接口速率等比 */
const ifaceRateRows = computed(() => {
  const last = (arr: { t: number; v: number }[]) => arr.at(-1)?.v ?? 0;
  const rows = new Map<string, { rx: number; tx: number }>();
  for (const s of rxSeries.value) rows.set(s.name, { rx: last(s.points), tx: 0 });
  for (const s of txSeries.value) {
    const r = rows.get(s.name) || { rx: 0, tx: 0 };
    r.tx = last(s.points);
    rows.set(s.name, r);
  }
  const list = [...rows.entries()].map(([name, v]) => ({ name, ...v }));
  const peak = Math.max(...list.map((r) => Math.max(r.rx, r.tx)), 1);
  return list.map((r) => ({
    ...r,
    rxCss: ((r.rx / peak) * 100).toFixed(1) + '%',
    txCss: ((r.tx / peak) * 100).toFixed(1) + '%',
  }));
});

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

/** 实时吞吐：内存环直出（无 agent 往返，1s 节拍零压力） */
async function fetchLive() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机 live 序列
   * 丢弃，否则新主机的走势线会被旧主机样本顶回 */
  const aid = props.agentId;
  const res = await getTSDb(aid, 'live');
  if (aid !== props.agentId) return;
  live.value = res;
}

/** TCP 分布 + TOP 远端：保持 1s 实时性（单次 agent 往返） */
async function fetchConn() {
  if (!props.agentId) return;
  /* 目标捕获：迟到的旧主机连接分布/TOP 远端不落进新主机面板 */
  const aid = props.agentId;
  const res = await getNetConn(aid);
  if (aid !== props.agentId) return;
  conn.value = res;
}

/** 接口计数器表：慢变量降频 5s（省下每秒一次的 agent 往返） */
async function fetchTraffic() {
  if (!props.agentId) return;
  /* 目标捕获：迟到的旧主机接口表不落进新主机面板 */
  const aid = props.agentId;
  const first = !traffic.value && !loading.value;
  if (first) loading.value = true;
  try {
    const res = await getNetTraffic(aid);
    if (aid !== props.agentId) return;
    traffic.value = res;
  } finally {
    /* 单轮失败不清数据（保留上一次）；首轮结束撤下遮罩；
     * 旧主机的收尾不得清掉新主机的加载态 */
    if (first && aid === props.agentId) loading.value = false;
  }
}

/* 三路轮询：共享 hook 管理节拍/防重入/后台暂停/失败续流，卸载即停 */
useAutoRefresh(fetchLive, 1);
useAutoRefresh(fetchConn, 1);
useAutoRefresh(fetchTraffic, 5);

watch(
  () => props.agentId,
  () => {
    /* 切换即清空：旧主机走势线/连接分布/接口表不滞留（接口表 5s
     * 节拍下滞留最久、且 first 标记被旧数据压住无遮罩提示）；在飞
     * 轮询的遮罩态一并复位，三路即时拉新主机数据 */
    live.value = null;
    conn.value = null;
    traffic.value = null;
    loading.value = false;
    fetchLive();
    fetchConn();
    fetchTraffic();
  },
);
</script>

<style scoped>
/* 整页垂直节奏：块间统一 16px，末块贴底（与总览/硬件页一致） */
.net > * {
  margin-bottom: 16px;
}
.net > :last-child {
  margin-bottom: 0;
}
/* 卡片标题旁的窗口说明（t-space 内自动换行） */
.card-note {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
/* 实时吞吐：双格大数字 + 60s 走势线 + 峰值注脚（总览资源面板同款语言） */
.io-total {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px 24px;
}
.io-total-cell {
  min-width: 0;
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
.io-icon-rx {
  color: var(--td-brand-color);
}
.io-icon-tx {
  color: var(--td-success-color);
}
.io-spark {
  width: 100%;
  height: 28px;
  display: block;
  margin: 6px 0 4px;
}
.spark-rx {
  fill: none;
  stroke: var(--td-brand-color);
  stroke-width: 1.5;
  vector-effect: non-scaling-stroke;
}
.spark-tx {
  fill: none;
  stroke: var(--td-success-color);
  stroke-width: 1.5;
  vector-effect: non-scaling-stroke;
}
.io-label {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
/* 接口速率：每接口满宽一行，双色分段条按窗口峰值等比伸缩 */
.iface-rates {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.iface-rate-row {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.ir-name {
  flex: none;
  width: 110px;
  font-size: 13px;
  font-weight: 600;
  color: var(--td-text-color-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ir-bar {
  flex: 1 1 auto;
  min-width: 60px;
  height: 10px;
  border-radius: 5px;
  background: var(--td-bg-color-component);
  display: flex;
  overflow: hidden;
}
.ir-seg {
  height: 100%;
}
.ir-rx {
  background: var(--td-brand-color);
  border-radius: 5px 0 0 5px;
}
.ir-tx {
  background: var(--td-success-color);
  border-radius: 0 5px 5px 0;
}
.ir-vals {
  flex: none;
  font-size: 12px;
  color: var(--td-brand-color);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.ir-txv {
  color: var(--td-success-color);
  margin-left: 6px;
}
/* 手机端：吞吐双格改单列满宽；接口速率行名称列收窄、速率值换行 */
@media (max-width: 639px) {
  .io-total {
    grid-template-columns: 1fr;
  }
  .ir-name {
    width: 84px;
  }
  .iface-rate-row {
    flex-wrap: wrap;
  }
  .ir-vals {
    margin-left: auto;
  }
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
