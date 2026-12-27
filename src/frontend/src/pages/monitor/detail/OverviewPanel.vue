<template>
  <div class="ov">
    <!-- 离线提示：数据保留最后快照，但必须让操作者知道这不是活数据 -->
    <t-alert v-if="meta && !meta.online" theme="warning">
      主机当前离线，展示的是最后一次上报的快照数据（最后在线
      {{ formatTs(lastOnlineMs) }}）；告警规则修改与任务下发将无法送达。
    </t-alert>

    <!-- 资源状态：单面板四列 stat（数据来自详情页 meta，随其轮询刷新） -->
    <t-card :bordered="false" class="res-panel">
      <template #title>
        <t-space :size="8" align="center">
          <t-icon name="dashboard" />
          <span>资源状态</span>
        </t-space>
      </template>
      <template #actions>
        <span class="res-fresh">更新于 {{ freshAt }}</span>
      </template>
      <div class="res-grid">
        <div class="res-cell">
          <div class="res-head">
            <t-icon name="cpu" size="18px" class="res-icon" />
            <span class="res-title">CPU</span>
            <span v-if="lm?.cpu_steal_percent != null && lm.cpu_steal_percent >= 0.5" class="res-flag"
              >偷取 {{ lm.cpu_steal_percent.toFixed(1) }}%</span
            >
          </div>
          <div class="res-value">{{ fmtPct(lm?.cpu_percent) }}</div>
          <div class="res-track"><div class="res-bar" :style="barStyle(lm?.cpu_percent)" /></div>
          <div class="res-sub">负载 {{ lm?.load1 != null ? lm.load1.toFixed(2) : '-' }}</div>
        </div>
        <div class="res-cell">
          <div class="res-head">
            <t-icon name="server" size="18px" class="res-icon" />
            <span class="res-title">内存</span>
          </div>
          <div class="res-value">{{ fmtPct(lm?.mem_percent) }}</div>
          <div class="res-track"><div class="res-bar" :style="barStyle(lm?.mem_percent)" /></div>
          <div class="res-sub">
            已用 {{ fmtKB(lm?.mem_used_kb) }} / {{ fmtKB(lm?.mem_total_kb)
            }}<template v-if="lm?.mem_available_kb"> · 可用 {{ fmtKB(lm.mem_available_kb) }}</template>
          </div>
        </div>
        <div class="res-cell">
          <div class="res-head">
            <t-icon name="hard-drive" size="18px" class="res-icon" />
            <span class="res-title">磁盘</span>
          </div>
          <div class="res-value">{{ fmtPct(lm?.disk_percent) }}</div>
          <div class="res-track"><div class="res-bar" :style="barStyle(lm?.disk_percent)" /></div>
          <div class="res-sub">已用 {{ fmtKB(lm?.disk_used_kb) }} / {{ fmtKB(lm?.disk_total_kb) }}</div>
        </div>
        <div class="res-cell">
          <div class="res-head">
            <t-icon name="internet" size="18px" class="res-icon" />
            <span class="res-title">网络</span>
            <span class="res-flag">TCP {{ meta?.net_conns ?? '-' }}</span>
          </div>
          <div class="res-value res-value-pair">
            <span class="net-rx">↓{{ fmtBps(meta?.net_rx_rate) }}</span>
            <span class="net-tx">↑{{ fmtBps(meta?.net_tx_rate) }}</span>
          </div>
          <!-- 近 2 分钟速率趋势（服务端环形 120 点 @1s）：rx 品牌色 / tx 绿色 -->
          <svg class="net-spark" viewBox="0 0 120 28" preserveAspectRatio="none">
            <polyline v-if="rxSpark" :points="rxSpark" class="spark-rx" />
            <polyline v-if="txSpark" :points="txSpark" class="spark-tx" />
          </svg>
          <div class="res-sub">峰值 ↓{{ fmtBps(rxPeak) }} ↑{{ fmtBps(txPeak) }}</div>
        </div>
      </div>
    </t-card>

    <!-- 系统信息：满宽 kv 网格（4 列自适应收窄） -->
    <t-card title="系统信息" :bordered="false" class="sys-card">
      <div class="kv-grid">
        <div class="kv-item">
          <span class="kv-label">主机名</span>
          <span class="kv-val" :title="meta?.hostname"
            >{{ meta?.hostname || '-' }}<template v-if="meta?.remark">（{{ meta.remark }}）</template></span
          >
        </div>
        <div class="kv-item">
          <span class="kv-label">IP 地址</span>
          <span class="kv-val" :title="meta?.ip"
            >{{ meta?.ip || '-'
            }}<template v-if="meta?.source_ip && meta.source_ip !== meta.ip">
              <span class="sys-source">源 {{ meta.source_ip }}</span></template
            ></span
          >
        </div>
        <div class="kv-item">
          <span class="kv-label">操作系统</span>
          <span class="kv-val" :title="osName">{{ osName }}</span>
        </div>
        <div class="kv-item">
          <span class="kv-label">架构</span>
          <span class="kv-val">{{ meta?.arch || '-' }}</span>
        </div>
        <div class="kv-item">
          <span class="kv-label">内核</span>
          <span class="kv-val mono" :title="meta?.kernel">{{ meta?.kernel || '-' }}</span>
        </div>
        <div class="kv-item">
          <span class="kv-label">Agent 版本</span>
          <span class="kv-val">{{ meta?.version ? 'v' + meta.version : '-' }}</span>
        </div>
        <div class="kv-item">
          <span class="kv-label">累计离线</span>
          <span class="kv-val">{{ meta?.offline_count ?? 0 }} 次</span>
        </div>
        <div class="kv-item">
          <span class="kv-label">机器标识</span>
          <span class="kv-val mono" :title="meta?.machineid">{{ meta?.machineid || '-' }}</span>
        </div>
      </div>
    </t-card>

    <!-- 负载与运行：横向 stat 带（满宽一行读全，窄屏自动换行） -->
    <t-card title="负载与运行" :bordered="false">
      <div class="load-band">
        <div class="load-stat">
          <div class="load-num">{{ lm?.load1?.toFixed(2) ?? '-' }}</div>
          <div class="load-label">负载 1 分钟</div>
        </div>
        <div class="load-stat">
          <div class="load-num">{{ lm?.load5?.toFixed(2) ?? '-' }}</div>
          <div class="load-label">5 分钟</div>
        </div>
        <div class="load-stat">
          <div class="load-num">{{ lm?.load15?.toFixed(2) ?? '-' }}</div>
          <div class="load-label">15 分钟</div>
        </div>
        <div class="band-sep" />
        <div class="band-kv">
          <span class="band-kv-label">运行</span>
          <span class="band-kv-val">{{ fmtUptime(lm?.uptime_sec) }}</span>
        </div>
        <div class="band-kv">
          <span class="band-kv-label">进程</span>
          <span class="band-kv-val">{{ lm?.procs ?? '-' }}</span>
        </div>
        <div v-if="meta?.latency_ms != null" class="band-kv">
          <span class="band-kv-label">延迟</span>
          <span class="band-kv-val">{{ meta.latency_ms.toFixed(1) }} ms</span>
        </div>
        <template v-if="(lm?.swap_total_kb ?? 0) > 0">
          <div class="band-sep" />
          <div class="swap-line">
            <span class="swap-label">Swap</span>
            <t-progress
              class="swap-bar"
              :percentage="pct(lm?.swap_percent)"
              :status="pctStatus(lm?.swap_percent)"
              :label="false"
            />
            <span class="swap-text">{{ fmtKB(lm?.swap_used_kb) }} / {{ fmtKB(lm?.swap_total_kb) }}</span>
          </div>
        </template>
        <div v-else class="band-kv">
          <span class="band-kv-label">Swap</span>
          <span class="band-kv-val swap-none">无</span>
        </div>
      </div>
    </t-card>

    <!-- TCP 连接分布：总数 + 占比条 + 图例一条横带 -->
    <t-card title="TCP 连接" :bordered="false">
      <div class="tcp-band">
        <div class="tcp-total">
          <span class="tcp-num">{{ lm?.tcp?.total ?? 0 }}</span>
          <span class="tcp-unit">条连接</span>
        </div>
        <template v-if="(lm?.tcp?.total ?? 0) > 0">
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
        <div v-else class="swap-none">暂无连接数据</div>
      </div>
    </t-card>

    <!-- 温度（hwmon 传感器；虚机通常无传感器则整卡隐藏） -->
    <t-card v-if="hasTemps" title="温度" :bordered="false">
      <div class="temp-grid">
        <div v-for="t in tempsSorted" :key="`${t.name}-${t.temp_index}`" class="temp-row">
          <span class="temp-name" :title="t.name">{{ t.label || t.name }}</span>
          <t-progress
            class="temp-bar"
            :percentage="tempPct(t.celsius)"
            :status="tempStatus(t.celsius)"
            :label="false"
          />
          <span class="temp-val" :class="tempStatus(t.celsius)">{{ t.celsius.toFixed(0) }}°C</span>
        </div>
      </div>
    </t-card>

    <!-- 告警动态 -->
    <t-card title="告警动态" :bordered="false">
      <template #actions>
        <t-tag v-if="activeAlerts.length" theme="danger" variant="light" size="small"
          >{{ activeAlerts.length }} 待处理</t-tag
        >
      </template>
      <t-table
        v-if="alertFeed.length"
        :data="alertFeed"
        :columns="alertColumns"
        row-key="id"
        size="small"
        :max-height="260"
      >
        <template #level="{ row }">
          <t-tag
            :theme="row.level === 'critical' ? 'danger' : row.level === 'warning' ? 'warning' : 'primary'"
            variant="light"
            size="small"
          >
            {{ levelText(row.level) }}
          </t-tag>
        </template>
        <template #state="{ row }">
          <t-tag v-if="!row.resolved" theme="danger" variant="outline" size="small">未解决</t-tag>
          <t-tag v-else theme="success" variant="outline" size="small">已解决</t-tag>
        </template>
        <template #time="{ row }">{{ formatTs(row.created_at) }}</template>
        <template #op="{ row }">
          <t-link v-if="!row.resolved" theme="primary" hover="color" @click="resolve(row)">确认解决</t-link>
          <t-link v-if="alertView(row.kind)" theme="default" hover="color" @click="goAlertView(row.kind)">规则</t-link>
        </template>
      </t-table>
      <t-empty v-else size="small" description="暂无告警记录" />
    </t-card>

    <!-- SSH 安全摘要：失败进度 + 来源/登录 一条横带 -->
    <t-card title="SSH 安全" :bordered="false">
      <template #actions>
        <t-tag v-if="sshRule?.ssh_enabled" theme="success" variant="light" size="small">防护开启</t-tag>
        <t-tag v-else theme="default" variant="light" size="small">未启用</t-tag>
      </template>
      <template v-if="sshRule?.ssh_enabled && sshStatus">
        <div class="ssh-band">
          <div class="ssh-fail-line">
            <span class="ssh-label">窗口内失败</span>
            <t-progress class="ssh-bar" :percentage="failPct" :status="failStatus" :label="false" />
            <span class="ssh-text"
              ><b>{{ sshStatus.window_fails }}</b> / {{ sshRule.ssh_fail_limit }} 次</span
            >
          </div>
          <div class="band-sep" />
          <div class="band-kv">
            <span class="band-kv-label">失败来源</span>
            <span class="band-kv-val mono">{{ sshStatus.last_ips || '-' }}</span>
            <span class="ssh-time">{{ formatTs(sshStatus.last_fail_at) }}</span>
          </div>
          <div class="band-sep" />
          <div class="band-kv">
            <span class="band-kv-label">最近登录</span>
            <span class="band-kv-val mono">{{ sshStatus.last_login || '-' }}</span>
            <span class="ssh-time">{{ formatTs(sshStatus.last_login_at) }}</span>
          </div>
          <div class="band-sep" />
          <div class="band-kv">
            <span class="band-kv-label">窗口</span>
            <span class="band-kv-val">{{ sshStatus.window_sec }} 秒</span>
          </div>
          <div v-if="sshRule.ssh_notify_login" class="band-kv">
            <span class="band-kv-label">通知</span>
            <span class="band-kv-val">登录逐次通知</span>
          </div>
        </div>
      </template>
      <div v-else class="swap-none">
        未启用 SSH 告警，窗口失败与登录事件不再监测。
        <t-link theme="primary" hover="color" @click="emit('view', 'alert-ssh')">去开启</t-link>
      </div>
    </t-card>

    <!-- 磁盘 IO -->
    <t-card title="磁盘 IO" :bordered="false" :loading="loadingIO">
      <template #actions>
        <span class="io-summary">
          <span class="io-pill rx">读 {{ fmtKbps(ioReadSum) }}</span>
          <span class="io-pill tx">写 {{ fmtKbps(ioWriteSum) }}</span>
        </span>
      </template>
      <t-table :data="diskIO" :columns="ioColumns" row-key="name" size="small" :max-height="280">
        <template #read="{ row }">{{
          row.read_kbps >= 1024 ? (row.read_kbps / 1024).toFixed(1) + 'MB/s' : row.read_kbps.toFixed(0) + 'KB/s'
        }}</template>
        <template #write="{ row }">{{
          row.write_kbps >= 1024 ? (row.write_kbps / 1024).toFixed(1) + 'MB/s' : row.write_kbps.toFixed(0) + 'KB/s'
        }}</template>
        <template #util="{ row }">
          <t-progress
            :percentage="Math.min(100, Math.round(row.util_pct))"
            size="small"
            :label="true"
            style="width: 80px"
          />
        </template>
      </t-table>
      <t-empty v-if="!diskIO.length" size="small" description="暂无 IO 采样" />
    </t-card>

    <!-- 任务执行记录 -->
    <t-card title="最近任务" :bordered="false">
      <template #actions
        ><t-link theme="primary" hover="color" @click="$router.push('/ops/tasks')">全部</t-link></template
      >
      <t-table
        v-if="taskRecords.length"
        :data="taskRecords"
        :columns="taskColumns"
        row-key="started_at"
        size="small"
        :max-height="280"
      >
        <template #ok="{ row }"
          ><t-tag :theme="row.ok ? 'success' : 'danger'" variant="light" size="small">{{
            row.ok ? '成功' : '失败'
          }}</t-tag></template
        >
        <template #target="{ row }">
          <span :title="row.agent_id">{{ row.agent_id === '*' ? '全部主机' : String(row.agent_id).slice(0, 8) }}</span>
        </template>
        <template #dur="{ row }">{{ fmtDur(row) }}</template>
        <template #time="{ row }">{{ formatMs(row.finished_at || row.started_at) }}</template>
      </t-table>
      <t-empty v-else size="small" description="暂无任务记录" />
    </t-card>

    <!-- 资产信息 -->
    <t-card title="资产信息" :bordered="false">
      <template #actions>
        <t-link theme="primary" hover="color" @click="emit('view', 'cmdb')">维护</t-link>
      </template>
      <template v-if="assetRows.length">
        <div class="kv-grid">
          <div v-for="r in assetRows" :key="r.label" class="kv-item">
            <span class="kv-label">{{ r.label }}</span>
            <span class="kv-val" :title="r.value">{{ r.value }}</span>
          </div>
        </div>
        <div v-if="meta?.asset?.updated_at" class="res-sub">
          <span>{{ meta.asset.updated_by || '-' }} 更新于 {{ formatTs(meta.asset.updated_at) }}</span>
        </div>
      </template>
      <div v-else class="swap-none">
        尚未登记资产责任人、环境等信息。
        <t-link theme="primary" hover="color" @click="emit('view', 'cmdb')">去登记</t-link>
      </div>
    </t-card>

    <!-- AI 健康分析：结论内联展示，完整报告进对话框（AI 服务不可用则整卡隐藏） -->
    <t-card v-if="aiAvailable" title="AI 健康分析" :bordered="false">
      <template #actions>
        <t-link v-if="aiResult" theme="primary" hover="color" @click="aiOpen = true">查看详情</t-link>
      </template>
      <div class="ai-entry">
        <div class="ai-entry-text">
          <template v-if="aiLoading">正在分析该主机的近期指标，请稍候…</template>
          <template v-else-if="aiResult?.summary">{{ aiResult.summary }}</template>
          <template v-else
            >汇总该主机的 CPU、内存、磁盘、网络与负载指标，由 AI 给出健康结论、发现的问题与优化建议。</template
          >
        </div>
        <t-button
          v-if="aiResult || aiLoading"
          theme="default"
          variant="outline"
          size="medium"
          :loading="aiLoading"
          :disabled="!agentId"
          @click="runAI"
          >重新分析</t-button
        >
        <t-button v-else theme="primary" :loading="aiLoading" :disabled="!agentId" @click="runAI">开始分析</t-button>
      </div>
      <div v-if="aiResult?.issues?.length" class="ai-chips">
        <t-tag
          v-for="(i, idx) in aiResult.issues.slice(0, 4)"
          :key="idx"
          :theme="i.level === 'critical' ? 'danger' : i.level === 'warning' ? 'warning' : 'primary'"
          variant="light"
          size="small"
          >{{ levelText(i.level) }} · {{ i.title.length > 14 ? i.title.slice(0, 14) + '…' : i.title }}</t-tag
        >
        <span v-if="aiResult.issues.length > 4" class="ai-chips-more">共 {{ aiResult.issues.length }} 项</span>
      </div>
    </t-card>
  </div>

  <!-- AI 分析对话框 -->
  <t-dialog v-model:visible="aiOpen" header="AI 健康分析" width="720px" :footer="false">
    <t-loading :loading="aiLoading">
      <template v-if="aiResult">
        <h4>结论</h4>
        <p class="ai-summary">{{ aiResult.summary }}</p>
        <template v-if="aiResult.issues && aiResult.issues.length">
          <h4>发现的问题（{{ aiResult.issues.length }}）</h4>
          <t-list>
            <t-list-item v-for="(i, idx) in aiResult.issues" :key="idx">
              <div class="ai-issue">
                <t-tag
                  :theme="i.level === 'critical' ? 'danger' : i.level === 'warning' ? 'warning' : 'primary'"
                  variant="light"
                  size="small"
                >
                  {{ levelText(i.level) }}
                </t-tag>
                <span class="issue-title">{{ i.title }}</span>
                <span class="issue-metric">{{ i.metric }}</span>
              </div>
              <div class="issue-detail">{{ i.detail }}</div>
            </t-list-item>
          </t-list>
        </template>
        <template v-if="aiResult.suggests && aiResult.suggests.length">
          <h4>优化建议</h4>
          <ul class="ai-suggests">
            <li v-for="(s, idx) in aiResult.suggests" :key="idx">{{ s }}</li>
          </ul>
        </template>
      </template>
      <t-empty v-else description="点击下方按钮开始分析" />
    </t-loading>
    <template #footer>
      <t-button theme="default" @click="aiOpen = false">关闭</t-button>
      <t-button theme="primary" :loading="aiLoading" @click="runAI">开始分析</t-button>
    </template>
  </t-dialog>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import {
  aiAnalyze,
  getAIStatus,
  getAlertRules,
  getDiskIO,
  listAgentAlerts,
  listTaskRecords,
  resolveAlert,
  type Agent,
  type AlertItem,
  type AlertRule,
  type DiskIODev,
  type SSHAlertStatus,
} from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 主机详情「总览」页签：一屏看全这台机器。
 * 所有功能卡满宽上下罗列（杜绝左右并排造成的高度参差）：
 * 资源状态（单面板内部四列 stat）→ 系统信息（kv 网格）→ 负载与运行（横向 stat 带）
 * → TCP 连接（总数+占比条+图例横带）→ 温度（双列网格）→ 告警动态 → SSH 安全（横带）
 * → 磁盘 IO → 最近任务 → 资产信息（kv 网格）→ AI 健康分析（AI 不可用则整卡隐藏）。
 * 指标曲线与深度面板由各功能视图承担，这里只做汇总与跳转。
 */
const props = defineProps<{
  agentId: string;
  /** 详情页已加载的主机对象（在线状态） */
  meta?: Agent | null;
}>();

const emit = defineEmits<{
  /** 请求跳转到某功能视图（告警规则面板等） */
  (e: 'view', v: string): void;
}>();

const loadingIO = ref(false);
const diskIO = ref<DiskIODev[]>([]);
const taskRecords = ref<any[]>([]);
const alerts = ref<AlertItem[]>([]);
const sshRule = ref<AlertRule | null>(null);
const sshStatus = ref<SSHAlertStatus | null>(null);
const aiOpen = ref(false);
const aiAvailable = ref(false);
const aiLoading = ref(false);
const aiResult = ref<any>(null);

/** 详情页 meta 的实时指标（随父级 15s 轮询响应式更新） */
const lm = computed(() => props.meta?.last_metrics ?? null);
/** 传感器（虚机无 → 隐藏温度卡） */
const hasTemps = computed(() => (props.meta?.last_metrics?.temps?.length ?? 0) > 0);
/** 温度降序：最热的传感器置顶，一眼看到热点 */
const tempsSorted = computed(() => [...(props.meta?.last_metrics?.temps ?? [])].sort((a, b) => b.celsius - a.celsius));

/** 迷你趋势线：历史数组 → SVG polyline 坐标（窗口内归一化，至少 2 点才画） */
const SPARK_W = 120;
const SPARK_H = 28;
function sparkPoints(hist?: number[]): string {
  if (!hist || hist.length < 2) return '';
  const max = Math.max(...hist, 1);
  const step = SPARK_W / (hist.length - 1);
  return hist
    .map((v, i) => `${(i * step).toFixed(1)},${(SPARK_H - 2 - (v / max) * (SPARK_H - 4)).toFixed(1)}`)
    .join(' ');
}
const rxSpark = computed(() => sparkPoints(props.meta?.net_rx_history));
const txSpark = computed(() => sparkPoints(props.meta?.net_tx_history));
const rxPeak = computed(() => {
  const h = props.meta?.net_rx_history;
  return h && h.length ? Math.max(...h) : props.meta?.net_rx_rate;
});
const txPeak = computed(() => {
  const h = props.meta?.net_tx_history;
  return h && h.length ? Math.max(...h) : props.meta?.net_tx_rate;
});

function pct(v?: number) {
  return v == null ? 0 : Math.min(100, Math.max(0, Math.round(v)));
}
function fmtPct(v?: number) {
  return v == null ? '-' : `${v.toFixed(1)}%`;
}
function pctStatus(v?: number): 'active' | 'warning' | 'error' {
  if (v == null) return 'active';
  if (v >= 90) return 'error';
  if (v >= 75) return 'warning';
  return 'active';
}
/** 资源条内联样式：语义色（常态品牌蓝，75% 警告橙，90% 异常红）+ 定宽 */
function barStyle(v?: number) {
  const s = pctStatus(v);
  const color =
    s === 'error' ? 'var(--td-error-color)' : s === 'warning' ? 'var(--td-warning-color)' : 'var(--td-brand-color)';
  return { width: `${pct(v)}%`, background: color };
}
function fmtKB(kb?: number) {
  if (kb == null) return '-';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = kb,
    i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}
function fmtBps(b?: number) {
  if (b == null || b < 0) return '-';
  if (b < 1024) return `${b.toFixed(0)} B/s`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB/s`;
  if (b < 1024 * 1024 * 1024) return `${(b / 1024 / 1024).toFixed(1)} MB/s`;
  return `${(b / 1024 / 1024 / 1024).toFixed(2)} GB/s`;
}
/** 系统信息卡：os 字段是裸内核名（如 linux），拼接发行版版本展示 */
const osName = computed(() => {
  const os = props.meta?.os;
  const ver = props.meta?.os_version;
  if (!os) return ver || '-';
  return ver ? `${os} ${ver}` : os;
});
/** 磁盘吞吐汇总（所有物理盘读/写速率之和） */
const ioReadSum = computed(() => diskIO.value.reduce((s, d) => s + (Number(d.read_kbps) || 0), 0));
const ioWriteSum = computed(() => diskIO.value.reduce((s, d) => s + (Number(d.write_kbps) || 0), 0));
function fmtKbps(kbps?: number) {
  return kbps == null ? '-' : `${fmtKB(kbps)}/s`;
}

/** 温度条：0-100°C 归一化；≥75 警告、≥90 异常（hwmon 常见阈值） */
function tempPct(c: number) {
  return Math.min(100, Math.max(0, Math.round(c)));
}
function tempStatus(c: number): 'active' | 'warning' | 'error' {
  if (c >= 90) return 'error';
  if (c >= 75) return 'warning';
  return 'active';
}

/** TCP 连接分布：五个分段（established/listen/time_wait/close_wait/syn 合并），零值段自然折叠 */
const tcpSegs = computed(() => {
  const t = props.meta?.last_metrics?.tcp;
  if (!t) return [];
  return [
    { key: 'est', label: '已建立', value: t.established ?? 0 },
    { key: 'lis', label: '监听', value: t.listen ?? 0 },
    { key: 'tw', label: 'TIME_WAIT', value: t.time_wait ?? 0 },
    { key: 'cw', label: 'CLOSE_WAIT', value: t.close_wait ?? 0 },
    { key: 'syn', label: 'SYN', value: (t.syn_recv ?? 0) + (t.syn_sent ?? 0) },
  ];
});

/** 离线横幅的「最后在线」：优先 online_at，缺失回退解析 last_seen */
const lastOnlineMs = computed(() => {
  const a = props.meta;
  if (!a) return undefined;
  if (a.online_at) return a.online_at;
  const t = a.last_seen ? dayjs(a.last_seen).valueOf() : 0;
  return t || undefined;
});

/** 资产摘要：meta.asset 非空字段 → 双列键值行 */
const ASSET_FIELDS: Array<[keyof NonNullable<Agent['asset']>, string]> = [
  ['owner', '责任人'],
  ['env', '环境'],
  ['department', '部门'],
  ['location', '位置'],
  ['project', '项目'],
  ['arch_tier', '架构层级'],
  ['description', '描述'],
];
const assetRows = computed(() => {
  const a = props.meta?.asset;
  if (!a) return [];
  return ASSET_FIELDS.map(([k, label]) => ({ label, value: String(a[k] ?? '').trim() })).filter((r) => r.value);
});

/** 运行时长：天 / 时分 */
function fmtUptime(sec?: number) {
  if (sec == null || sec < 0) return '-';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} 天 ${h} 小时`;
  if (h > 0) return `${h} 小时 ${m} 分`;
  return `${m} 分钟`;
}

const ioColumns = [
  { colKey: 'name', title: '设备', width: 100 },
  { colKey: 'read', title: '读', width: 100 },
  { colKey: 'write', title: '写', width: 100 },
  { colKey: 'util', title: '利用率', width: 100 },
];
const taskColumns = [
  { colKey: 'task_name', title: '任务', ellipsis: true },
  { colKey: 'target', title: '目标', width: 80 },
  { colKey: 'ok', title: '结果', width: 60 },
  { colKey: 'dur', title: '耗时', width: 70 },
  { colKey: 'time', title: '时间', width: 110 },
];
const alertColumns = [
  { colKey: 'level', title: '级别', width: 70 },
  { colKey: 'title', title: '告警', ellipsis: true },
  { colKey: 'state', title: '状态', width: 80 },
  { colKey: 'time', title: '触发时间', width: 120 },
  { colKey: 'op', title: '操作', width: 110 },
];

/** 告警动态：未解决置顶，同组按触发时间倒序 */
const activeAlerts = computed(() => alerts.value.filter((a) => !a.resolved));
const alertFeed = computed(() =>
  [...alerts.value].sort((a, b) => Number(a.resolved) - Number(b.resolved) || b.created_at - a.created_at),
);
/** SSH 安全：窗口失败进度（达阈值即满格告警色） */
const failPct = computed(() => {
  const fails = sshStatus.value?.window_fails ?? 0;
  const limit = sshRule.value?.ssh_fail_limit ?? 0;
  if (!limit) return 0;
  return Math.min(100, Math.round((fails / limit) * 100));
});
const failStatus = computed<'active' | 'warning' | 'error'>(() => {
  if (failPct.value >= 100) return 'error';
  if (failPct.value >= 60) return 'warning';
  return 'active';
});

function formatMs(ms?: number) {
  return ms ? dayjs(ms).format('MM-DD HH:mm:ss') : '-';
}
function formatTs(ms?: number) {
  return ms ? dayjs(ms).format('MM-DD HH:mm') : '-';
}
/** 任务耗时：起止齐全才计算；未完成返回进行中 */
function fmtDur(row: any): string {
  if (!row?.started_at) return '-';
  const end = row.finished_at;
  if (!end) return '进行中';
  const sec = Math.max(0, (end - row.started_at) / 1000);
  if (sec < 60) return `${Math.ceil(sec) || 1} 秒`;
  if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${Math.round(sec % 60)} 秒`;
  return `${Math.floor(sec / 3600)} 时 ${Math.round((sec % 3600) / 60)} 分`;
}
/** 告警 kind → 对应规则面板视图；无对应（如遗留 high_*）返回空 */
function alertView(kind: string): string {
  if (kind === 'net_spike' || kind.startsWith('high_')) return 'alert-traffic';
  if (kind.startsWith('ssh_')) return 'alert-ssh';
  return '';
}
function goAlertView(kind: string) {
  const v = alertView(kind);
  if (v) emit('view', v);
}

async function resolve(row: AlertItem) {
  try {
    await resolveAlert(props.agentId, row.kind, row.id);
    row.resolved = true;
    row.resolved_at = Date.now();
    MessagePlugin.success('已解决');
  } catch (e: any) {
    MessagePlugin.error(e.message || '解决失败');
  }
}

function levelText(l: string) {
  const m: Record<string, string> = { critical: '严重', warning: '警告', info: '提示' };
  return m[l] || l;
}

async function fetchAll() {
  if (!props.agentId) return;
  /* 迟到响应守卫：详情页随 query 切主机不重挂载（keep-alive），旧主机
   * 的在飞应答（告警/IO/任务/SSH）不得回填到新主机的面板 */
  const aid = props.agentId;
  loadingIO.value = true;
  try {
    const [io, tr, al, rules] = await Promise.all([
      getDiskIO(props.agentId).catch(() => null),
      listTaskRecords(20).catch(() => [] as any[]),
      listAgentAlerts(props.agentId).catch(() => [] as AlertItem[]),
      getAlertRules(props.agentId).catch(() => null),
    ]);
    if (aid !== props.agentId) return;
    if (io) diskIO.value = io.devices;
    taskRecords.value = tr.filter((r: any) => r.agent_id === props.agentId || r.agent_id === '*');
    alerts.value = al;
    sshRule.value = rules?.rule ?? null;
    sshStatus.value = rules?.ssh_status ?? null;
  } finally {
    if (aid === props.agentId) loadingIO.value = false;
  }
}

async function runAI() {
  /* 同 fetchAll 的迟到守卫：旧主机的 AI 分析结论不得显示在新主机名下 */
  const aid = props.agentId;
  aiLoading.value = true;
  aiResult.value = null;
  try {
    const r = await aiAnalyze(aid);
    if (aid !== props.agentId) return;
    aiResult.value = r;
  } catch (e: any) {
    if (aid !== props.agentId) return;
    MessagePlugin.error(e.message || 'AI 分析失败');
  } finally {
    aiLoading.value = false;
  }
}

watch(
  () => props.agentId,
  () => {
    // 切主机：清空各数据域——旧主机的残留展示与迟到应答都不得挂到新主机名下
    diskIO.value = [];
    taskRecords.value = [];
    alerts.value = [];
    sshRule.value = null;
    sshStatus.value = null;
    aiResult.value = null;
    fetchAll();
  },
);

onMounted(() => {
  // AI 服务可用性独立探测：不可用则整卡隐藏
  getAIStatus()
    .then((s) => {
      aiAvailable.value = s.enabled;
    })
    .catch(() => {
      aiAvailable.value = false;
    });
});

/** 数据轮询：共享 hook —— 挂载即拉取、上一轮未结束自动跳过、后台标签页暂停、单次失败不断流 */
const { lastRefreshAt } = useAutoRefresh(fetchAll, 10);
/** 面板头「更新于」指示：取最近一轮完成时刻（秒级节流显示） */
const freshAt = computed(() => (lastRefreshAt.value ? dayjs(lastRefreshAt.value).format('HH:mm:ss') : '--:--:--'));
</script>

<style scoped>
/* 整页垂直节奏：块间统一 16px，末块贴底 */
.ov > * {
  margin-bottom: 16px;
}
.ov > :last-child {
  margin-bottom: 0;
}
/* 资源状态面板：单卡四列 stat，列间细分隔线 */
.res-panel :deep(.t-card__body) {
  padding: 20px 24px;
}
.res-fresh {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  font-variant-numeric: tabular-nums;
}
.res-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
}
.res-cell {
  min-width: 0;
  padding: 2px 20px;
}
.res-cell:first-child {
  padding-left: 0;
}
.res-cell:last-child {
  padding-right: 0;
}
.res-cell + .res-cell {
  border-left: 1px solid var(--td-component-stroke);
}
.res-head {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 10px;
}
.res-icon {
  color: var(--td-text-color-placeholder);
}
.res-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--td-text-color-secondary);
}
.res-flag {
  margin-left: auto;
  font-size: 11px;
  color: var(--td-text-color-placeholder);
  white-space: nowrap;
}
.res-value {
  font-size: 26px;
  font-weight: 700;
  line-height: 1.15;
  margin-bottom: 10px;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
}
.res-value-pair {
  display: flex;
  gap: 14px;
  align-items: baseline;
  font-size: 18px;
  font-weight: 600;
}
.net-rx {
  color: var(--td-brand-color);
}
.net-tx {
  color: var(--td-success-color);
}
/* 粗圆角进度条（自绘：语义色由 barStyle 控制） */
.res-track {
  height: 8px;
  border-radius: 4px;
  background: var(--td-bg-color-component);
  overflow: hidden;
}
.res-bar {
  height: 100%;
  border-radius: 4px;
  transition:
    width 0.6s ease,
    background 0.3s ease;
}
.net-spark {
  width: 100%;
  height: 28px;
  display: block;
  margin-bottom: 4px;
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
.res-sub {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  margin-top: 10px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
@media (max-width: 991px) {
  .res-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    row-gap: 20px;
  }
  .res-cell {
    padding: 0 20px;
  }
  .res-cell:nth-child(odd) {
    padding-left: 0;
    border-left: none;
  }
  .res-cell:nth-child(even) {
    padding-right: 0;
  }
  .res-cell:nth-child(n + 3) {
    border-top: 1px solid var(--td-component-stroke);
    padding-top: 20px;
    margin-top: -20px;
  }
}
@media (max-width: 639px) {
  .res-grid {
    grid-template-columns: 1fr;
    row-gap: 0;
  }
  .res-cell {
    padding: 16px 0;
    border-left: none;
  }
  .res-cell + .res-cell {
    border-top: 1px solid var(--td-component-stroke);
    border-left: none;
  }
  .res-cell:nth-child(n + 3) {
    margin-top: 0;
    padding-top: 16px;
  }
  .res-cell:first-child {
    padding-top: 0;
  }
}
/* 系统信息卡：kv 紧凑双列（资产摘要同款网格） */
.sys-source {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  margin-left: 6px;
}
.kv-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px 24px;
}
@media (max-width: 991px) {
  .kv-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 639px) {
  .kv-grid {
    grid-template-columns: 1fr;
  }
}
.kv-item {
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-size: 12.5px;
  min-width: 0;
}
.kv-label {
  flex: none;
  color: var(--td-text-color-placeholder);
}
.kv-val {
  flex: 1;
  min-width: 0;
  color: var(--td-text-color-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.kv-val.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
/* 负载与运行卡：横向 stat 带 */
.load-band {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px 28px;
}
.load-stat {
  min-width: 64px;
}
.load-num {
  font-size: 22px;
  font-weight: 700;
  line-height: 1.2;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
}
.load-label {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  margin-top: 2px;
}
.band-sep {
  width: 1px;
  align-self: stretch;
  background: var(--td-component-stroke);
}
.band-kv {
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-size: 13px;
  white-space: nowrap;
}
.band-kv-label {
  color: var(--td-text-color-placeholder);
}
.band-kv-val {
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
}
.band-kv-val.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
.swap-line {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 220px;
  flex: 1;
  max-width: 320px;
}
.swap-label,
.swap-text {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  white-space: nowrap;
}
.swap-bar {
  flex: 1;
}
.swap-none {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
/* TCP 连接分布卡 */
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
/* 温度卡：热点置顶 + 双列网格（满宽卡充分利用横向空间） */
.temp-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 2px 40px;
}
@media (max-width: 639px) {
  .temp-grid {
    grid-template-columns: 1fr;
  }
}
.temp-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 3px 0;
}
.temp-row + .temp-row {
  border-top: 1px dashed var(--td-component-stroke);
}
.temp-name {
  flex: 1;
  min-width: 0;
  font-size: 13px;
  color: var(--td-text-color-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.temp-bar {
  width: 90px;
}
.temp-val {
  width: 52px;
  text-align: right;
  font-weight: 600;
  font-size: 13px;
}
.temp-val.active {
  color: var(--td-success-color);
}
.temp-val.warning {
  color: var(--td-warning-color);
}
.temp-val.error {
  color: var(--td-error-color);
}
/* SSH 安全卡：失败进度 + 来源/登录 一条横带 */
.ssh-band {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px 24px;
}
.ssh-fail-line {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
  min-width: 200px;
  max-width: 300px;
}
.ssh-bar {
  flex: 1;
}
.ssh-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  white-space: nowrap;
}
.ssh-text {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  white-space: nowrap;
}
.ssh-text b {
  font-size: 14px;
  color: var(--td-text-color-primary);
}
.ssh-time {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  white-space: nowrap;
}
/* 磁盘 IO 汇总行：读写双色胶囊 */
.io-summary {
  display: inline-flex;
  gap: 6px;
  align-items: center;
}
.io-pill {
  font-size: 12px;
  padding: 1px 10px;
  border-radius: 10px;
  font-variant-numeric: tabular-nums;
}
.io-pill.rx {
  color: var(--td-brand-color);
  background: var(--td-brand-color-1, rgba(0, 82, 217, 0.08));
}
.io-pill.tx {
  color: var(--td-success-color);
  background: var(--td-success-color-1, rgba(43, 164, 113, 0.1));
}
/* AI 入口卡 */
.ai-entry {
  display: flex;
  align-items: center;
  gap: 16px;
}
.ai-entry-text {
  flex: 1;
  font-size: 13px;
  color: var(--td-text-color-secondary);
  line-height: 1.8;
}
.ai-chips {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 10px;
}
.ai-chips-more {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
.ai-summary {
  font-size: 14px;
  line-height: 1.8;
  padding: 8px 0;
}
.ai-issue {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}
.issue-title {
  font-weight: 500;
  flex: 1;
}
.issue-metric {
  font-family: monospace;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
.issue-detail {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-left: 4px;
}
.ai-suggests {
  padding-left: 20px;
}
.ai-suggests li {
  margin-bottom: 6px;
  line-height: 1.6;
}
h4 {
  margin: 16px 0 8px;
  font-size: 14px;
  font-weight: 600;
}
</style>
