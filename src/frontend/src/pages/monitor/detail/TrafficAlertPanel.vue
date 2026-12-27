<template>
  <div class="tap">
    <!-- 规则卡：开关 + 阈值编辑 -->
    <t-card :bordered="false" title="流量告警规则">
      <template #actions>
        <t-tag v-if="rule?.traffic_enabled" theme="success" variant="light" size="small">已启用</t-tag>
        <t-tag v-else theme="default" variant="light" size="small">未启用</t-tag>
      </template>

      <div v-if="loading" class="dim" style="padding: 8px 0">加载中…</div>
      <template v-else-if="rule">
        <div class="rule-grid">
          <div class="rule-item">
            <div class="rule-label">启用流量告警</div>
            <t-switch v-model="rule.traffic_enabled" :loading="saving" @change="save" />
            <div class="rule-hint dim">接收或发送速率超阈值并持续达窗口时长时告警（net_spike）；开关即时生效</div>
          </div>

          <div class="rule-item">
            <div class="rule-label">接收阈值（MB/s）</div>
            <t-input-number
              v-model="rxMB"
              :min="0.1"
              :max="102400"
              :step="10"
              :decimal-places="1"
              theme="column"
              style="width: 160px"
              :disabled="!rule.traffic_enabled"
              @change="editing = true"
            />
            <div class="rule-hint dim">网卡接收速率超过该值计入持续命中</div>
          </div>

          <div class="rule-item">
            <div class="rule-label">发送阈值（MB/s）</div>
            <t-input-number
              v-model="txMB"
              :min="0.1"
              :max="102400"
              :step="10"
              :decimal-places="1"
              theme="column"
              style="width: 160px"
              :disabled="!rule.traffic_enabled"
              @change="editing = true"
            />
            <div class="rule-hint dim">网卡发送速率超过该值计入持续命中</div>
          </div>

          <div class="rule-item">
            <div class="rule-label">持续窗口（秒）</div>
            <t-input-number
              v-model="rule.traffic_sec"
              :min="1"
              :max="3600"
              :step="5"
              theme="column"
              style="width: 160px"
              :disabled="!rule.traffic_enabled"
              @change="editing = true"
            />
            <div class="rule-hint dim">超阈状态需持续该时长才告警（防瞬时毛刺）；回落即自动解决</div>
          </div>
        </div>

        <div class="rule-actions">
          <t-button size="small" theme="primary" :loading="saving" :disabled="!editing" @click="save">保存规则</t-button>
          <t-button v-if="editing" size="small" variant="text" theme="default" @click="discard">还原</t-button>
          <span v-if="editing" class="unsaved">有未保存的修改</span>
        </div>
      </template>
    </t-card>

    <!-- 实时速率：一眼对照阈值 -->
    <t-card v-if="meta" :bordered="false" title="当前速率" class="rate-card">
      <div class="rate-row">
        <div class="rate-item">
          <div class="rate-label">接收</div>
          <div class="rate-val mono" :class="{ over: rxOver }">{{ fmtBps(meta.net_rx_rate) }}</div>
          <div class="dim rate-th">{{ rule?.traffic_enabled ? `阈值 ${fmtBps(rule.traffic_rx_bps)}` : '阈值未启用' }}</div>
        </div>
        <div class="rate-item">
          <div class="rate-label">发送</div>
          <div class="rate-val mono" :class="{ over: txOver }">{{ fmtBps(meta.net_tx_rate) }}</div>
          <div class="dim rate-th">{{ rule?.traffic_enabled ? `阈值 ${fmtBps(rule.traffic_tx_bps)}` : '阈值未启用' }}</div>
        </div>
        <div class="rate-item">
          <div class="rate-label">TCP 连接</div>
          <div class="rate-val mono">{{ meta.net_conns ?? 0 }}</div>
          <div class="dim rate-th">实时连接数</div>
        </div>
      </div>
    </t-card>

    <!-- 告警历史：net_* 条目 -->
    <t-card :bordered="false" title="流量告警记录">
      <!-- 空态与规则卡同门：首拉/切主机期间 alerts=[] 且 loading=true，
           不能把「暂无记录」当既成事实抢跑 -->
      <div v-if="loading" class="dim empty">加载中…</div>
      <div v-else-if="!alerts.length" class="dim empty">暂无流量告警记录</div>
      <div v-else class="alert-list">
        <div v-for="a in alerts" :key="a.id" class="alert-row" :class="{ resolved: a.resolved }">
          <span class="lv-dot" :class="a.level"></span>
          <div class="alert-main">
            <div class="alert-head">
              <span class="alert-title">{{ a.title }}</span>
              <t-tag v-if="!a.resolved" theme="danger" variant="light" size="small">未恢复</t-tag>
              <t-tag v-else theme="success" variant="light" size="small">已恢复</t-tag>
            </div>
            <div class="dim alert-detail">{{ a.detail }}</div>
            <div class="dim alert-time mono">{{ fmtTime(a.created_at) }}<span v-if="a.resolved && a.resolved_at"> → {{ fmtTime(a.resolved_at) }}</span></div>
          </div>
          <t-button v-if="!a.resolved" size="small" variant="outline" theme="warning" @click="resolve(a)">标记解决</t-button>
        </div>
      </div>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';

import { getAlertRules, listAgentAlerts, resolveAlert, setAlertRules, type Agent, type AlertItem, type AlertRule } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

const props = defineProps<{ agentId: string; meta?: Agent | null }>();

const loading = ref(true);
const saving = ref(false);
/** 本地未保存修改（数字类输入）：轮询拉回服务端规则时不得覆盖，
 *  否则刚拨开的开关/刚改的阈值 ≤5s 就被打回，看起来像开关坏了 */
const editing = ref(false);
const rule = ref<AlertRule | null>(null);
const alerts = ref<AlertItem[]>([]);
/** 阈值以 MB/s 编辑（服务端存 B/s），保存时换算 */
const rxMB = ref(0);
const txMB = ref(0);

async function fetchAll() {
  /* 目标捕获：响应落地前主机可能已切换。迟到的旧主机响应若照常
   * 写回，rule/rxMB/txMB/alerts 会被打回旧主机数据，保存时还会把
   * 旧主机的 traffic_* 阈值经 read-merge-write 写上当前主机——
   * 落地前校验目标，已切换则整份丢弃 */
  const aid = props.agentId;
  try {
    const [rr, al] = await Promise.all([getAlertRules(aid), listAgentAlerts(aid)]);
    if (aid !== props.agentId) return;
    if (!editing.value) {
      rule.value = rr.rule;
      rxMB.value = +(rr.rule.traffic_rx_bps / 1024 / 1024).toFixed(1);
      txMB.value = +(rr.rule.traffic_tx_bps / 1024 / 1024).toFixed(1);
    }
    alerts.value = (al || []).filter((a) => a.kind.startsWith('net_'));
  } catch {
    /* 拉取失败保留现有展示，等下一轮轮询；迟到的失败同样丢弃 */
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

async function save() {
  if (!rule.value) return;
  /* 读取-提交全程锚定同一主机：中途切走也不把规则写到别的主机上 */
  const aid = props.agentId;
  saving.value = true;
  try {
    /* 编辑期间轮询冻结了本地副本（见 fetchAll 的 editing 保护）：若把它
     * 原样整份提交，另一会话刚保存的 ssh_* 变更会被编辑开始前的
     * 陈旧值静默回滚。先取服务端当前规则，只覆盖本面板所属的流量
     * 字段——丢更新窗口从「轮询周期+编辑时长」缩到取回-提交的间隙。 */
    const cur = await getAlertRules(aid);
    const body: AlertRule = {
      ...cur.rule,
      traffic_enabled: rule.value.traffic_enabled,
      traffic_rx_bps: Math.round(rxMB.value * 1024 * 1024),
      traffic_tx_bps: Math.round(txMB.value * 1024 * 1024),
      traffic_sec: rule.value.traffic_sec,
    };
    await setAlertRules(aid, body);
    if (aid !== props.agentId) return; // 已切走：保存落在原主机，不回填当前面板
    rule.value = { ...body };
    rxMB.value = +(body.traffic_rx_bps / 1024 / 1024).toFixed(1);
    txMB.value = +(body.traffic_tx_bps / 1024 / 1024).toFixed(1);
    editing.value = false;
    MessagePlugin.success('流量告警规则已保存');
    fetchAll();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
    /* 保存失败回滚到服务端态，避免本地与真实规则漂移 */
    editing.value = false;
    fetchAll();
  } finally {
    saving.value = false;
  }
}

/** 丢弃未保存修改：立即拉回服务端快照 */
async function discard() {
  editing.value = false;
  await fetchAll();
}

async function resolve(a: AlertItem) {
  /* 记录属于点击时的主机：提交期间切走也不落到别的主机上 */
  const aid = props.agentId;
  try {
    await resolveAlert(aid, a.kind, a.id);
    MessagePlugin.success('已标记解决');
    fetchAll();
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

const rxOver = computed(() => !!rule.value?.traffic_enabled && (props.meta?.net_rx_rate || 0) >= rule.value.traffic_rx_bps);
const txOver = computed(() => !!rule.value?.traffic_enabled && (props.meta?.net_tx_rate || 0) >= rule.value.traffic_tx_bps);

function fmtBps(v?: number): string {
  if (!v) return '0 B/s';
  if (v >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(1)}GB/s`;
  if (v >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)}MB/s`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)}KB/s`;
  return `${Math.round(v)}B/s`;
}

function fmtTime(ms: number): string {
  const d = new Date(ms);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

/* 告警记录 5s 轮询（编辑保护见 fetchAll；解决状态要跟手） */
watch(() => props.agentId, () => {
  /* 切换即清空：旧主机的规则/阈值/记录立即下架，加载态遮住
   * 残影；在途的旧响应由 fetchAll 的目标校验兜底丢弃 */
  rule.value = null;
  rxMB.value = 0;
  txMB.value = 0;
  alerts.value = [];
  loading.value = true;
  editing.value = false;
  fetchAll();
});
useAutoRefresh(fetchAll, 5);
</script>

<style scoped>
.tap { display: flex; flex-direction: column; gap: 12px; }
.rule-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 16px 24px; }
.rule-item { display: flex; flex-direction: column; gap: 8px; }
.rule-label { font-size: 13px; font-weight: 600; color: var(--td-text-color-primary); }
.rule-hint { font-size: 12px; }
.rule-actions { margin-top: 16px; display: flex; gap: 8px; align-items: center; }
.unsaved { font-size: 12px; color: var(--td-warning-color); }
.rate-row { display: flex; gap: 40px; flex-wrap: wrap; }
.rate-item { display: flex; flex-direction: column; gap: 4px; }
.rate-label { font-size: 12px; color: var(--td-text-color-secondary); }
.rate-val { font-size: 22px; font-weight: 600; color: var(--td-text-color-primary); }
.rate-val.over { color: var(--td-error-color); }
.rate-th { font-size: 12px; }
.empty { padding: 18px 0; text-align: center; }
.alert-list { display: flex; flex-direction: column; gap: 10px; }
.alert-row { display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px; border: 1px solid var(--td-component-stroke); border-radius: 8px; background: var(--td-bg-color-container); }
.alert-row.resolved { opacity: 0.65; }
.lv-dot { width: 8px; height: 8px; border-radius: 50%; margin-top: 6px; flex-shrink: 0; }
.lv-dot.warning { background: var(--td-warning-color); }
.lv-dot.critical { background: var(--td-error-color); }
.lv-dot.info { background: var(--td-brand-color); }
.alert-main { flex: 1; min-width: 0; }
.alert-head { display: flex; align-items: center; gap: 8px; }
.alert-title { font-weight: 600; font-size: 13px; color: var(--td-text-color-primary); }
.alert-detail { font-size: 12px; margin-top: 2px; white-space: pre-line; }
.alert-time { font-size: 11px; margin-top: 2px; }
.mono { font-family: Menlo, Consolas, monospace; }
.dim { color: var(--td-text-color-secondary); }
</style>
