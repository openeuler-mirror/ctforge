<template>
  <div class="sap">
    <!-- 状态卡：窗口失败进度 + 最近来源/登录 -->
    <t-card :bordered="false" title="SSH 登录状态">
      <div v-if="!status" class="dim" style="padding: 8px 0">加载中…</div>
      <template v-else>
        <div class="stat-row">
          <div class="stat-item">
            <div class="stat-label">窗口失败次数</div>
            <div class="stat-num mono" :class="{ hot: statHot }">{{ status.window_fails }}</div>
            <div class="dim stat-sub">阈值 {{ rule?.ssh_enabled ? rule.ssh_fail_limit : '—' }} 次 / {{ status.window_sec }}s 窗口</div>
          </div>
          <div class="stat-item">
            <div class="stat-label">最近失败来源</div>
            <div class="stat-ips mono">{{ status.last_ips || '—' }}</div>
            <div class="dim stat-sub">{{ status.last_fail_at ? fmtTime(status.last_fail_at) : '窗口内无失败' }}</div>
          </div>
          <div class="stat-item">
            <div class="stat-label">最近成功登录</div>
            <div class="stat-login mono">{{ status.last_login || '—' }}</div>
            <div class="dim stat-sub">{{ status.last_login_at ? fmtTime(status.last_login_at) : '暂无记录' }}</div>
          </div>
        </div>
        <div v-if="statHot" class="hot-bar">
          <t-icon name="error-circle" />
          窗口失败已达到阈值——若告警未出现，请确认规则已保存且客户端在线
        </div>
      </template>
    </t-card>

    <!-- 规则卡 -->
    <t-card :bordered="false" title="SSH 登录告警规则">
      <template #actions>
        <t-tag v-if="rule?.ssh_enabled" theme="success" variant="light" size="small">已启用</t-tag>
        <t-tag v-else theme="default" variant="light" size="small">未启用</t-tag>
      </template>

      <div v-if="loading" class="dim" style="padding: 8px 0">加载中…</div>
      <template v-else-if="rule">
        <div class="rule-grid">
          <div class="rule-item">
            <div class="rule-label">启用登录失败告警</div>
            <t-switch v-model="rule.ssh_enabled" :loading="saving" @change="save" />
            <div class="rule-hint dim">滑动窗口内失败累计达阈值时告警（ssh_brute）；窗口冷却后自动解决</div>
          </div>

          <div class="rule-item">
            <div class="rule-label">失败次数阈值</div>
            <t-input-number
              v-model="rule.ssh_fail_limit"
              :min="1"
              :max="100000"
              :step="5"
              theme="column"
              style="width: 160px"
              :disabled="!rule.ssh_enabled"
              @change="editing = true"
            />
            <div class="rule-hint dim">窗口内失败累计达到该次数触发告警</div>
          </div>

          <div class="rule-item">
            <div class="rule-label">统计窗口（秒）</div>
            <t-input-number
              v-model="rule.ssh_window_sec"
              :min="10"
              :max="3600"
              :step="30"
              theme="column"
              style="width: 160px"
              :disabled="!rule.ssh_enabled"
              @change="editing = true"
            />
            <div class="rule-hint dim">失败累计的滑动窗口长度（10s ~ 1h）</div>
          </div>

          <div class="rule-item">
            <div class="rule-label">成功登录逐次通知</div>
            <t-switch v-model="rule.ssh_notify_login" :loading="saving" @change="save" />
            <div class="rule-hint dim">每次成功 SSH 登录生成一条告警记录（ssh_login），可逐条确认</div>
          </div>
        </div>

        <div class="rule-actions">
          <t-button size="small" theme="primary" :loading="saving" :disabled="!editing" @click="save">保存规则</t-button>
          <t-button v-if="editing" size="small" variant="text" theme="default" @click="discard">还原</t-button>
          <span v-if="editing" class="unsaved">有未保存的修改</span>
        </div>
      </template>
    </t-card>

    <!-- 告警历史：ssh_* 条目（含逐条 ssh_login 事件） -->
    <t-card :bordered="false" title="SSH 告警记录">
      <!-- 空态与规则卡同门：首拉/切主机期间 alerts=[] 且 loading=true，
           不能把「暂无记录」当既成事实抢跑 -->
      <div v-if="loading" class="dim empty">加载中…</div>
      <div v-else-if="!alerts.length" class="dim empty">暂无 SSH 告警记录</div>
      <div v-else class="alert-list">
        <div v-for="a in alerts" :key="a.id" class="alert-row" :class="{ resolved: a.resolved }">
          <span class="lv-dot" :class="a.level"></span>
          <div class="alert-main">
            <div class="alert-head">
              <span class="alert-title">{{ a.title }}</span>
              <t-tag size="small" variant="light" :theme="kindTheme(a.kind)">{{ kindLabel(a.kind) }}</t-tag>
              <t-tag v-if="!a.resolved" theme="danger" variant="light" size="small">未恢复</t-tag>
              <t-tag v-else theme="success" variant="light" size="small">已恢复</t-tag>
            </div>
            <div class="dim alert-detail">{{ a.detail }}</div>
            <div class="dim alert-time mono">{{ fmtTime(a.created_at) }}<span v-if="a.resolved && a.resolved_at"> → {{ fmtTime(a.resolved_at) }}</span></div>
          </div>
          <t-button v-if="!a.resolved" size="small" variant="outline" theme="warning" @click="resolve(a)">确认</t-button>
        </div>
      </div>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';

import { getAlertRules, listAgentAlerts, resolveAlert, setAlertRules, type AlertItem, type AlertRule, type SSHAlertStatus } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

const props = defineProps<{ agentId: string }>();

const loading = ref(true);
const saving = ref(false);
/** 本地未保存修改（数字类输入）：轮询拉回服务端规则时不得覆盖，
 *  否则刚拨开的开关/刚改的阈值 ≤5s 就被打回，看起来像开关坏了 */
const editing = ref(false);
const rule = ref<AlertRule | null>(null);
const status = ref<SSHAlertStatus | null>(null);
const alerts = ref<AlertItem[]>([]);

async function fetchAll() {
  /* 目标捕获：响应落地前主机可能已切换。迟到的旧主机响应若照常
   * 写回，status/alerts/rule 会被打回旧主机数据，保存时还会把旧
   * 主机的 ssh_* 阈值经 read-merge-write 写上当前主机——落地前
   * 校验目标，已切换则整份丢弃 */
  const aid = props.agentId;
  try {
    const [rr, al] = await Promise.all([getAlertRules(aid), listAgentAlerts(aid)]);
    if (aid !== props.agentId) return;
    if (!editing.value) {
      rule.value = rr.rule;
    }
    status.value = rr.ssh_status || null;
    alerts.value = (al || []).filter((a) => a.kind.startsWith('ssh_'));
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
     * 原样整份提交，另一会话刚保存的 traffic_* 变更会被编辑开始前的
     * 陈旧值静默回滚。先取服务端当前规则，只覆盖本面板所属的 ssh_*
     * 字段——丢更新窗口从「轮询周期+编辑时长」缩到取回-提交的间隙。 */
    const cur = await getAlertRules(aid);
    const body: AlertRule = {
      ...cur.rule,
      ssh_enabled: rule.value.ssh_enabled,
      ssh_fail_limit: rule.value.ssh_fail_limit,
      ssh_window_sec: rule.value.ssh_window_sec,
      ssh_notify_login: rule.value.ssh_notify_login,
    };
    await setAlertRules(aid, body);
    if (aid !== props.agentId) return; // 已切走：保存落在原主机，不回填当前面板
    rule.value = { ...body };
    editing.value = false;
    MessagePlugin.success('SSH 登录告警规则已保存');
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
    MessagePlugin.success('已确认');
    fetchAll();
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

const statHot = computed(() =>
  !!rule.value?.ssh_enabled && !!status.value && status.value.window_fails >= rule.value.ssh_fail_limit);

function kindLabel(kind: string): string {
  if (kind === 'ssh_brute') return '爆破';
  if (kind === 'ssh_login') return '登录';
  return kind;
}
function kindTheme(kind: string): 'warning' | 'primary' {
  return kind === 'ssh_brute' ? 'warning' : 'primary';
}

function fmtTime(ms: number): string {
  const d = new Date(ms);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

/* 告警记录 5s 轮询（编辑保护见 fetchAll；解决状态要跟手） */
watch(() => props.agentId, () => {
  /* 切换即清空：旧主机的规则/状态/记录立即下架，加载态遮住
   * 残影；在途的旧响应由 fetchAll 的目标校验兜底丢弃 */
  rule.value = null;
  status.value = null;
  alerts.value = [];
  loading.value = true;
  editing.value = false;
  fetchAll();
});
useAutoRefresh(fetchAll, 5);
</script>

<style scoped>
.sap { display: flex; flex-direction: column; gap: 12px; }
.stat-row { display: flex; gap: 40px; flex-wrap: wrap; }
.stat-item { display: flex; flex-direction: column; gap: 4px; min-width: 180px; }
.stat-label { font-size: 12px; color: var(--td-text-color-secondary); }
.stat-num { font-size: 26px; font-weight: 600; color: var(--td-text-color-primary); }
.stat-num.hot { color: var(--td-error-color); }
.stat-ips { font-size: 14px; font-weight: 600; color: var(--td-text-color-primary); word-break: break-all; }
.stat-login { font-size: 14px; font-weight: 600; color: var(--td-text-color-primary); }
.stat-sub { font-size: 12px; }
.hot-bar { margin-top: 12px; display: flex; align-items: center; gap: 6px; padding: 8px 12px; border-radius: 6px; background: var(--td-error-color-1); color: var(--td-error-color); font-size: 12px; }
.rule-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 16px 24px; }
.rule-item { display: flex; flex-direction: column; gap: 8px; }
.rule-label { font-size: 13px; font-weight: 600; color: var(--td-text-color-primary); }
.rule-hint { font-size: 12px; }
.rule-actions { margin-top: 16px; display: flex; gap: 8px; align-items: center; }
.unsaved { font-size: 12px; color: var(--td-warning-color); }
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
