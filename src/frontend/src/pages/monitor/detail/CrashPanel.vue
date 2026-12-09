<template>
  <t-loading :loading="loading">
    <div class="crash">
      <!-- 采集概览：内核版本 / 采集时间 / 缓存回放提示 + 重新采集 -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="crash" />
            <span>宕机采集</span>
            <t-tag v-if="res?.stale" theme="warning" variant="outline" size="small">缓存回放（主机离线）</t-tag>
          </t-space>
        </template>
        <template #actions>
          <t-space :size="8">
            <t-button theme="default" :loading="matching" :disabled="!entries.length" @click="runMatch">匹配知识库</t-button>
            <t-button theme="primary" :loading="loading" @click="fetchLog(true)">重新采集</t-button>
          </t-space>
        </template>
        <div v-if="res" class="summary">
          <span class="sum-item">内核：<span class="mono">{{ res.kernel || '-' }}</span></span>
          <span class="sum-item">采集时间：<span class="mono">{{ formatMs(res.collected_at) }}</span></span>
          <span class="sum-item">崩溃现场：<span class="strong">{{ res.total }}</span> 处</span>
          <span v-if="matchRep" class="sum-item">知识库命中：<span class="strong">{{ matchRep.matched }}</span> 处</span>
        </div>
        <t-alert v-else-if="fetchErr" theme="error" :close="false">
          {{ fetchErr }}
        </t-alert>
        <t-alert v-else-if="!loading" theme="info" :close="false">
          点击「重新采集」从目标主机提取崩溃现场（kdump 转储 / 上一次启动 / 当前启动三源）。
        </t-alert>
      </t-card>

      <!-- 现场列表：每处崩溃一张满宽卡 -->
      <t-card v-for="(e, i) in entries" :key="i" :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-tag :theme="sourceTheme(e.source)" variant="light" size="small">{{ sourceLabel(e.source) }}</t-tag>
            <span class="mono">{{ formatTime(e.crash_time) }}</span>
          </t-space>
        </template>
        <div v-if="e.panic" class="panic-line mono">{{ e.panic }}</div>
        <div v-else class="empty-hint">未提取到 panic 原因行</div>
        <div v-if="e.path" class="path-line mono">崩溃文件：{{ e.path }}</div>

        <!-- Call Trace 帧序列（终端风格，可折叠——长堆栈默认展开但可收起） -->
        <div v-if="e.frames && e.frames.length" class="trace-block">
          <div class="block-title" @click="toggleFrames(i)">
            Call Trace（{{ e.frames.length }} 帧）
            <t-icon :name="openFrames[i] ? 'chevron-up' : 'chevron-down'" />
          </div>
          <div v-show="openFrames[i]" class="frames mono">
            <div v-for="(f, j) in e.frames" :key="j" class="frame-row">
              <span class="frame-idx">#{{ j }}</span>
              <span class="frame-func">{{ f.func }}</span>
              <span class="frame-raw">{{ f.raw.slice(f.func.length) }}</span>
              <t-tag v-if="f.module" theme="primary" variant="outline" size="small">{{ f.module }}</t-tag>
            </div>
          </div>
        </div>
        <div v-else-if="e.frames === null" class="empty-hint">Call Trace 需升级 Agent 后可见</div>

        <!-- 伴生事件 + 污染标志 -->
        <div v-if="e.events && e.events.length" class="events">
          <t-tag
            v-for="(ev, j) in e.events"
            :key="j"
            :theme="eventTheme(ev.kind)"
            variant="light"
            size="small"
            class="event-tag"
          >
            {{ eventLabel(ev.kind) }}：{{ ev.line }}
          </t-tag>
        </div>
        <div v-if="e.tainted" class="taint-line mono">内核污染：{{ e.tainted }}</div>

        <!-- 原文尾巴（终端风格，可折叠） -->
        <div v-if="e.raw_tail" class="trace-block">
          <div class="block-title" @click="toggleTail(i)">
            原文尾巴（{{ e.raw_tail.split('\n').length }} 行）
            <t-icon :name="openTails[i] ? 'chevron-up' : 'chevron-down'" />
          </div>
          <pre v-show="openTails[i]" class="raw-tail mono">{{ e.raw_tail }}</pre>
        </div>

        <!-- 知识库命中 -->
        <div v-if="matchRep && matchRep.reports[i]" class="match-block">
          <div class="block-title-static">
            知识库匹配
            <t-link theme="primary" hover="color" size="small" style="margin-left: 8px" @click="gotoKB">管理知识库</t-link>
          </div>
          <div v-if="matchRep.reports[i].hits.length" class="hits">
            <div v-for="(h, j) in matchRep.reports[i].hits" :key="j" class="hit">
              <div class="hit-head">
                <t-tag :theme="sevTheme(h.severity)" variant="light" size="small">{{ sevLabel(h.severity) }}</t-tag>
                <span class="hit-name">{{ h.name }}</span>
                <span class="hit-conf">{{ (h.confidence * 100).toFixed(0) }}%</span>
              </div>
              <div class="hit-reason">{{ h.reason }}<template v-if="h.keywords_hit?.length">：{{ h.keywords_hit.join('、') }}</template><template v-if="h.funcs_hit?.length">；堆栈：{{ h.funcs_hit.join('、') }}</template></div>
              <div v-if="h.advice" class="hit-advice">{{ h.advice }}</div>
            </div>
          </div>
          <div v-else class="empty-hint">
            未命中任何已知模式（未知崩溃，可交给大模型分析堆栈；
            <t-link theme="primary" hover="color" size="small" @click="gotoKB">沉淀为新模式</t-link>）
          </div>
        </div>
      </t-card>

      <t-empty
        v-if="!loading && !entries.length"
        description="未采集到崩溃现场（目标主机可能没有宕机记录）"
        style="padding: 40px 0"
      />
      <!-- AI 堆栈分析：可用时按钮直触发，报告弹窗承载结论 -->
      <t-card :bordered="false">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="rooten" />
            <span>大模型堆栈分析</span>
          </t-space>
        </template>
        <template #actions>
          <t-button
            theme="primary"
            :loading="analyzing"
            :disabled="!entries.length || !aiEnabled"
            @click="runAI"
          >
            {{ analysis ? '重新分析' : '分析堆栈' }}
          </t-button>
        </template>
        <t-alert v-if="!aiEnabled" theme="warning" :close="false">
          AI 分析未启用：请先在系统设置中配置大模型 API Key，再回到此页分析崩溃堆栈。
        </t-alert>
        <template v-else>
          <div v-if="analysis" class="ai-brief">
            <p class="ai-summary">{{ analysis.summary }}</p>
            <t-space :size="6" wrap style="margin-top: 8px">
              <t-tag v-for="(iss, j) in analysis.issues.slice(0, 4)" :key="j" :theme="sevTheme(iss.level)" variant="light" size="small">
                {{ iss.title }}
              </t-tag>
            </t-space>
            <div class="ai-meta">{{ formatMs(analysis.analyzed_at) }} · 完整报告见弹窗</div>
          </div>
          <div v-else class="empty-hint" style="padding: 12px 0">
            点击「分析堆栈」：崩溃现场 + 知识库命中结果一并交给大模型解读 Call Trace。
          </div>
        </template>
      </t-card>

      <!-- AI 报告弹窗 -->
      <t-dialog
        v-model:visible="aiOpen"
        header="宕机分析报告"
        width="720px"
        :footer="false"
        :confirm-btn="null"
        @closed="aiOpen = false"
      >
        <div v-if="analysis" class="ai-report">
          <h4>研判结论</h4>
          <p class="ai-summary">{{ analysis.summary }}</p>
          <h4>关键发现</h4>
          <div v-for="(iss, j) in analysis.issues" :key="j" class="ai-issue">
            <t-tag :theme="sevTheme(iss.level)" variant="light" size="small">{{ sevLabel(iss.level) }}</t-tag>
            <span class="issue-title">{{ iss.title }}</span>
            <div class="issue-detail">{{ iss.detail }}</div>
          </div>
          <h4>处置建议</h4>
          <ul class="ai-suggests">
            <li v-for="(s, j) in analysis.suggests" :key="j">{{ s }}</li>
          </ul>
          <div class="ai-meta">分析时间：{{ formatMs(analysis.analyzed_at) }}</div>
        </div>
      </t-dialog>
    </div>
  </t-loading>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import dayjs from 'dayjs';

import {
  analyzeCrash,
  getAIStatus,
  getCrashLog,
  matchCrashLog,
  type AIAnalysis,
  type CrashLogEntry,
  type CrashLogResult,
  type CrashMatchReport,
} from '@/api/agent';

/**
 * 主机详情「宕机分析」：agent 三源采集（kdump vmcore / journalctl 上次启动 /
 * 当前启动）提取 panic 原因与 Call Trace；知识库匹配与大模型分析在后续
 * 卡片区落位。采集链路昂贵（journalctl 双查询），不做自动轮询、只显式采集。
 */
const props = defineProps<{ agentId: string }>();

const router = useRouter();

/** 跳转系统管理「宕机知识库」（命中疑误/未命中沉淀模式都从这里出发） */
function gotoKB() {
  router.push('/system/crashkb');
}

const loading = ref(false);
const res = ref<CrashLogResult | null>(null);
/** 采集失败提示（旧 Agent 不支持/离线无缓存等），空=无错 */
const fetchErr = ref('');

const entries = computed<CrashLogEntry[]>(() => res.value?.entries || []);

function formatTime(sec: number): string {
  return sec > 0 ? dayjs(sec * 1000).format('YYYY-MM-DD HH:mm:ss') : '时间不可得';
}

function formatMs(ms: number): string {
  return ms > 0 ? dayjs(ms).format('YYYY-MM-DD HH:mm:ss') : '-';
}

function sourceLabel(s: string): string {
  if (s === 'vmcore') return 'kdump 转储';
  if (s === 'journal_prev') return '上次启动日志';
  if (s === 'journal_current') return '当前启动日志';
  return s;
}

function sourceTheme(s: string): 'danger' | 'warning' | 'primary' {
  if (s === 'vmcore') return 'danger';
  if (s === 'journal_prev') return 'warning';
  return 'primary';
}

/** 伴生事件的中文标签与主题 */
const EVENT_META: Record<string, { label: string; theme: 'danger' | 'warning' | 'primary' | 'default' }> = {
  oom: { label: '内存耗尽', theme: 'danger' },
  soft_lockup: { label: '软锁死', theme: 'warning' },
  hard_lockup: { label: '硬锁死', theme: 'danger' },
  hung_task: { label: '任务阻塞', theme: 'warning' },
  rcu_stall: { label: 'RCU 停滞', theme: 'warning' },
  fs_error: { label: '文件系统错误', theme: 'danger' },
  io_error: { label: 'IO 错误', theme: 'danger' },
  hw_error: { label: '硬件错误', theme: 'danger' },
  segfault: { label: '段错误', theme: 'default' },
};

function eventLabel(kind: string): string {
  return EVENT_META[kind]?.label || kind;
}

function eventTheme(kind: string): 'danger' | 'warning' | 'primary' | 'default' {
  return EVENT_META[kind]?.theme || 'default';
}

/** 原文尾巴折叠态（默认收起，第一现场默认展开） */
const openTails = ref<Record<number, boolean>>({});

/** Call Trace 折叠态（核心证据，默认展开） */
const openFrames = ref<Record<number, boolean>>({});

function toggleFrames(i: number) {
  openFrames.value = { ...openFrames.value, [i]: !openFrames.value[i] };
}

/** 知识库匹配报告（与 entries 按索引对齐） */
const matching = ref(false);
const matchRep = ref<CrashMatchReport | null>(null);

async function runMatch() {
  if (!props.agentId) return;
  const aid = props.agentId;
  matching.value = true;
  try {
    const rep = await matchCrashLog(aid);
    if (aid !== props.agentId) return;
    matchRep.value = rep;
  } catch {
    /* 匹配失败保留现有报告，由下一次显式匹配重试 */
  } finally {
    if (aid === props.agentId) matching.value = false;
  }
}

const SEV_LABEL: Record<string, string> = { info: '提示', warning: '警告', critical: '严重' };
const SEV_THEME: Record<string, 'default' | 'warning' | 'danger'> = {
  info: 'default',
  warning: 'warning',
  critical: 'danger',
};

/** AI 可用性探测 + 分析触发（照 OverviewPanel 的 aiAvailable/runAI 模式） */
const aiEnabled = ref(false);
const analyzing = ref(false);
const analysis = ref<AIAnalysis | null>(null);
const aiOpen = ref(false);

async function probeAI() {
  try {
    const st = await getAIStatus();
    aiEnabled.value = !!st.enabled;
  } catch {
    aiEnabled.value = false;
  }
}

async function runAI() {
  if (!props.agentId || !aiEnabled.value) return;
  const aid = props.agentId;
  analyzing.value = true;
  try {
    const r = await analyzeCrash(aid);
    if (aid !== props.agentId) return;
    analysis.value = r.analysis;
    /* 命中结果一并带回：顺手更新匹配卡，避免两按钮两份数据 */
    if (r.match) matchRep.value = r.match;
    aiOpen.value = true;
  } catch {
    /* 分析失败保留现有报告 */
  } finally {
    if (aid === props.agentId) analyzing.value = false;
  }
}

function sevLabel(s: string): string {
  return SEV_LABEL[s] || s;
}

function sevTheme(s: string): 'default' | 'warning' | 'danger' {
  return SEV_THEME[s] || 'default';
}

function toggleTail(i: number) {
  openTails.value = { ...openTails.value, [i]: !openTails.value[i] };
}

function resetTails(n: number) {
  const map: Record<number, boolean> = {};
  for (let i = 0; i < n; i++) map[i] = i === 0;
  openTails.value = map;
  const fmap: Record<number, boolean> = {};
  for (let i = 0; i < n; i++) fmap[i] = true;
  openFrames.value = fmap;
}

async function fetchLog(force = false) {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份丢弃 */
  const aid = props.agentId;
  loading.value = true;
  try {
    /* force=false 缓存优先（服务端 TTL 内直接回放）；「重新采集」强制重采 */
    const r = await getCrashLog(aid, force);
    if (aid !== props.agentId) return;
    res.value = r;
    resetTails(r.entries?.length || 0);
    /* 新一轮采集后旧匹配报告的索引可能与现场错位（命中挂错卡），整体作废；
     * AI 结论是独立研判卡且自带分析时间，保留展示 */
    matchRep.value = null;
    fetchErr.value = '';
  } catch (e: any) {
    if (aid !== props.agentId) return;
    const msg = String(e?.message || e || '');
    fetchErr.value = msg.toLowerCase().includes('unsupported')
      ? '当前 Agent 版本不支持宕机采集，请先在「版本管理」中升级 Agent'
      : msg || '采集失败';
  } finally {
    if (aid === props.agentId) loading.value = false;
  }
}

watch(
  () => props.agentId,
  () => {
    res.value = null;
    matchRep.value = null;
    analysis.value = null;
    fetchErr.value = '';
    aiOpen.value = false;
    fetchLog();
  },
);
onMounted(() => {
  fetchLog();
  probeAI();
});
</script>

<style scoped>
.crash > * {
  margin-bottom: 16px;
}
.crash > :last-child {
  margin-bottom: 0;
}
.summary {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 24px;
  align-items: center;
}
.sum-item {
  font-size: 13px;
  color: var(--td-text-color-secondary);
}
.strong {
  font-weight: 600;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
.panic-line {
  font-size: 13px;
  color: var(--td-error-color);
  word-break: break-all;
}
.path-line {
  margin-top: 8px;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  word-break: break-all;
}
.trace-block {
  margin-top: 12px;
}
.block-title {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-bottom: 6px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.frames {
  background: var(--td-bg-color-component, #1e1e1e);
  border-radius: var(--td-radius-medium, 6px);
  padding: 10px 12px;
  overflow-x: auto;
}
.frame-row {
  display: flex;
  align-items: center;
  gap: 8px;
  white-space: nowrap;
  line-height: 1.8;
  color: #d4d4d4;
}
.frame-idx {
  color: #858585;
  min-width: 34px;
}
.frame-func {
  color: #d7ba7d;
}
.frame-raw {
  color: #9cdcfe;
}
.events {
  margin-top: 12px;
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.event-tag {
  max-width: 100%;
  white-space: normal;
}
.taint-line {
  margin-top: 10px;
  font-size: 12px;
  color: var(--td-warning-color);
}
.raw-tail {
  background: var(--td-bg-color-component, #1e1e1e);
  color: #d4d4d4;
  border-radius: var(--td-radius-medium, 6px);
  padding: 10px 12px;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 360px;
  overflow-y: auto;
  margin: 0;
}
.match-block {
  margin-top: 12px;
}
.block-title-static {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-bottom: 6px;
}
.hits {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.hit {
  border: 1px solid var(--td-component-border, #e7e7e7);
  border-radius: var(--td-radius-medium, 6px);
  padding: 10px 12px;
}
.hit-head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.hit-name {
  font-size: 13px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.hit-conf {
  margin-left: auto;
  font-size: 13px;
  font-weight: 600;
  color: var(--td-brand-color);
  font-variant-numeric: tabular-nums;
}
.hit-reason {
  margin-top: 6px;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  word-break: break-all;
}
.hit-advice {
  margin-top: 6px;
  font-size: 12px;
  color: var(--td-text-color-primary);
  background: var(--td-bg-color-secondarycontainer, #f3f3f3);
  border-radius: 4px;
  padding: 6px 8px;
}
.ai-brief .ai-summary,
.ai-report .ai-summary {
  font-size: 13px;
  line-height: 1.7;
  color: var(--td-text-color-primary);
  margin: 0 0 4px;
}
.ai-report h4 {
  margin: 14px 0 8px;
  font-size: 13px;
  color: var(--td-text-color-primary);
}
.ai-issue {
  margin-bottom: 10px;
  font-size: 13px;
}
.issue-title {
  margin-left: 6px;
  font-weight: 600;
}
.issue-detail {
  margin: 4px 0 0 42px;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  word-break: break-all;
}
.ai-suggests {
  margin: 0;
  padding-left: 18px;
  font-size: 13px;
  line-height: 1.8;
}
.ai-meta {
  margin-top: 8px;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}

/* 手机端：帧行不再强制单行（横向滑动改为折行），弹窗收进视口 */
@media (max-width: 639px) {
  .summary {
    gap: 6px 16px;
  }
  .frames {
    overflow-x: visible;
    padding: 8px 10px;
  }
  .frame-row {
    flex-wrap: wrap;
    white-space: normal;
    line-height: 2;
  }
  .frame-raw {
    word-break: break-all;
  }
  .hit-head {
    flex-wrap: wrap;
  }
  .hit-conf {
    margin-left: 0;
  }
  :deep(.t-dialog) {
    width: calc(100vw - 24px) !important;
  }
  .ai-report .issue-detail {
    margin-left: 0;
  }
}
.empty-hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
</style>
