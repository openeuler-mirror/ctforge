<template>
  <t-loading :loading="loading">
    <div class="crash">
      <!-- 采集概览：状态统计条 + 采集 / 匹配 / 导出入口 -->
      <t-card :bordered="false" class="head-card">
        <template #title>
          <t-space :size="8" align="center">
            <t-icon name="crash" />
            <span>宕机采集</span>
            <t-tag v-if="res?.stale" theme="warning" variant="outline" size="small">缓存回放（主机离线）</t-tag>
          </t-space>
        </template>
        <template #actions>
          <t-space :size="8" wrap>
            <t-button theme="default" variant="outline" :disabled="!entries.length" @click="exportAll">
              <template #icon><t-icon name="download" /></template>
              导出日志
            </t-button>
            <t-button theme="default" :loading="matching" :disabled="!entries.length" @click="runMatch">匹配知识库</t-button>
            <t-button theme="primary" :loading="loading" @click="fetchLog(true)">重新采集</t-button>
          </t-space>
        </template>
        <div v-if="res" class="stat-grid">
          <div class="stat-cell">
            <div class="stat-head">
              <t-icon name="code" size="16px" class="stat-icon" />
              <span class="stat-title">内核版本</span>
            </div>
            <div class="stat-value mono">{{ res.kernel || '-' }}</div>
          </div>
          <div class="stat-cell">
            <div class="stat-head">
              <t-icon name="time" size="16px" class="stat-icon" />
              <span class="stat-title">采集时间</span>
            </div>
            <div class="stat-value mono">{{ formatMs(res.collected_at) }}</div>
          </div>
          <div class="stat-cell">
            <div class="stat-head">
              <t-icon name="crash" size="16px" class="stat-icon" />
              <span class="stat-title">崩溃现场</span>
            </div>
            <div class="stat-value">{{ res.total }}<span class="stat-unit">处</span></div>
          </div>
          <div class="stat-cell">
            <div class="stat-head">
              <t-icon name="verified" size="16px" class="stat-icon" />
              <span class="stat-title">知识库命中</span>
            </div>
            <div class="stat-value">{{ matchRep ? matchRep.matched : '-' }}<span v-if="matchRep" class="stat-unit">处</span></div>
          </div>
        </div>
        <t-alert v-else-if="fetchErr" theme="error" :close="false">{{ fetchErr }}</t-alert>
        <t-alert v-else-if="!loading" theme="info" :close="false">
          点击「重新采集」从目标主机提取崩溃现场（kdump 转储 / 上一次启动 / 当前启动三源）。
        </t-alert>
      </t-card>

      <!-- 现场列表：每处崩溃一张满宽卡 -->
      <t-card v-for="(e, i) in entries" :key="i" :bordered="false" class="site-card">
        <template #title>
          <t-space :size="8" align="center">
            <span class="site-idx">现场 {{ i + 1 }}</span>
            <t-tag :theme="sourceTheme(e.source)" variant="light" size="small">{{ sourceLabel(e.source) }}</t-tag>
            <span class="mono site-time">{{ formatTime(e.crash_time) }}</span>
          </t-space>
        </template>
        <template #actions>
          <t-tooltip content="导出本现场文本报告">
            <t-button theme="default" variant="text" shape="square" @click="exportSite(i)">
              <template #icon><t-icon name="download" /></template>
            </t-button>
          </t-tooltip>
        </template>

        <!-- 崩溃原因：醒目错误条 -->
        <div v-if="e.panic" class="panic-banner">
          <t-icon name="error-circle" size="16px" class="panic-icon" />
          <span class="mono">{{ e.panic }}</span>
        </div>
        <div v-else class="empty-hint">未提取到 panic 原因行</div>
        <div v-if="e.path" class="path-line mono">转储文件：{{ e.path }}</div>
        <div v-if="e.tainted" class="taint-line mono">
          <t-icon name="info-circle" size="14px" />
          <span>内核污染：{{ e.tainted }}</span>
        </div>

        <!-- Call Trace 帧序列（终端风格，可折叠——核心证据默认展开） -->
        <div v-if="e.frames && e.frames.length" class="section">
          <div class="section-head" @click="toggleFrames(i)">
            <t-icon :name="openFrames[i] ? 'chevron-up' : 'chevron-down'" size="14px" />
            <span>Call Trace</span>
            <span class="section-count">{{ e.frames.length }} 帧</span>
          </div>
          <div v-show="openFrames[i]" class="terminal frames">
            <div v-for="(f, j) in e.frames" :key="j" class="frame-row">
              <span class="frame-idx">#{{ j }}</span>
              <span class="frame-func">{{ f.func }}</span>
              <span class="frame-raw">{{ f.raw.slice(f.func.length) }}</span>
              <span v-if="f.module" class="frame-mod">{{ f.module }}</span>
            </div>
          </div>
        </div>
        <div v-else-if="e.frames === null" class="empty-hint">Call Trace 需升级 Agent 后可见</div>

        <!-- 伴生事件 -->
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

        <!-- 日志原文（终端风格，可折叠） -->
        <div v-if="e.raw_tail" class="section">
          <div class="section-head" @click="toggleTail(i)">
            <t-icon :name="openTails[i] ? 'chevron-up' : 'chevron-down'" size="14px" />
            <span>日志原文</span>
            <span class="section-count">{{ e.raw_tail.split('\n').length }} 行</span>
          </div>
          <pre v-show="openTails[i]" class="terminal raw-tail">{{ e.raw_tail }}</pre>
        </div>

        <!-- 知识库命中 -->
        <div v-if="matchRep && matchRep.reports[i]" class="section">
          <div class="section-head is-static">
            <span>知识库匹配</span>
            <t-link theme="primary" hover="color" size="small" @click="gotoKB">管理知识库</t-link>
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
            <t-space :size="6" wrap>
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
 * 日志原文与 Call Trace 以深色终端块呈现（与命令执行面板同基准），并支持
 * 整包 / 单现场两级文本导出。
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

/* ---------- 日志导出（纯前端 Blob 下载，无需服务端配合） ---------- */

/** 触发浏览器下载一个 UTF-8 文本文件 */
function downloadText(name: string, text: string) {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.style.display = 'none';
  /* 锚点必须挂在文档里再触发点击：游离锚点在部分环境（含 headless 浏览器）
   * 会得到 0 字节下载；blob 读取是异步的，revoke 也要延迟释放 */
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

const stampNow = () => dayjs().format('YYYYMMDD-HHmmss');

/** 单个崩溃现场的完整文本报告（含该现场的匹配结论） */
function siteText(e: CrashLogEntry, i: number, total: number): string {
  const L: string[] = [];
  L.push(`[现场 ${i + 1}/${total}] 来源：${sourceLabel(e.source)}${e.path ? `（${e.path}）` : ''}`);
  L.push(`崩溃时间：${formatTime(e.crash_time)}`);
  if (e.tainted) L.push(`内核污染：${e.tainted}`);
  L.push('');
  L.push('[崩溃原因]');
  L.push(e.panic || '（未提取到 panic 原因行）');
  L.push('');
  if (e.frames === null) {
    L.push('[Call Trace] 需升级 Agent 后可见');
  } else if (e.frames.length) {
    L.push(`[Call Trace，共 ${e.frames.length} 帧]`);
    e.frames.forEach((f, j) => L.push(`  #${j} ${f.raw}${f.module ? ` [${f.module}]` : ''}`));
  }
  if (e.events?.length) {
    L.push('');
    L.push('[伴生事件]');
    e.events.forEach((ev) => L.push(`- ${eventLabel(ev.kind)}：${ev.line}`));
  }
  const rep = matchRep.value?.reports[i];
  if (rep?.hits.length) {
    L.push('');
    L.push('[知识库匹配]');
    rep.hits.forEach((h) => {
      L.push(`- ${h.name}（置信度 ${(h.confidence * 100).toFixed(0)}%，${sevLabel(h.severity)}）`);
      L.push(`  判定依据：${h.reason}`);
      if (h.advice) L.push(`  处置建议：${h.advice}`);
    });
  }
  if (e.raw_tail) {
    L.push('');
    L.push('[日志原文]');
    L.push(e.raw_tail);
  }
  return L.join('\n');
}

/** 导出单个现场：每处崩溃一份文本报告 */
function exportSite(i: number) {
  const e = entries.value[i];
  if (!e) return;
  downloadText(`crash-${props.agentId.slice(0, 8)}-site${i + 1}-${stampNow()}.log`, siteText(e, i, entries.value.length));
}

/** 导出全部：采集头信息 + 全部现场合并为一份文本报告 */
function exportAll() {
  if (!res.value || !entries.value.length) return;
  const L: string[] = [];
  L.push('CTForge 宕机日志导出');
  L.push(`主机 Agent ID：${props.agentId}`);
  if (res.value.kernel) L.push(`内核版本：${res.value.kernel}`);
  L.push(`采集时间：${formatMs(res.value.collected_at)}`);
  L.push(`导出时间：${dayjs().format('YYYY-MM-DD HH:mm:ss')}`);
  L.push(`崩溃现场数：${res.value.total}`);
  if (res.value.stale) L.push('数据来源：缓存回放（主机离线时采集）');
  L.push('');
  entries.value.forEach((e, i) => {
    L.push('='.repeat(64));
    L.push(siteText(e, i, entries.value.length));
    L.push('');
  });
  downloadText(`crash-${props.agentId.slice(0, 8)}-${stampNow()}.log`, L.join('\n'));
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

/* ---- 采集概览：统计条（对齐总览页资源状态卡的栅格基准） ---- */
.head-card :deep(.t-card__body) {
  padding: 20px 24px;
}
.stat-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
}
.stat-cell {
  min-width: 0;
  padding: 2px 20px;
}
.stat-cell:first-child {
  padding-left: 0;
}
.stat-cell:last-child {
  padding-right: 0;
}
.stat-cell + .stat-cell {
  border-left: 1px solid var(--td-component-stroke);
}
.stat-head {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 8px;
}
.stat-icon {
  color: var(--td-text-color-placeholder);
}
.stat-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--td-text-color-secondary);
}
.stat-value {
  font-size: 16px;
  font-weight: 600;
  color: var(--td-text-color-primary);
  font-variant-numeric: tabular-nums;
  word-break: break-all;
}
.stat-value.mono {
  font-size: 13px;
}
.stat-unit {
  margin-left: 4px;
  font-size: 12px;
  font-weight: 400;
  color: var(--td-text-color-placeholder);
}

/* ---- 现场卡 ---- */
.site-idx {
  font-size: 15px;
  font-weight: 600;
}
.site-time {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  font-variant-numeric: tabular-nums;
}
.panic-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  background: var(--td-error-color-1);
  border-left: 3px solid var(--td-error-color);
  border-radius: 4px;
  padding: 10px 12px;
  font-size: 13px;
  color: var(--td-text-color-primary);
  word-break: break-all;
}
.panic-icon {
  color: var(--td-error-color);
  flex-shrink: 0;
  margin-top: 2px;
}
.path-line {
  margin-top: 8px;
  font-size: 12px;
  color: var(--td-text-color-secondary);
  word-break: break-all;
}
.taint-line {
  margin-top: 8px;
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  color: var(--td-warning-color);
  word-break: break-all;
}
.taint-line :deep(.t-icon) {
  flex-shrink: 0;
}

/* ---- 段落小节（Call Trace / 日志原文 / 知识库匹配共用） ---- */
.section {
  margin-top: 14px;
}
.section-head {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  color: var(--td-text-color-secondary);
  margin-bottom: 6px;
  cursor: pointer;
  user-select: none;
}
.section-head :deep(.t-icon) {
  color: var(--td-text-color-placeholder);
}
.section-head.is-static {
  cursor: default;
}
.section-count {
  font-weight: 400;
  color: var(--td-text-color-placeholder);
}

/* ---- 终端块：与命令执行面板同基准（固定深底浅字，亮暗主题都可读） ---- */
.terminal {
  background: #1e1e1e;
  color: #d4d4d4;
  border-radius: 6px;
  padding: 12px;
  font-size: 12px;
  line-height: 1.7;
  overflow: auto;
}
.frames {
  overflow-x: auto;
}
.frame-row {
  display: flex;
  align-items: center;
  gap: 8px;
  white-space: nowrap;
  font-family: 'SF Mono', Consolas, monospace;
}
.frame-idx {
  color: #858585;
  min-width: 34px;
  flex-shrink: 0;
}
.frame-func {
  color: #d7ba7d;
}
.frame-raw {
  color: #9cdcfe;
}
.frame-mod {
  color: #d19a66;
  background: rgba(255, 255, 255, 0.06);
  border-radius: 3px;
  padding: 0 6px;
  flex-shrink: 0;
}
.raw-tail {
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 360px;
  overflow-y: auto;
  margin: 0;
  font-family: 'SF Mono', Consolas, monospace;
}

/* ---- 伴生事件 ---- */
.events {
  margin-top: 14px;
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.event-tag {
  max-width: 100%;
  white-space: normal;
}

/* ---- 知识库命中 ---- */
.hits {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.hit {
  border: 1px solid var(--td-component-border, #e7e7e7);
  border-radius: 6px;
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

/* ---- AI 研判 ---- */
.ai-brief {
  border-left: 3px solid var(--td-brand-color);
  background: var(--td-bg-color-secondarycontainer);
  border-radius: 4px;
  padding: 12px 14px;
}
.ai-brief .ai-summary,
.ai-report .ai-summary {
  font-size: 13px;
  line-height: 1.7;
  color: var(--td-text-color-primary);
  margin: 0 0 8px;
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

.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
.empty-hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}

/* ---- 手机端：统计条两列；帧行折行；弹窗收进视口 ---- */
@media (max-width: 639px) {
  .head-card :deep(.t-card__title-wrapper) {
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
  }
  .stat-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    row-gap: 14px;
  }
  .stat-cell {
    padding: 0 12px;
  }
  .stat-cell:nth-child(odd) {
    padding-left: 0;
    border-left: none;
  }
  .stat-cell:nth-child(even) {
    padding-right: 0;
  }
  .stat-cell:nth-child(n + 3) {
    border-top: 1px solid var(--td-component-stroke);
    padding-top: 14px;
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
  .raw-tail {
    padding: 8px 10px;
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
</style>
