<template>
  <div class="host-header">
    <!-- 返回列表：独立一行置于卡片上方——与身份区（备注名/Agent ID）
         彻底拉开，不再挤在同一行里 -->
    <div class="back-row">
      <t-button class="hero-back" variant="text" theme="primary" @click="goBackToList">
        <template #icon><t-icon name="chevron-left" /></template>
        返回列表
      </t-button>
    </div>
    <!-- 身份卡：主机名/状态/可复制 Agent ID（左）+ 动作按钮（右） -->
    <div class="hero-card">
      <div class="hero">
      <div class="hero-main">
        <div class="hero-title">
          <span class="host-name">{{ hostName }}</span>
          <!-- 三态与列表/CMDB/态势页一致：待接入 ≠ 离线（局域网发现但尚未接入控制通道） -->
          <t-tag v-if="agent && agent.online" theme="success" variant="light">在线</t-tag>
          <t-tooltip v-else-if="agent && agent.discovered" content="局域网发现的主机，尚未接入控制通道">
            <t-tag theme="warning" variant="light">待接入</t-tag>
          </t-tooltip>
          <t-tag v-else-if="agent" theme="default" variant="light">离线</t-tag>
        </div>
        <div class="hero-sub">
          <span
            v-if="agent"
            class="id-chip mono"
            :title="`${agent.agent_id}（点击复制）`"
            @click="copyAgentId"
          >
            {{ shortId(agent.agent_id) }}
            <t-icon name="copy" size="12px" />
          </span>
          <template v-if="agent">
            <span class="sep">·</span><span>{{ agent.ip || '-' }}</span>
            <span class="sep">·</span><span>{{ agent.os }} / {{ agent.arch }}</span>
            <span class="sep">·</span><span>v{{ agent.version || '-' }}</span>
          </template>
          <t-skeleton v-if="!agent" :row-col="[{ width: '320px', height: '16px' }]" animation="gradient" />
        </div>
      </div>
      <div class="hero-actions">
        <t-button variant="outline" size="small" @click="emit('remark')">备注</t-button>
        <t-button theme="primary" size="small" :loading="loading" @click="emit('refresh')">刷新</t-button>
      </div>
    </div>

    <!-- 健康磁贴 -->
    <div class="stats">
      <div class="stat">
        <div class="stat-label">内存</div>
        <div class="stat-value">
          {{ fmtKB(agent?.last_metrics?.mem_used_kb) }}
          <span class="stat-total">/ {{ fmtKB(agent?.last_metrics?.mem_total_kb) }}</span>
        </div>
        <t-progress
          class="stat-bar"
          :percentage="pctOf(agent?.last_metrics?.mem_used_kb, agent?.last_metrics?.mem_total_kb)"
          :status="usageStatus(pctOf(agent?.last_metrics?.mem_used_kb, agent?.last_metrics?.mem_total_kb))"
          :label="false"
          size="small"
        />
      </div>
      <div class="stat">
        <div class="stat-label">磁盘</div>
        <div class="stat-value">
          {{ fmtKB(agent?.last_metrics?.disk_used_kb) }}
          <span class="stat-total">/ {{ fmtKB(agent?.last_metrics?.disk_total_kb) }}</span>
        </div>
        <t-progress
          class="stat-bar"
          :percentage="pctOf(agent?.last_metrics?.disk_used_kb, agent?.last_metrics?.disk_total_kb)"
          :status="usageStatus(pctOf(agent?.last_metrics?.disk_used_kb, agent?.last_metrics?.disk_total_kb))"
          :label="false"
          size="small"
        />
      </div>
      <div class="stat">
        <div class="stat-label">运行时长</div>
        <div class="stat-value">{{ fmtUptime(agent?.last_metrics?.uptime_sec) }}</div>
      </div>
      <div class="stat">
        <div class="stat-label">CTForge 状态</div>
        <div class="stat-value">
          <t-tag v-if="!agent" theme="default" variant="light">-</t-tag>
          <t-tag v-else-if="agent.ctforge_state === 'running'" theme="success" variant="light">运行中</t-tag>
          <t-tag v-else-if="agent.ctforge_state === 'started'" theme="success" variant="light">已拉起</t-tag>
          <t-tag v-else-if="agent.ctforge_state === 'failed'" theme="danger" variant="light">拉起失败</t-tag>
          <t-tag v-else-if="agent.ctforge_state === 'not_installed'" theme="warning" variant="light">未安装</t-tag>
          <t-tag v-else theme="default" variant="light">{{ agent.ctforge_state || '未知' }}</t-tag>
        </div>
      </div>
    </div>

    <!-- 时间戳与备用标识 -->
    <div v-if="agent" class="meta">
      <span>上线 {{ fmtTime(agent.online_at) }}</span>
      <span class="sep">·</span>
      <span>最后在线 {{ fmtTime(agent.last_seen) }}</span>
      <template v-if="agent.offline_at">
        <span class="sep">·</span>
        <span>离线 {{ fmtTime(agent.offline_at) }}</span>
      </template>
      <template v-if="agent.machineid && agent.machineid !== agent.agent_id">
        <span class="sep">·</span>
        <span class="mono" :title="agent.machineid">主机标识 {{ shortId(agent.machineid) }}</span>
      </template>
    </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import { useRouter } from 'vue-router';

import type { Agent } from '@/api/agent';

/**
 * 主机详情页头部：身份区（主机名/状态/可复制 Agent ID/IP/系统/版本/动作按钮）
 * + 健康磁贴（内存/磁盘带使用率进度条、运行时长、ctforged 状态）
 * + 时间戳小字行。动作用 emit 抛回父级执行。
 */
const props = defineProps<{
  agent: Agent | null;
  loading?: boolean;
  /** remark/hostname 都缺失时的兜底名（如 URL 携带的 hostname） */
  fallbackName?: string;
}>();

const emit = defineEmits<{
  (e: 'refresh'): void;
  (e: 'remark'): void;
}>();

const router = useRouter();
/** 回主机列表：固定跳转而非 history.back，直达链接打开时也可返回 */
function goBackToList() {
  router.push('/monitor/agents');
}

const hostName = computed(() =>
  props.agent?.remark || props.agent?.hostname || props.fallbackName || shortId(props.agent?.agent_id)
);

/** 长标识截断显示：前 10 + … + 后 6，悬停 title 看全文 */
function shortId(id?: string) {
  if (!id) return '-';
  return id.length > 24 ? `${id.slice(0, 10)}…${id.slice(-6)}` : id;
}

/** http 非安全上下文没有 navigator.clipboard，退化到隐藏 textarea 复制 */
async function copyAgentId() {
  const id = props.agent?.agent_id;
  if (!id) return;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(id);
    } else {
      const ta = document.createElement('textarea');
      ta.value = id;
      ta.style.cssText = 'position:fixed;opacity:0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    MessagePlugin.success('Agent ID 已复制');
  } catch {
    MessagePlugin.error('复制失败');
  }
}

function pctOf(used?: number, total?: number): number {
  if (!used || !total) return 0;
  return Math.min(100, Math.round((used / total) * 100));
}

function usageStatus(p: number): 'warning' | 'error' | undefined {
  if (p >= 90) return 'error';
  if (p >= 70) return 'warning';
  return undefined;
}

function fmtTime(v?: number | string) {
  if (!v) return '-';
  const d = new Date(typeof v === 'number' ? (v > 1e12 ? v : v * 1000) : v);
  if (isNaN(d.getTime())) return '-';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fmtUptime(sec?: number) {
  if (!sec) return '-';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d}天${h}时` : h ? `${h}时${m}分` : `${m}分`;
}

function fmtKB(kb?: number) {
  if (kb == null) return '-';
  if (kb > 1024 * 1024) return (kb / 1024 / 1024).toFixed(1) + ' GB';
  if (kb > 1024) return (kb / 1024).toFixed(0) + ' MB';
  return kb + ' KB';
}
</script>

<style scoped>
/* 纯包裹层：返回行浮在页面上，卡片视觉移到 hero-card */
.host-header {
  display: block;
}
/* 返回列表独立行：与下方身份卡拉开 12px，文本链接风格与页内
 * 「返回主机详情」一致（同页同导航语义，同一视觉语言） */
.back-row {
  margin: 0 0 12px;
}
.hero-back {
  padding-left: 0;
}
.hero-card {
  padding: 20px 24px 16px;
  background: var(--td-bg-color-container);
  border: 1px solid var(--td-component-stroke);
  border-radius: 8px;
}
.hero {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-wrap: wrap;
}
.hero-main {
  /* 两段布局（身份/动作）：动作区始终贴右 */
  flex: 1 1 auto;
  min-width: 260px;
}
.hero-title {
  display: flex;
  align-items: center;
  gap: 10px;
}
.host-name {
  font-size: 20px;
  font-weight: 600;
  color: var(--td-text-color-primary);
  line-height: 28px;
}
.hero-sub {
  margin-top: 8px;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 13px;
  color: var(--td-text-color-secondary);
}
.id-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 4px;
  background: var(--td-bg-color-secondarycontainer);
  color: var(--td-text-color-primary);
  cursor: pointer;
  transition: color 0.2s;
}
.id-chip:hover {
  color: var(--td-brand-color);
}
.mono {
  font-family: Menlo, Monaco, monospace;
  font-size: 12px;
}
.sep {
  color: var(--td-text-color-placeholder);
}
.hero-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-top: 16px;
}
.stat {
  padding: 12px 16px;
  background: var(--td-bg-color-secondarycontainer);
  border-radius: 8px;
}
.stat-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.stat-value {
  margin-top: 4px;
  font-size: 15px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.stat-total {
  font-size: 12px;
  font-weight: 400;
  color: var(--td-text-color-secondary);
}
.stat-bar {
  margin-top: 8px;
}
.meta {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px dashed var(--td-component-stroke);
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
</style>
