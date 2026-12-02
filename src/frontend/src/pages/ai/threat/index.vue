<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>AI 威胁研判</span>
          <span class="dim">近 24 小时安全异常 × 各主机审计摘要 → 大模型研判</span>
        </t-space>
      </template>
      <template #actions>
        <t-button theme="primary" :loading="loading" :disabled="!aiEnabled" @click="run">开始研判</t-button>
      </template>

      <t-alert v-if="!aiEnabled" theme="warning">
        AI 分析未启用：请先在「系统管理 → 设置」中配置 AI API Key 后使用本功能。
      </t-alert>

      <template v-else>
        <t-alert theme="info" style="margin-bottom: 16px">
          研判窗口为近 24 小时：平台会把各主机上报的安全异常告警（SSH 爆破 / 流量异常 / 客户端异常）与每台主机的安全审计摘要（合规检查、防火墙与 SSH 配置、ctforged 状态）交给大模型，产出整体风险研判与处置建议。通常需要数十秒，请耐心等待。
        </t-alert>

        <t-loading :loading="loading">
          <template v-if="result">
            <h4>研判结论</h4>
            <p class="ai-summary">{{ result.summary }}</p>

            <template v-if="result.issues && result.issues.length">
              <h4>风险项（{{ result.issues.length }}）</h4>
              <t-list>
                <t-list-item v-for="(i, idx) in result.issues" :key="idx">
                  <div class="ai-issue">
                    <t-tag :theme="levelTheme(i.level)" variant="light" size="small">{{ levelText(i.level) }}</t-tag>
                    <span class="issue-title">{{ i.title }}</span>
                    <span v-if="i.metric" class="issue-metric">{{ i.metric }}</span>
                  </div>
                  <div class="issue-detail">{{ i.detail }}</div>
                </t-list-item>
              </t-list>
            </template>

            <template v-if="result.suggests && result.suggests.length">
              <h4>处置建议</h4>
              <ul class="ai-suggests">
                <li v-for="(s, idx) in result.suggests" :key="idx">{{ s }}</li>
              </ul>
            </template>

            <div class="ai-meta">研判时间：{{ formatMs(result.analyzed_at) }}</div>
          </template>
          <t-empty v-else description="点击右上角「开始研判」" />
        </t-loading>
      </template>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import { aiThreatAnalyze, getAIStatus, type AIAnalysis } from '@/api/agent';

const aiEnabled = ref(false);
const loading = ref(false);
const result = ref<AIAnalysis | null>(null);

function levelTheme(l: string): 'danger' | 'warning' | 'primary' {
  return ({ critical: 'danger', warning: 'warning' } as const)[l as 'critical'] ?? 'primary';
}
function levelText(l: string) {
  return ({ critical: '严重', warning: '警告', info: '提示' } as Record<string, string>)[l] || l;
}
function formatMs(ms: number) {
  return dayjs(ms).format('YYYY-MM-DD HH:mm:ss');
}

async function run() {
  loading.value = true;
  result.value = null;
  try {
    result.value = await aiThreatAnalyze();
  } catch (e: any) {
    MessagePlugin.error(e.message || 'AI 研判失败');
  } finally {
    loading.value = false;
  }
}

onMounted(async () => {
  try { aiEnabled.value = (await getAIStatus()).enabled; } catch { aiEnabled.value = false; }
});
</script>

<style scoped>
.dim { font-size: 12px; color: var(--td-text-color-secondary); }

h4 { margin: 16px 0 8px; }
.ai-summary { margin: 0; line-height: 1.8; }
.ai-issue { display: flex; align-items: center; gap: 8px; }
.issue-title { font-weight: 500; }
.issue-metric { font-size: 12px; color: var(--td-text-color-secondary); }
.issue-detail {
  margin-top: 4px;
  font-size: 13px;
  color: var(--td-text-color-secondary);
  line-height: 1.7;
}
.ai-suggests { padding-left: 20px; margin: 0; }
.ai-suggests li { line-height: 1.9; }
.ai-meta { margin-top: 16px; font-size: 12px; color: var(--td-text-color-placeholder); }
</style>
