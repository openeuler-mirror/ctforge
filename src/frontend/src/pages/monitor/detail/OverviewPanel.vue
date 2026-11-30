<template>
  <t-row :gutter="12">
    <!-- 磁盘 IO -->
    <t-col :span="6">
      <t-card title="磁盘 IO" :bordered="false" :loading="loadingIO">
        <t-table :data="diskIO" :columns="ioColumns" row-key="name" size="small" :max-height="280">
          <template #read="{ row }">{{ row.read_kbps >= 1024 ? (row.read_kbps/1024).toFixed(1)+'MB/s' : row.read_kbps.toFixed(0)+'KB/s' }}</template>
          <template #write="{ row }">{{ row.write_kbps >= 1024 ? (row.write_kbps/1024).toFixed(1)+'MB/s' : row.write_kbps.toFixed(0)+'KB/s' }}</template>
          <template #util="{ row }">
            <t-progress :percentage="Math.min(100, Math.round(row.util_pct))" size="small" :label="true" style="width: 80px" />
          </template>
        </t-table>
      </t-card>
    </t-col>
    <!-- 任务执行记录 -->
    <t-col :span="6">
      <t-card title="最近任务" :bordered="false">
        <template #actions><t-link theme="primary" hover="color" @click="$router.push('/security/tasks')">全部</t-link></template>
        <t-table :data="taskRecords" :columns="taskColumns" row-key="started_at" size="small" :max-height="280">
          <template #ok="{ row }"><t-tag :theme="row.ok ? 'success' : 'danger'" variant="light" size="small">{{ row.ok ? '成功' : '失败' }}</t-tag></template>
          <template #time="{ row }">{{ formatMs(row.finished_at) }}</template>
        </t-table>
      </t-card>
    </t-col>
  </t-row>

  <!-- 命令执行 -->
  <t-card title="快速命令" :bordered="false" style="margin-top: 12px">
    <t-form layout="inline" @submit.prevent="onExec">
      <t-form-item label="命令" style="flex: 1">
        <t-input v-model="execCmd" placeholder="如 df -h 或 ps aux | head" style="width: 100%" @enter="onExec" />
      </t-form-item>
      <t-form-item>
        <t-button theme="primary" :loading="executing" :disabled="!agentId || !meta?.online" @click="onExec">执行</t-button>
        <t-button v-if="aiAvailable" theme="default" style="margin-left: 8px" :disabled="!agentId" @click="aiOpen = true">AI 分析</t-button>
      </t-form-item>
    </t-form>
    <div v-if="execResult" class="exec-result" :class="{ failed: !execResult.ok }">
      <pre>{{ execResult.stdout }}{{ execResult.stderr ? '\n' + execResult.stderr : '' }}</pre>
    </div>
  </t-card>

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
                <t-tag :theme="i.level === 'critical' ? 'danger' : i.level === 'warning' ? 'warning' : 'primary'" variant="light" size="small">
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
import { onMounted, onUnmounted, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import {
  aiAnalyze, execCommand, getAIStatus, getDiskIO, listTaskRecords,
  type Agent, type CmdResult, type DiskIODev,
} from '@/api/agent';

/**
 * 主机详情「总览」页签：磁盘 IO、最近任务、快速命令与 AI 健康分析。
 * 指标曲线与主机头部信息由详情页承担，这里只保留总览页独有的板块。
 */
const props = defineProps<{
  agentId: string;
  /** 详情页已加载的主机对象（在线状态） */
  meta?: Agent | null;
}>();

const loadingIO = ref(false);
const diskIO = ref<DiskIODev[]>([]);
const taskRecords = ref<any[]>([]);
const execCmd = ref('');
const executing = ref(false);
const execResult = ref<CmdResult | null>(null);
const aiOpen = ref(false);
const aiAvailable = ref(false);
const aiLoading = ref(false);
const aiResult = ref<any>(null);

let timer: number | undefined;

const ioColumns = [
  { colKey: 'name', title: '设备', width: 100 },
  { colKey: 'read', title: '读', width: 100 },
  { colKey: 'write', title: '写', width: 100 },
  { colKey: 'util', title: '利用率', width: 100 },
];
const taskColumns = [
  { colKey: 'task_name', title: '任务', width: 120, ellipsis: true },
  { colKey: 'ok', title: '结果', width: 70 },
  { colKey: 'time', title: '时间', width: 140 },
];

function formatMs(ms?: number) { return ms ? dayjs(ms).format('MM-DD HH:mm:ss') : '-'; }
function levelText(l: string) {
  const m: Record<string, string> = { critical: '严重', warning: '警告', info: '提示' };
  return m[l] || l;
}

async function fetchAll() {
  if (!props.agentId) return;
  loadingIO.value = true;
  try {
    const [io, tr] = await Promise.all([
      getDiskIO(props.agentId).catch(() => null),
      listTaskRecords(20),
    ]);
    if (io) diskIO.value = io.devices;
    taskRecords.value = tr.filter((r: any) => r.agent_id === props.agentId || r.agent_id === '*');
  } finally {
    loadingIO.value = false;
  }
}

async function onExec() {
  if (!execCmd.value.trim()) return;
  executing.value = true;
  execResult.value = null;
  try {
    execResult.value = await execCommand(props.agentId, execCmd.value, 60);
  } catch (e: any) {
    MessagePlugin.error(e.message || '执行失败');
  } finally {
    executing.value = false;
  }
}

async function runAI() {
  aiLoading.value = true;
  aiResult.value = null;
  try {
    aiResult.value = await aiAnalyze(props.agentId);
  } catch (e: any) {
    MessagePlugin.error(e.message || 'AI 分析失败');
  } finally {
    aiLoading.value = false;
  }
}

watch(() => props.agentId, () => {
  execResult.value = null;
  fetchAll();
});

onMounted(async () => {
  try { aiAvailable.value = (await getAIStatus()).enabled; } catch { aiAvailable.value = false; }
  fetchAll();
  timer = window.setInterval(fetchAll, 10000);
});
onUnmounted(() => window.clearInterval(timer));
</script>

<style scoped>
.exec-result {
  margin-top: 12px;
  background: #1e1e1e;
  color: #d4d4d4;
  padding: 12px;
  border-radius: 6px;
  font-family: monospace;
  font-size: 12px;
  max-height: 300px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.exec-result.failed pre { color: #f48771; }
.ai-summary { font-size: 14px; line-height: 1.8; padding: 8px 0; }
.ai-issue { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
.issue-title { font-weight: 500; flex: 1; }
.issue-metric { font-family: monospace; font-size: 12px; color: var(--td-text-color-placeholder); }
.issue-detail { font-size: 12px; color: var(--td-text-color-secondary); margin-left: 4px; }
.ai-suggests { padding-left: 20px; } .ai-suggests li { margin-bottom: 6px; line-height: 1.6; }
h4 { margin: 16px 0 8px; font-size: 14px; font-weight: 600; }
</style>
