<template>
  <div class="raw-cmd-box">
    <t-form layout="inline" @submit.prevent>
      <t-form-item label="子命令">
        <t-input
          v-model="cmd"
          placeholder="如: update /etc/passwd 1"
          style="width: min(380px, 100%)"
          :disabled="running"
          @enter="run"
        />
      </t-form-item>
      <t-form-item>
        <t-button theme="primary" :loading="running" @click="run">执行</t-button>
      </t-form-item>
    </t-form>
    <t-space style="margin-top: 4px">
      <t-button
        v-for="q in ['help', 'dump', 'log']"
        :key="q"
        size="small"
        variant="outline"
        :disabled="running"
        @click="runQuick(q)"
        >{{ q }}</t-button
      >
    </t-space>
    <div v-if="history.length" style="margin-top: 8px">
      <t-space :size="6" align="center">
        <span class="hist-label">历史：</span>
        <t-tag
          v-for="h in history"
          :key="h"
          theme="default"
          variant="outline"
          style="cursor: pointer"
          @click="runQuick(h)"
          >{{ h.length > 40 ? h.slice(0, 40) + '…' : h }}</t-tag
        >
      </t-space>
    </div>
    <div v-if="resultText !== null" style="margin-top: 12px">
      <t-divider align="left">{{ resultTitle }}</t-divider>
      <pre class="json-pre">{{ resultText }}</pre>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';

import { ctforgeModCmd } from '@/api/ctforge';
import { MessagePlugin } from 'tdesign-vue-next';

/* 原子命令模式（schema 不可用时的兜底，MetaConfig「高级」折叠内复用）：
 * 输入任意子命令直发 ctforged；help/dump/log 快捷键；历史按模块记忆。 */

interface Props {
  agentId: string;
  module: string;
}

const props = defineProps<Props>();
const emit = defineEmits<{ (e: 'changed'): void }>();

const cmd = ref('');
const running = ref(false);
const resultText = ref<string | null>(null);
const resultTitle = ref('执行结果');

const HISTORY_KEY = 'ctforge-modcmd-history';
const allHistory = ref<Record<string, string[]>>(loadHistory());
const history = computed(() => allHistory.value[props.module] || []);

function loadHistory(): Record<string, string[]> {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY) || '{}');
  } catch {
    return {};
  }
}
function remember(subcmd: string) {
  const list = allHistory.value[props.module] || [];
  const idx = list.indexOf(subcmd);
  if (idx >= 0) list.splice(idx, 1);
  list.unshift(subcmd);
  if (list.length > 8) list.length = 8;
  allHistory.value[props.module] = list;
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(allHistory.value));
  } catch {
    /* 存储不可用时静默 */
  }
}

async function run() {
  if (running.value) return;
  const sub = cmd.value.trim();
  if (!props.agentId || !props.module || !sub) return;
  /* 调用时捕获模块与主机：切模块会清空结果区，已发出请求的响应
   * 不得再写进新模块的上下文（结果/标题/历史/提示全部作废） */
  const aid = props.agentId;
  const mod = props.module;
  running.value = true;
  try {
    const res = await ctforgeModCmd(aid, mod, sub);
    if (props.module !== mod || props.agentId !== aid) return;
    resultText.value = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
    resultTitle.value = `${mod} ${sub}`;
    remember(sub);
    const code = (res as { code?: number })?.code;
    const msg = (res as { msg?: string })?.msg || '';
    if (typeof code === 'number' && code !== 0) {
      MessagePlugin.error(msg || 'CTForge 返回错误');
    } else {
      MessagePlugin.success(msg || '执行成功');
      emit('changed');
    }
  } catch (e: unknown) {
    if (props.module !== mod || props.agentId !== aid) return;
    MessagePlugin.error(`执行失败: ${(e as Error).message}`);
  } finally {
    running.value = false;
  }
}

async function runQuick(q: string) {
  cmd.value = q;
  await run();
}

// 切模块清空结果
watch(
  () => props.module,
  () => {
    resultText.value = null;
    cmd.value = '';
  },
);
</script>

<style scoped>
.json-pre {
  background: var(--td-bg-color-page);
  border-radius: 6px;
  padding: 12px;
  margin: 0;
  font-size: 12px;
  line-height: 1.6;
  max-height: 320px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}

.hist-label {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}
</style>
