<template>
  <div class="meta-config">
    <t-alert v-if="meta?.desc" theme="info" style="margin-bottom: 12px">
      <template #icon><t-icon name="info-circle" /></template>
      {{ meta.desc }}
    </t-alert>

    <!-- ============ 策略管理（policy 型 update 子命令） ============ -->
    <t-card v-if="policyCmd" :bordered="false" title="策略管理" style="margin-bottom: 16px">
      <template #actions>
        <t-space :size="8">
          <t-button size="small" variant="outline" :loading="loadingPolicy" @click="refreshPolicy">
            刷新策略
          </t-button>
          <span class="dim">自动刷新</span>
          <t-switch v-model="policyAuto" />
        </t-space>
      </template>

      <!-- 当前策略表（dump[list]）+ 行级删除 -->
      <template v-if="policyRows.length">
        <t-table :data="policyRows" :columns="policyCols" size="small" hover row-key="_i" :max-height="260">
          <template #op="{ row }">
            <t-link v-if="canRowDel" theme="danger" hover="color" :disabled="running" @click="removeRow(row)">
              删除
            </t-link>
            <span v-else class="dim">-</span>
          </template>
          <template #empty>
            <t-empty size="small" description="（空）" />
          </template>
        </t-table>
      </template>
      <div v-else class="dim" style="padding: 4px 0">
        暂无策略{{ canRowDel ? '，可在下方表单添加' : '；策略按 dev/ino 等内核键存储，删除请在下方表单用对应动作（如「解除」）操作' }}
      </div>
    </t-card>

    <!-- ============ 表单区（每个带 forms 的子命令一张卡） ============ -->
    <t-card
      v-for="cmd in formCmds"
      :key="cmd.name"
      :bordered="false"
      :title="`${cmd.desc || cmd.name}`"
      style="margin-bottom: 16px"
    >
      <t-tabs v-if="cmd.forms && cmd.forms.length > 1" :value="activeForm[cmd.name] || 0">
        <t-tab-panel
          v-for="(f, fi) in cmd.forms"
          :key="fi"
          :value="fi"
          :label="f.title"
        >
          <meta-form-item
            :form="f"
            :values="formValues[cmd.name]?.[fi]"
            :disabled="running"
            @change="(k, v) => setVar(cmd.name, fi, k, v)"
          />
        </t-tab-panel>
      </t-tabs>
      <meta-form-item
        v-else-if="cmd.forms && cmd.forms.length === 1"
        :form="cmd.forms[0]"
        :values="formValues[cmd.name]?.[0]"
        :disabled="running"
        @change="(k, v) => setVar(cmd.name, 0, k, v)"
      />

      <div style="margin-top: 12px">
        <t-space>
          <t-button
            v-if="cmd.forms && cmd.forms.length > 1"
            theme="primary"
            :loading="running"
            @click="submitForm(cmd, activeForm[cmd.name] || 0)"
          >执行「{{ cmd.forms[activeForm[cmd.name] || 0].title }}」</t-button>
          <t-button
            v-else
            theme="primary"
            :loading="running"
            @click="submitForm(cmd, 0)"
          >提交</t-button>
        </t-space>
      </div>
    </t-card>

    <!-- ============ 查看类子命令 ============ -->
    <t-card v-if="reportCmds.length" :bordered="false" title="状态与日志" style="margin-bottom: 16px">
      <t-space :size="8">
        <t-button
          v-for="c in reportCmds"
          :key="c.name"
          size="small"
          variant="outline"
          :loading="runningCmd === c.name"
          @click="runReport(c)"
        >{{ c.desc || c.name }}</t-button>
      </t-space>
    </t-card>

    <!-- 执行结果 -->
    <div v-if="resultText !== null" style="margin-top: 4px">
      <t-divider align="left">{{ resultTitle }}</t-divider>
      <pre class="json-pre">{{ resultText }}</pre>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';

import { ctforgeModCmd } from '@/api/ctforge';
import type { MetaCmd, MetaForm, ModuleMeta } from '@/api/ctforge';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import MetaFormItem from './MetaFormItem.vue';

/* schema 驱动的可视化配置：
 * - policy 型 update → 策略表（dump[list]）+ 行级删除（row→vars + fix）+ 添加表单
 * - 其余带 forms 的子命令 → 动态表单（按 var 类型渲染控件）
 * - report 子命令（dump/log/apply/restore）→ 按钮 + 结果区
 * 提交仍走 ctforgeModCmd（subcmd 拼装），服务端 /api/audit 照常记录 update 变更。 */

interface Props {
  agentId: string;
  module: string;
  meta: ModuleMeta;
}

const props = defineProps<Props>();
const emit = defineEmits<{ (e: 'changed'): void }>();

const running = ref(false);
const runningCmd = ref('');
const resultText = ref<string | null>(null);
const resultTitle = ref('执行结果');

// 策略表
const policyRows = ref<Record<string, unknown>[]>([]);
const loadingPolicy = ref(false);
const policyAuto = ref(true);
let policyTimer: ReturnType<typeof setInterval> | null = null;

const policyCmd = computed<MetaCmd | null>(() =>
  props.meta.cmds.find((c) => c.policy) || null
);
// 策略表列：行键并集（首见顺序）+ 操作列
const policyCols = computed<PrimaryTableCol[]>(() => {
  const keys: string[] = [];
  for (const r of policyRows.value) {
    for (const k of Object.keys(r)) {
      if (k !== '_i' && !keys.includes(k)) keys.push(k);
    }
  }
  const cols: PrimaryTableCol[] = keys.map((k) => ({
    title: k,
    colKey: k,
    ellipsis: true,
  }));
  cols.push({ title: '操作', colKey: 'op', width: 80 });
  return cols;
});
const canRowDel = computed(
  () => !!(policyCmd.value?.policy?.row && Object.keys(policyCmd.value.policy.row).length)
);
const formCmds = computed<MetaCmd[]>(() =>
  props.meta.cmds.filter((c) => c.forms && c.forms.length)
);
const reportCmds = computed<MetaCmd[]>(() =>
  props.meta.cmds.filter((c) => c.report && (!c.forms || !c.forms.length))
);

// 表单状态：cmd.name → form 索引 → var → 值
const formValues = ref<Record<string, Record<number, Record<string, string>>>>({});
const activeForm = ref<Record<string, number>>({});

function initForm(cmd: MetaCmd, fi: number) {
  if (!formValues.value[cmd.name]) formValues.value[cmd.name] = {};
  if (!formValues.value[cmd.name][fi]) {
    const vals: Record<string, string> = {};
    for (const v of cmd.forms![fi].vars) {
      // enum 默认取第一项，其余空串
      vals[v.k] = v.type === 'enum' && v.enum?.length ? v.enum[0].v : '';
    }
    formValues.value[cmd.name][fi] = vals;
  }
}
// meta 变化时初始化全部表单
watch(
  () => props.meta,
  (m) => {
    formValues.value = {};
    activeForm.value = {};
    // 切模块清空上一模块的结果区（在途响应由 runSub 过期丢弃兜底）
    resultText.value = null;
    policyRows.value = [];
    for (const cmd of m.cmds) {
      (cmd.forms || []).forEach((_, fi) => initForm(cmd, fi));
      if ((cmd.forms || []).length > 1) activeForm.value[cmd.name] = 0;
    }
    refreshPolicy();
  },
  { immediate: true }
);

function setVar(cmdName: string, fi: number, k: string, v: string) {
  if (!formValues.value[cmdName]) formValues.value[cmdName] = {};
  if (!formValues.value[cmdName][fi]) formValues.value[cmdName][fi] = {};
  formValues.value[cmdName][fi][k] = v;
}

// 表单 → subcmd：tokens 中 $var 换值，字面量原样，空格分词
function buildSubcmd(f: MetaForm, vals: Record<string, string>): string | null {
  const parts: string[] = [];
  for (const t of f.tokens) {
    if (t.startsWith('$')) {
      const k = t.slice(1);
      const val = (vals[k] || '').trim();
      const varDef = f.vars.find((x) => x.k === k);
      if (!val) {
        if (varDef?.req) {
          MessagePlugin.warning(`请填写「${varDef.label}」`);
          return null;
        }
        continue; // 可空变量缺省跳过
      }
      if (/\s/.test(val)) {
        MessagePlugin.warning(`「${varDef?.label || k}」不能包含空格（子命令按空格分词）`);
        return null;
      }
      parts.push(val);
    } else {
      parts.push(t);
    }
  }
  return parts.length ? parts.join(' ') : '';
}

async function runSub(subcmd: string, title: string): Promise<boolean> {
  /* 调用时捕获目标：切模块后迟到响应不写结果区、不弹提示 */
  const aid = props.agentId;
  const mod = props.module;
  running.value = true;
  try {
    const res = await ctforgeModCmd(aid, mod, subcmd);
    if (props.agentId !== aid || props.module !== mod) return false;
    resultText.value = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
    resultTitle.value = title;
    const code = (res as { code?: number })?.code;
    const msg = (res as { msg?: string })?.msg || '';
    if (typeof code === 'number' && code !== 0) {
      MessagePlugin.error(msg || 'CTForge 返回错误');
      return false;
    }
    MessagePlugin.success(msg || '执行成功');
    return true;
  } catch (e: unknown) {
    if (props.agentId !== aid || props.module !== mod) return false;
    MessagePlugin.error(`执行失败: ${(e as Error).message}`);
    return false;
  } finally {
    running.value = false;
  }
}

async function submitForm(cmd: MetaCmd, fi: number) {
  const f = cmd.forms![fi];
  const vals = formValues.value[cmd.name]?.[fi] || {};
  const args = buildSubcmd(f, vals);
  if (args === null) return;
  const sub = args ? `${cmd.name} ${args}` : cmd.name;
  if (await runSub(sub, `${props.module} ${sub}`)) {
    emit('changed');
    refreshPolicy();
  }
}

// 策略表：dump → meta.policy.list 字段
async function refreshPolicy() {
  if (!policyCmd.value || !props.agentId) return;
  const pol = policyCmd.value.policy!;
  /* 调用时捕获目标：切模块后旧策略行不得写进新模块上下文；
   * meta watch 的立即拉取会被 loadingPolicy 护栏吞掉——过期响应
   * 丢弃后须为新目标补拉一次，否则要等下个 10s tick */
  const aid = props.agentId;
  const mod = props.module;
  let stale = false;
  loadingPolicy.value = true;
  try {
    // policy 数据源固定走 dump
    const res = await ctforgeModCmd(aid, mod, 'dump');
    if (props.agentId !== aid || props.module !== mod) {
      stale = true;
      return;
    }
    const code = (res as { code?: number })?.code;
    if (typeof code === 'number' && code !== 0) return;
    const list = (res as Record<string, unknown>)?.[pol.list];
    policyRows.value = Array.isArray(list) ? (list as Record<string, unknown>[]) : [];
  } catch {
    /* 离线/旧二进制：保持现状 */
  } finally {
    loadingPolicy.value = false;
  }
  if (stale) refreshPolicy(); // 为新目标补拉
}

// 行级删除：row → vars 回填 + fix 注入 → 对应表单 tokens
async function removeRow(row: Record<string, unknown>) {
  const cmd = policyCmd.value!;
  const pol = cmd.policy!;
  const fi = pol.form ?? 0;
  const f = cmd.forms![fi];
  const vals: Record<string, string> = {};
  for (const [rowField, varName] of Object.entries(pol.row || {})) {
    vals[varName] = String(row[rowField] ?? '');
  }
  for (const [k, v] of Object.entries(pol.fix || {})) {
    vals[k] = v;
  }
  const args = buildSubcmd(f, vals);
  if (args === null) return;
  const sub = `${cmd.name} ${args}`;
  if (await runSub(sub, `${props.module} ${sub}`)) {
    emit('changed');
    refreshPolicy();
  }
}

async function runReport(cmd: MetaCmd) {
  runningCmd.value = cmd.name;
  try {
    if (await runSub(cmd.name, `${props.module} ${cmd.name}`)) {
      emit('changed');
      if (policyCmd.value) refreshPolicy();
    }
  } finally {
    runningCmd.value = '';
  }
}

// 策略表自动刷新（10s，仅 policy 型）
watch([policyAuto, () => props.agentId, () => props.module], ([on]) => {
  if (policyTimer) {
    clearInterval(policyTimer);
    policyTimer = null;
  }
  if (on && policyCmd.value) {
    policyTimer = setInterval(() => {
      if (!loadingPolicy.value) refreshPolicy();
    }, 10000);
  }
});

onBeforeUnmount(() => {
  if (policyTimer) clearInterval(policyTimer);
});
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

.dim {
  color: var(--td-text-color-placeholder);
}
</style>
