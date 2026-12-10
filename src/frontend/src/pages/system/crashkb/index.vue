<template>
  <div>
    <!-- 宕机知识库 -->
    <t-card :bordered="false">
      <template #title>
        <t-space :size="8" align="center">
          <t-icon name="crash" />
          <span>宕机知识库</span>
          <t-tag variant="outline" size="small">{{ shown.length }}/{{ patterns.length }} 条 · {{ enabledCount }} 生效</t-tag>
        </t-space>
      </template>
      <template #actions>
        <t-space v-if="canManage" :size="8">
          <t-popconfirm content="恢复出厂知识库将清空自定义条目与停用记录，确定？" @confirm="onReset">
            <t-button theme="default" variant="outline">恢复出厂</t-button>
          </t-popconfirm>
          <t-button theme="primary" @click="openEdit()">新增模式</t-button>
        </t-space>
      </template>
      <t-form layout="inline" style="margin-bottom: 4px">
        <t-form-item label="检索">
          <t-input
            v-model="filterText"
            placeholder="名称 / 关键词 / 函数签名"
            style="width: 220px"
            clearable
          />
        </t-form-item>
        <t-form-item label="严重度">
          <t-select v-model="filterSeverity" style="width: 110px" clearable>
            <t-option value="info" label="提示" />
            <t-option value="warning" label="警告" />
            <t-option value="critical" label="严重" />
          </t-select>
        </t-form-item>
        <t-form-item label="状态">
          <t-select v-model="filterEnabled" style="width: 110px" clearable>
            <t-option :value="true" label="生效中" />
            <t-option :value="false" label="已停用" />
          </t-select>
        </t-form-item>
      </t-form>
      <t-table :data="shown" :columns="columns" row-key="id" hover size="small" :loading="loading">
        <template #name="{ row }">
          <span class="pat-name">{{ row.name }}</span>
          <t-tag v-if="row.builtin" variant="outline" size="small" style="margin-left: 6px">内置</t-tag>
        </template>
        <template #severity="{ row }">
          <t-tag :theme="sevTheme(row.severity)" variant="light" size="small">{{ sevLabel(row.severity) }}</t-tag>
        </template>
        <template #keywords="{ row }">
          <t-tag v-for="k in row.keywords || []" :key="k" variant="outline" size="small" class="clue-tag">{{ k }}</t-tag>
          <span v-if="!(row.keywords || []).length" class="dim">—</span>
        </template>
        <template #funcs="{ row }">
          <t-tag v-for="f in row.funcs || []" :key="f" variant="outline" size="small" theme="primary" class="clue-tag mono">{{ f }}</t-tag>
          <span v-if="!(row.funcs || []).length" class="dim">—</span>
        </template>
        <template #enabled="{ row }">
          <t-switch :model-value="row.enabled" :disabled="!canManage" @change="(v: any) => toggle(row, !!v)" />
        </template>
        <template #op="{ row }">
          <t-space break-line>
            <t-link theme="default" hover="color" @click="viewP = row; showView = true">查看</t-link>
            <t-link v-if="canManage" theme="primary" hover="color" :disabled="row.builtin" @click="openEdit(row)">编辑</t-link>
            <t-link v-if="canManage" theme="danger" hover="color" :disabled="row.builtin" @click="onDel(row)">删除</t-link>
          </t-space>
        </template>
      </t-table>
    </t-card>

    <!-- 模式查看对话框（只读：内置条目处置建议等完整信息） -->
    <t-dialog v-model:visible="showView" header="模式详情" width="560px" :footer="false" :confirm-btn="null">
      <div v-if="viewP" class="view-body">
        <div class="view-row">
          <span class="view-label">名称</span>
          <span class="view-value">
            {{ viewP.name }}
            <t-tag v-if="viewP.builtin" variant="outline" size="small">内置</t-tag>
            <t-tag v-else variant="outline" size="small" theme="primary">自定义</t-tag>
          </span>
        </div>
        <div class="view-row">
          <span class="view-label">严重度</span>
          <span class="view-value"><t-tag :theme="sevTheme(viewP.severity)" variant="light" size="small">{{ sevLabel(viewP.severity) }}</t-tag></span>
        </div>
        <div class="view-row">
          <span class="view-label">消息关键词</span>
          <span class="view-value mono">{{ (viewP.keywords || []).join('\n') || '—' }}</span>
        </div>
        <div class="view-row">
          <span class="view-label">堆栈签名</span>
          <span class="view-value mono">{{ (viewP.funcs || []).join('\n') || '—' }}</span>
        </div>
        <div class="view-row">
          <span class="view-label">处置建议</span>
          <span class="view-value">{{ viewP.advice || '—' }}</span>
        </div>
      </div>
    </t-dialog>

    <!-- 模式编辑对话框 -->
    <t-dialog
      v-model:visible="showEdit"
      :header="editing ? '编辑模式' : '新增模式'"
      width="600px"
      :confirm-btn="{ content: '保存', loading: saving }"
      :on-confirm="save"
    >
      <t-form :data="form" label-width="120px">
        <t-form-item label="名称">
          <t-input v-model="form.name" placeholder="如 XFS 元数据损坏" />
        </t-form-item>
        <t-form-item label="严重度">
          <t-radio-group v-model="form.severity">
            <t-radio value="info">提示</t-radio>
            <t-radio value="warning">警告</t-radio>
            <t-radio value="critical">严重</t-radio>
          </t-radio-group>
        </t-form-item>
        <t-form-item label="消息关键词">
          <t-textarea
            v-model="form.keywordsText"
            placeholder="一行一个，子串匹配（panic/伴生事件/原文尾巴）；任一命中即消息线索命中"
            :autosize="{ minRows: 3, maxRows: 6 }"
          />
        </t-form-item>
        <t-form-item label="堆栈函数签名">
          <t-textarea
            v-model="form.funcsText"
            placeholder="一行一个，与 Call Trace 帧函数名精确匹配；任一命中即堆栈线索命中"
            :autosize="{ minRows: 3, maxRows: 6 }"
          />
        </t-form-item>
        <t-form-item label="处置建议">
          <t-textarea v-model="form.advice" placeholder="命中后展示给运维的处置建议" :autosize="{ minRows: 2, maxRows: 5 }" />
        </t-form-item>
        <t-alert theme="info" :close="false">
          关键词与函数签名至少填一组；两组都填时需同时命中才算强命中（置信度 95%）。
        </t-alert>
      </t-form>
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { MessagePlugin, DialogPlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { getRole } from '@/utils/auth';

import {
  createCrashPattern,
  deleteCrashPattern,
  getCrashPatterns,
  resetCrashPatterns,
  toggleCrashPattern,
  updateCrashPattern,
  type CrashPattern,
} from '@/api/agent';

/**
 * 系统管理「宕机知识库」：内置 + 自定义崩溃模式管理。内置条目可停用
 * 不可删改；自定义条目全量 CRUD。模式 = 消息关键词 + 堆栈函数签名
 * 双线索，双命中强置信。
 */
/** 写操作门槛：与后端 requireOperator 对齐——admin/operator 可管理，viewer 只读 */
const canManage = getRole() === 'admin' || getRole() === 'operator';
const loading = ref(false);
const patterns = ref<CrashPattern[]>([]);
const showEdit = ref(false);
const saving = ref(false);
const editing = ref<CrashPattern | null>(null);
/** 只读查看（内置条目的处置建议等完整信息走这里） */
const showView = ref(false);
const viewP = ref<CrashPattern | null>(null);

const emptyForm = () => ({
  name: '',
  severity: 'warning' as string,
  keywordsText: '',
  funcsText: '',
  advice: '',
});
const form = ref(emptyForm());

const enabledCount = computed(() => patterns.value.filter((p) => p.enabled).length);

/** 检索与过滤：名称/关键词/函数签名子串（大小写不敏感）+ 严重度 + 生效状态 */
const filterText = ref('');
const filterSeverity = ref<string>();
const filterEnabled = ref<boolean>();

const shown = computed(() =>
  patterns.value.filter((p) => {
    if (filterSeverity.value && p.severity !== filterSeverity.value) return false;
    if (filterEnabled.value !== undefined && p.enabled !== filterEnabled.value) return false;
    const q = filterText.value.trim().toLowerCase();
    if (!q) return true;
    const hay = [p.name, ...(p.keywords || []), ...(p.funcs || [])].join('\n').toLowerCase();
    return hay.includes(q);
  }),
);

const columns: PrimaryTableCol[] = [
  { colKey: 'name', title: '模式', width: 220 },
  { colKey: 'severity', title: '严重度', width: 90 },
  { colKey: 'keywords', title: '消息关键词', ellipsis: false },
  { colKey: 'funcs', title: '堆栈签名', ellipsis: false },
  { colKey: 'enabled', title: '生效', width: 80 },
  { colKey: 'op', title: '操作', width: 110 },
];

const SEV_LABEL: Record<string, string> = { info: '提示', warning: '警告', critical: '严重' };
const SEV_THEME: Record<string, 'default' | 'warning' | 'danger'> = {
  info: 'default',
  warning: 'warning',
  critical: 'danger',
};

function sevLabel(s: string): string {
  return SEV_LABEL[s] || s;
}

function sevTheme(s: string): 'default' | 'warning' | 'danger' {
  return SEV_THEME[s] || 'default';
}

async function fetchAll() {
  loading.value = true;
  try {
    patterns.value = await getCrashPatterns();
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载失败');
  } finally {
    loading.value = false;
  }
}

function openEdit(p?: CrashPattern) {
  editing.value = p || null;
  form.value = p
    ? {
        name: p.name,
        severity: p.severity,
        keywordsText: (p.keywords || []).join('\n'),
        funcsText: (p.funcs || []).join('\n'),
        advice: p.advice || '',
      }
    : emptyForm();
  showEdit.value = true;
}

async function save() {
  const keywords = form.value.keywordsText
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
  const funcs = form.value.funcsText
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
  if (!form.value.name.trim()) {
    MessagePlugin.warning('请填写模式名称');
    return;
  }
  if (!keywords.length && !funcs.length) {
    MessagePlugin.warning('消息关键词与堆栈函数签名至少填一组');
    return;
  }
  saving.value = true;
  try {
    const payload = {
      name: form.value.name.trim(),
      severity: form.value.severity,
      keywords,
      funcs,
      advice: form.value.advice.trim(),
    };
    if (editing.value) {
      await updateCrashPattern(editing.value.id, payload);
    } else {
      await createCrashPattern(payload);
    }
    MessagePlugin.success('已保存');
    showEdit.value = false;
    fetchAll();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    saving.value = false;
  }
}

async function toggle(p: CrashPattern, enabled: boolean) {
  try {
    await toggleCrashPattern(p.id, enabled);
    p.enabled = enabled;
    MessagePlugin.success(enabled ? '已启用' : '已停用');
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

function onDel(p: CrashPattern) {
  const dlg = DialogPlugin.confirm({
    header: '删除模式',
    body: `确定删除模式“${p.name}”吗？`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        await deleteCrashPattern(p.id);
        MessagePlugin.success('已删除');
        fetchAll();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
      dlg.destroy();
    },
  });
}

async function onReset() {
  try {
    patterns.value = await resetCrashPatterns();
    MessagePlugin.success('已恢复出厂知识库');
  } catch (e: any) {
    MessagePlugin.error(e.message || '操作失败');
  }
}

onMounted(() => fetchAll());
</script>

<style scoped>
.pat-name {
  font-weight: 600;
}
.clue-tag {
  margin: 0 4px 4px 0;
  max-width: 200px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dim {
  color: var(--td-text-color-placeholder);
}
.view-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.view-row {
  display: flex;
  gap: 12px;
  align-items: flex-start;
}
.view-label {
  flex: 0 0 84px;
  font-size: 13px;
  color: var(--td-text-color-secondary);
  padding-top: 2px;
}
.view-value {
  flex: 1;
  font-size: 13px;
  color: var(--td-text-color-primary);
  white-space: pre-wrap;
  word-break: break-all;
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}

/* 手机端：表格经全局 max-content 方案横向滑动，clue-tag 不再卡 200px */
@media (max-width: 639px) {
  .clue-tag {
    max-width: 140px;
  }
}
</style>
