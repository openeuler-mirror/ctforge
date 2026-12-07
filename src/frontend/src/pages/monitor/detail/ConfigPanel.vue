<template>
  <div>
    <t-alert theme="info" style="margin-bottom: 16px">
      这里修改的是客户端 agent 的运行配置。agent_id / token 不允许远程修改；server_host / server_port 修改后需重启客户端生效。
    </t-alert>

    <t-table :data="rows" :columns="columns" :loading="loading" row-key="key" hover>
      <template #desc="{ row }">
        <span class="desc">{{ row.desc }}</span>
      </template>
      <template #editable="{ row }">
        <t-tag v-if="row.editable" theme="success" variant="light">可修改</t-tag>
        <t-tag v-else theme="default" variant="light">只读</t-tag>
      </template>
      <template #op="{ row }">
        <t-link v-if="row.editable" theme="primary" hover="color" @click="onEdit(row)">修改</t-link>
        <span v-else>-</span>
      </template>
    </t-table>

    <t-dialog v-model:visible="showEdit" :header="`修改 ${editing?.key ?? ''}`" :on-confirm="doSave" :confirm-btn="{ loading: saving }">
      <t-input v-model="editValue" :placeholder="editing?.desc" />
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { getConfig, setConfig } from '@/api/agent';

interface ConfigRow {
  key: string;
  value: string;
  desc: string;
  editable: boolean;
}

const META: Record<string, { desc: string; editable: boolean }> = {
  server_host: { desc: '服务端地址', editable: true },
  server_port: { desc: '服务端端口', editable: true },
  agent_id: { desc: '客户端唯一标识', editable: false },
  name: { desc: '显示名称', editable: true },
  token: { desc: '注册令牌', editable: false },
  metrics_interval: { desc: '指标上报间隔（秒，≥5）', editable: true },
  heartbeat_interval: { desc: '心跳间隔（秒，≥3）', editable: true },
  log_level: { desc: '日志级别 0=debug 1=info 2=warn 3=error', editable: true },
};

/**
 * 客户端配置面板（在线读取/修改 agent 配置并下发）。
 * 壳页面（/ops/config）与主机详情「运维」页签共用。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const config = ref<Record<string, string>>({});
const showEdit = ref(false);
const saving = ref(false);
const editing = ref<ConfigRow | null>(null);
/* 编辑对话框锚定的主机：打开时捕获，确认保存时不再读 live prop，
 * 防止对话框开着切主机后把配置写到新选中的主机上 */
const editAid = ref('');
const editValue = ref('');

const rows = computed<ConfigRow[]>(() => {
  return Object.entries(config.value).map(([key, value]) => ({
    key,
    value,
    desc: META[key]?.desc ?? '',
    editable: META[key]?.editable ?? false,
  }));
});

const columns: PrimaryTableCol[] = [
  { colKey: 'key', title: '配置项', width: 200 },
  { colKey: 'value', title: '当前值', width: 220, ellipsis: true },
  { colKey: 'desc', title: '说明', ellipsis: true },
  { colKey: 'editable', title: '权限', width: 100 },
  { colKey: 'op', title: '操作', width: 100, fixed: 'right' },
];

async function fetchConfig() {
  if (!props.agentId) return;
  /* 捕获发起时的主机：迟到响应（已切主机）直接丢弃，不覆盖新主机配置 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await getConfig(aid);
    if (aid !== props.agentId) return;
    config.value = res;
  } catch (e: any) {
    if (aid !== props.agentId) return;
    MessagePlugin.error(e.message || '读取配置失败');
  } finally {
    if (aid === props.agentId) loading.value = false;
  }
}

function onEdit(row: ConfigRow) {
  editing.value = row;
  editValue.value = row.value;
  editAid.value = props.agentId;
  showEdit.value = true;
}

async function doSave() {
  if (!editing.value) return;
  saving.value = true;
  try {
    await setConfig(editAid.value, editing.value.key, editValue.value);
    MessagePlugin.success('已保存');
    showEdit.value = false;
    fetchConfig();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    saving.value = false;
  }
}

watch(() => props.agentId, () => {
  /* 切主机先清旧配置，避免新数据回来前短暂显示旧主机行 */
  config.value = {};
  fetchConfig();
}, { immediate: true });
defineExpose({ refresh: fetchConfig });
</script>

<style scoped>
.desc {
  color: var(--td-text-color-secondary);
}
</style>
