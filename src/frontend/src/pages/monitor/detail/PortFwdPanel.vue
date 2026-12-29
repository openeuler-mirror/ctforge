<template>
  <div>
    <t-alert theme="info" style="margin-bottom: 16px">
      例：将客户端 <b>192.168.1.10:3306</b> 映射到服务端 <b>127.0.0.1:13306</b>，然后在服务端用
      <code>mysql -h 127.0.0.1 -P 13306</code> 即可访问客户端的 MySQL。
    </t-alert>

    <t-space align="center" style="margin-bottom: 12px">
      <t-button size="small" theme="default" :loading="loading" @click="() => fetchAll()">刷新</t-button>
      <t-button size="small" theme="primary" @click="openCreate">新建转发</t-button>
    </t-space>

    <t-table :data="visibleForwards" :columns="columns" :loading="loading" row-key="id" hover>
      <template #agent="{ row }">{{ row.agent_id }}</template>
      <template #target="{ row }">
        <span class="mono">服务端 {{ row.target_host }}:{{ row.target_port }}</span>
      </template>
      <template #local="{ row }">
        <span class="mono">→ 客户端 {{ row.local_host }}:{{ row.local_port }}</span>
      </template>
      <template #state="{ row }">
        <t-tag :theme="row.active ? 'success' : 'default'" variant="light" size="small">
          {{ row.active ? '活跃' : '已关闭' }}
        </t-tag>
      </template>
      <template #op="{ row }">
        <t-link theme="danger" hover="color" @click="onClose(row)">关闭转发</t-link>
      </template>
    </t-table>

    <!-- 新建转发 -->
    <t-dialog
      v-model:visible="showCreate"
      header="新建端口转发"
      width="560px"
      :on-confirm="doCreate"
      :confirm-btn="{ loading: saving }"
    >
      <t-form :data="form" label-width="110px">
        <!-- 嵌入详情页时主机已绑定（form 预选），不再显示目标主机下拉 -->
        <t-form-item v-if="!props.agentId" label="目标主机">
          <t-select v-model="form.agent_id" :options="agentOptions" placeholder="选择客户端" />
        </t-form-item>
        <t-form-item label="客户端端口">
          <t-input-number v-model="form.local_port" :min="1" :max="65535" placeholder="客户端上要访问的端口，如 3306" />
        </t-form-item>
        <t-form-item label="客户端主机">
          <t-input v-model="form.local_host" placeholder="默认 127.0.0.1（客户端本机）" />
        </t-form-item>
        <t-form-item label="服务端端口">
          <t-input-number v-model="form.target_port" :min="1024" :max="65535" placeholder="服务端监听端口，如 13306" />
        </t-form-item>
        <t-form-item label="服务端监听地址">
          <t-select v-model="form.target_host">
            <t-option value="127.0.0.1" label="127.0.0.1（仅本机访问）" />
            <t-option value="0.0.0.0" label="0.0.0.0（允许其他机器访问）" />
          </t-select>
        </t-form-item>
      </t-form>
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { MessagePlugin, DialogPlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { createPortForward, deletePortForward, listAgents, listPortForwards, type PortForward } from '@/api/agent';
import { useAutoRefresh } from '@/hooks';

/**
 * 端口转发面板（转发列表/新建/关闭）。
 * agentId 为空时展示全局转发；非空时过滤到该主机，新建预选并锁定。
 * 壳页面（/ops/portfwd）与主机详情「运维」页签共用；10s 静默轮询
 * （遮罩仅首轮与手动刷新，共享 hook 管理节拍与后台暂停）。
 */
const props = defineProps<{ agentId?: string }>();

const forwards = ref<PortForward[]>([]);
const agents = ref<{ label: string; value: string }[]>([]);
const loading = ref(false);
const saving = ref(false);
const showCreate = ref(false);
const form = ref({
  agent_id: '',
  local_port: 3306,
  local_host: '127.0.0.1',
  target_port: 13306,
  target_host: '127.0.0.1',
});

let fetched = false; // 首轮标记：遮罩只盖第一次加载，此后轮询静默换数据

const visibleForwards = computed(() =>
  props.agentId ? forwards.value.filter((f) => f.agent_id === props.agentId) : forwards.value,
);
const agentOptions = computed(() => agents.value);

const columns: PrimaryTableCol[] = [
  { colKey: 'agent', title: '客户端', width: 180, ellipsis: true },
  { colKey: 'target', title: '服务端监听', width: 200 },
  { colKey: 'local', title: '转发到客户端', width: 200 },
  { colKey: 'state', title: '状态', width: 90 },
  { colKey: 'created_by', title: '创建人', width: 110 },
  { colKey: 'op', title: '操作', width: 110, fixed: 'right' },
];

async function loadAgents() {
  // 嵌入详情页时主机已绑定，无需主机列表（下拉不渲染）
  if (props.agentId) return;
  const list = await listAgents();
  agents.value = list
    .filter((a) => a.online && a.approval === 'approved')
    .map((a) => ({ label: `${a.hostname} (${a.ip})`, value: a.agent_id }));
}

/**
 * 拉取转发列表。silent=true（轮询通道）：不转 loading、原位静默更新，
 * 表格/按钮不再每 10s 闪一次；手动刷新与操作后回刷走非静默通道，保留反馈。
 */
async function fetchAll(silent = false) {
  const first = !fetched;
  if (first || !silent) loading.value = true;
  try {
    forwards.value = await listPortForwards();
  } catch {
    /* 拉取失败保留现有列表：轮询通道由共享 hook 兜底，手动刷新与
     * 操作后回刷不再产生未处理拒绝，由下一次刷新重试 */
  } finally {
    fetched = true; // 首次尝试即计（含失败）：持续失败时不每拍闪遮罩，静默重试
    if (first || !silent) loading.value = false;
  }
}

function openCreate() {
  form.value = {
    agent_id: props.agentId || '',
    local_port: 3306,
    local_host: '127.0.0.1',
    target_port: 13306,
    target_host: '127.0.0.1',
  };
  showCreate.value = true;
}

async function doCreate() {
  if (!form.value.agent_id || !form.value.local_port || !form.value.target_port) {
    MessagePlugin.warning('请填写完整');
    return;
  }
  saving.value = true;
  try {
    await createPortForward(form.value);
    MessagePlugin.success('转发已创建');
    showCreate.value = false;
    fetchAll();
  } catch (e: any) {
    MessagePlugin.error(e.message || '创建失败');
  } finally {
    saving.value = false;
  }
}

function onClose(row: PortForward) {
  const dlg = DialogPlugin.confirm({
    header: '关闭转发',
    body: `确定关闭 ${row.agent_id} 的 ${row.target_host}:${row.target_port} 转发吗？`,
    theme: 'warning',
    onConfirm: async () => {
      try {
        await deletePortForward(row.id);
        MessagePlugin.success('已关闭');
        fetchAll();
      } catch (e: any) {
        MessagePlugin.error(e.message || '关闭失败');
      }
      dlg.destroy();
    },
  });
}

onMounted(async () => {
  await loadAgents();
});

/** 轮询通道：静默；共享 hook 管节拍（在飞跳拍/后台标签页暂停/失败保留旧数据） */
useAutoRefresh(() => fetchAll(true), 10);
defineExpose({ refresh: fetchAll, openCreate });
</script>

<style scoped>
.mono {
  font-family: monospace;
  font-size: 12px;
}
code {
  background: var(--td-bg-color-container-hover);
  padding: 2px 6px;
  border-radius: 3px;
}
</style>
