<template>
  <div>
    <t-alert theme="info" style="margin-bottom: 16px">
      管理被控主机上的 Linux 系统账户。修改密码、锁定/解锁操作需要 agent 以 root 权限运行。
    </t-alert>

    <t-table :data="users" :columns="columns" :loading="loading" row-key="username" hover size="small" :max-height="600">
      <template #locked="{ row }">
        <t-tag v-if="row.locked" theme="danger" variant="light" size="small">已锁定</t-tag>
        <t-tag v-else theme="success" variant="light" size="small">正常</t-tag>
      </template>
      <template #op="{ row }">
        <t-space break-line>
          <t-link theme="primary" hover="color" @click="onChgPwd(row)">改密</t-link>
          <t-link v-if="row.username !== 'root'" :theme="row.locked ? 'success' : 'warning'" hover="color" @click="onToggleLock(row)">
            {{ row.locked ? '解锁' : '锁定' }}
          </t-link>
        </t-space>
      </template>
    </t-table>

    <!-- 修改密码对话框 -->
    <t-dialog v-model:visible="showPwd" :header="`修改密码：${editing?.username ?? ''}`" :on-confirm="doChgPwd" :confirm-btn="{ loading: saving }">
      <t-alert theme="warning" style="margin-bottom: 12px">
        密码将通过 TLS 加密通道传输到目标主机，执行后不会存储在任何地方。
      </t-alert>
      <t-form :data="pwdForm" label-width="90px">
        <t-form-item label="新密码">
          <t-input v-model="pwdForm.password" type="password" placeholder="至少 6 个字符" />
        </t-form-item>
        <t-form-item label="确认密码">
          <t-input v-model="pwdForm.confirm" type="password" placeholder="再次输入新密码" />
        </t-form-item>
      </t-form>
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue';
import { MessagePlugin, DialogPlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { listSysUsers, changeSysUserPassword, lockSysUser, type SysUser } from '@/api/agent';

/**
 * 系统账户面板（账户列表/改密/锁定解锁）。
 * 壳页面（/ops/sysusers）与主机详情「运维」页签共用。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const saving = ref(false);
const users = ref<SysUser[]>([]);
const showPwd = ref(false);
const editing = ref<SysUser | null>(null);
/* 改密对话框打开时的目标主机：确认时不读 live prop，防止对话框
 * 开着切主机后把新密码改到另一台主机的同名账户上 */
const editingAid = ref('');
const pwdForm = ref({ password: '', confirm: '' });

const columns: PrimaryTableCol[] = [
  { colKey: 'username', title: '用户名', width: 140 },
  { colKey: 'uid', title: 'UID', width: 80 },
  { colKey: 'gid', title: 'GID', width: 80 },
  { colKey: 'home', title: '主目录', width: 180, ellipsis: true },
  { colKey: 'shell', title: 'Shell', width: 140, ellipsis: true },
  { colKey: 'locked', title: '状态', width: 90 },
  { colKey: 'last_login', title: '最近登录', width: 160, ellipsis: true },
  { colKey: 'op', title: '操作', width: 120, fixed: 'right' },
];

async function fetchUsers() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份丢弃，
   * 否则会把新主机的账户表打回旧主机数据 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await listSysUsers(aid);
    if (aid !== props.agentId) return;
    users.value = res;
  } catch (e: any) {
    if (aid !== props.agentId) return; // 迟到的失败同样丢弃，不打扰新主机
    MessagePlugin.error(e.message || '查询失败');
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

function onChgPwd(row: SysUser) {
  editing.value = row;
  editingAid.value = props.agentId;
  pwdForm.value = { password: '', confirm: '' };
  showPwd.value = true;
}

async function doChgPwd() {
  if (!editing.value) return;
  if (pwdForm.value.password !== pwdForm.value.confirm) {
    MessagePlugin.error('两次密码输入不一致');
    return;
  }
  if (pwdForm.value.password.length < 6) {
    MessagePlugin.error('密码至少 6 个字符');
    return;
  }
  saving.value = true;
  try {
    await changeSysUserPassword(editingAid.value, editing.value.username, pwdForm.value.password);
    MessagePlugin.success('密码已修改');
    showPwd.value = false;
  } catch (e: any) {
    MessagePlugin.error(e.message || '修改失败');
  } finally {
    saving.value = false;
  }
}

function onToggleLock(row: SysUser) {
  const target = !row.locked;
  /* 动作锚定打开对话框时的主机：锁错主机的系统账户会把另一台机器
   * 的用户锁在门外 */
  const aid = props.agentId;
  const dlg = DialogPlugin.confirm({
    header: target ? '锁定账户' : '解锁账户',
    body: `确定${target ? '锁定' : '解锁'} ${row.username} 吗？${target ? '该用户将无法登录系统。' : ''}`,
    theme: target ? ('warning' as const) : undefined,
    onConfirm: async () => {
      try {
        await lockSysUser(aid, row.username, target);
        MessagePlugin.success('操作成功');
        fetchUsers();
      } catch (e: any) {
        MessagePlugin.error(e.message || '操作失败');
      }
      dlg.destroy();
    },
  });
}

watch(() => props.agentId, () => {
  /* 切换即清空：旧主机账户行不滞留在表格里 */
  users.value = [];
  fetchUsers();
}, { immediate: true });
defineExpose({ refresh: fetchUsers });
</script>
