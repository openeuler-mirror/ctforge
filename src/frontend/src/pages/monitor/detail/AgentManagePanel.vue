<template>
  <div class="agent-mgr">
    <t-card :bordered="false" title="远程升级">
      <t-descriptions :column="2" style="margin-bottom: 16px">
        <t-descriptions-item label="当前版本">{{ meta?.version ? 'v' + meta.version : '-' }}</t-descriptions-item>
        <t-descriptions-item label="主机状态">
          <t-tag v-if="meta" :theme="meta.online ? 'success' : 'default'" variant="light">
            {{ meta.online ? '在线' : '离线' }}
          </t-tag>
        </t-descriptions-item>
      </t-descriptions>
      <t-alert theme="info" style="margin-bottom: 16px">
        <template #icon><t-icon name="info-circle" /></template>
        从服务端拉取最新版本的 agent 并替换，升级完成后客户端会自动重启，期间主机短暂离线。
      </t-alert>
      <t-space>
        <t-button
          v-if="canUpgrade"
          theme="primary"
          :loading="upgrading"
          :disabled="!meta?.online"
          @click="onUpgrade"
        >远程升级</t-button>
        <span v-if="!meta?.online" class="hint">主机离线，无法下发升级</span>
      </t-space>
    </t-card>

    <t-card :bordered="false" title="远程卸载" class="danger-card">
      <t-alert theme="error" style="margin-bottom: 16px">
        <template #icon><t-icon name="error-circle" /></template>
        将彻底卸载该客户端：
        <br>1. 从主机列表删除该主机
        <br>2. 在客户端主机上删除 agent 二进制与配置文件
        <br>此操作不可恢复！
      </t-alert>
      <t-button
        v-if="canUninstall"
        theme="danger"
        :loading="uninstalling"
        :disabled="!meta?.online"
        @click="onUninstall"
      >远程卸载</t-button>
      <span v-if="!meta?.online" class="hint">主机离线，无法下发卸载</span>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import { DialogPlugin, MessagePlugin } from 'tdesign-vue-next';
import { useRouter } from 'vue-router';

import { http, type Agent } from '@/api/agent';
import { hasPerm } from '@/utils/auth';

/**
 * Agent 管理面板（远程升级/卸载）。
 * 主机详情页功能视图专用；动作通过服务端 API 下发。
 */
const props = defineProps<{ agentId: string; meta: Agent | null }>();
const emit = defineEmits<{ (e: 'refresh'): void }>();

const router = useRouter();
/* 升级与卸载是两个独立权限点（perms.PermUpgrade/PermUninstall），
 * 服务端各自校验，前端按钮也须各按各的权限显隐——此前卸载按钮借用
 * 升级权限门控：有升级权无卸载权者见按钮点了 403，有卸载权无升级
 * 权者反而看不到自己有权操作的入口 */
const canUpgrade = hasPerm('agent.upgrade');
const canUninstall = hasPerm('agent.uninstall');
const upgrading = ref(false);
const uninstalling = ref(false);

/** 远程升级：拉取最新版本 agent 并替换重启 */
async function onUpgrade() {
  /* 动作锚定打开对话框时的主机：确认前切换主机，也不把升级命令
   * 下到当前选中的另一台主机上 */
  const aid = props.agentId;
  const dlg = DialogPlugin.confirm({
    header: `远程升级 · ${props.meta?.hostname || aid}`,
    body: '将从服务端拉取最新版本的 agent 并替换，升级后客户端会自动重启。确认继续？',
    onConfirm: async () => {
      dlg.destroy();
      upgrading.value = true;
      try {
        await http.post(`/agents/${aid}/upgrade`, {});
        MessagePlugin.success('升级命令已下发');
        emit('refresh');
      } catch (e: any) {
        MessagePlugin.error(e.message || '升级失败');
      } finally {
        upgrading.value = false;
      }
    },
  });
}

/** 远程卸载：删列表 + 清客户端文件，不可恢复 */
async function onUninstall() {
  /* 卸载不可恢复：动作锚定打开对话框时的主机，确认前切换主机也
   * 不会把另一台主机卸载掉 */
  const aid = props.agentId;
  const dlg = DialogPlugin.confirm({
    header: `远程卸载 · ${props.meta?.hostname || aid}`,
    body: '此操作将删除该主机并清除客户端上全部 agent 文件，不可恢复！确认继续？',
    theme: 'danger',
    confirmBtn: { content: '确认卸载', theme: 'danger' },
    onConfirm: async () => {
      dlg.destroy();
      uninstalling.value = true;
      try {
        await http.post(`/agents/${aid}/remote-uninstall`, {});
        MessagePlugin.success('卸载命令已下发，客户端将被清除');
        // 主机即将被删除，稍后跳回主机列表
        setTimeout(() => router.push('/monitor/agents'), 2000);
      } catch (e: any) {
        MessagePlugin.error(e.message || '卸载失败');
      } finally {
        uninstalling.value = false;
      }
    },
  });
}
</script>

<style scoped>
.agent-mgr > .t-card + .t-card {
  margin-top: 16px;
}
.danger-card :deep(.t-card__title) {
  color: var(--td-error-color);
}
.hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  margin-left: 8px;
}
</style>
