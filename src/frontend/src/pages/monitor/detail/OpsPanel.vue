<template>
  <div>
    <!-- 重应用整页入口：终端/文件是全屏应用，新标签页打开保留详情页上下文 -->
    <t-card :bordered="false" v-if="canTerminal || canFiles" class="entry-card">
      <div class="entry-row">
        <div v-if="canTerminal" class="entry" :class="{ disabled: !online }" @click="openApp('/ops/terminal')">
          <div class="entry-icon"><t-icon name="terminal" size="26px" /></div>
          <div class="entry-text">
            <div class="entry-title">远程终端</div>
            <div class="entry-desc">{{ online ? 'xterm 全双工持久会话，多标签' : '主机离线' }}</div>
          </div>
        </div>
        <div v-if="canFiles" class="entry" :class="{ disabled: !online }" @click="openApp('/ops/files')">
          <div class="entry-icon"><t-icon name="folder-open" size="26px" /></div>
          <div class="entry-text">
            <div class="entry-title">文件管理</div>
            <div class="entry-desc">{{ online ? '浏览/上传/下载/删除/重命名' : '主机离线' }}</div>
          </div>
        </div>
      </div>
    </t-card>

    <t-tabs v-model="sub" style="margin-top: 16px">
      <t-tab-panel v-if="canServices" value="services" label="系统服务">
        <div v-if="sub === 'services'" class="panel-wrap">
          <ServicesPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
      <t-tab-panel v-if="canPackages" value="packages" label="软件包更新">
        <div v-if="sub === 'packages'" class="panel-wrap">
          <PackagesPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
      <t-tab-panel v-if="canDocker" value="docker" label="Docker">
        <div v-if="sub === 'docker'" class="panel-wrap">
          <DockerPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
      <t-tab-panel v-if="canPortfwd" value="portfwd" label="端口转发">
        <div v-if="sub === 'portfwd'" class="panel-wrap">
          <PortFwdPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
      <t-tab-panel v-if="canSysUsers" value="sysusers" label="系统账户">
        <div v-if="sub === 'sysusers'" class="panel-wrap">
          <SysUsersPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
      <t-tab-panel v-if="canExec" value="exec" label="命令执行">
        <div v-if="sub === 'exec'" class="panel-wrap">
          <ExecPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
      <t-tab-panel v-if="canConfig" value="config" label="客户端配置">
        <div v-if="sub === 'config'" class="panel-wrap">
          <ConfigPanel :agent-id="props.agentId" />
        </div>
      </t-tab-panel>
    </t-tabs>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue';

import { hasPerm } from '@/utils/auth';
import ServicesPanel from './ServicesPanel.vue';
import PackagesPanel from './PackagesPanel.vue';
import DockerPanel from './DockerPanel.vue';
import PortFwdPanel from './PortFwdPanel.vue';
import SysUsersPanel from './SysUsersPanel.vue';
import ExecPanel from './ExecPanel.vue';
import ConfigPanel from './ConfigPanel.vue';

/**
 * 主机详情「运维」页签：选定主机后直接运维。
 * 终端/文件是全屏应用，提供新标签页入口；其余功能内嵌面板子页签。
 * 页签权限与 /ops 菜单一致（perm 对应各 ops 路由 meta.perm）。
 */
const props = defineProps<{ agentId: string; online?: boolean }>();

const canTerminal = hasPerm('agent.terminal');
const canFiles = hasPerm('agent.file.view');
const canServices = hasPerm('agent.service');
const canPackages = hasPerm('agent.pkg');
const canDocker = hasPerm('agent.view');
const canPortfwd = hasPerm('agent.portfwd');
const canSysUsers = hasPerm('agent.sysuser');
const canExec = hasPerm('agent.cmd.exec');
const canConfig = hasPerm('agent.file.edit');

// 默认落在第一个有权限的子页签
const sub = ref<string>(
  canServices ? 'services'
  : canPackages ? 'packages'
  : canDocker ? 'docker'
  : canPortfwd ? 'portfwd'
  : canSysUsers ? 'sysusers'
  : canExec ? 'exec'
  : canConfig ? 'config'
  : 'services'
);

function openApp(path: string) {
  if (!props.online) return;
  window.open(`${path}?agent=${encodeURIComponent(props.agentId)}`, '_blank');
}
</script>

<style scoped>
.entry-card {
  padding: 4px 0;
}
.entry-row {
  display: flex;
  gap: 32px;
  flex-wrap: wrap;
}
.entry {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 14px 20px;
  border: 1px solid var(--td-component-stroke);
  border-radius: 8px;
  cursor: pointer;
  min-width: 260px;
  transition: all 0.2s;
}
.entry:hover {
  border-color: var(--td-brand-color);
  box-shadow: 0 2px 12px rgba(0, 82, 217, 0.12);
}
.entry.disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.entry.disabled:hover {
  border-color: var(--td-component-stroke);
  box-shadow: none;
}
.entry-icon {
  width: 52px;
  height: 52px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 10px;
  background: var(--td-brand-color-light);
  color: var(--td-brand-color);
  flex-shrink: 0;
}
.entry-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.entry-desc {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-top: 4px;
}
.panel-wrap {
  margin-top: 16px;
}
</style>
