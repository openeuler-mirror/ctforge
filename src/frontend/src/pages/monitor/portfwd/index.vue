<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>端口转发</span>
          <t-tooltip content="把被控主机的某个端口映射到服务端机器的端口上。所有流量都走加密控制通道，无需在客户端开防火墙。">
            <t-icon name="help-circle" size="16px" />
          </t-tooltip>
        </t-space>
      </template>

      <!-- 全局视角：?agent= 直达时由面板过滤；无选择器 -->
      <PortFwdPanel ref="panelRef" :agent-id="presetAgent" />
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue';
import { useRoute } from 'vue-router';

import PortFwdPanel from '../detail/PortFwdPanel.vue';

const route = useRoute();
const panelRef = ref<InstanceType<typeof PortFwdPanel>>();

/** 直达主机（?agent=）：面板过滤到该主机，新建转发预选它 */
const presetAgent = computed(() => (route.query.agent as string) || '');
</script>
