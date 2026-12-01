<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>软件包更新</span>
          <t-select v-model="currentAgent" :options="agentOptions" placeholder="选择主机" style="width: 260px" :loading="loadingAgents" />
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-button theme="default" @click="refresh">检查更新</t-button>
        </t-space>
      </template>

      <PackagesPanel ref="panelRef" :agent-id="currentAgent" />
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';

import { listAgents } from '@/api/agent';
import PackagesPanel from '../detail/PackagesPanel.vue';

const route = useRoute();
const currentAgent = ref<string>((route.query.agent as string) || '');
const agents = ref<{ label: string; value: string }[]>([]);
const loadingAgents = ref(false);

const agentOptions = computed(() => agents.value);
const panelRef = ref<InstanceType<typeof PackagesPanel>>();

function refresh() {
  panelRef.value?.refresh();
}

onMounted(async () => {
  loadingAgents.value = true;
  try {
    const list = await listAgents();
    // 默认跳过离线主机
    agents.value = list
      .filter((a) => a.online)
      .map((a) => ({
        label: `${a.hostname} (${a.ip})`,
        value: a.agent_id,
      }));
    if (!currentAgent.value && agents.value.length) currentAgent.value = agents.value[0].value;
  } finally {
    loadingAgents.value = false;
  }
});
</script>
