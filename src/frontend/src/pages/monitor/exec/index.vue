<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>远程命令执行</span>
          <t-select v-model="currentAgent" :options="agentOptions" placeholder="选择主机" style="width: 260px" :loading="loadingAgents" />
        </t-space>
      </template>

      <ExecPanel ref="panelRef" :agent-id="currentAgent" />
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';

import { listAgents } from '@/api/agent';
import ExecPanel from '../detail/ExecPanel.vue';

const route = useRoute();
const currentAgent = ref<string>((route.query.agent as string) || '');
const agents = ref<{ label: string; value: string }[]>([]);
const loadingAgents = ref(false);

const agentOptions = computed(() => agents.value);
const panelRef = ref<InstanceType<typeof ExecPanel>>();

onMounted(async () => {
  loadingAgents.value = true;
  try {
    const list = await listAgents();
    agents.value = list.map((a) => ({
      label: `${a.hostname} (${a.ip})${a.online ? '' : ' [离线]'}`,
      value: a.agent_id,
    }));
    if (!currentAgent.value && agents.value.length) currentAgent.value = agents.value[0].value;
  } finally {
    loadingAgents.value = false;
  }
});
</script>
