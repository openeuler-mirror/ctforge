<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>Docker 管理</span>
          <t-select
            v-model="currentAgent"
            :options="agentOptions"
            placeholder="选择主机"
            style="width: 260px"
            :loading="loadingAgents"
          />
        </t-space>
      </template>

      <DockerPanel ref="panelRef" :agent-id="currentAgent" />
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';

import { listAgents } from '@/api/agent';
import DockerPanel from '../detail/DockerPanel.vue';

const route = useRoute();
const currentAgent = ref<string>((route.query.agent as string) || '');
const agents = ref<{ label: string; value: string }[]>([]);
const loadingAgents = ref(false);

const agentOptions = computed(() => agents.value);
const panelRef = ref<InstanceType<typeof DockerPanel>>();

onMounted(async () => {
  loadingAgents.value = true;
  try {
    const list = await listAgents();
    agents.value = list
      .filter((a) => a.online && a.approval === 'approved')
      .map((a) => ({ label: `${a.hostname} (${a.ip})`, value: a.agent_id }));
    if (!currentAgent.value && agents.value.length) currentAgent.value = agents.value[0].value;
  } finally {
    loadingAgents.value = false;
  }
});
</script>
