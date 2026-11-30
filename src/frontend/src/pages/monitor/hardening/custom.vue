<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>自定义扫描</span>
          <t-select
            v-model="currentAgent"
            :options="agentOptions"
            placeholder="选择主机"
            style="width: 260px"
            :loading="loadingAgents"
          />
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-button theme="default" variant="outline" @click="toggleAll">
            {{ allChecked ? '全部取消' : '全选' }}
          </t-button>
          <t-button
            theme="default"
            variant="outline"
            :disabled="!selectedIds.length"
            @click="selectedIds = []"
          >清空已选（{{ selectedIds.length }}）</t-button>
        </t-space>
      </template>

      <t-alert theme="info" style="margin-bottom: 16px">
        <template #icon><t-icon name="set-bar" /></template>
        从下方扫描项清单中勾选本次要执行的内容（按分类分组），选好后点「扫描选中项」；
        报告与「实时扫描」同款，支持下载。
      </t-alert>

      <t-collapse expand-mutex :default-value="['账户与认证']">
        <t-collapse-panel
          v-for="cat in categories"
          :key="cat"
          :value="cat"
          :header="`${cat}（${itemsIn(cat).length} 项）`"
        >
          <template #default>
            <t-checkbox-group v-model="selectedIds">
              <div class="check-grid">
                <t-checkbox
                  v-for="it in itemsIn(cat)"
                  :key="it.id"
                  :value="it.id"
                  :label="it.name"
                />
              </div>
            </t-checkbox-group>
          </template>
        </t-collapse-panel>
      </t-collapse>

      <div style="margin-top: 16px; text-align: center">
        <t-button
          theme="primary"
          size="large"
          :disabled="!currentAgent || !selectedIds.length"
          @click="scanVisible = true"
        >扫描选中项（{{ selectedIds.length }}）</t-button>
      </div>
    </t-card>

    <template v-if="scanVisible">
      <ScanPanel
        :agent-id="currentAgent"
        :items="selectedItems"
        :host-label="hostLabel"
      />
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { listAgents, type Agent } from '@/api/agent';
import { SCAN_ITEMS } from './scan';
import ScanPanel from './ScanPanel.vue';

const currentAgent = ref('');
const agentOptions = ref<{ label: string; value: string }[]>([]);
const loadingAgents = ref(false);
const selectedIds = ref<string[]>([]);
const scanVisible = ref(false);

const categories = computed(() =>
  [...new Set(SCAN_ITEMS.map((i) => i.category))]);
const itemsIn = (cat: string) => SCAN_ITEMS.filter((i) => i.category === cat);

const allChecked = computed(() => selectedIds.value.length === SCAN_ITEMS.length);

const selectedItems = computed(() =>
  SCAN_ITEMS.filter((i) => selectedIds.value.includes(i.id)));

const hostLabel = computed(() => {
  const opt = agentOptions.value.find((o) => o.value === currentAgent.value);
  return opt ? opt.label : currentAgent.value.slice(0, 12);
});

function toggleAll(): void {
  selectedIds.value = allChecked.value ? [] : SCAN_ITEMS.map((i) => i.id);
}

// 勾选变化时，ScanPanel 内部会自动作废上一次的结果（watch items）

onMounted(async () => {
  loadingAgents.value = true;
  try {
    const list: Agent[] = await listAgents();
    agentOptions.value = list
      .filter((a) => a.online)
      .map((a) => ({ label: a.name || a.agent_id, value: a.agent_id }));
  } finally {
    loadingAgents.value = false;
  }
});
</script>

<style scoped>
.check-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 8px 16px;
}
</style>
