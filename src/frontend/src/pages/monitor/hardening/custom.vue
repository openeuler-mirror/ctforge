<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center" :size="12">
          <!-- 独立页可切换主机；嵌入详情页时主机已绑定，标题由功能视图头提供 -->
          <template v-if="!props.agentId">
            <span>自定义扫描</span>
            <HostSelect v-model="currentAgent" width="min(360px, 100%)" @change="onHostChange" />
          </template>
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-button theme="default" variant="outline" @click="toggleAll">
            {{ allChecked ? '全部取消' : `全选 ${SCAN_ITEMS.length} 项` }}
          </t-button>
          <t-button theme="default" variant="outline" :disabled="!selectedIds.length" @click="selectedIds = []"
            >清空已选</t-button
          >
        </t-space>
      </template>

      <t-alert v-if="hostBrief" theme="success" class="host-bar">
        <template #icon><t-icon name="server" /></template>
        目标主机：<b>{{ hostBrief.remark || hostBrief.hostname }}</b>
        <span class="host-meta">{{ hostBrief.ip }}</span>
        <span v-if="hostBrief.os" class="host-meta">{{ hostBrief.os }} {{ hostBrief.os_version || '' }}</span>
        <t-tag size="small" :theme="hostBrief.online ? 'success' : 'danger'" variant="light">
          {{ hostBrief.online ? '在线' : '离线' }}
        </t-tag>
      </t-alert>

      <t-alert theme="info" class="hint">
        <template #icon><t-icon name="set-bar" /></template>
        主机选择支持按主机名 / 备注 / IP 检索（适配万台规模，无需翻找清单）；
        按分类勾选本次要执行的扫描项，每类支持整类全选；报告与「实时扫描」同款，支持下载。
      </t-alert>

      <div class="cat-grid">
        <div v-for="cat in categories" :key="cat" class="cat-card">
          <div class="cat-head">
            <t-checkbox
              :checked="catChecked(cat)"
              :indeterminate="catIndeterminate(cat)"
              @change="(v: any) => toggleCat(cat, !!v)"
              >{{ cat }}</t-checkbox
            >
            <span class="cat-count" :class="{ active: countSelIn(cat) > 0 }">
              {{ countSelIn(cat) }}/{{ itemsIn(cat).length }}
            </span>
          </div>
          <t-checkbox-group v-model="selectedIds" class="cat-body">
            <t-checkbox v-for="it in itemsIn(cat)" :key="it.id" :value="it.id" :label="it.name" />
          </t-checkbox-group>
        </div>
      </div>

      <div class="scan-bar">
        <span class="scan-bar__count">
          已选 <b>{{ selectedIds.length }}</b> / {{ SCAN_ITEMS.length }} 项
        </span>
        <t-button
          theme="primary"
          size="large"
          :disabled="!currentAgent || !selectedIds.length"
          @click="scanVisible = true"
          >扫描选中项</t-button
        >
      </div>
    </t-card>

    <ScanPanel v-if="scanVisible" :agent-id="currentAgent" :items="selectedItems" :host-label="hostLabel" />
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';

import type { AgentBrief } from '@/api/agent';
import { SCAN_ITEMS } from './scan';
import HostSelect from './HostSelect.vue';
import ScanPanel from './ScanPanel.vue';

// 嵌入主机详情功能视图时由 agentId 指定目标主机（优先于手动选择）
const props = defineProps<{ agentId?: string }>();
const currentAgent = ref(props.agentId || '');
const hostBrief = ref<AgentBrief | null>(null);
const selectedIds = ref<string[]>([]);
const scanVisible = ref(false);

const categories = computed(() => [...new Set(SCAN_ITEMS.map((i) => i.category))]);
const itemsIn = (cat: string) => SCAN_ITEMS.filter((i) => i.category === cat);

const allChecked = computed(() => selectedIds.value.length === SCAN_ITEMS.length);

const selectedItems = computed(() => SCAN_ITEMS.filter((i) => selectedIds.value.includes(i.id)));

const hostLabel = computed(
  () => hostBrief.value?.remark || hostBrief.value?.hostname || currentAgent.value.slice(0, 12),
);

function onHostChange(brief: AgentBrief | null): void {
  hostBrief.value = brief;
  scanVisible.value = false; // 换主机即作废上一次的扫描结果
}

/* 嵌入主机详情页时，父组件切主机会更新 props.agentId（keep-alive 下
 * query 变化不重挂载组件）：同步选择并作废上一次的扫描结果 */
watch(
  () => props.agentId,
  (aid) => {
    if (!aid || aid === currentAgent.value) return;
    currentAgent.value = aid;
    onHostChange(null);
  },
);

function toggleAll(): void {
  selectedIds.value = allChecked.value ? [] : SCAN_ITEMS.map((i) => i.id);
}

function countSelIn(cat: string): number {
  return itemsIn(cat).filter((i) => selectedIds.value.includes(i.id)).length;
}
function catChecked(cat: string): boolean {
  return itemsIn(cat).every((i) => selectedIds.value.includes(i.id));
}
function catIndeterminate(cat: string): boolean {
  const n = countSelIn(cat);
  return n > 0 && n < itemsIn(cat).length;
}
function toggleCat(cat: string, checked: boolean): void {
  const ids = new Set(itemsIn(cat).map((i) => i.id));
  selectedIds.value = SCAN_ITEMS.filter((i) => (ids.has(i.id) ? checked : selectedIds.value.includes(i.id))).map(
    (i) => i.id,
  );
}

// 勾选变化时，ScanPanel 内部会自动作废上一次的结果（watch items）
</script>

<style scoped>
.host-bar {
  margin-bottom: 12px;
}
.host-meta {
  margin-left: 12px;
  color: var(--td-text-color-secondary);
}
.hint {
  margin-bottom: 16px;
}

.cat-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
  gap: 12px;
}
.cat-card {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--td-component-border);
  border-radius: var(--td-radius-large);
  padding: 12px 16px;
}
.cat-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--td-component-stroke);
  padding-bottom: 8px;
  margin-bottom: 8px;
  font-weight: 500;
}
.cat-count {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  background: var(--td-bg-color-secondarycontainer);
  border-radius: 10px;
  padding: 1px 10px;
}
.cat-count.active {
  color: var(--td-brand-color);
  background: var(--td-brand-color-light);
}
.cat-body :deep(.t-checkbox) {
  display: flex;
  margin-bottom: 6px;
}

.scan-bar {
  position: sticky;
  bottom: 0;
  z-index: 10;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-top: 16px;
  padding: 12px 16px;
  border-top: 1px solid var(--td-component-stroke);
  background: var(--td-bg-color-container);
  border-radius: var(--td-radius-large);
}
.scan-bar__count b {
  color: var(--td-brand-color);
  font-size: 16px;
  margin: 0 2px;
}
</style>
