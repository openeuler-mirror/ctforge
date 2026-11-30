<template>
  <t-select
    :value="modelValue"
    :style="{ width }"
    :options="options"
    :loading="searching"
    :placeholder="placeholder"
    :filter="bypassLocalFilter"
    clearable
    filterable
    :on-search="onSearch"
    @change="onChange"
  />
</template>

<script setup lang="ts">
import { h, onMounted, ref } from 'vue';

import { searchAgents, type AgentBrief } from '@/api/agent';

/**
 * 大规模主机选择器（万台级）：不全量拉取主机清单，
 * 远程检索 /api/agents/search，下拉最多展示 limit 条候选。
 * v-model 为 agent_id；change 事件附带回完整摘要（ip/os/online）。
 */
const props = withDefaults(defineProps<{
  modelValue: string;
  placeholder?: string;
  width?: string;
  /** 下拉最多展示的候选数 */
  limit?: number;
}>(), {
  placeholder: '输入主机名 / 备注 / IP 检索',
  width: '320px',
  limit: 20,
});

const emit = defineEmits<{
  (e: 'update:modelValue', v: string): void;
  (e: 'change', brief: AgentBrief | null): void;
}>();

const searching = ref(false);
const options = ref<Record<string, unknown>[]>([]);
const briefs = new Map<string, AgentBrief>();
let timer: ReturnType<typeof setTimeout> | null = null;
let seq = 0;

function optionLabel(b: AgentBrief): string {
  return b.remark ? `${b.remark}（${b.hostname}）` : b.hostname;
}

/** 双行选项：主行 备注名/主机名，副行 ip · 系统 · 在线状态 */
function optionContent(b: AgentBrief) {
  return () => h('div', { class: 'host-sel-opt' }, [
    h('div', { class: 'host-sel-opt__main' }, optionLabel(b)),
    h('div', { class: 'host-sel-opt__sub' }, [
      h('span', b.ip),
      b.os ? h('span', ` · ${b.os}${b.os_version ? ` ${b.os_version}` : ''}`) : null,
      h('span', { class: `host-sel-opt__state host-sel-opt__state--${b.online ? 'on' : 'off'}` },
        b.online ? '在线' : '离线'),
    ]),
  ]);
}

function toOption(b: AgentBrief): Record<string, unknown> {
  briefs.set(b.agent_id, b);
  return { label: optionLabel(b), value: b.agent_id, content: optionContent(b) };
}

async function doSearch(kw: string): Promise<void> {
  const cur = ++seq;
  searching.value = true;
  try {
    const list = await searchAgents(kw, props.limit);
    if (cur !== seq) return; // 丢弃过期响应
    const opts = list.map(toOption);
    // 已选主机不在本页候选里时补回，避免回显丢失
    if (props.modelValue && !briefs.has(props.modelValue)) {
      const cached = briefs.get(props.modelValue);
      if (cached) opts.unshift(toOption(cached));
    }
    options.value = opts;
  } finally {
    if (cur === seq) searching.value = false;
  }
}

function onSearch(kw: string): void {
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => {
    void doSearch(kw.trim());
  }, 250);
}

function onChange(v: unknown): void {
  const id = (v as string) || '';
  emit('update:modelValue', id);
  emit('change', id ? briefs.get(id) || null : null);
}

/** 关键字命中 ip/os 等非 label 字段时，本地过滤放行（过滤全在服务端完成） */
function bypassLocalFilter(): boolean {
  return true;
}

// 挂载即取首页候选：下拉一打开就有内容，无需先输入
onMounted(() => {
  void doSearch('');
});
</script>

<style>
.host-sel-opt {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 2px 0;
}
.host-sel-opt__main {
  font-weight: 500;
}
.host-sel-opt__sub {
  display: flex;
  gap: 4px;
  align-items: center;
  font-size: 12px;
  color: var(--td-text-color-placeholder);
}
.host-sel-opt__state {
  padding: 0 6px;
  border-radius: 3px;
  font-size: 12px;
  line-height: 18px;
}
.host-sel-opt__state--on {
  color: var(--td-success-color);
  background: var(--td-success-color-1);
}
.host-sel-opt__state--off {
  color: var(--td-error-color);
  background: var(--td-error-color-1);
}
</style>
