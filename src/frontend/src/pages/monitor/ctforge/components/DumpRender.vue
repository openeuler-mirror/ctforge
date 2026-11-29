<template>
  <div class="dump-render">
    <template v-if="sections.length">
      <div v-for="sec in sections" :key="sec.title" class="dump-section">
        <t-divider align="left" style="margin: 8px 0">{{ sec.title }}</t-divider>
        <!-- 对象数组 → 表格 -->
        <t-table
          v-if="sec.kind === 'table' && sec.rows.length"
          :data="sec.rows"
          :columns="sec.columns"
          size="small"
          hover
          row-key="_i"
          :max-height="320"
        >
          <template #op="{ row }">
            <span class="mono">{{ row._v }}</span>
          </template>
          <template #empty>
            <t-empty size="small" description="（空）" />
          </template>
        </t-table>
        <!-- 对象数组但为空 -->
        <t-empty v-else-if="sec.kind === 'table'" size="small" description="（空）" />
        <!-- 标量数组 → 标签 -->
        <t-space v-else-if="sec.kind === 'tags'" :size="6" style="flex-wrap: wrap">
          <t-tag v-for="(t, i) in sec.tags" :key="i" variant="outline" theme="default" class="mono">{{
            t
          }}</t-tag>
        </t-space>
        <!-- 键值 → descriptions -->
        <t-descriptions v-else-if="sec.kind === 'kv' && sec.kvs.length" :column="kvColumns" size="small">
          <t-descriptions-item v-for="kv in sec.kvs" :key="kv.k" :label="kv.k">
            <span :class="{ mono: kv.mono }">{{ kv.v }}</span>
          </t-descriptions-item>
        </t-descriptions>
        <!-- 嵌套对象 → 递归 -->
        <dump-render v-else-if="sec.kind === 'nested'" :data="sec.nested" />
      </div>
    </template>
    <t-empty v-else description="（无内容）" />
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue';

import type { PrimaryTableCol } from 'tdesign-vue-next';

// dump 返回 JSON 的泛化渲染器：不依赖每模块 schema——
// 对象数组 → 表格（列取键并集）；标量数组 → 标签；对象 → 键值/嵌套递归；
// 标量 → 单键值。P2 模块 meta 上线后可叠加列标签/格式化。

interface Props {
  data: unknown;
}

const props = defineProps<Props>();

const kvColumns = 3;

type Section =
  | { title: string; kind: 'table'; columns: PrimaryTableCol[]; rows: Record<string, unknown>[] }
  | { title: string; kind: 'tags'; tags: string[] }
  | { title: string; kind: 'kv'; kvs: { k: string; v: string; mono: boolean }[] }
  | { title: string; kind: 'nested'; nested: unknown };

function fmt(v: unknown): string {
  if (v === null || v === undefined) return '-';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

// 键值对：数字/长文本用等宽字体
function toKvs(obj: Record<string, unknown>): { k: string; v: string; mono: boolean }[] {
  return Object.entries(obj).map(([k, v]) => ({
    k,
    v: fmt(v),
    mono: typeof v === 'number' || (typeof v === 'string' && v.length > 24),
  }));
}

// 对象数组 → 列 = 键并集（保持首见顺序）
function toTable(arr: Record<string, unknown>[]): { columns: PrimaryTableCol[]; rows: Record<string, unknown>[] } {
  const keys: string[] = [];
  for (const it of arr) {
    for (const k of Object.keys(it)) {
      if (!keys.includes(k)) keys.push(k);
    }
  }
  const columns: PrimaryTableCol[] = keys.map((k) => ({
    title: k,
    colKey: k,
    ellipsis: true,
  }));
  const rows = arr.map((it, i) => {
    const row: Record<string, unknown> = { _i: i };
    for (const k of keys) row[k] = fmt(it[k]);
    return row;
  });
  return { columns, rows };
}

const sections = computed<Section[]>(() => {
  const d = props.data;
  if (d === null || d === undefined) return [];
  // 数组：对象数组 → 表格，标量数组 → 标签
  if (Array.isArray(d)) {
    if (d.length && d.every((it) => it && typeof it === 'object' && !Array.isArray(it))) {
      const { columns, rows } = toTable(d as Record<string, unknown>[]);
      return [{ title: `列表（${rows.length} 项）`, kind: 'table', columns, rows }];
    }
    return [
      {
        title: `列表（${d.length} 项）`,
        kind: 'tags',
        tags: d.map((it) => fmt(it)),
      },
    ];
  }
  if (typeof d !== 'object') {
    return [{ title: '值', kind: 'kv', kvs: [{ k: '值', v: fmt(d), mono: true }] }];
  }
  // 对象：逐键分派
  const out: Section[] = [];
  const obj = d as Record<string, unknown>;
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v)) {
      if (v.length && v.every((it) => it && typeof it === 'object' && !Array.isArray(it))) {
        const { columns, rows } = toTable(v as Record<string, unknown>[]);
        out.push({ title: k, kind: 'table', columns, rows });
      } else if (v.length && v.every((it) => typeof it !== 'object' || it === null)) {
        out.push({ title: k, kind: 'tags', tags: v.map((it) => fmt(it)) });
      } else if (v.length) {
        // 混合数组：退化为标签（JSON 文本）
        out.push({ title: k, kind: 'tags', tags: v.map((it) => fmt(it)) });
      } else {
        out.push({ title: k, kind: 'tags', tags: [] });
      }
    } else if (v && typeof v === 'object') {
      out.push({ title: k, kind: 'nested', nested: v });
    } else {
      out.push({ title: k, kind: 'kv', kvs: [{ k, v: fmt(v), mono: typeof v === 'number' }] });
    }
  }
  return out;
});
</script>

<style scoped>
.dump-section {
  margin-bottom: 4px;
}

.mono {
  font-family: monospace;
}
</style>
