<template>
  <div class="event-table">
    <div class="evt-toolbar">
      <t-space align="center" :size="10" style="flex-wrap: wrap">
        <span class="evt-label">
          共 {{ shownEvents.length }} 条<template v-if="truncated">（已达单次读取上限）</template>
        </span>
        <t-select
          v-model="actionFilter"
          size="small"
          style="width: 130px"
          :options="[
            { label: '全部动作', value: '' },
            { label: '封禁 deny', value: 'deny' },
            { label: '放行 allow', value: 'allow' },
          ]"
        />
        <t-checkbox v-model="autoRefresh">自动刷新（10s）</t-checkbox>
        <t-button size="small" variant="outline" :loading="loading" @click="refresh">刷新</t-button>
        <span v-if="errorText" class="evt-error">{{ errorText }}</span>
      </t-space>
    </div>

    <t-table
      v-if="shownEvents.length"
      :data="shownEvents"
      :columns="columns"
      size="small"
      hover
      row-key="idx"
      :max-height="maxHeight"
    >
      <template #module="{ row }">
        <t-tag size="small" variant="outline" theme="primary">{{ row.module }}</t-tag>
      </template>
      <template #action="{ row }">
        <t-tag
          v-if="row.action"
          size="small"
          variant="light"
          :theme="row.action === 'deny' ? 'danger' : row.action === 'allow' ? 'success' : 'default'"
        >{{ row.action === 'deny' ? '封禁' : row.action === 'allow' ? '放行' : row.action }}</t-tag>
        <span v-else class="evt-label">-</span>
      </template>
    </t-table>
    <t-skeleton v-else-if="loading" :row-col="[{ size: 'small' }, { width: '80%' }, { width: '60%' }]" animation="gradient" />
    <t-empty v-else :description="errorText ? '读取失败，稍后自动重试' : emptyText" />
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';

import { ctforgeEventlog } from '@/api/ctforge';
import type { CtforgeEventRecord } from '@/api/ctforge';
import type { PrimaryTableCol } from 'tdesign-vue-next';

// 事件类型标签（与 include/ctforge_event.h enum ctforge_event_type 对应）
const EVENT_TYPE_LABEL: Record<number, string> = {
  1: '文件打开',
  2: '文件删除',
  3: '文件写入',
  4: '进程执行',
  5: '网络连接',
  6: '网络监听',
  7: 'XDP 网络包',
  8: '特权切换',
  9: '进程生命周期',
  10: '内核模块加载',
  11: '配额限制',
  12: '连接接受',
};

interface Props {
  agentId: string;
  /** 模块过滤（空 = 全部模块） */
  module?: string;
  /** 面板是否激活（false 时不轮询不请求，由父级控制挂载可见性） */
  active?: boolean;
  maxHeight?: number;
}

const props = withDefaults(defineProps<Props>(), {
  module: '',
  active: true,
  maxHeight: 420,
});

interface EvtRow {
  idx: number;
  ts: string;
  module: string;
  typeLabel: string;
  action: string;
  pid: number | string;
  uid: number | string;
  ctx: string;
}

const events = ref<EvtRow[]>([]);
const truncated = ref(false);
const loading = ref(false);
const errorText = ref('');
const actionFilter = ref('');
const autoRefresh = ref(true);
let timer: ReturnType<typeof setInterval> | null = null;

const emptyText = computed(() =>
  props.module
    ? `暂无 ${props.module} 事件（模块产生事件后自动显示）`
    : '暂无事件（加载审计/封禁类模块后自动产生）'
);

const columns = computed<PrimaryTableCol[]>(() => {
  const cols: PrimaryTableCol[] = [{ title: '时间', colKey: 'ts', width: 160, ellipsis: true }];
  if (!props.module) cols.push({ title: '模块', colKey: 'module', width: 110, ellipsis: true });
  cols.push(
    { title: '类型', colKey: 'typeLabel', width: 120, ellipsis: true },
    { title: '动作', colKey: 'action', width: 84 },
    { title: 'PID', colKey: 'pid', width: 84 },
    { title: 'UID', colKey: 'uid', width: 76 },
    { title: '内容', colKey: 'ctx', ellipsis: true }
  );
  return cols;
});

const shownEvents = computed(() =>
  actionFilter.value ? events.value.filter((e) => e.action === actionFilter.value) : events.value
);

// JSONL 行 → 表格行（倒序：最新在前）
// 三类记录：eBPF v1（ev）、elf 子进程事件（elf：kind/remote/line）、legacy（msg）
function toRows(recs: CtforgeEventRecord[]): EvtRow[] {
  return recs
    .map((r, i) => {
      let typeLabel = '-';
      let action = '';
      let ctx = r.msg || '';
      if (r.ev) {
        if (r.ev.type) typeLabel = EVENT_TYPE_LABEL[r.ev.type] || `type ${r.ev.type}`;
        action = r.ev.action || '';
        ctx = r.ev.ctx || ctx;
      } else if (r.elf) {
        const kind = String(r.elf.kind || 'event');
        typeLabel = `elf: ${kind}`;
        if (r.elf.action) action = String(r.elf.action);
        const parts = Object.entries(r.elf)
          .filter(([k]) => k !== 'kind')
          .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`);
        if (parts.length) ctx = parts.join(' ');
      }
      return {
        idx: i,
        ts: r.ts || '',
        module: r.module || '',
        typeLabel,
        action,
        pid: (r.ev && r.ev.pid !== undefined ? r.ev.pid : '-') as number | string,
        uid: (r.ev && r.ev.uid !== undefined ? r.ev.uid : '-') as number | string,
        ctx,
      };
    })
    .reverse();
}

async function refresh() {
  if (!props.agentId || loading.value) return;
  /* 调用时捕获目标：切换主机/模块后，在途响应不得写进新目标的
   * 上下文；且 watch 的立即拉取会被 loading 护栏吞掉——过期响应
   * 丢弃后须为新目标补拉一次，否则要等下个轮询 tick */
  const aid = props.agentId;
  const mod = props.module;
  let stale = false;
  loading.value = true;
  try {
    const res = await ctforgeEventlog(aid, 200, mod);
    if (props.agentId !== aid || props.module !== mod) {
      stale = true;
    } else {
      events.value = toRows(res.events || []);
      truncated.value = !!res.truncated;
      errorText.value = '';
    }
  } catch (e: unknown) {
    if (props.agentId !== aid || props.module !== mod) {
      stale = true; // 过期失败同样丢弃
    } else {
      errorText.value = `读取事件失败: ${(e as Error).message}`;
    }
  } finally {
    loading.value = false;
  }
  if (stale && props.active) refresh(); // 为新目标补拉（面板激活时）
}

function stopTimer() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

function startTimer() {
  stopTimer();
  timer = setInterval(() => {
    if (props.active && !loading.value) refresh();
  }, 10000);
}

// 激活/自动开关/目标变化时重置轮询；active 变 true 时立即拉一次
watch(
  () => [props.active, props.agentId, props.module] as const,
  ([active]) => {
    if (active) {
      refresh();
      if (autoRefresh.value) startTimer();
    } else {
      stopTimer();
    }
  },
  { immediate: true }
);

watch(autoRefresh, (v) => {
  if (v && props.active) startTimer();
  else stopTimer();
});

onBeforeUnmount(stopTimer);
</script>

<style scoped>
.evt-toolbar {
  display: flex;
  align-items: center;
  margin-bottom: 8px;
}

.evt-label {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.evt-error {
  color: var(--td-error-color);
  font-size: 12px;
}
</style>
