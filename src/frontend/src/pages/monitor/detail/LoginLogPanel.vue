<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLog">刷新</t-button>
    </template>

    <!-- 概览：成功/失败统计 -->
    <div class="ll-stats">
      <div class="ll-stat">
        <div class="ll-num">{{ okCount }}</div>
        <div class="ll-label">登录成功</div>
      </div>
      <div class="ll-stat">
        <div class="ll-num" :style="{ color: failCount > 0 ? '#D9494B' : undefined }">{{ failCount }}</div>
        <div class="ll-label">登录失败</div>
      </div>
      <div class="ll-stat">
        <div class="ll-num">{{ recent.length }}</div>
        <div class="ll-label">记录总数</div>
      </div>
    </div>

    <t-form layout="inline" style="margin-bottom: 12px">
      <t-form-item label="状态">
        <t-select v-model="filter.status" style="width: 120px" clearable>
          <t-option value="success" label="成功" />
          <t-option value="failed" label="失败" />
        </t-select>
      </t-form-item>
      <t-form-item label="用户">
        <t-input v-model="filter.user" placeholder="按用户名过滤" style="width: 160px" clearable />
      </t-form-item>
    </t-form>

    <t-table :data="shown" :columns="columns" :loading="loading" row-key="time" hover size="small" :max-height="560">
      <template #time="{ row }"
        ><span class="mono">{{ formatTime(row.time) }}</span></template
      >
      <template #status="{ row }">
        <t-tag v-if="row.status === 'success'" theme="success" variant="light" size="small">成功</t-tag>
        <t-tag v-else theme="danger" variant="light" size="small">失败</t-tag>
      </template>
      <template #host="{ row }"
        ><span class="mono">{{ row.host || '-' }}</span></template
      >
    </t-table>

    <t-empty v-if="!loading && !recent.length" description="暂无登录记录（wtmp/btmp 为空）" style="padding: 32px 0" />
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getLoginLog, type LoginLogEntry } from '@/api/agent';

/**
 * 主机详情「登录日志」：wtmp 成功登录 + btmp 失败尝试（最近 400 条，agent 端解析）。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const recent = ref<LoginLogEntry[]>([]);
const filter = ref({ status: '', user: '' });

const columns = [
  { colKey: 'time', title: '时间', width: 170 },
  { colKey: 'status', title: '状态', width: 80 },
  { colKey: 'user', title: '用户', width: 140 },
  { colKey: 'terminal', title: '终端', width: 110 },
  { colKey: 'host', title: '来源', ellipsis: true },
];

const okCount = computed(() => recent.value.filter((e) => e.status === 'success').length);
const failCount = computed(() => recent.value.filter((e) => e.status !== 'success').length);

const shown = computed(() =>
  recent.value.filter((e) => {
    if (filter.value.status && e.status !== filter.value.status) return false;
    if (filter.value.user && !(e.user || '').includes(filter.value.user)) return false;
    return true;
  }),
);

function formatTime(ts: number): string {
  return ts > 0 ? dayjs(ts * 1000).format('YYYY-MM-DD HH:mm:ss') : '-';
}

async function fetchLog() {
  if (!props.agentId) return;
  /* 目标捕获：响应落地前主机可能已切换，迟到的旧主机响应整份
   * 丢弃，否则会把新主机的记录打回旧主机数据 */
  const aid = props.agentId;
  loading.value = true;
  try {
    const res = await getLoginLog(aid);
    if (aid !== props.agentId) return;
    recent.value = res.entries || [];
  } catch {
    /* 拉取失败保留现有展示，由下一次显式刷新重试 */
  } finally {
    /* 旧主机的收尾不得清掉新主机的加载态 */
    if (aid === props.agentId) loading.value = false;
  }
}

watch(() => props.agentId, () => {
  /* 切换即清空：旧主机记录不滞留在表格里 */
  recent.value = [];
  fetchLog();
});
onMounted(() => fetchLog());
</script>

<style scoped>
.ll-stats {
  display: flex;
  gap: 12px;
  margin-bottom: 12px;
}
.ll-stat {
  min-width: 110px;
  border: 1px solid var(--td-component-border);
  border-radius: 6px;
  padding: 8px 14px;
  text-align: center;
}
/* 手机端：统计带横排会溢出卡片，改两行两列 */
@media (max-width: 639px) {
  .ll-stats {
    flex-wrap: wrap;
  }
  .ll-stat {
    flex: 1 1 calc(50% - 6px);
    min-width: 0;
  }
}
.ll-num {
  font-size: 20px;
  font-weight: 600;
}
.ll-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
</style>
