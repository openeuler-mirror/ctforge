<template>
  <t-card :bordered="false">
    <template #actions>
      <t-button theme="primary" :loading="loading" @click="fetchLog">刷新</t-button>
    </template>

    <!-- 概览：关键事件计数 -->
    <div class="al-stats">
      <div class="al-stat">
        <div class="al-num">{{ sudoCount }}</div>
        <div class="al-label">提权执行</div>
      </div>
      <div class="al-stat">
        <div class="al-num" :style="{ color: failCount > 0 ? '#D9494B' : undefined }">{{ failCount }}</div>
        <div class="al-label">SSH 失败/无效用户</div>
      </div>
      <div class="al-stat">
        <div class="al-num">{{ recent.length }}</div>
        <div class="al-label">事件总数</div>
      </div>
    </div>

    <t-form layout="inline" style="margin-bottom: 12px">
      <t-form-item label="类型">
        <t-select v-model="filter.kind" style="width: 130px" clearable>
          <t-option v-for="(label, k) in KIND_LABEL" :key="k" :value="k" :label="label" />
        </t-select>
      </t-form-item>
      <t-form-item label="用户">
        <t-input v-model="filter.user" placeholder="按用户名过滤" style="width: 150px" clearable />
      </t-form-item>
    </t-form>

    <t-table :data="shown" :columns="columns" :loading="loading" row-key="time" hover size="small" :max-height="560">
      <template #time="{ row }"
        ><span class="mono">{{ formatTime(row.time) }}</span></template
      >
      <template #kind="{ row }">
        <t-tag :theme="kindTheme(row.kind)" variant="light" size="small">{{ KIND_LABEL[row.kind] || row.kind }}</t-tag>
      </template>
      <template #host="{ row }"
        ><span class="mono">{{ row.host || '-' }}</span></template
      >
      <template #detail="{ row }"
        ><span class="mono detail">{{ row.detail || '-' }}</span></template
      >
    </t-table>

    <t-empty
      v-if="!loading && !recent.length"
      description="暂无认证事件（auth.log/secure 无 sudo/sshd 记录）"
      style="padding: 32px 0"
    />
  </t-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import dayjs from 'dayjs';

import { getAuthLog, type AuthLogEntry } from '@/api/agent';

/**
 * 主机详情「认证日志」：sudo/su/SSH 成功失败/无效用户/会话事件（agent 解析 auth.log/secure）。
 */
const props = defineProps<{ agentId: string }>();

const loading = ref(false);
const recent = ref<AuthLogEntry[]>([]);
const filter = ref({ kind: '', user: '' });

const KIND_LABEL: Record<string, string> = {
  sudo: 'sudo 提权',
  su: 'su 切换',
  ssh_ok: 'SSH 成功',
  ssh_fail: 'SSH 失败',
  ssh_invalid: '无效用户',
  session_open: '会话开启',
  session_close: '会话关闭',
};

const columns = [
  { colKey: 'time', title: '时间', width: 170 },
  { colKey: 'kind', title: '类型', width: 110 },
  { colKey: 'user', title: '用户', width: 130 },
  { colKey: 'host', title: '来源', width: 150 },
  { colKey: 'detail', title: '详情', ellipsis: true },
];

function kindTheme(kind: string): 'warning' | 'success' | 'danger' | 'primary' | 'default' {
  if (kind === 'sudo' || kind === 'su') return 'warning';
  if (kind === 'ssh_ok') return 'success';
  if (kind === 'ssh_fail' || kind === 'ssh_invalid') return 'danger';
  if (kind === 'session_open' || kind === 'session_close') return 'primary';
  return 'default';
}

const sudoCount = computed(() => recent.value.filter((e) => e.kind === 'sudo' || e.kind === 'su').length);
const failCount = computed(() => recent.value.filter((e) => e.kind === 'ssh_fail' || e.kind === 'ssh_invalid').length);

const shown = computed(() =>
  recent.value.filter((e) => {
    if (filter.value.kind && e.kind !== filter.value.kind) return false;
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
    const res = await getAuthLog(aid);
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
.al-stats {
  display: flex;
  gap: 12px;
  margin-bottom: 12px;
}
.al-stat {
  min-width: 130px;
  border: 1px solid var(--td-component-border);
  border-radius: 6px;
  padding: 8px 14px;
  text-align: center;
}
.al-num {
  font-size: 20px;
  font-weight: 600;
}
.al-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.mono {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
}
.detail {
  white-space: nowrap;
}
/* 手机端：统计带四枚横排会溢出卡片，改两行两列；详情列放行换行 */
@media (max-width: 639px) {
  .al-stats {
    flex-wrap: wrap;
  }
  .al-stat {
    flex: 1 1 calc(50% - 6px);
    min-width: 0;
  }
  .detail {
    white-space: normal;
    word-break: break-all;
  }
}
</style>
