<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>合规基线</span>
          <span class="dim">检查项 × 主机 矩阵 · 与安全态势同源</span>
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-button :loading="refreshing" :disabled="loading" @click="onRescan">全量复检</t-button>
          <t-button theme="primary" :loading="loading" @click="fetchPosture">刷新</t-button>
        </t-space>
      </template>

      <t-loading :loading="loading && !posture">
        <t-alert v-if="posture && auditedHosts.length === 0" theme="warning">
          尚无巡检数据：点「全量复检」对所有在线主机跑一次安全审计，完成后此处呈现检查项 × 主机矩阵。
        </t-alert>

        <template v-else>
          <!-- 图例 -->
          <div class="legend">
            <span class="lg"><i class="dot pass" />通过</span>
            <span class="lg"><i class="dot warn" />警告</span>
            <span class="lg"><i class="dot fail" />失败</span>
            <span class="lg"><i class="dot none" />未巡检</span>
          </div>

          <!-- 矩阵：行=检查项（合并去重），列=已巡检主机 -->
          <t-table :data="matrixRows" :columns="matrixCols" row-key="item" size="small" hover>
            <template #item="{ row }">
              <span class="item-name" :title="row.item">{{ row.item }}</span>
            </template>
            <template v-for="h in auditedHosts" :key="h.agent_id" #[h.agent_id]="{ row }">
              <t-tooltip :content="cellTip(row[h.agent_id])" placement="top">
                <span class="cell" :class="cellClass(row[h.agent_id])" @click="goHost(h, row[h.agent_id])">
                  {{ cellText(row[h.agent_id]) }}
                </span>
              </t-tooltip>
            </template>
          </t-table>

          <!-- 单机视角：点主机名看该机明细 -->
          <t-card :bordered="false" class="sub-card" header="主机明细">
            <t-radio-group v-model="detailHost" variant="default-filled" size="small">
              <t-radio-button v-for="h in auditedHosts" :key="h.agent_id" :value="h.agent_id">{{ h.hostname }}</t-radio-button>
            </t-radio-group>
            <t-table
              v-if="detailChecks.length"
              :data="detailChecks"
              :columns="detailColumns"
              row-key="item"
              size="small"
              hover
              style="margin-top: 12px"
            >
              <template #status="{ row }">
                <t-tag :theme="statusTheme(row.status)" variant="light" size="small">{{ statusText(row.status) }}</t-tag>
              </template>
              <template #suggest="{ row }">
                <span class="dim">{{ row.suggest || '-' }}</span>
              </template>
            </t-table>
            <t-empty v-else description="该主机暂无巡检数据" />
          </t-card>
        </template>
      </t-loading>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import { useRouter } from 'vue-router';

import { getSecurityPosture, refreshSecurityBaseline, type PostureCheck, type PostureHost, type SecurityPosture } from '@/api/agent';

const router = useRouter();
const posture = ref<SecurityPosture | null>(null);
const loading = ref(false);
const refreshing = ref(false);
const detailHost = ref('');

const auditedHosts = computed<PostureHost[]>(() =>
  (posture.value?.hosts ?? []).filter((h) => h.audit_at && (posture.value?.items_raw?.[h.agent_id]?.length ?? 0) > 0));

// 矩阵行：全部检查项合并去重（按各主机首次出现顺序），行内容为 item → 每主机状态
const matrixRows = computed(() => {
  const items: string[] = [];
  const seen = new Set<string>();
  for (const h of auditedHosts.value) {
    for (const c of posture.value?.items_raw?.[h.agent_id] ?? []) {
      if (!seen.has(c.item)) {
        seen.add(c.item);
        items.push(c.item);
      }
    }
  }
  return items.map((item) => {
    const row: Record<string, string> = { item };
    for (const h of auditedHosts.value) {
      const c = (posture.value?.items_raw?.[h.agent_id] ?? []).find((x) => x.item === item);
      row[h.agent_id] = c ? c.status : 'none';
    }
    return row;
  });
});

const matrixCols = computed<PrimaryTableCol[]>(() => [
  { colKey: 'item', title: '检查项', width: 220, ellipsis: true },
  ...auditedHosts.value.map((h) => ({ colKey: h.agent_id, title: h.hostname, width: 130, align: 'center' as const })),
]);

const detailChecks = computed<PostureCheck[]>(() =>
  detailHost.value ? posture.value?.items_raw?.[detailHost.value] ?? [] : []);

const detailColumns: PrimaryTableCol[] = [
  { colKey: 'item', title: '检查项', ellipsis: true },
  { colKey: 'status', title: '结果', width: 90 },
  { colKey: 'suggest', title: '建议', ellipsis: true },
];

watch(auditedHosts, (hs) => {
  if (hs.length && !hs.some((h) => h.agent_id === detailHost.value)) {
    detailHost.value = hs[0].agent_id;
  }
});

function statusTheme(s: string): 'success' | 'warning' | 'danger' {
  return ({ pass: 'success', warn: 'warning' } as const)[s as 'pass'] ?? 'danger';
}
function statusText(s: string) {
  return ({ pass: '通过', warn: '警告', fail: '失败' } as Record<string, string>)[s] || s;
}
function cellClass(s?: string) {
  return ({ pass: 'c-pass', warn: 'c-warn', fail: 'c-fail' } as Record<string, string>)[s || 'none'] || 'c-none';
}
function cellText(s?: string) {
  return ({ pass: '过', warn: '警', fail: '败' } as Record<string, string>)[s || ''] || '—';
}
function cellTip(s?: string) {
  return ({ pass: '通过', warn: '警告（可优化）', fail: '失败（不合规）' } as Record<string, string>)[s || ''] || '未巡检';
}

async function fetchPosture() {
  loading.value = true;
  try {
    posture.value = await getSecurityPosture();
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载失败');
  } finally {
    loading.value = false;
  }
}

async function onRescan() {
  refreshing.value = true;
  try {
    const r = await refreshSecurityBaseline();
    MessagePlugin.success(`全量复检完成：成功 ${r.ok} 台${r.failed ? `，失败 ${r.failed} 台` : ''}`);
    await fetchPosture();
  } catch (e: any) {
    MessagePlugin.error(e.message || '复检失败');
  } finally {
    refreshing.value = false;
  }
}

// 点矩阵格：有结果的格子跳该主机安全视图
function goHost(h: PostureHost, status?: string) {
  if (!status || status === 'none') return;
  router.push({ path: '/monitor/detail', query: { agent: h.agent_id, hostname: h.hostname, view: 'security' } });
}

onMounted(fetchPosture);
</script>

<style scoped>
.dim { font-size: 12px; color: var(--td-text-color-secondary); }

.legend { display: flex; gap: 16px; margin-bottom: 12px; }
.lg { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--td-text-color-secondary); }
.dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.dot.pass { background: var(--td-success-color); }
.dot.warn { background: var(--td-warning-color); }
.dot.fail { background: var(--td-error-color); }
.dot.none { background: var(--td-bg-color-component-hover); }

.item-name { font-size: 13px; }
.cell {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 34px;
  padding: 1px 10px;
  border-radius: var(--td-radius-default);
  font-size: 12px;
  cursor: pointer;
  user-select: none;
}
.c-pass { background: var(--td-success-color-1); color: var(--td-success-color); }
.c-warn { background: var(--td-warning-color-1); color: var(--td-warning-color); }
.c-fail { background: var(--td-error-color-1); color: var(--td-error-color); }
.c-none { color: var(--td-text-color-placeholder); cursor: default; }

.sub-card { margin-top: 16px; }
</style>
