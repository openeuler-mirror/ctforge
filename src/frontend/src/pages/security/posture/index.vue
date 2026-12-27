<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>安全态势</span>
          <span class="dim">各主机最新安全审计聚合 · 缓存读取</span>
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-button :loading="refreshing" :disabled="loading" @click="onRescan">全量复检</t-button>
          <t-button theme="primary" :loading="loading" @click="fetchPosture">刷新</t-button>
        </t-space>
      </template>

      <t-loading :loading="loading && !posture">
        <!-- 概要条 -->
        <div class="sum-row">
          <div class="sum-cell">
            <span class="sum-num">{{ sm.hosts_total }}</span
            ><span class="sum-label">受管主机</span>
          </div>
          <div class="sum-cell">
            <span class="sum-num">{{ sm.hosts_online }}</span
            ><span class="sum-label">在线</span>
          </div>
          <div class="sum-cell">
            <span class="sum-num">{{ sm.hosts_audited }}</span
            ><span class="sum-label">已巡检</span>
          </div>
          <div class="sum-cell">
            <span
              class="sum-num"
              :class="{ red: sm.hosts_with_fail > 0, green: sm.hosts_with_fail === 0 && sm.hosts_audited > 0 }"
              >{{ sm.hosts_with_fail }}</span
            ><span class="sum-label">存在失败项主机</span>
          </div>
          <div class="sum-cell">
            <span class="sum-num" :class="rateClass">{{ sm.pass_rate }}%</span
            ><span class="sum-label">检查项通过率</span>
          </div>
          <div class="sum-cell">
            <span class="sum-num" :class="{ green: sm.ctforge_running > 0 }">{{ sm.ctforge_running }}</span
            ><span class="sum-label">CTForge 运行</span>
          </div>
        </div>

        <!-- 数据真正到达（posture 非空）才允许宣称「尚无巡检数据」：
             首拉失败时 posture 为 null、汇总回落全 0，不能把加载失败
             渲染成「从未巡检」——那是把网络故障误导成该跑复检了 -->
        <t-alert v-if="posture && sm.hosts_audited === 0" theme="warning" style="margin-bottom: 16px">
          尚无巡检数据：点「全量复检」对所有在线主机跑一次安全审计（合规检查/防火墙/SSH/监听端口），完成后本页自动汇总。
        </t-alert>

        <t-row :gutter="12" class="posture-grid">
          <!-- 检查项分布 -->
          <t-col :span="12">
            <t-card :bordered="false" class="sub-card" header="检查项分布（跨主机）">
              <div v-if="posture && posture.items.length" class="items">
                <div v-for="it in posture.items" :key="it.item" class="item-row">
                  <span class="item-name" :title="it.item">{{ it.item }}</span>
                  <div class="item-bar">
                    <div class="seg pass" :style="{ width: pct(it.pass, it.total) }" />
                    <div class="seg warn" :style="{ width: pct(it.warn, it.total) }" />
                    <div class="seg fail" :style="{ width: pct(it.fail, it.total) }" />
                  </div>
                  <span class="item-nums"
                    ><span class="green">{{ it.pass }}</span> / <span class="orange">{{ it.warn }}</span> /
                    <span class="red">{{ it.fail }}</span></span
                  >
                </div>
              </div>
              <t-empty v-else description="暂无检查数据" />
            </t-card>
          </t-col>
        </t-row>

        <!-- 主机安全表 -->
        <t-card :bordered="false" class="sub-card" header="主机安全摘要（按风险排序）">
          <t-table
            v-if="posture"
            :data="posture.hosts"
            :columns="hostColumns"
            row-key="agent_id"
            size="small"
            hover
            @row-click="goDetail"
          >
            <template #host="{ row }">
              <span class="host-name">{{ row.hostname }}</span>
            </template>
            <template #state="{ row }">
              <!-- 三态与主机列表/CMDB 页一致：待接入 ≠ 离线（局域网发现但尚未接入控制通道） -->
              <t-tag v-if="row.online" theme="success" variant="light" size="small">在线</t-tag>
              <t-tooltip v-else-if="row.discovered" content="局域网发现的主机，尚未接入控制通道">
                <t-tag theme="warning" variant="light" size="small">待接入</t-tag>
              </t-tooltip>
              <t-tag v-else theme="danger" variant="light" size="small">离线</t-tag>
            </template>
            <template #ctforge="{ row }">
              <t-tag :theme="ctforgeTheme(row.ctforge_state)" variant="light" size="small">{{
                ctforgeText(row.ctforge_state)
              }}</t-tag>
            </template>
            <template #counts="{ row }">
              <template v-if="row.audit_at">
                <t-tag theme="success" variant="light" size="small">过 {{ row.pass }}</t-tag>
                <t-tag v-if="row.warn" theme="warning" variant="light" size="small" class="tag-gap"
                  >警 {{ row.warn }}</t-tag
                >
                <t-tag v-if="row.fail" theme="danger" variant="light" size="small" class="tag-gap"
                  >败 {{ row.fail }}</t-tag
                >
              </template>
              <span v-else class="dim">未巡检</span>
            </template>
            <template #fw="{ row }">
              <t-tag
                v-if="row.audit_at"
                :theme="row.firewall_active ? 'success' : 'warning'"
                variant="light"
                size="small"
              >
                {{ row.firewall_active ? '启用' : '未启用' }}
              </t-tag>
              <span v-else>-</span>
            </template>
            <template #ssh="{ row }">
              <template v-if="row.audit_at">
                <t-tag v-if="row.ssh_root_login" theme="danger" variant="light" size="small">root 登录</t-tag>
                <t-tag v-if="row.ssh_password_auth" theme="warning" variant="light" size="small" class="tag-gap"
                  >密码认证</t-tag
                >
                <span v-if="!row.ssh_root_login && !row.ssh_password_auth" class="green">合规</span>
              </template>
              <span v-else>-</span>
            </template>
            <template #at="{ row }">{{ row.audit_at ? formatMs(row.audit_at) : '-' }}</template>
          </t-table>
        </t-card>
      </t-loading>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';
import { useRouter } from 'vue-router';

import { getSecurityPosture, refreshSecurityBaseline, type PostureHost, type SecurityPosture } from '@/api/agent';

const router = useRouter();
const posture = ref<SecurityPosture | null>(null);
const loading = ref(false);
const refreshing = ref(false);

const sm = computed(
  () =>
    posture.value?.summary ?? {
      hosts_total: 0,
      hosts_online: 0,
      hosts_audited: 0,
      hosts_with_fail: 0,
      checks_total: 0,
      pass_rate: 0,
      ctforge_running: 0,
    },
);

const rateClass = computed(() => {
  const r = sm.value.pass_rate;
  if (!sm.value.hosts_audited) return '';
  return r >= 90 ? 'green' : r >= 70 ? 'orange' : 'red';
});

const hostColumns: PrimaryTableCol[] = [
  { colKey: 'host', title: '主机', width: 180, ellipsis: true },
  { colKey: 'state', title: '状态', width: 80 },
  { colKey: 'ctforge', title: 'CTForge', width: 110 },
  { colKey: 'counts', title: '合规检查', width: 200 },
  { colKey: 'fw', title: '防火墙', width: 90 },
  { colKey: 'ssh', title: 'SSH 配置', width: 170 },
  { colKey: 'at', title: '巡检时间', width: 150 },
];

function ctforgeTheme(s?: string): 'success' | 'danger' | 'warning' | 'default' {
  return ({ running: 'success', started: 'warning', failed: 'danger' } as const)[s as 'running'] ?? 'default';
}
function ctforgeText(s?: string) {
  return (
    ({ running: '运行中', started: '启动中', failed: '失败', not_installed: '未安装' } as Record<string, string>)[
      s || ''
    ] || '未知'
  );
}

function pct(n: number, total: number) {
  return total > 0 ? `${(n / total) * 100}%` : '0%';
}
function formatMs(ms: number) {
  return dayjs(ms).format('MM-DD HH:mm');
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

/* 同仪表盘：row-click 回调收 context，解包取行（agent_id 传 undefined 会令详情页残缺） */
function goDetail(ctx: any) {
  const row = (ctx?.row ?? ctx) as PostureHost;
  router.push({ path: '/monitor/detail', query: { agent: row.agent_id, hostname: row.hostname, view: 'security' } });
}

onMounted(fetchPosture);
</script>

<style scoped>
.dim {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}
.green {
  color: var(--td-success-color);
}
.orange {
  color: var(--td-warning-color);
}
.red {
  color: var(--td-error-color);
}

.sum-row {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 16px;
}
.sum-cell {
  flex: 1;
  min-width: 110px;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 12px 8px;
  background: var(--td-bg-color-container);
  border-radius: var(--td-radius-medium);
}
.sum-num {
  font-size: 22px;
  line-height: 30px;
  font-weight: 600;
}
.sum-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}

.sub-card {
  margin-top: 12px;
}
.host-name {
  font-weight: 500;
}
.tag-gap {
  margin-left: 6px;
}

.items {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.item-row {
  display: flex;
  align-items: center;
  gap: 12px;
}
.item-name {
  width: 150px;
  flex: none;
  font-size: 13px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  color: var(--td-text-color-primary);
}
.item-bar {
  flex: 1;
  display: flex;
  height: 8px;
  border-radius: 4px;
  overflow: hidden;
  background: var(--td-bg-color-component);
}
.seg {
  height: 100%;
}
.seg.pass {
  background: var(--td-success-color);
}
.seg.warn {
  background: var(--td-warning-color);
}
.seg.fail {
  background: var(--td-error-color);
}
.item-nums {
  flex: none;
  font-size: 12px;
  color: var(--td-text-color-secondary);
}

/* 手机端：分布卡半宽列改满宽；检查项行字号/标签列收窄防溢出 */
@media (max-width: 639px) {
  .posture-grid :deep(.t-col) {
    flex: 0 0 100% !important;
    max-width: 100% !important;
  }
  .item-name {
    width: 96px;
    font-size: 12px;
  }
  .item-row {
    gap: 8px;
  }
}
</style>
