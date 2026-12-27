<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <!-- 独立页可切换主机；嵌入详情页时主机已绑定，标题由功能视图头提供 -->
          <template v-if="!props.agentId">
            <span>入侵检测</span>
            <HostSelect v-model="currentAgent" width="360px" @change="onAgentChange" />
          </template>
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-tag v-if="daemonState" :theme="daemonState === 'running' ? 'success' : 'danger'" variant="light">
            CTForge {{ daemonState }}
          </t-tag>
          <t-button theme="warning" v-if="canDeploy" :loading="deploying" @click="onDeploy">部署 CTForge</t-button>
        </t-space>
      </template>

      <t-alert theme="info" style="margin-bottom: 16px">
        <template #icon><t-icon name="info-circle" /></template>
        通过 CTForge 代理管理目标主机上的 CTForge 守护进程：模块目录（加载/卸载/详情）、
        实时事件流、限时规则与日志查看。模块详情（配置/状态/事件/日志）仅对已加载模块开放。
      </t-alert>

      <t-tabs v-model="tab" @change="onTabChange">
        <!-- ==================== 模块目录 ==================== -->
        <t-tab-panel value="modules" label="模块目录">
          <div class="tab-toolbar">
            <t-input v-model="moduleFilter" placeholder="搜索模块名/路径" style="width: 260px" clearable>
              <template #prefix-icon><t-icon name="search" /></template>
            </t-input>
            <t-select v-model="kindFilter" style="width: 130px" :options="kindFilterOptions" />
            <t-radio-group v-model="loadedFilter" variant="default-filled">
              <t-radio-button value="all">全部 {{ catalog.length }}</t-radio-button>
              <t-radio-button value="loaded">已加载 {{ loadedCount }}</t-radio-button>
              <t-radio-button value="unloaded">未加载 {{ catalog.length - loadedCount }}</t-radio-button>
            </t-radio-group>
            <t-button theme="primary" variant="outline" :loading="loadingModules" @click="refreshModules">
              刷新
            </t-button>
            <t-button
              v-if="canOperate && selectedLoaded.length"
              theme="danger"
              variant="outline"
              :loading="acting"
              @click="onBatchRmmod"
              >批量卸载（{{ selectedLoaded.length }}）</t-button
            >
            <t-button
              v-if="canOperate && selectedUnloaded.length"
              theme="primary"
              :loading="acting"
              @click="onBatchInsmod"
              >批量加载（{{ selectedUnloaded.length }}）</t-button
            >
          </div>

          <t-table
            :data="filteredCatalog"
            :columns="catalogColumns"
            :loading="loadingModules"
            row-key="name"
            hover
            :selected-row-keys="selectedRowKeys"
            @select-change="(keys: (string | number)[]) => (selectedRowKeys = keys as string[])"
            :pagination="catalogPagination"
            @page-change="onCatalogPageChange"
          >
            <template #loaded="{ row }">
              <t-tag :theme="row.loaded ? 'success' : 'default'" variant="light">
                {{ row.loaded ? '已加载' : '未加载' }}
              </t-tag>
            </template>
            <template #kind="{ row }">
              <t-tag v-if="kindMeta(row.kind)" :theme="kindMeta(row.kind)!.theme" variant="light" size="small">{{
                kindMeta(row.kind)!.label
              }}</t-tag>
              <template v-else>-</template>
            </template>
            <template #desc="{ row }">{{ row.desc || '-' }}</template>
            <template #state="{ row }">
              <!-- kmod：lsmod 的 state 字符串；elf：子进程 pid/运行时长，退出标红 -->
              <template v-if="row.state">{{ row.state }}</template>
              <template v-else-if="row.elfPid">
                <t-tag v-if="row.elfExited" theme="danger" variant="light" size="small">已退出</t-tag>
                <span v-else class="mono">PID {{ row.elfPid }} · {{ fmtUptime(row.elfUptimeSec) }}</span>
              </template>
              <template v-else>-</template>
            </template>
            <template #op="{ row }">
              <t-space :size="10" v-if="row.loaded">
                <t-link theme="primary" hover="color" :disabled="acting" @click="openDetail(row.name)">详情</t-link>
                <t-link v-if="canOperate" theme="danger" hover="color" :disabled="acting" @click="onRmmod(row.name)"
                  >卸载</t-link
                >
              </t-space>
              <t-link
                v-else-if="canOperate"
                theme="primary"
                hover="color"
                :disabled="acting"
                @click="onInsmod(row.name)"
                >加载</t-link
              >
            </template>
            <template #empty>
              <t-empty description="暂无模块，确认主机已部署 CTForge" />
            </template>
          </t-table>
        </t-tab-panel>

        <!-- ==================== 守护进程 ==================== -->
        <t-tab-panel value="daemon" label="守护进程">
          <!-- 状态卡四态：ok 正常 / stale 保留旧数据+失败原因 / error 无数据+可操作（重试/部署）/ loading 骨架 -->
          <t-card
            v-if="statusPhase === 'ok' || statusPhase === 'stale'"
            :bordered="false"
            title="CTForge 状态"
            style="margin-bottom: 16px"
          >
            <template #actions>
              <t-space :size="8" align="center">
                <span v-if="statusUpdatedLabel" class="status-updated">{{ statusUpdatedLabel }}</span>
                <t-tag v-if="statusPhase === 'stale'" theme="warning" variant="light" size="small">数据可能过期</t-tag>
                <t-tag v-if="ctforgeOutdated" theme="warning" variant="light" size="small">
                  可升级 {{ ctforgeOutdated.latest }}
                </t-tag>
                <t-button size="small" variant="outline" :loading="loadingStatus" @click="refreshStatus">刷新</t-button>
              </t-space>
            </template>
            <t-alert v-if="statusPhase === 'stale'" theme="warning" style="margin-bottom: 12px">
              本次刷新失败：{{ statusErrorText }}。上方为 {{ statusUpdatedLabel }} 的数据，30
              秒后自动重试，也可手动刷新。
            </t-alert>
            <t-descriptions :column="3">
              <t-descriptions-item v-for="e in statusEntries" :key="e.k" :label="e.k">
                <span class="mono">{{ e.v }}</span>
              </t-descriptions-item>
            </t-descriptions>
            <t-alert v-if="ctforgeOutdated" theme="warning" style="margin-top: 12px">
              <template #message>
                <div class="status-error-box">
                  <div>
                    当前 CTForge <b>{{ ctforgeOutdated.current }}</b> 低于服务端最新 <b>{{ ctforgeOutdated.latest }}</b
                    >，建议升级后获得新功能与修复。
                  </div>
                  <div class="status-error-hint">
                    点击下方按钮一键部署服务端内置的最新版本（全家桶：CTForge 守护进程 + ctforgectl + payload）。
                    <t-button
                      v-if="canDeploy"
                      size="small"
                      theme="warning"
                      variant="outline"
                      style="margin-left: 8px"
                      :loading="deploying"
                      @click="onDeploy"
                    >
                      部署最新 CTForge
                    </t-button>
                  </div>
                </div>
              </template>
            </t-alert>
          </t-card>

          <t-alert v-else-if="statusPhase === 'error'" theme="error" style="margin-bottom: 16px">
            <template #message>
              <div class="status-error-box">
                <div>未获取到守护进程状态：{{ statusErrorText }}</div>
                <div class="status-error-hint">
                  常见原因：CTForge 未安装 / 版本过旧 / 主机网络异常。
                  <t-button size="small" variant="outline" style="margin-left: 8px" @click="refreshStatus"
                    >重试</t-button
                  >
                  <t-button
                    v-if="canDeploy"
                    size="small"
                    theme="warning"
                    variant="outline"
                    :loading="deploying"
                    @click="onDeploy"
                  >
                    部署 CTForge
                  </t-button>
                </div>
              </div>
            </template>
          </t-alert>

          <t-card
            v-else-if="statusPhase === 'loading'"
            :bordered="false"
            title="CTForge 状态"
            style="margin-bottom: 16px"
          >
            <t-skeleton :row-col="[{ size: 'small' }, { width: '70%' }, { width: '40%' }]" animation="gradient" />
          </t-card>

          <t-card :bordered="false" title="实时事件流" style="margin-top: 16px">
            <template #actions>
              <t-space :size="12" align="center">
                <template v-if="eventsData">
                  <t-tag :theme="eventsData.active ? 'success' : 'danger'" variant="light">
                    {{ eventsData.active ? '收集器运行中' : '收集器停止' }}
                  </t-tag>
                  <t-tag
                    v-for="m in eventsData.modules || []"
                    :key="m"
                    theme="primary"
                    variant="outline"
                    size="small"
                    >{{ m }}</t-tag
                  >
                </template>
                <t-button size="small" variant="outline" :loading="loadingEvents" @click="refreshEvents"
                  >刷新收集器</t-button
                >
              </t-space>
            </template>
            <event-table v-if="currentAgent" :agent-id="currentAgent" :active="tab === 'daemon'" />
            <t-empty v-else description="请先选择主机" />
          </t-card>
        </t-tab-panel>

        <!-- ==================== 限时规则 ==================== -->
        <t-tab-panel value="ttl" label="限时规则">
          <t-alert theme="info" style="margin-bottom: 12px">
            限时规则：立即执行一条模块命令，到期自动回滚（如临时封禁）。参数格式
            <code>apply SECS 模块命令 -- 回滚命令</code>（按空格分词，命令内不要带引号）
          </t-alert>
          <t-card :bordered="false" title="生效中的规则" style="margin-bottom: 16px">
            <template #actions>
              <t-button size="small" variant="outline" :loading="loadingTtl" @click="refreshTtl">刷新</t-button>
            </template>
            <t-table :data="ttlRules" :columns="ttlColumns" :loading="loadingTtl" row-key="id" hover>
              <template #op="{ row }">
                <t-link
                  v-if="canOperate"
                  theme="danger"
                  hover="color"
                  :disabled="acting"
                  @click="onTtlCancelRow(row.id)"
                >
                  取消
                </t-link>
              </template>
              <template #empty>
                <t-empty description="暂无生效中的限时规则" />
              </template>
            </t-table>
          </t-card>

          <t-card :bordered="false" title="下发限时规则">
            <t-form :data="ttlForm" label-width="110px" @submit.prevent>
              <t-form-item label="生效秒数">
                <t-input-number v-model="ttlForm.seconds" :min="1" :max="86400" style="width: 160px" theme="column" />
              </t-form-item>
              <t-form-item label="生效命令">
                <t-input
                  v-model="ttlForm.applyCmd"
                  placeholder="如: banopen update --global /f 1"
                  style="width: min(420px, 100%)"
                />
              </t-form-item>
              <t-form-item label="回滚命令">
                <t-input
                  v-model="ttlForm.revertCmd"
                  placeholder="如: banopen update --global /f 0"
                  style="width: min(420px, 100%)"
                />
              </t-form-item>
              <t-form-item label="取消规则 ID">
                <t-space>
                  <t-input v-model="ttlForm.cancelId" placeholder="规则 ID" style="width: 160px" />
                  <t-button
                    v-if="canOperate"
                    variant="outline"
                    theme="danger"
                    :disabled="!ttlForm.cancelId"
                    :loading="acting"
                    @click="onTtlCancel"
                  >
                    取消该规则
                  </t-button>
                </t-space>
              </t-form-item>
              <t-form-item>
                <t-button
                  v-if="canOperate"
                  theme="primary"
                  :loading="acting"
                  :disabled="!ttlForm.applyCmd || !ttlForm.revertCmd"
                  @click="onTtlApply"
                  >下发规则（到期自动回滚）</t-button
                >
              </t-form-item>
            </t-form>
          </t-card>
        </t-tab-panel>

        <!-- ==================== 日志 ==================== -->
        <t-tab-panel value="logs" label="日志">
          <div class="tab-toolbar">
            <t-select v-model="logLines" :options="lineOptions" style="width: 120px" @change="refreshLogs" />
            <t-button theme="primary" variant="outline" :loading="loadingLogs" @click="refreshLogs">刷新</t-button>
            <t-checkbox v-model="logAuto">自动刷新（10s）</t-checkbox>
          </div>
          <div v-if="logRows.length" ref="logPreRef" class="json-pre log-pre">
            <div
              v-for="(row, i) in logRows"
              :key="i"
              :class="
                row.level === 'ERROR' || row.level === 'FATAL' ? 'log-error' : row.level === 'WARN' ? 'log-warn' : ''
              "
            >
              {{ row.text || ' ' }}
            </div>
          </div>
          <t-empty v-else description="暂无日志" />
        </t-tab-panel>
      </t-tabs>
    </t-card>

    <!-- ==================== 模块详情 Drawer（仅已加载模块开放） ==================== -->
    <t-drawer v-model:visible="drawerOpen" size="1080px" :footer="false" destroy-on-close>
      <template #header>
        <t-space :size="12" align="center" style="width: 100%">
          <span style="font-size: 16px; font-weight: 600">{{ drawerName }}</span>
          <t-tag theme="success" variant="light" size="small">已加载</t-tag>
          <span class="hist-label">{{ drawerRow?.desc || drawerRow?.path || '' }}</span>
          <span style="flex: 1" />
          <t-button size="small" variant="outline" theme="danger" :disabled="acting" @click="onDrawerRmmod"
            >卸载模块</t-button
          >
        </t-space>
      </template>

      <t-tabs v-model="drawerTab">
        <!-- 概览：dump 泛化渲染 -->
        <t-tab-panel value="overview" label="概览">
          <div class="tab-toolbar">
            <t-checkbox v-model="dumpAuto">自动刷新（10s）</t-checkbox>
            <t-button size="small" variant="outline" :loading="loadingDump" @click="refreshDump">刷新</t-button>
          </div>
          <t-loading :loading="loadingDump" style="width: 100%">
            <t-alert v-if="dumpError" theme="warning">{{ dumpError }}</t-alert>
            <dump-render v-else-if="dumpData !== null" :data="dumpData" />
            <t-empty v-else description="（无数据）" />
          </t-loading>
          <t-collapse v-if="dumpRaw" style="margin-top: 12px">
            <t-collapse-panel value="raw" header="原始 JSON">
              <pre class="json-pre">{{ dumpRaw }}</pre>
            </t-collapse-panel>
          </t-collapse>
        </t-tab-panel>

        <!-- 配置：schema 可视化（meta 可用）；否则子命令兜底；raw 恒留「高级」折叠 -->
        <t-tab-panel value="config" label="配置">
          <t-loading :loading="metaLoading" style="width: 100%">
            <template v-if="meta">
              <meta-config :agent-id="currentAgent" :module="drawerName" :meta="meta" @changed="onMetaChanged" />
              <t-collapse style="margin-top: 8px">
                <t-collapse-panel value="raw" header="高级：子命令模式（直接下发 ctforgectl 子命令）">
                  <raw-cmd-box :agent-id="currentAgent" :module="drawerName" @changed="onMetaChanged" />
                </t-collapse-panel>
              </t-collapse>
            </template>
            <template v-else-if="!metaLoading">
              <t-alert theme="warning" style="margin-bottom: 12px">
                此模块或该版本二进制未提供配置元数据（meta），暂用子命令模式； 部署最新 CTForge
                后即可获得可视化配置表单。
              </t-alert>
              <raw-cmd-box :agent-id="currentAgent" :module="drawerName" @changed="onMetaChanged" />
            </template>
          </t-loading>
        </t-tab-panel>

        <!-- 事件：本模块实时事件流 -->
        <t-tab-panel value="events" label="事件">
          <event-table
            v-if="currentAgent"
            :agent-id="currentAgent"
            :module="drawerName"
            :active="drawerOpen && drawerTab === 'events'"
            :max-height="480"
          />
        </t-tab-panel>

        <!-- 日志：daemon 日志按模块过滤 -->
        <t-tab-panel value="logs" label="日志">
          <div class="tab-toolbar">
            <t-select
              v-model="drawerLogLines"
              :options="lineOptions"
              size="small"
              style="width: 110px"
              @change="refreshDrawerLogs"
            />
            <t-button size="small" variant="outline" :loading="loadingDrawerLogs" @click="refreshDrawerLogs"
              >刷新</t-button
            >
            <t-checkbox v-model="drawerLogOnly" @change="refreshDrawerLogs">仅本模块</t-checkbox>
            <t-checkbox v-model="drawerLogAuto">自动刷新（10s）</t-checkbox>
          </div>
          <div v-if="drawerLogRows.length" class="json-pre log-pre">
            <div
              v-for="(row, i) in drawerLogRows"
              :key="i"
              :class="
                row.level === 'ERROR' || row.level === 'FATAL' ? 'log-error' : row.level === 'WARN' ? 'log-warn' : ''
              "
            >
              {{ row.text || ' ' }}
            </div>
          </div>
          <t-empty v-else description="暂无日志" />
        </t-tab-panel>
      </t-tabs>
    </t-drawer>

    <!-- ==================== 加载模块（带参数） ==================== -->
    <t-dialog
      v-model:visible="insmodVisible"
      header="加载模块"
      width="480px"
      :confirm-btn="{ content: '加载', loading: acting }"
      :on-confirm="doInsmodWithParams"
      :close-on-overlay-click="false"
    >
      <t-form label-align="top">
        <t-form-item label="模块名">
          <t-input v-model="insmodForm.module" readonly />
        </t-form-item>
        <t-form-item label="加载参数（可选）">
          <t-input
            v-model="insmodForm.params"
            placeholder="如 listen=0.0.0.0:18081 max-line=4096（空格分隔 key=value）"
            clearable
            :disabled="acting"
            @enter="doInsmodWithParams"
          />
        </t-form-item>
        <div class="insmod-hint">
          内核模块：作为 module-params 传入（如 mode=enforce）。ELF 可执行模块：作为子进程启动参数（如 gosample 的
          listen/max-line）。
        </div>
      </t-form>
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { DialogPlugin, MessagePlugin } from 'tdesign-vue-next';

import {
  ctforgeLsmod,
  ctforgeStatus,
  ctforgeInsmod,
  ctforgeRmmod,
  ctforgeModCmd,
  ctforgeDeploy,
  ctforgeShow,
  ctforgeEvents,
  ctforgeTtl,
  ctforgeLogs,
} from '@/api/ctforge';
import { searchAgents } from '@/api/agent';
import { hasPerm } from '@/utils/auth';
import { getVersions, compareVersion } from '@/api/version';
import type { VersionsInfo } from '@/api/version';
import HostSelect from '../hardening/HostSelect.vue';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import DumpRender from './components/DumpRender.vue';
import EventTable from './components/EventTable.vue';
import MetaConfig from './components/MetaConfig.vue';
import RawCmdBox from './components/RawCmdBox.vue';
import type { ModuleMeta } from '@/api/ctforge';

// ---------- 主机选择 ----------
// 嵌入主机详情功能视图时由 agentId 指定目标主机（优先于默认第一台在线）
const props = defineProps<{ agentId?: string }>();
const currentAgent = ref(props.agentId || '');

// ---------- 页签 ----------
const tab = ref('modules');

// ---------- 守护进程状态 ----------
// status 永远保留「最后一次成功数据」（stale-while-error：失败不闪空，
// 独立的 statusErrorText/statusOkAt 描述数据新鲜度），首次加载前为 null
const status = ref<Record<string, unknown> | null>(null);
const loadingStatus = ref(false);
const statusErrorText = ref(''); // 最近一次刷新失败原因（成功后清空）
const statusOkAt = ref(0); // 最后一次成功获取的时间戳（ms）
const daemonState = computed(() => {
  if (!status.value || 'error' in status.value) return '';
  const s = status.value as Record<string, unknown>;
  if (s.daemon === 'ok' || s.daemon === 'running') return 'running';
  return s.daemon ? String(s.daemon) : '';
});
// 状态区呈现阶段：loading 骨架 / ok 正常 / stale 数据陈旧（保留旧值+原因）/ error 无数据可显
const statusPhase = computed(() => {
  if (!status.value) return loadingStatus.value ? 'loading' : statusErrorText.value ? 'error' : 'idle';
  return statusErrorText.value ? 'stale' : 'ok';
});
const statusUpdatedLabel = computed(() => {
  if (!statusOkAt.value) return '';
  const d = new Date(statusOkAt.value);
  const two = (n: number) => String(n).padStart(2, '0');
  return `更新于 ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
});
// 关键字段优先有序展示
const STATUS_KEY_LABEL: Record<string, string> = {
  version: '版本',
  pid: 'PID',
  uptime_sec: '运行时长',
  loaded_count: '已加载模块',
  payload_dir: 'payload 目录',
  listen: '控制通道',
  kernel_ctforge: '内核侧 ctforge',
};

// ---------- 版本对比（服务端内置最新 vs 本机 ctforged 上报） ----------
// ctforged 上报 version（如 v0.1.0）与服务端内置最新（versions.json，如 v0.1.1-20261127）
// semver 比较（后缀不参与），低于则提示升级；拿不到基准或本机未上报时不提示
const versionsInfo = ref<VersionsInfo | null>(null);
const ctforgeOutdated = computed(() => {
  if (!versionsInfo.value || !status.value || 'error' in status.value) return null;
  const cur = String((status.value as Record<string, unknown>).version ?? '');
  const latest = versionsInfo.value.ctforged;
  if (!cur || !latest || compareVersion(cur, latest) >= 0) return null;
  return { current: cur, latest };
});

const statusEntries = computed(() => {
  if (!status.value) return [];
  const s = status.value as Record<string, unknown>;
  const fmt = (k: string, v: unknown): string => {
    if (k === 'uptime_sec') return fmtUptime(Number(v) || 0);
    if (k === 'kernel_ctforge') return v ? '已加载' : '未加载';
    return typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '-');
  };
  const known = Object.keys(STATUS_KEY_LABEL).filter((k) => k in s);
  const rest = Object.keys(s).filter((k) => k !== 'code' && !(k in STATUS_KEY_LABEL));
  return [...known, ...rest].map((k) => ({
    k: STATUS_KEY_LABEL[k] || k,
    v: fmt(k, s[k]),
  }));
});

// 运行时长格式化（daemon 状态与 elf 子进程列共用）
function fmtUptime(sec?: number): string {
  if (typeof sec !== 'number' || sec < 0) return '-';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? `${h} 时 ${m} 分` : m > 0 ? `${m} 分 ${sec % 60} 秒` : `${sec} 秒`;
}

// ---------- 模块目录（show 全量 + lsmod 详情合并） ----------
interface CatalogRow {
  name: string;
  path: string;
  loaded: boolean;
  desc?: string;
  state?: string;
  refcnt?: number;
  // payload 类别（agent 侧 show/lsmod 的 type 字段）：
  // ebpf（用户态 .so）/ kmod（内核模块）/ elf（可执行子进程）
  kind?: string;
  // elf 子进程模块：lsmod 附带的子进程状态（pid/运行时长/是否已退出）
  elfPid?: number;
  elfUptimeSec?: number;
  elfExited?: boolean;
}
const catalog = ref<CatalogRow[]>([]);
const loadingModules = ref(false);
const moduleFilter = ref('');
const loadedFilter = ref('all');
// payload 类别筛选（'' = 全部）；选项由 MODULE_KIND_META 生成
const kindFilter = ref('');
const kindFilterOptions = computed(() => [
  { label: '全部类别', value: '' },
  ...Object.entries(MODULE_KIND_META).map(([value, meta]) => ({ label: meta.label, value })),
]);
const acting = ref(false);
// 部署 ctforged 需 system.deploy；模块加载/卸载与限时规则属内核模块级写操作需 agent.upgrade
// （页面 perm 仅 agent.view：读状态/目录/事件/日志对所有可见用户开放）
const canDeploy = hasPerm('system.deploy');
const canOperate = hasPerm('agent.upgrade');
const deploying = ref(false);

// 常用模块中文说明（依据各模块源码 LSM 钩子与 help 文本校准；目录可读性用途）
const MODULE_DESC: Record<string, string> = {
  antikey: '密钥文件读取管控（按用户禁止/放行读取密钥）',
  antibpfmap: 'eBPF map 访问防护（security_bpf_map）',
  antidnstun: 'DNS 隧道检测（DNS 载荷大小限制 + 网卡 egress 挂载）',
  antiexec: '程序执行管控（按二进制路径授权动作）',
  antikill: '进程防杀保护（按二进制路径授权）',
  antiko: '内核模块加载管控（按模块名封禁/放行）',
  antimmap: 'mmap 文件映射管控（按文件路径封禁）',
  antiptrace: 'ptrace 注入防护（按 PID 授权）',
  antirename: '文件改名防护（按路径授权）',
  antirm: '文件删除防护（按路径授权）',
  auditfile: '文件访问审计（security_file_open 事件）',
  auditnet: '网络连接审计（connect/listen/accept 事件）',
  auditpriv: '提权行为审计（setuid/setgid/capset 事件）',
  auditproc: '进程执行审计（sched_process_exec tracepoint）',
  banbpf: 'eBPF 程序加载封禁（按类型/全部）',
  bancapset: 'capabilities 修改封禁',
  banioctl: '危险 ioctl 封禁（security_file_ioctl）',
  banlinksuid: 'suid 文件链接封禁（security_inode_link）',
  banmount: '挂载封禁（按路径授权）',
  bannetconnect: '对外连接封禁（IP/端口/协议）',
  bannetlisten: '监听端口封禁（按端口授权）',
  banopen: '文件打开封禁（security_file_open）',
  banprctl: 'prctl 危险操作封禁（security_task_prctl）',
  bansetuid: 'setuid/setgid 提权封禁（task_fix_setuid 等钩子）',
  bantmpfsexec: 'tmpfs 可执行加载封禁（security_bprm_check）',
  banumount: '卸载封禁（按路径授权）',
  banwrite: '敏感文件写入封禁（security_inode_permission）',
  biba: 'Biba 完整性模型（文件级别标签）',
  blp: 'BLP 机密性模型（文件级别标签）',
  filemac: '文件强制访问控制 MAC（inode_permission 钩子）',
  firewalld: '防火墙 eBPF 联动（按网卡 attach）',
  forkbomb: 'fork 速率限制（每 UID 每秒 N 次）',
  hardbase: '内核加固基线（sysctl 一键 apply/restore）',
  limitmem: '内存配额限制（按 UID 限额）',
  limitmknod: '设备节点创建限制（security_inode_mknod）',
  lockdown: '内核 lockdown 管控（security_locked_down）',
  traceexec: '进程执行链追踪（exec 日志）',
};

const loadedCount = computed(() => catalog.value.filter((m) => m.loaded).length);
// 多选状态（按行键 name）
const selectedRowKeys = ref<string[]>([]);
const selectedLoaded = computed(() =>
  selectedRowKeys.value.filter((n) => catalog.value.find((m) => m.name === n)?.loaded),
);
const selectedUnloaded = computed(() =>
  selectedRowKeys.value.filter((n) => !catalog.value.find((m) => m.name === n)?.loaded),
);
const filteredCatalog = computed(() => {
  let list = catalog.value;
  if (loadedFilter.value === 'loaded') list = list.filter((m) => m.loaded);
  else if (loadedFilter.value === 'unloaded') list = list.filter((m) => !m.loaded);
  if (kindFilter.value) list = list.filter((m) => m.kind === kindFilter.value);
  const kw = moduleFilter.value.trim().toLowerCase();
  if (kw) list = list.filter((m) => m.name.toLowerCase().includes(kw) || (m.path || '').toLowerCase().includes(kw));
  return list;
});

// 目录表分页：受控管理——默认 15 条/页；过滤使结果变少时重置回第 1 页，
// 避免停留在越界页看到空表（表格内部分页在无 current/defaultCurrent 时不生效）
const catalogPagination = reactive({
  current: 1,
  pageSize: 15,
  total: 0,
  showJumper: true,
});
watch(
  () => filteredCatalog.value.length,
  (n) => {
    catalogPagination.total = n;
    const maxPage = Math.max(1, Math.ceil(n / catalogPagination.pageSize));
    if (catalogPagination.current > maxPage) catalogPagination.current = 1;
  },
);
function onCatalogPageChange(info: { current: number; pageSize: number }): void {
  catalogPagination.current = info.current;
  catalogPagination.pageSize = info.pageSize;
}

const catalogColumns: PrimaryTableCol[] = [
  { colKey: 'row-select', type: 'multiple', width: 46 },
  { title: '模块名', colKey: 'name', width: 180, ellipsis: true },
  { title: '类别', colKey: 'kind', width: 96 },
  { title: '描述', colKey: 'desc', ellipsis: true },
  { title: '状态', colKey: 'loaded', width: 100 },
  { title: '运行状态', colKey: 'state', width: 110, ellipsis: true },
  { title: '引用计数', colKey: 'refcnt', width: 90 },
  { title: '模块路径', colKey: 'path', ellipsis: true },
  { title: '操作', colKey: 'op', width: 120, fixed: 'right' },
];

// payload 类别 → 展示标签与配色（与 agent 侧 backend kind_name 对应；
// 未知类别显示原文，缺失显示 -）
const MODULE_KIND_META: Record<string, { label: string; theme: 'primary' | 'warning' | 'success' | 'default' }> = {
  ebpf: { label: 'eBPF', theme: 'primary' },
  kmod: { label: '内核模块', theme: 'warning' },
  elf: { label: 'ELF 可执行', theme: 'success' },
};

function kindMeta(kind?: string): { label: string; theme: 'primary' | 'warning' | 'success' | 'default' } | null {
  if (!kind) return null;
  return MODULE_KIND_META[kind] || { label: kind, theme: 'default' };
}

// ---------- 事件收集器 ----------
interface EventsData {
  active?: number | boolean;
  modules?: string[];
}
const eventsData = ref<EventsData | null>(null);
const loadingEvents = ref(false);

// ---------- 模块详情 Drawer（仅已加载模块开放；替代原「模块控制台」） ----------
const drawerOpen = ref(false);
const drawerName = ref('');
const drawerRow = ref<CatalogRow | null>(null);
const drawerTab = ref('overview');

// 概览：dump 泛化渲染（不含原始 JSON 折叠）
const dumpData = ref<unknown>(null);
const dumpRaw = ref('');
const dumpError = ref('');
const loadingDump = ref(false);
const dumpAuto = ref(true);
let dumpTimer: ReturnType<typeof setInterval> | null = null;

// 配置：schema 元数据（mod <name> meta 透传；undefined=加载中 null=不可用）
const meta = ref<ModuleMeta | null>(null);
const metaLoading = ref(false);
async function fetchMeta() {
  if (!currentAgent.value || !drawerName.value) return;
  // 与 refreshDump 同法：token 作废晚到响应。抽屉快速切换模块时，
  // 旧模块的在途 meta 应答会写进新抽屉（乱序完成时滞留）——配置页
  // 渲染旧模块的 schema，提交即向新模块下发旧模块的子命令
  const myToken = ++metaToken;
  metaLoading.value = true;
  meta.value = null;
  try {
    const res = await ctforgeModCmd(currentAgent.value, drawerName.value, 'meta');
    if (myToken !== metaToken) return; // 已切模块/重开抽屉/切主机：丢弃过期响应
    const m = (res as { code?: number; meta?: ModuleMeta })?.meta;
    meta.value = m && typeof m === 'object' && Array.isArray((m as ModuleMeta).cmds) ? (m as ModuleMeta) : null;
  } catch {
    if (myToken !== metaToken) return; // 过期失败同样丢弃，不得清掉新目标的 meta
    meta.value = null;
  } finally {
    if (myToken === metaToken) metaLoading.value = false;
  }
}
// schema/raw 变更成功后同步概览 dump（策略/统计立刻反映）
function onMetaChanged() {
  refreshDump();
}

// 日志（daemon 日志按模块名过滤）
const drawerLogLines = ref(200);
const drawerLogOnly = ref(true);
const drawerLogAuto = ref(false);
const drawerLogRows = ref<{ text: string; level: string }[]>([]);
const loadingDrawerLogs = ref(false);
let drawerLogTimer: ReturnType<typeof setInterval> | null = null;

// ---------- 限时规则 ----------
interface TtlRule {
  id?: number;
  module?: string;
  seconds_left?: number;
  apply?: string;
  revert?: string;
}
const ttlRules = ref<TtlRule[]>([]);
const loadingTtl = ref(false);
const ttlForm = reactive({ seconds: 300, applyCmd: '', revertCmd: '', cancelId: '' });

const ttlColumns: PrimaryTableCol[] = [
  { title: 'ID', colKey: 'id', width: 70 },
  { title: '模块', colKey: 'module', width: 140, ellipsis: true },
  { title: '剩余秒数', colKey: 'seconds_left', width: 110 },
  { title: '生效命令', colKey: 'apply', ellipsis: true },
  { title: '回滚命令', colKey: 'revert', ellipsis: true },
  { title: '操作', colKey: 'op', width: 90 },
];

// ---------- 日志 ----------
const logLines = ref(200);
const lineOptions = [100, 200, 500, 1000, 2000].map((n) => ({ label: `${n} 行`, value: n }));
const logRows = ref<{ text: string; level: string }[]>([]);
const loadingLogs = ref(false);
const logAuto = ref(false);
let logTimer: ReturnType<typeof setInterval> | null = null;
const logPreRef = ref<HTMLElement | null>(null);

// 逐行标注级别（[ERROR]/[WARN]/ERROR/WARN 等），高亮渲染
function toLogRows(stdout: string): { text: string; level: string }[] {
  return stdout.split('\n').map((text) => {
    const m = text.match(/\[(ERROR|WARN|FATAL)\]|^\s*(ERROR|WARN|FATAL)\b/);
    return { text, level: m ? m[1] || m[2] || '' : '' };
  });
}

// ---------- 初始化目标主机 ----------
// 万台级：不再全量拉取主机清单；仅取一台在线主机作默认选中，其余靠检索选择
async function loadAgents() {
  // 嵌入详情页时主机已由 agentId 绑定，无需默认选中
  if (props.agentId) return;
  try {
    const list = await searchAgents('', 1);
    if (!currentAgent.value && list.length > 0) {
      currentAgent.value = list[0].agent_id;
      onAgentChange();
    }
  } catch (e: unknown) {
    MessagePlugin.error(`加载主机失败: ${(e as Error).message}`);
  }
}

// ---------- 竞态保护：按数据域独立 token ----------
// 每个数据域（status/modules/events/ttl/logs）各自递增自己的 token，
// 避免并发刷新时互相作废：此前共用一个 token，切主机（status+modules）或
// 切守护进程页签（status+events）并发发起时，先发请求的响应被后发请求作废，
// loadingStatus 永不复位，30s 自动刷新守卫(!loadingStatus)随之失效，状态区卡死。
let statusToken = 0;
let modulesToken = 0;
let eventsToken = 0;
let ttlToken = 0;
let logsToken = 0;
// 模块详情抽屉同法：dump、抽屉日志与 schema 元数据各自独立 token
let dumpToken = 0;
let drawerLogToken = 0;
let metaToken = 0;

async function refreshStatus() {
  if (!currentAgent.value) return;
  const myToken = ++statusToken;
  loadingStatus.value = true;
  try {
    const res = await ctforgeStatus(currentAgent.value);
    if (myToken !== statusToken) return;
    // ctforged 业务错误信封（{"code":-1,"msg":...}）与老 agent 白名单拒绝（{error:...}）
    // 统一记为失败原因：status 保留上次成功数据（stale-while-error），由卡片降级呈现
    const em = errObjMsg(res);
    if (isCtfError(res)) statusErrorText.value = ctfErrMsg(res, 'CTForge 返回错误');
    else if (em) statusErrorText.value = em;
    else {
      status.value = res;
      statusErrorText.value = '';
      statusOkAt.value = Date.now();
    }
  } catch (e: unknown) {
    if (myToken !== statusToken) return;
    statusErrorText.value = (e as Error).message || '请求失败';
  } finally {
    if (myToken === statusToken) loadingStatus.value = false;
  }
}

async function refreshModules() {
  if (!currentAgent.value) return;
  const myToken = ++modulesToken;
  loadingModules.value = true;
  try {
    // show：payload_dir 全量目录（name/loaded/path）；allSettled 保证老 agent
    // 不支持 show 时 lsmod 数据仍能展示（降级）
    const [showSettled, lsmodSettled] = await Promise.allSettled([
      ctforgeShow(currentAgent.value),
      ctforgeLsmod(currentAgent.value),
    ]);
    if (myToken !== modulesToken) return;

    if (showSettled.status === 'rejected') {
      const msg = String(showSettled.reason?.message || showSettled.reason || '');
      if (msg.includes('method not allowed')) {
        MessagePlugin.warning('目标主机 agent 版本过旧，不支持模块目录查询，仅显示已加载模块');
      } else {
        MessagePlugin.error(`加载模块目录失败: ${msg}`);
      }
    }
    if (lsmodSettled.status === 'rejected') {
      MessagePlugin.error(`读取已加载模块失败: ${String(lsmodSettled.reason?.message || lsmodSettled.reason || '')}`);
    }
    const showRes = showSettled.status === 'fulfilled' ? showSettled.value : [];
    const lsmodRes = lsmodSettled.status === 'fulfilled' ? lsmodSettled.value : [];

    // 老 agent 白名单拒绝时返回 {error:"method not allowed"}（HTTP 200 信封正常），
    // settled 不 reject，需单独识别为失败并提示
    const errMsg = errObjMsg(showRes);
    if (errMsg) {
      if (errMsg.includes('method not allowed')) {
        MessagePlugin.warning('目标主机 agent 版本过旧，不支持模块目录查询，仅显示已加载模块；请重新部署 CTForge 升级');
      } else {
        MessagePlugin.error(`加载模块目录失败: ${errMsg}`);
      }
    }

    const lsmodMap = new Map<string, Record<string, unknown>>();
    const descOf = (name: string, raw?: string): string | undefined =>
      raw && String(raw).trim() && String(raw) !== 'unknown' ? String(raw) : MODULE_DESC[name];
    const toList = (res: unknown): Record<string, unknown>[] => {
      if (Array.isArray(res)) return res as Record<string, unknown>[];
      if (res && typeof res === 'object') {
        const obj = res as Record<string, unknown>;
        if (Array.isArray(obj.modules)) return obj.modules as Record<string, unknown>[];
        // {msg}（模块未加载提示）与 {error}（桥接失败）都不是目录数据
        if (obj.msg || obj.error) return [];
        return [obj];
      }
      return [];
    };
    for (const m of toList(lsmodRes)) {
      const n = String(m.name || '');
      if (n) lsmodMap.set(n, m);
    }

    // 从 lsmod 记录提取 elf 子进程状态（backend status 钩子上报）
    const elfFields = (lm: Record<string, unknown>) => ({
      elfPid: typeof lm.pid === 'number' ? lm.pid : undefined,
      elfUptimeSec: typeof lm.uptime_sec === 'number' ? lm.uptime_sec : undefined,
      elfExited: lm.exited === true,
    });

    const rows: CatalogRow[] = toList(showRes).map((m) => {
      const name = String(m.name || '');
      const loaded = m.loaded === true || m.loaded === 'true' || lsmodMap.has(name);
      const lm = lsmodMap.get(name) || {};
      return {
        name,
        path: String(m.path || ''),
        loaded,
        desc: descOf(name, lm.desc as string),
        state: (lm.state as string) || undefined,
        refcnt: (lm.refcnt as number) ?? undefined,
        // show 按文件后缀判类别（权威）；老 daemon 无该字段时回落
        // lsmod 的 backend kind_name
        kind: (m.type as string) || (lm.type as string) || undefined,
        ...elfFields(lm),
      };
    });
    // show 拿不到的已加载模块（如手工放置的非目录文件）补到列表尾部
    for (const [name, lm] of lsmodMap) {
      if (!rows.some((r) => r.name === name)) {
        rows.push({
          name,
          path: String(lm.path || ''),
          loaded: true,
          desc: descOf(name, lm.desc as string),
          state: (lm.state as string) || undefined,
          refcnt: (lm.refcnt as number) ?? undefined,
          kind: (lm.type as string) || undefined,
          ...elfFields(lm),
        });
      }
    }
    catalog.value = rows.sort((a, b) => a.name.localeCompare(b.name));
  } catch (e: unknown) {
    if (myToken !== modulesToken) return;
    catalog.value = [];
    MessagePlugin.error(`加载模块目录失败: ${(e as Error).message}`);
  } finally {
    if (myToken === modulesToken) loadingModules.value = false;
  }
}

async function refreshEvents() {
  if (!currentAgent.value) return;
  const myToken = ++eventsToken;
  loadingEvents.value = true;
  try {
    const res = await ctforgeEvents(currentAgent.value);
    if (myToken !== eventsToken) return;
    if (isCtfError(res)) {
      // stale-while-error：保留上次收集器状态（标签不闪空），仅提示
      MessagePlugin.error(ctfErrMsg(res, 'CTForge 返回错误'));
    } else if (errObjMsg(res)) {
      MessagePlugin.warning(`读取事件收集器失败: ${errObjMsg(res)}（agent 版本过旧时请重新部署 CTForge）`);
    } else {
      const { code: _c, ...rest } = (res || {}) as Record<string, unknown>;
      eventsData.value = rest as EventsData;
    }
  } catch (e: unknown) {
    if (myToken !== eventsToken) return;
    MessagePlugin.error(`读取事件收集器失败: ${(e as Error).message}`);
  } finally {
    if (myToken === eventsToken) loadingEvents.value = false;
  }
}

async function refreshTtl() {
  if (!currentAgent.value) return;
  const myToken = ++ttlToken;
  loadingTtl.value = true;
  try {
    const res = await ctforgeTtl(currentAgent.value, 'list');
    if (myToken !== ttlToken) return;
    const em = errObjMsg(res);
    if (em) {
      ttlRules.value = [];
      MessagePlugin.warning(`读取限时规则失败: ${em}（agent 版本过旧时请重新部署 CTForge）`);
      return;
    }
    const obj = (res || {}) as Record<string, unknown>;
    ttlRules.value = Array.isArray(obj.rules) ? (obj.rules as TtlRule[]) : [];
  } catch (e: unknown) {
    if (myToken !== ttlToken) return;
    ttlRules.value = [];
    MessagePlugin.error(`读取限时规则失败: ${(e as Error).message}`);
  } finally {
    if (myToken === ttlToken) loadingTtl.value = false;
  }
}

async function refreshLogs() {
  if (!currentAgent.value) return;
  const myToken = ++logsToken;
  loadingLogs.value = true;
  try {
    const res = await ctforgeLogs(currentAgent.value, logLines.value);
    if (myToken !== logsToken) return;
    if (res && res.ok) {
      const text = res.stdout || '（日志为空）';
      logRows.value = toLogRows(text);
      // 渲染后滚动到底部（最新日志）
      requestAnimationFrame(() => {
        if (logPreRef.value) logPreRef.value.scrollTop = logPreRef.value.scrollHeight;
      });
    } else {
      logRows.value = [{ text: `读取失败: ${res?.stderr || 'exit ' + res?.exit_code}`, level: 'ERROR' }];
    }
  } catch (e: unknown) {
    if (myToken !== logsToken) return;
    logRows.value = [{ text: `读取失败: ${(e as Error).message}`, level: 'ERROR' }];
  } finally {
    if (myToken === logsToken) loadingLogs.value = false;
  }
}

function onAgentChange() {
  // 作废所有在飞请求（各数据域独立 token）
  statusToken++;
  modulesToken++;
  eventsToken++;
  ttlToken++;
  logsToken++;
  dumpToken++;
  drawerLogToken++;
  metaToken++;
  status.value = null;
  statusErrorText.value = '';
  statusOkAt.value = 0;
  catalog.value = [];
  selectedRowKeys.value = [];
  eventsData.value = null;
  ttlRules.value = [];
  logRows.value = [];
  // 切换主机时关闭详情 Drawer 并清空其状态（事件/日志组件经 active/agentId 自行重置）
  drawerOpen.value = false;
  drawerName.value = '';
  drawerRow.value = null;
  meta.value = null;
  drawerLogRows.value = [];
  refreshStatus();
  refreshModules();
  if (tab.value === 'ttl') refreshTtl();
}

/* 嵌入主机详情页时，父组件切主机会更新 props.agentId（keep-alive 下
 * query 变化不重挂载组件）：同步选择并复用独立模式切主机的重置＋重拉 */
watch(
  () => props.agentId,
  (aid) => {
    if (!aid || aid === currentAgent.value) return;
    currentAgent.value = aid;
    onAgentChange();
  },
);

function onTabChange(v: string | number) {
  if (!currentAgent.value) return;
  if (v === 'daemon') {
    refreshStatus();
    refreshEvents();
  } else if (v === 'ttl') {
    refreshTtl();
  } else if (v === 'logs') {
    refreshLogs();
  } else if (v === 'modules') {
    refreshModules();
  }
}

// ---------- ctforged 业务错误识别 ----------
// 服务端信封解包后的原始 payload：ctforged 错误形如 {"code":-1,"msg":"..."}
function isCtfError(res: unknown): res is { code: number; msg?: string } {
  return !!res && typeof res === 'object' && !Array.isArray(res) && (res as Record<string, unknown>).code === -1;
}

function ctfErrMsg(res: unknown, fallback: string): string {
  if (isCtfError(res)) return res.msg || fallback;
  return fallback;
}

// 老 agent 白名单拒绝返回 {error:"..."}（HTTP 200 信封正常，settled 不 reject）
function errObjMsg(res: unknown): string | null {
  if (res && typeof res === 'object' && !Array.isArray(res) && 'error' in (res as Record<string, unknown>)) {
    return String((res as Record<string, unknown>).error || '未知错误');
  }
  return null;
}

// ---------- 操作 ----------
// 加载对话框（带参数输入）：行内「加载」入口打开对话框而非直接加载
const insmodVisible = ref(false);
const insmodForm = reactive({ module: '', params: '' });
/* 加载对话框锚定的主机：打开时捕获，确认执行时不再读 live 选择，
 * 防止对话框开着切主机后把模块加载到新选中的主机上 */
const insmodAid = ref('');

function onInsmod(name: string) {
  if (!canOperate || !name) return;
  insmodForm.module = name;
  insmodForm.params = '';
  insmodAid.value = currentAgent.value;
  insmodVisible.value = true;
}

async function doInsmodWithParams() {
  const name = insmodForm.module;
  const params = insmodForm.params.trim();
  if (!insmodAid.value || !name) return;
  acting.value = true;
  try {
    const res = await ctforgeInsmod(insmodAid.value, name, params || undefined);
    // insmod 返回数组：[{modname,ret,msg}]，ret!=0 视为失败
    const item = Array.isArray(res) ? res[0] : undefined;
    if (item && typeof item.ret === 'number' && item.ret !== 0) {
      MessagePlugin.error(`模块 ${name} 加载失败: ${item.msg || 'ret=' + item.ret}`);
    } else {
      MessagePlugin.success(`模块 ${name} 加载成功`);
    }
    insmodVisible.value = false;
    tab.value = 'modules';
    refreshModules();
  } catch (e: unknown) {
    MessagePlugin.error(`加载失败: ${(e as Error).message}`);
  } finally {
    acting.value = false;
  }
}

async function onRmmod(name: string) {
  if (!currentAgent.value || !name) return;
  /* 动作锚定打开对话框时的主机：卸载后防护/审计能力立即失效，确认前
   * 切换主机也不把卸载发到当前选中的另一台主机上 */
  const aid = currentAgent.value;
  // 卸载安全模块属于变更类操作，弹确认
  const dialog = DialogPlugin.confirm({
    header: '卸载模块',
    body: `确认卸载模块 ${name}？卸载后对应防护/审计能力立即失效。`,
    confirmBtn: { content: '卸载', theme: 'danger' },
    onConfirm: () => {
      dialog.destroy();
      doRmmod(aid, name);
    },
    onClose: () => dialog.destroy(),
  });
}

async function doRmmod(aid: string, name: string) {
  if (!aid || !name) return;
  acting.value = true;
  try {
    const res = await ctforgeRmmod(aid, name);
    const item = Array.isArray(res) ? res[0] : undefined;
    if (item && typeof item.ret === 'number' && item.ret !== 0) {
      MessagePlugin.error(`模块 ${name} 卸载失败: ${item.msg || 'ret=' + item.ret}`);
    } else {
      MessagePlugin.success(`模块 ${name} 卸载成功`);
      // 若 Drawer 正展示该模块，卸载后详情不再开放
      if (drawerOpen.value && drawerName.value === name) {
        drawerOpen.value = false;
        drawerName.value = '';
        drawerRow.value = null;
      }
    }
    refreshModules();
  } catch (e: unknown) {
    MessagePlugin.error(`卸载失败: ${(e as Error).message}`);
  } finally {
    acting.value = false;
  }
}

// ---------- 模块详情 Drawer ----------
function openDetail(name: string) {
  const row = catalog.value.find((m) => m.name === name);
  if (!row || !row.loaded) {
    MessagePlugin.warning(`模块 ${name} 未加载：详情（配置/状态/事件/日志）需模块加载后开放`);
    return;
  }
  drawerName.value = name;
  drawerRow.value = row;
  drawerTab.value = 'overview';
  dumpError.value = '';
  dumpData.value = null;
  dumpRaw.value = '';
  drawerLogRows.value = [];
  drawerOpen.value = true;
  refreshDump();
  fetchMeta();
}

// 概览 dump：eBPF 模块走 dump；kmod 模块（.ko）无 dump 子命令，空子命令=列出 sysfs 参数
async function refreshDump() {
  // 不再用 loadingDump 早退：抽屉切模块时旧请求在飞，早退会把新模块的
  // 刷新静默丢弃、旧响应随后写进新抽屉。改为每次请求自增 token 作废旧响应
  // （timer/按钮入口仍各自带 !loadingDump 防重入，此处放行即「新替旧」）。
  if (!currentAgent.value || !drawerName.value) return;
  const myToken = ++dumpToken;
  loadingDump.value = true;
  dumpError.value = '';
  try {
    const sub = (drawerRow.value?.path || '').endsWith('.ko') ? '' : 'dump';
    const res = await ctforgeModCmd(currentAgent.value, drawerName.value, sub);
    if (myToken !== dumpToken) return; // 已切模块/重开抽屉：丢弃过期响应
    if (isCtfError(res)) {
      dumpData.value = null;
      dumpError.value = `${drawerName.value} 无结构化状态（${ctfErrMsg(
        res,
        '不支持 dump',
      )}）；可在「配置」页下发子命令，或查看「事件」页`;
    } else if (errObjMsg(res)) {
      dumpData.value = null;
      dumpError.value = `读取失败: ${errObjMsg(res)}（agent 版本过旧时请重新部署 CTForge）`;
    } else {
      const { code: _c, msg: _m, ...rest } = (res || {}) as Record<string, unknown>;
      const hasContent = Object.keys(rest).length > 0;
      dumpData.value = hasContent ? rest : null;
      dumpError.value = hasContent ? '' : '此模块 dump 无结构化内容（审计型模块可查看「事件」页实时流）';
    }
    dumpRaw.value = JSON.stringify(res, null, 2);
  } catch (e: unknown) {
    if (myToken !== dumpToken) return;
    dumpData.value = null;
    dumpError.value = `读取失败: ${(e as Error).message}`;
  } finally {
    if (myToken === dumpToken) loadingDump.value = false;
  }
}

// 配置页：schema 表单（MetaConfig）/ 高级 raw（RawCmdBox）内聚在组件内；
// index 侧仅在 onMetaChanged 回调里同步概览 dump。

// 日志页：daemon 日志按模块名过滤（过滤在前端做，不新增服务端接口）
async function refreshDrawerLogs() {
  // 与 refreshDump 同法：token 作废晚到响应（行数切换/勾选「仅本模块」/切模块交错时）
  if (!currentAgent.value || !drawerName.value) return;
  const myToken = ++drawerLogToken;
  loadingDrawerLogs.value = true;
  try {
    const res = await ctforgeLogs(currentAgent.value, drawerLogLines.value);
    if (myToken !== drawerLogToken) return; // 已切模块/参数已变：丢弃过期响应
    if (res && res.ok) {
      let rows = toLogRows(res.stdout || '（日志为空）');
      if (drawerLogOnly.value) {
        const kw = drawerName.value.toLowerCase();
        rows = rows.filter((r) => r.text.toLowerCase().includes(kw));
        if (!rows.length) {
          rows = [{ text: `（未过滤到包含 ${drawerName.value} 的日志行，可取消勾选「仅本模块」）`, level: '' }];
        }
      }
      drawerLogRows.value = rows;
    } else {
      drawerLogRows.value = [{ text: `读取失败: ${res?.stderr || 'exit ' + res?.exit_code}`, level: 'ERROR' }];
    }
  } catch (e: unknown) {
    if (myToken !== drawerLogToken) return;
    drawerLogRows.value = [{ text: `读取失败: ${(e as Error).message}`, level: 'ERROR' }];
  } finally {
    if (myToken === drawerLogToken) loadingDrawerLogs.value = false;
  }
}

// 详情页卸载：确认后关闭 Drawer 并走既有卸载链路
function onDrawerRmmod() {
  if (!drawerName.value) return;
  const name = drawerName.value;
  /* 同 onRmmod：动作锚定打开对话框时的主机 */
  const aid = currentAgent.value;
  const dialog = DialogPlugin.confirm({
    header: '卸载模块',
    body: `确认卸载模块 ${name}？卸载后对应防护/审计能力立即失效。`,
    confirmBtn: { content: '卸载', theme: 'danger' },
    onConfirm: () => {
      dialog.destroy();
      drawerOpen.value = false;
      doRmmod(aid, name);
    },
    onClose: () => dialog.destroy(),
  });
}

async function onTtlApply() {
  if (!currentAgent.value || !ttlForm.applyCmd || !ttlForm.revertCmd) return;
  acting.value = true;
  try {
    // ctforged ops_ttl 按空格分词、以 " -- " 分隔生效/回滚命令，不剥引号：
    // 两侧命令各自原样拼接（命令内部不得包含引号）
    const applyCmd = ttlForm.applyCmd.trim().replace(/'/g, '').replace(/"/g, '');
    const revertCmd = ttlForm.revertCmd.trim().replace(/'/g, '').replace(/"/g, '');
    const params = `apply ${ttlForm.seconds} ${applyCmd} -- ${revertCmd}`;
    const res = await ctforgeTtl(currentAgent.value, params);
    if (isCtfError(res)) {
      MessagePlugin.error(`下发失败: ${ctfErrMsg(res, 'CTForge 返回错误')}`);
    } else {
      MessagePlugin.success(`限时规则已下发（id=${(res as { id?: number })?.id ?? '?'}，到期自动回滚）`);
    }
    refreshTtl();
  } catch (e: unknown) {
    MessagePlugin.error(`下发失败: ${(e as Error).message}`);
  } finally {
    acting.value = false;
  }
}

async function onTtlCancel() {
  if (!currentAgent.value || !ttlForm.cancelId) return;
  await doTtlCancel(ttlForm.cancelId);
  ttlForm.cancelId = '';
}

async function onTtlCancelRow(id: number | undefined) {
  if (!currentAgent.value || id === undefined) return;
  await doTtlCancel(String(id));
}

async function doTtlCancel(id: string) {
  acting.value = true;
  try {
    const res = await ctforgeTtl(currentAgent.value, `cancel ${id}`);
    if (isCtfError(res)) {
      MessagePlugin.error(`取消失败: ${ctfErrMsg(res, 'CTForge 返回错误')}`);
    } else {
      MessagePlugin.success(`已取消规则 ${id}（当前生效状态保持）`);
    }
    refreshTtl();
  } catch (e: unknown) {
    MessagePlugin.error(`取消失败: ${(e as Error).message}`);
  } finally {
    acting.value = false;
  }
}

// ---------- 批量操作 ----------
async function onBatchInsmod() {
  const names = [...selectedUnloaded.value];
  if (!names.length) return;
  /* 动作锚定打开对话框时的主机：批量加载逐个串行下发，中途切走
   * 主机时剩余模块不得装到新选中的主机上 */
  const aid = currentAgent.value;
  const dialog = DialogPlugin.confirm({
    header: '批量加载模块',
    body: `确认加载 ${names.length} 个模块：${names.join('、')}？`,
    confirmBtn: { content: '加载', theme: 'primary' },
    onConfirm: async () => {
      dialog.destroy();
      await batchRun(names, (n) => ctforgeInsmod(aid, n));
    },
    onClose: () => dialog.destroy(),
  });
}

async function onBatchRmmod() {
  const names = [...selectedLoaded.value];
  if (!names.length) return;
  /* 同 onBatchInsmod：批量卸载锚定打开对话框时的主机 */
  const aid = currentAgent.value;
  const dialog = DialogPlugin.confirm({
    header: '批量卸载模块',
    body: `确认卸载 ${names.length} 个模块：${names.join('、')}？卸载后对应防护/审计能力立即失效。`,
    confirmBtn: { content: '卸载', theme: 'danger' },
    onConfirm: async () => {
      dialog.destroy();
      await batchRun(names, (n) => ctforgeRmmod(aid, n));
    },
    onClose: () => dialog.destroy(),
  });
}

// 串行执行避免 ctforged 并发模块操作互踩；逐个统计成功/失败
async function batchRun(names: string[], fn: (n: string) => Promise<unknown>) {
  acting.value = true;
  const okList: string[] = [];
  const failList: string[] = [];
  try {
    for (const n of names) {
      try {
        const res = await fn(n);
        const item = Array.isArray(res) ? res[0] : undefined;
        if (item && typeof item.ret === 'number' && item.ret !== 0) failList.push(n);
        else okList.push(n);
      } catch {
        failList.push(n);
      }
    }
    if (failList.length) {
      MessagePlugin.warning(`批量操作完成：成功 ${okList.length}，失败 ${failList.length}（${failList.join('、')}）`);
    } else {
      MessagePlugin.success(`批量操作完成：${okList.length} 个模块成功`);
    }
    selectedRowKeys.value = [];
    refreshModules();
  } finally {
    acting.value = false;
  }
}

// 部署 ctforged 到目标主机（下载全家桶并就地重启服务，先确认）
async function onDeploy() {
  if (!currentAgent.value) return;
  /* 动作锚定打开对话框时的主机：部署会下载全家桶并重启目标主机上的
   * 服务，确认前切换主机也不把部署发到当前选中的另一台主机上 */
  const aid = currentAgent.value;
  const dialog = DialogPlugin.confirm({
    header: '部署 / 升级 CTForge',
    body: `确认在主机 ${aid} 上部署最新 CTForge 全家桶？将下载二进制与 payload 并在数秒后自动重启服务（连接会短暂中断）。`,
    confirmBtn: { content: '部署', theme: 'warning' },
    onConfirm: () => {
      dialog.destroy();
      doDeploy(aid);
    },
    onClose: () => dialog.destroy(),
  });
}

async function doDeploy(aid: string) {
  if (!aid) return;
  deploying.value = true;
  try {
    const res = await ctforgeDeploy(aid);
    if (res.ok) {
      MessagePlugin.success('CTForge 部署完成，服务将在数秒后自动重启');
      setTimeout(() => {
        refreshStatus();
        refreshModules();
      }, 8000);
    } else {
      MessagePlugin.error(`部署失败: ${res.stderr || 'exit ' + res.exit_code}`);
    }
  } catch (e: unknown) {
    MessagePlugin.error(`部署请求失败: ${(e as Error).message}`);
  } finally {
    deploying.value = false;
  }
}

// ---------- 日志自动刷新（仅日志页签可见期间轮询） ----------
// 与 dump/drawerLog/ttl 定时器同一设计：页签不可见即停轮询。此前只看
// 自动开关——开着自动刷新切到其他页签仍每 10s 向目标主机下发一次日志
// 读取命令（agent 侧是真实命令执行，不是轻量查询）。
function stopLogTimer() {
  if (logTimer) {
    clearInterval(logTimer);
    logTimer = null;
  }
}
function syncLogTimer() {
  stopLogTimer();
  if (logAuto.value && tab.value === 'logs') {
    logTimer = setInterval(() => {
      if (!loadingLogs.value) refreshLogs();
    }, 10000);
  }
}
watch([logAuto, tab], syncLogTimer);

// ---------- Drawer 概览 dump 自动刷新（打开且位于概览页时 10s） ----------
function stopDumpTimer() {
  if (dumpTimer) {
    clearInterval(dumpTimer);
    dumpTimer = null;
  }
}
function syncDumpTimer() {
  const on = dumpAuto.value && drawerOpen.value && drawerTab.value === 'overview';
  stopDumpTimer();
  if (on) {
    dumpTimer = setInterval(() => {
      if (!loadingDump.value) refreshDump();
    }, 10000);
  }
}
watch([dumpAuto, drawerOpen, drawerTab], syncDumpTimer);

// ---------- Drawer 日志自动刷新（打开且位于日志页时 10s） ----------
// 进入日志页时主动拉一次；自动开关/页签/开合变化时重挂 timer
function stopDrawerLogTimer() {
  if (drawerLogTimer) {
    clearInterval(drawerLogTimer);
    drawerLogTimer = null;
  }
}
function syncDrawerLogTimer() {
  const on = drawerLogAuto.value && drawerOpen.value && drawerTab.value === 'logs';
  stopDrawerLogTimer();
  if (on) {
    drawerLogTimer = setInterval(() => {
      if (!loadingDrawerLogs.value) refreshDrawerLogs();
    }, 10000);
  }
}
watch([drawerLogAuto, drawerOpen, drawerTab], syncDrawerLogTimer);
watch(drawerTab, (v) => {
  if (drawerOpen.value && v === 'logs' && currentAgent.value) refreshDrawerLogs();
});

// ---------- 限时规则轮询（面板激活期间 10s 刷新 seconds_left） ----------
let ttlTimer: ReturnType<typeof setInterval> | null = null;
watch(tab, (v) => {
  if (v === 'ttl' && !ttlTimer) {
    ttlTimer = setInterval(() => {
      if (currentAgent.value && !loadingTtl.value) refreshTtl();
    }, 10000);
  } else if (v !== 'ttl' && ttlTimer) {
    clearInterval(ttlTimer);
    ttlTimer = null;
  }
});

// ---------- 状态自动刷新（daemon 徽标保持新鲜） ----------
let statusTimer: ReturnType<typeof setInterval> | null = null;
onMounted(() => {
  loadAgents();
  // 嵌入详情页时主机已由 agentId 绑定，loadAgents 直接返回，不触发
  // 任何数据域的首次拉取——页面进来是空的，要等手动点刷新。
  // 这里补上首次刷新：全局视图 loadAgents 成功路径会自己调
  // onAgentChange，此处 currentAgent 尚为空、守卫自然跳过，不会重复。
  if (currentAgent.value) onAgentChange();
  // 版本基准一次获取（服务端内置版本随镜像构建固定，无需轮询）
  getVersions()
    .then((v) => {
      versionsInfo.value = v;
    })
    .catch(() => {}); // 拿不到基准仅意味着无过旧提示，不打扰主流程
  statusTimer = setInterval(() => {
    if (currentAgent.value && !loadingStatus.value) refreshStatus();
  }, 30000);
});
onBeforeUnmount(() => {
  stopLogTimer();
  if (statusTimer) clearInterval(statusTimer);
  if (ttlTimer) clearInterval(ttlTimer);
  stopDumpTimer();
  stopDrawerLogTimer();
});
</script>

<style scoped>
.tab-toolbar {
  display: flex;
  gap: 12px;
  align-items: center;
  margin-bottom: 12px;
  flex-wrap: wrap;
}

.json-pre {
  background: var(--td-bg-color-page);
  border-radius: 6px;
  padding: 12px;
  margin: 0;
  font-size: 12px;
  line-height: 1.6;
  max-height: 420px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}

.log-pre {
  max-height: 560px;
}

.log-error {
  color: var(--td-error-color);
}

.log-warn {
  color: var(--td-warning-color);
}

.hist-label {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.mono {
  font-family: monospace;
}

/* 守护进程状态卡：更新时间 / stale 徽标 / 错误态操作区 */
.status-updated {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.status-error-hint {
  margin-top: 6px;
  color: var(--td-text-color-secondary);
  font-size: 12px;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
}

/* 加载对话框：参数用法提示 */
.insmod-hint {
  margin-top: 8px;
  color: var(--td-text-color-secondary);
  font-size: 12px;
  line-height: 1.6;
}
</style>
