<template>
  <div>
    <!-- 版本总览：内置组件 + 当前生效发布 -->
    <t-card title="版本信息" :bordered="false">
      <template #actions>
        <t-space :size="8">
          <t-tag v-if="effectiveVersion" theme="primary" variant="light">
            升级目标：{{ effectiveVersion }}
          </t-tag>
          <t-button size="small" variant="outline" :loading="loading" @click="fetchAll">刷新</t-button>
        </t-space>
      </template>
      <t-descriptions :column="3">
        <t-descriptions-item label="CTForge（内置）">
          <span class="mono">{{ info?.ctforged || '-' }}</span>
        </t-descriptions-item>
        <t-descriptions-item label="agent（内置）">
          <span class="mono">{{ info?.agent || '-' }}</span>
        </t-descriptions-item>
        <t-descriptions-item label="当前发布">
          <span class="mono">
            {{ releases.latest ? releases.latest : '未发布（用内置）' }}
            <template v-if="latestRelease">（{{ fmtTime(latestRelease.published_at) }} by {{ latestRelease.published_by || '-' }}）</template>
          </span>
        </t-descriptions-item>
      </t-descriptions>
      <t-alert theme="info" style="margin-top: 12px">
        合体形态：agent 无独立二进制，ctforge-agent 即合体 CTForge 守护进程（内嵌 agent 线程）。发布的新版本将优先通过
        <code>/download/agent</code> 与 <code>/download/ctforged</code> 分发；主机升级走轻量换代（替换二进制 + 重启 CTForge）。
      </t-alert>
    </t-card>

    <!-- 发布新版本 -->
    <t-card title="发布新版本" :bordered="false" style="margin-top: 16px">
      <t-form label-width="120" style="max-width: 640px">
        <t-form-item label="版本号" name="version">
          <t-input v-model="pubForm.version" placeholder="如 0.2.1 或 v0.1.1-20261127" />
        </t-form-item>
        <t-form-item label="备注" name="notes">
          <t-input v-model="pubForm.notes" placeholder="变更说明（可选）" />
        </t-form-item>
        <t-form-item label="amd64 二进制">
          <div>
            <input ref="fileAmd64" type="file" class="file-input" aria-label="amd64 二进制" @change="onPickFile('amd64', $event)" />
            <div v-if="pickedFiles.amd64" class="file-picked">
              {{ pickedFiles.amd64.name }}（{{ fmtSize(pickedFiles.amd64.size) }}）
            </div>
          </div>
        </t-form-item>
        <t-form-item label="arm64 二进制">
          <div>
            <input ref="fileArm64" type="file" class="file-input" aria-label="arm64 二进制" @change="onPickFile('arm64', $event)" />
            <div v-if="pickedFiles.arm64" class="file-picked">
              {{ pickedFiles.arm64.name }}（{{ fmtSize(pickedFiles.arm64.size) }}）
            </div>
          </div>
        </t-form-item>
        <t-form-item>
          <t-space>
            <t-button theme="primary" :loading="publishing" :disabled="!canPublish" @click="onPublish">
              发布并设为最新
            </t-button>
            <span class="pub-hint">发布即生效：后续升级 / 部署将分发此版本（至少上传一个架构）</span>
          </t-space>
        </t-form-item>
      </t-form>
    </t-card>

    <!-- 已发布版本列表 -->
    <t-card title="已发布版本" :bordered="false" style="margin-top: 16px">
      <template #actions>
        <t-tag v-if="releases.versions.length" variant="light">{{ releases.versions.length }} 个版本</t-tag>
      </template>
      <t-alert v-if="!loading && releases.versions.length === 0" theme="info">
        尚未发布过版本。当前升级目标为服务端内置版本 {{ info?.agent || '-' }}。
      </t-alert>
      <t-table v-else :data="releases.versions" :columns="relColumns" row-key="version" hover>
        <template #version="{ row }">
          <t-space :size="6">
            <span class="mono">{{ row.version }}</span>
            <t-tag v-if="releases.latest === row.version" theme="success" variant="light" size="small">生效中</t-tag>
          </t-space>
        </template>
        <template #published="{ row }">
          {{ fmtTime(row.published_at) }}<span v-if="row.published_by"> by {{ row.published_by }}</span>
        </template>
        <template #files="{ row }">
          <div v-for="(f, arch) in row.files" :key="arch" class="file-line">
            <t-tag size="small" variant="outline">{{ arch }}</t-tag>
            <span class="mono sha">{{ f.sha256.slice(0, 16) }}…</span>
            <span class="dim">{{ fmtSize(f.size) }}</span>
          </div>
        </template>
        <template #op="{ row }">
          <t-space break-line>
            <t-link v-if="releases.latest !== row.version" theme="primary" hover="color" @click="onActivate(row)">设为最新</t-link>
            <t-popconfirm content="确认删除该发布？删除后文件一并移除。" @confirm="onDelete(row)">
              <t-link theme="danger" hover="color">删除</t-link>
            </t-popconfirm>
          </t-space>
        </template>
      </t-table>
    </t-card>

    <!-- 主机版本与批量升级 -->
    <t-card title="主机版本" :bordered="false" style="margin-top: 16px">
      <template #actions>
        <t-space :size="8">
          <t-tag v-if="upgradeTargets.length" theme="warning" variant="light">{{ upgradeTargets.length }} 台可升级</t-tag>
          <t-button
            size="small"
            theme="primary"
            variant="outline"
            :loading="batchUpgrading"
            :disabled="selectedAgents.length === 0"
            @click="onBatchUpgrade"
            v-if="canUpgrade"
          >
            升级所选（{{ selectedAgents.length }}）
          </t-button>
          <t-button size="small" variant="outline" :loading="loadingAgents" @click="fetchAgents">刷新</t-button>
        </t-space>
      </template>
      <t-alert v-if="upgradeTargets.length" theme="warning" style="margin-bottom: 12px">
        {{ upgradeTargets.length }} 台主机 agent 版本低于 {{ effectiveVersion || '最新' }}，可勾选后批量升级。
        升级为换代合体二进制并重启 CTForge（约 10 秒断连，模块与规则不受影响）。
      </t-alert>
      <t-table
        :data="agents"
        :columns="agentColumns"
        row-key="agent_id"
        hover
        :selected-row-keys="selectedAgents"
        @select-change="(keys: any) => (selectedAgents = keys as string[])"
      >
        <template #online="{ row }">
          <t-tag :theme="row.online ? 'success' : 'danger'" variant="light" size="small">
            {{ row.online ? '在线' : '离线' }}
          </t-tag>
        </template>
        <template #version="{ row }">
          <t-space :size="6">
            <span class="mono">{{ row.version || '-' }}</span>
            <t-tag v-if="isOutdated(row)" theme="warning" variant="light" size="small">过旧</t-tag>
          </t-space>
        </template>
        <template #upgraded_at="{ row }">
          <span class="dim">{{ rowUpgradeResult[row.agent_id]?.text || '-' }}</span>
        </template>
        <template #op="{ row }">
          <t-link
            v-if="canUpgrade"
            theme="primary"
            hover="color"
            :disabled="!row.online || upgradingId === row.agent_id"
            @click="onUpgradeOne(row)"
          >
            {{ upgradingId === row.agent_id ? '升级中…' : '升级' }}
          </t-link>
        </template>
      </t-table>
    </t-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { listAgents, remoteUpgrade } from '@/api/agent';
import type { Agent } from '@/api/agent';
import { hasPerm } from '@/utils/auth';
import { getVersions, listReleases, publishRelease, activateRelease, deleteRelease, compareVersion } from '@/api/version';
import type { VersionsInfo, ReleasesInfo, AgentRelease } from '@/api/version';

// ---------- 数据 ----------
const loading = ref(false);
// 页面 perm 为 system.deploy（可进页面即可发布）；对主机执行升级动作需 agent.upgrade
const canUpgrade = hasPerm('agent.upgrade');
const info = ref<VersionsInfo | null>(null);
const releases = ref<ReleasesInfo>({ versions: [], latest: '', builtin: { version: '', files: {} } });
const agents = ref<Agent[]>([]);
const loadingAgents = ref(false);

// 当前生效版本（发布优先，回退内置）
const effectiveVersion = computed(() => releases.value.latest || info.value?.agent || '');
const latestRelease = computed(() => releases.value.versions.find((v) => v.version === releases.value.latest));

// ---------- 拉取 ----------
const fetchAll = async () => {
  loading.value = true;
  try {
    const [vi, rl] = await Promise.all([getVersions(), listReleases()]);
    info.value = vi;
    releases.value = rl;
  } catch (e: any) {
    MessagePlugin.error(`读取版本信息失败: ${e?.message || e}`);
  } finally {
    loading.value = false;
  }
};

const fetchAgents = async () => {
  loadingAgents.value = true;
  try {
    agents.value = await listAgents();
  } catch (e: any) {
    MessagePlugin.error(`读取主机列表失败: ${e?.message || e}`);
  } finally {
    loadingAgents.value = false;
  }
};

// ---------- 发布 ----------
const pubForm = reactive({ version: '', notes: '' });
const pickedFiles = reactive<{ amd64?: File; arm64?: File }>({});
const publishing = ref(false);
const canPublish = computed(
  () => pubForm.version.trim().length > 0 && !!(pickedFiles.amd64 || pickedFiles.arm64) && !publishing.value
);

const onPickFile = (arch: 'amd64' | 'arm64', ev: Event) => {
  const inp = ev.target as HTMLInputElement;
  pickedFiles[arch] = inp.files?.[0];
  // 取走 File 后清空原生 value：发布成功会程序性重置 pickedFiles，
  // 若 input 仍持有旧路径，重选同一文件不触发 change（value 未变），
  // pickedFiles 永远留空、发布按钮卡死。清掉后每次选择必触发 change。
  inp.value = '';
};

const onPublish = async () => {
  publishing.value = true;
  try {
    const rel = await publishRelease(pubForm.version.trim(), pubForm.notes.trim(), {
      amd64: pickedFiles.amd64,
      arm64: pickedFiles.arm64,
    });
    MessagePlugin.success(`已发布 ${rel.version} 并设为最新（${Object.keys(rel.files).join(' / ')}）`);
    pubForm.version = '';
    pubForm.notes = '';
    pickedFiles.amd64 = undefined;
    pickedFiles.arm64 = undefined;
    await fetchAll();
    await fetchAgents();
  } catch (e: any) {
    MessagePlugin.error(`发布失败: ${e?.message || e}`);
  } finally {
    publishing.value = false;
  }
};

// ---------- 发布列表操作 ----------
const onActivate = async (row: AgentRelease) => {
  try {
    await activateRelease(row.version);
    MessagePlugin.success(`已切换最新版本为 ${row.version}`);
    await fetchAll();
  } catch (e: any) {
    MessagePlugin.error(`切换失败: ${e?.message || e}`);
  }
};

const onDelete = async (row: AgentRelease) => {
  try {
    await deleteRelease(row.version);
    MessagePlugin.success(`已删除发布 ${row.version}`);
    await fetchAll();
  } catch (e: any) {
    MessagePlugin.error(`删除失败: ${e?.message || e}`);
  }
};

// ---------- 主机升级 ----------
// 当前生效版本低于/高于判断：semver（后缀不参与）
const isOutdated = (a: Agent) => {
  if (!a.version || !effectiveVersion.value) return false;
  return compareVersion(a.version, effectiveVersion.value) < 0;
};
const upgradeTargets = computed(() => agents.value.filter((a) => a.online && isOutdated(a)));

const selectedAgents = ref<string[]>([]);
const upgradingId = ref('');
const batchUpgrading = ref(false);
const rowUpgradeResult = reactive<Record<string, { ok: boolean; text: string }>>({});

const upgradeOne = async (a: Agent): Promise<boolean> => {
  // url 留空：服务端按 agent 架构自动指向分发端点并补全 sha256/version
  try {
    const res: any = await remoteUpgrade(a.agent_id);
    const okFlag = !!(res && res.ok);
    rowUpgradeResult[a.agent_id] = {
      ok: okFlag,
      text: okFlag ? `已升级到 ${effectiveVersion.value}，等待服务重启` : `失败：${res?.message || '未知错误'}`,
    };
    return okFlag;
  } catch (e: any) {
    rowUpgradeResult[a.agent_id] = { ok: false, text: `失败：${e?.message || e}` };
    return false;
  }
};

const onUpgradeOne = async (row: Agent) => {
  if (!confirm(`确认升级 ${row.name}（${row.ip}）到 ${effectiveVersion.value}？升级期间 CTForge 将重启约 10 秒。`)) return;
  upgradingId.value = row.agent_id;
  try {
    await upgradeOne(row);
  } finally {
    upgradingId.value = '';
    setTimeout(fetchAgents, 15000); // 服务重启后刷新版本上报
  }
};

const onBatchUpgrade = async () => {
  const targets = agents.value.filter((a) => selectedAgents.value.includes(a.agent_id) && a.online);
  if (targets.length === 0) {
    MessagePlugin.warning('所选主机均不在线');
    return;
  }
  if (!confirm(`确认升级 ${targets.length} 台主机到 ${effectiveVersion.value}？每台升级后 CTForge 重启约 10 秒。`)) return;
  batchUpgrading.value = true;
  let okCount = 0;
  try {
    for (const a of targets) {
      // 逐台串行：重启窗口错开，便于观察 per-row 结果
      if (await upgradeOne(a)) okCount++;
    }
    MessagePlugin.success(`批量升级完成：${okCount}/${targets.length} 成功`);
  } finally {
    batchUpgrading.value = false;
    setTimeout(fetchAgents, 20000);
  }
};

// ---------- 表格列 ----------
const relColumns: PrimaryTableCol[] = [
  { colKey: 'version', title: '版本', width: 200 },
  { colKey: 'published', title: '发布时间', width: 220 },
  { colKey: 'notes', title: '备注', ellipsis: true },
  { colKey: 'files', title: '文件（arch / sha256 / 大小）' },
  { colKey: 'op', title: '操作', width: 140 },
];

const agentColumns: PrimaryTableCol[] = [
  { colKey: 'row-select', type: 'multiple', width: 46 },
  { colKey: 'name', title: '主机', width: 160 },
  { colKey: 'ip', title: 'IP', width: 140 },
  { colKey: 'arch', title: '架构', width: 90, cell: (_, { row }: any) => row.arch || '-' },
  { colKey: 'online', title: '状态', width: 90 },
  { colKey: 'version', title: 'agent 版本', width: 170 },
  { colKey: 'upgraded_at', title: '升级结果' },
  { colKey: 'op', title: '操作', width: 100 },
];

// ---------- 工具 ----------
const fmtTime = (ts: number) => {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
};

const fmtSize = (n: number) => {
  if (!n) return '-';
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  return `${(n / 1024).toFixed(0)} KB`;
};

onMounted(() => {
  fetchAll();
  fetchAgents();
});
</script>

<style scoped>
.mono {
  font-family: 'JetBrains Mono', Menlo, Consolas, monospace;
}

.sha {
  font-size: 12px;
}

.dim {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.file-input {
  color: var(--td-text-color-primary);
}

.file-picked {
  margin-top: 4px;
  color: var(--td-brand-color);
  font-size: 12px;
}

.file-line {
  display: flex;
  gap: 8px;
  align-items: center;
  line-height: 22px;
}

.pub-hint {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}
</style>
