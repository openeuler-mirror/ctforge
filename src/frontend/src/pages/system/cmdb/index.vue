<template>
  <div>
    <!-- 概览：主机数 / 责任人分布 / 环境分布 -->
    <t-card :bordered="false" style="margin-bottom: 16px">
      <template #title>
        <t-space :size="8" align="center">
          <span>资产概览</span>
          <t-tag variant="light" size="small">{{ rows.length }} 台主机</t-tag>
        </t-space>
      </template>
      <t-space :size="24" break-line>
        <div>
          <div class="ov-label">责任人分布</div>
          <t-space :size="6" style="margin-top: 6px">
            <t-tag
              v-for="c in ownerStats"
              :key="c.owner"
              :theme="c.owner === 'admin' ? 'warning' : 'primary'"
              variant="light"
              style="cursor: pointer"
              @click="ownerFilter = ownerFilter === c.owner ? '' : c.owner"
            >{{ c.owner }} × {{ c.n }}</t-tag>
          </t-space>
        </div>
        <div>
          <div class="ov-label">环境分布</div>
          <t-space :size="6" style="margin-top: 6px">
            <t-tag
              v-for="c in envStats"
              :key="c.env"
              variant="outline"
              style="cursor: pointer"
              @click="envFilter = envFilter === c.env ? '' : c.env"
            >{{ c.env }} × {{ c.n }}</t-tag>
          </t-space>
        </div>
      </t-space>
    </t-card>

    <!-- 资产表 -->
    <t-card :bordered="false">
      <template #title>主机资产</template>
      <template #actions>
        <t-space :size="8">
          <t-select
            v-model="ownerFilter"
            clearable
            placeholder="责任人"
            style="width: 140px"
            :options="ownerOptions"
          />
          <t-select
            v-model="envFilter"
            clearable
            placeholder="环境"
            style="width: 120px"
            :options="envOptions"
          />
          <t-input v-model="keyword" placeholder="搜索主机/IP/MachineID" clearable style="width: 220px" />
          <t-button size="small" variant="outline" :loading="loading" @click="fetchAll">刷新</t-button>
        </t-space>
      </template>
      <t-alert theme="info" style="margin-bottom: 12px">
        CMDB 资产台账：记录主机责任人（默认属于管理员，管理员可分配给其他用户）、环境、部门与位置。
        MachineID 为机器级唯一标识（重装 agent / 改名不变）。
      </t-alert>
      <t-table :data="filteredRows" :columns="columns" :loading="loading" row-key="agent_id" hover>
        <template #host="{ row }">
          <div class="host-cell">
            <span class="host-main">{{ row.remark || row.name }}</span>
            <span class="host-sub">{{ row.hostname }} · {{ row.ip }}</span>
          </div>
        </template>
        <template #machineid="{ row }">
          <span class="mono mid" :title="row.machineid">{{ shortMid(row.machineid) }}</span>
        </template>
        <template #online="{ row }">
          <!-- 三态与主机列表页一致：待接入 ≠ 离线（局域网发现但尚未接入控制通道） -->
          <t-tag v-if="row.online" theme="success" variant="light" size="small">在线</t-tag>
          <t-tooltip v-else-if="row.discovered" content="局域网发现的主机，尚未接入控制通道">
            <t-tag theme="warning" variant="light" size="small">待接入</t-tag>
          </t-tooltip>
          <t-tag v-else theme="danger" variant="light" size="small">离线</t-tag>
        </template>
        <template #owner="{ row }">
          <t-tag :theme="row.owner === 'admin' ? 'warning' : 'primary'" variant="light" size="small">
            {{ row.owner }}
          </t-tag>
        </template>
        <template #env="{ row }">
          <t-tag v-if="row.env" variant="outline" size="small">{{ row.env }}</t-tag>
          <span v-else class="dim">-</span>
        </template>
        <template #updated="{ row }">
          <span v-if="row.updated_at" class="dim">{{ fmtTime(row.updated_at) }}<template v-if="row.updated_by"> · {{ row.updated_by }}</template></span>
          <span v-else class="dim">未维护</span>
        </template>
        <template #op="{ row }">
          <t-link v-if="canEditAsset" theme="primary" hover="color" @click="openEdit(row)">编辑</t-link>
        </template>
      </t-table>
    </t-card>

    <!-- 资产编辑（仅管理员；viewer 只读查看） -->
    <t-drawer v-model:visible="showEdit" :header="`资产信息：${editing?.remark || editing?.name || ''}`" size="480px">
      <t-form label-width="90px" style="margin-top: 8px">
        <t-form-item label="责任人">
          <t-select v-model="editForm.owner" clearable placeholder="默认 admin（管理员）" :options="ownerSelectOptions" />
        </t-form-item>
        <t-form-item label="归属部门">
          <t-select
            v-model="editForm.org_id"
            clearable
            placeholder="选择组织部门（部门成员可见本主机）"
            :options="orgSelectOptions"
          />
          <div class="org-hint">归属部门的成员（含下级部门）默认可见本主机（只读）</div>
        </t-form-item>
        <t-form-item label="环境">
          <t-select v-model="editForm.env" clearable placeholder="选择环境" :options="envSelectOptions" />
        </t-form-item>
        <t-form-item label="部门/业务">
          <t-input v-model="editForm.department" placeholder="如：基础平台部 / 安全业务线" />
        </t-form-item>
        <t-form-item label="位置">
          <t-input v-model="editForm.location" placeholder="如：A 栋 3F 机房-03" />
        </t-form-item>
        <t-form-item label="描述">
          <t-textarea v-model="editForm.description" :autosize="{ minRows: 3, maxRows: 6 }" placeholder="用途、备注等" />
        </t-form-item>
        <t-form-item>
          <t-space>
            <t-button theme="primary" :loading="saving" @click="doSave">保存</t-button>
            <t-button variant="outline" @click="showEdit = false">取消</t-button>
          </t-space>
        </t-form-item>
      </t-form>
    </t-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { listCMDB, updateCMDB } from '@/api/cmdb';
import type { CmdbRow } from '@/api/cmdb';
import { listAccounts, listOrgs, type OrgUnit } from '@/api/agent';
import type { Account } from '@/api/agent';
import { hasPerm } from '@/utils/auth';

const rows = ref<CmdbRow[]>([]);
const accounts = ref<Account[]>([]);
const loading = ref(false);
const saving = ref(false);
const showEdit = ref(false);
const editing = ref<CmdbRow | null>(null);
const editForm = reactive({ owner: '', org_id: '', env: '', department: '', location: '', description: '' });

// 资产信息维护需 system.cmdb（页面 perm 仅 agent.view，viewer 默认只读；
// admin 经 system.all 恒真，持有该权限点的高级运维同样可维护）
const canEditAsset = hasPerm('system.cmdb');

const ownerFilter = ref('');
const envFilter = ref('');
const keyword = ref('');

// 统计（责任人/环境分布，点击即筛选）
const ownerStats = computed(() => {
  const m = new Map<string, number>();
  for (const r of rows.value) m.set(r.owner, (m.get(r.owner) || 0) + 1);
  return Array.from(m, ([owner, n]) => ({ owner, n })).sort((a, b) => b.n - a.n);
});
const envStats = computed(() => {
  const m = new Map<string, number>();
  for (const r of rows.value) {
    const e = r.env || '未标注';
    m.set(e, (m.get(e) || 0) + 1);
  }
  return Array.from(m, ([env, n]) => ({ env, n })).sort((a, b) => b.n - a.n);
});

const filteredRows = computed(() => {
  let out = rows.value;
  if (ownerFilter.value) out = out.filter((r) => r.owner === ownerFilter.value);
  if (envFilter.value) out = out.filter((r) => (r.env || '未标注') === envFilter.value);
  const kw = keyword.value.trim().toLowerCase();
  if (kw) {
    out = out.filter((r) =>
      [r.name, r.hostname, r.remark, r.ip, r.machineid, r.department, r.location, r.description]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(kw)),
    );
  }
  return out;
});

// 责任人候选：全部可用账户（未禁用）
const ownerOptions = computed(() => ownerStats.value.map((c) => ({ label: `${c.owner}（${c.n}）`, value: c.owner })));
const ownerSelectOptions = computed(() =>
  accounts.value
    .filter((a) => !a.disabled)
    .map((a) => ({ label: a.display_name ? `${a.username}（${a.display_name}）` : a.username, value: a.username })),
);

// ---------- 组织架构联动 ----------
const orgs = ref<OrgUnit[]>([]);
const orgName = (id?: string) => (id ? orgs.value.find((o) => o.id === id)?.name || id : '');
const orgSelectOptions = computed(() => orgs.value.map((o) => ({ label: o.name, value: o.id })));
const ENV_PRESETS = ['生产', '预发', '测试', '开发'];
const envOptions = computed(() => envStats.value.map((c) => ({ label: c.env, value: c.env })));
const envSelectOptions = ENV_PRESETS.map((e) => ({ label: e, value: e }));

const columns = computed<PrimaryTableCol[]>(() => {
  const base: PrimaryTableCol[] = [
    { colKey: 'host', title: '主机', width: 220, ellipsis: true },
    { colKey: 'machineid', title: 'MachineID', width: 140 },
    { colKey: 'arch', title: '架构', width: 80, cell: (_, { row }: any) => row.arch || '-' },
    { colKey: 'online', title: '状态', width: 80 },
    { colKey: 'owner', title: '责任人', width: 110 },
    { colKey: 'org', title: '归属部门', width: 130, ellipsis: true, cell: (_, { row }: any) => (row.org_id ? orgName(row.org_id) : '-') },
    { colKey: 'env', title: '环境', width: 90 },
    { colKey: 'department', title: '部门/业务', width: 150, ellipsis: true, cell: (_, { row }: any) => row.department || '-' },
    { colKey: 'location', title: '位置', width: 140, ellipsis: true, cell: (_, { row }: any) => row.location || '-' },
    { colKey: 'description', title: '描述', ellipsis: true, cell: (_, { row }: any) => row.description || '-' },
    { colKey: 'updated', title: '维护', width: 170 },
  ];
  if (canEditAsset) base.push({ colKey: 'op', title: '操作', width: 80, fixed: 'right' });
  return base;
});

const fmtTime = (ts?: number) => {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
};

const shortMid = (m?: string) => (m ? (m.length > 12 ? `${m.slice(0, 6)}…${m.slice(-4)}` : m) : '-');

const fetchAll = async () => {
  loading.value = true;
  try {
    const [rs, accs, os] = await Promise.all([
      listCMDB(),
      listAccounts().catch(() => [] as Account[]),
      listOrgs().catch(() => [] as OrgUnit[]),
    ]);
    rows.value = rs;
    accounts.value = accs;
    orgs.value = os;
  } catch (e: any) {
    MessagePlugin.error(`读取资产列表失败: ${e?.message || e}`);
  } finally {
    loading.value = false;
  }
};

const openEdit = (row: CmdbRow) => {
  if (!canEditAsset) {
    MessagePlugin.warning('无资产维护权限（system.cmdb）');
    return;
  }
  editing.value = row;
  editForm.owner = row.owner || '';
  editForm.org_id = row.org_id || '';
  editForm.env = row.env || '';
  editForm.department = row.department || '';
  editForm.location = row.location || '';
  editForm.description = row.description || '';
  showEdit.value = true;
};

const doSave = async () => {
  if (!editing.value) return;
  saving.value = true;
  try {
    await updateCMDB(editing.value.agent_id, {
      owner: editForm.owner,
      org_id: editForm.org_id,
      env: editForm.env,
      department: editForm.department,
      location: editForm.location,
      description: editForm.description,
    });
    MessagePlugin.success('资产信息已保存');
    showEdit.value = false;
    await fetchAll();
  } catch (e: any) {
    MessagePlugin.error(`保存失败: ${e?.message || e}`);
  } finally {
    saving.value = false;
  }
};

onMounted(fetchAll);
</script>

<style scoped>
.org-hint {
  font-size: 12px;
  color: var(--td-text-color-placeholder);
  margin-top: 4px;
  line-height: 16px;
}
.ov-label {
  color: var(--td-text-color-secondary);
  font-size: 12px;
}

.host-cell {
  display: flex;
  flex-direction: column;
  line-height: 18px;
}

.host-main {
  font-weight: 500;
}

.host-sub {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}

.mono {
  font-family: 'JetBrains Mono', Menlo, Consolas, monospace;
}

.mid {
  font-size: 12px;
  color: var(--td-text-color-secondary);
}

.dim {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}
</style>
