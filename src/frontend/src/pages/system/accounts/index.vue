<template>
  <div>
    <t-tabs v-model="tab">
      <!-- ==================== 用户 ==================== -->
      <t-tab-panel value="users" label="用户" v-if="canAccounts">
        <t-card :bordered="false">
          <template #title>
            <t-space :size="8" align="center">
              <span>账户管理</span>
              <t-tag variant="light" size="small">{{ accounts.length }} 个账户</t-tag>
            </t-space>
          </template>
          <template #actions>
            <t-button theme="primary" size="small" @click="openCreate">新建账户</t-button>
          </template>
          <t-table :data="accounts" :columns="accountColumns" :loading="loadingAcc" row-key="username" hover>
            <template #role="{ row }">
              <t-tag :theme="roleTheme(row.role)" variant="light">{{ roleText(row.role) }}</t-tag>
            </template>
            <template #status="{ row }">
              <t-tag v-if="row.disabled" theme="danger" variant="light">已禁用</t-tag>
              <t-tag v-else theme="success" variant="light">正常</t-tag>
              <t-tag v-if="row.must_change" theme="warning" variant="outline" style="margin-left: 6px">待改密</t-tag>
            </template>
            <template #created="{ row }">{{ formatTime(row.created_at) }}</template>
            <template #last="{ row }">{{ row.last_login ? formatTime(row.last_login) : '-' }}</template>
            <template #op="{ row }">
              <t-space break-line>
                <t-link theme="primary" hover="color" @click="openEdit(row)">编辑</t-link>
                <t-link v-if="row.username !== selfName" theme="warning" hover="color" @click="onToggle(row)">{{
                  row.disabled ? '启用' : '禁用'
                }}</t-link>
                <t-link
                  v-if="row.username !== 'admin' && row.username !== selfName"
                  theme="danger"
                  hover="color"
                  @click="onDelete(row)"
                  >删除</t-link
                >
              </t-space>
            </template>
          </t-table>
        </t-card>
      </t-tab-panel>

      <!-- ==================== 用户组 ==================== -->
      <t-tab-panel value="usergroups" label="用户组" v-if="canGroups">
        <t-card :bordered="false">
          <template #title>
            <t-space :size="8" align="center">
              <span>用户组</span>
              <t-tag variant="light" size="small">{{ userGroups.length }} 个组</t-tag>
            </t-space>
          </template>
          <template #actions>
            <t-button theme="primary" size="small" @click="openUserGroup()">新建用户组</t-button>
          </template>
          <t-alert theme="info" style="margin-bottom: 12px">
            用户组用于批量授权：在「授权」页给用户组配置权限点与机器范围，组成员即共享该授权（与成员个人授权取并集）。
          </t-alert>
          <t-table :data="userGroups" :columns="ugColumns" :loading="loadingUG" row-key="id" hover size="small">
            <template #members="{ row }">
              <t-tag
                v-for="m in row.members.slice(0, 5)"
                :key="m"
                variant="outline"
                size="small"
                style="margin-right: 4px"
                >{{ m }}</t-tag
              >
              <span v-if="row.members.length > 5" class="more">+{{ row.members.length - 5 }}</span>
              <span v-if="!row.members.length" class="dim">（空组）</span>
            </template>
            <template #op="{ row }">
              <t-space break-line>
                <t-link theme="primary" hover="color" @click="openUserGroup(row)">编辑</t-link>
                <t-link theme="danger" hover="color" @click="onDelUserGroup(row)">删除</t-link>
              </t-space>
            </template>
          </t-table>
        </t-card>
      </t-tab-panel>

      <!-- ==================== 组织架构 ==================== -->
      <t-tab-panel value="orgs" label="组织架构" v-if="canGroups">
        <t-card :bordered="false">
          <template #title>
            <t-space :size="8" align="center">
              <span>组织架构</span>
              <t-tag variant="light" size="small">{{ orgs.length }} 个部门</t-tag>
            </t-space>
          </template>
          <template #actions>
            <t-button theme="primary" size="small" @click="openOrg()">新建部门</t-button>
          </template>
          <t-alert theme="info" style="margin-bottom: 12px">
            部门 = 主机归属 +
            成员可见性：主机资产（CMDB）「归属部门」后，本部门及下级部门成员登录即可见该主机（默认只读）；「责任人」名下主机仅责任人与管理员可见。操作权限在「授权」页配置。
          </t-alert>
          <t-table :data="orgs" :columns="orgColumns" :loading="loadingOrgs" row-key="id" hover size="small">
            <template #name="{ row }">
              <span>{{ orgLabel(row) }}</span>
            </template>
            <template #parent="{ row }">
              <span v-if="row.parent_id && orgName(row.parent_id)">{{ orgName(row.parent_id) }}</span>
              <span v-else class="dim">（顶级）</span>
            </template>
            <template #members="{ row }">
              <t-tag
                v-for="m in row.members.slice(0, 5)"
                :key="m"
                variant="outline"
                size="small"
                style="margin-right: 4px"
                >{{ m }}</t-tag
              >
              <span v-if="row.members.length > 5" class="more">+{{ row.members.length - 5 }}</span>
              <span v-if="!row.members.length" class="dim">（无成员）</span>
            </template>
            <template #op="{ row }">
              <t-space break-line>
                <t-link theme="primary" hover="color" @click="openOrg(row)">编辑</t-link>
                <t-link theme="danger" hover="color" @click="onDelOrg(row)">删除</t-link>
              </t-space>
            </template>
          </t-table>
        </t-card>
      </t-tab-panel>

      <!-- ==================== 主机分组 ==================== -->
      <t-tab-panel value="groups" label="主机分组" v-if="canGroups">
        <t-card :bordered="false">
          <template #title>
            <t-space :size="8" align="center">
              <span>主机分组</span>
              <t-tag variant="light" size="small">{{ groups.length }} 个组</t-tag>
            </t-space>
          </template>
          <template #actions>
            <t-button theme="primary" size="small" @click="openGroup()">新建分组</t-button>
          </template>
          <t-table :data="groups" :columns="groupColumns" :loading="loadingGroups" row-key="id" hover size="small">
            <template #agents="{ row }">
              <t-tag
                v-for="a in row.agents.slice(0, 3)"
                :key="a"
                variant="outline"
                size="small"
                style="margin-right: 4px"
                >{{ a }}</t-tag
              >
              <span v-if="row.agents.length > 3" class="more">+{{ row.agents.length - 3 }}</span>
            </template>
            <template #op="{ row }">
              <t-space break-line>
                <t-link theme="primary" hover="color" @click="openGroup(row)">编辑</t-link>
                <t-link theme="danger" hover="color" @click="onDelGroup(row)">删除</t-link>
              </t-space>
            </template>
          </t-table>
        </t-card>
      </t-tab-panel>

      <!-- ==================== 授权 ==================== -->
      <t-tab-panel value="grants" label="授权" v-if="canAccounts">
        <t-card :bordered="false">
          <template #title>
            <t-space :size="8" align="center">
              <span>授权管理</span>
              <t-tag variant="light" size="small">用户 {{ grants.length }} · 用户组 {{ groupGrants.length }}</t-tag>
            </t-space>
          </template>
          <template #actions>
            <t-button theme="primary" size="small" @click="openGrant()">新增授权</t-button>
          </template>
          <t-alert theme="info" style="margin-bottom: 12px">
            授权对象可为用户或用户组（组成员共享）。权限点 + 机器范围（全部/分组/指定主机）+ 有效期；
            用户最终权限为个人授权与所属组授权的并集。未配置授权的账户按角色兜底（admin 全权 / operator 运维 / viewer
            只读）。
          </t-alert>
          <t-table :data="allGrantRows" :columns="grantColumns" :loading="loadingGrants" row-key="key" hover size="small">
            <template #subject="{ row }">
              <t-space :size="6">
                <t-tag :theme="row.type === 'group' ? 'primary' : 'default'" variant="light" size="small">
                  {{ row.type === 'group' ? '用户组' : '用户' }}
                </t-tag>
                <span>{{ row.label }}</span>
              </t-space>
            </template>
            <template #perms="{ row }">
              <t-tag v-if="row.g.permissions.includes('system.all')" theme="danger" variant="light" size="small"
                >全部权限</t-tag
              >
              <template v-else>
                <t-tag
                  v-for="p in row.g.permissions.slice(0, 3)"
                  :key="p"
                  variant="outline"
                  size="small"
                  style="margin-right: 4px"
                  >{{ permText(p) }}</t-tag
                >
                <span v-if="row.g.permissions.length > 3" class="more">+{{ row.g.permissions.length - 3 }}</span>
                <span v-if="!row.g.permissions.length" class="dim">（无权限）</span>
              </template>
            </template>
            <template #scope="{ row }">
              <span v-if="row.g.scope.all">全部主机</span>
              <span v-else
                >{{ (row.g.scope.groups || []).length }} 组 + {{ (row.g.scope.agents || []).length }} 台</span
              >
            </template>
            <template #expires="{ row }">
              <span v-if="!row.g.expires_at">永不过期</span>
              <span v-else :class="{ expired: row.g.expires_at < now }">{{ formatMs(row.g.expires_at) }}</span>
            </template>
            <template #op="{ row }">
              <t-space break-line>
                <t-link theme="primary" hover="color" @click="openGrant(row)">编辑</t-link>
                <t-link theme="danger" hover="color" @click="onDelGrant(row)">删除</t-link>
              </t-space>
            </template>
          </t-table>
        </t-card>
      </t-tab-panel>
    </t-tabs>

    <!-- 用户新建/编辑 -->
    <t-dialog
      v-model:visible="showCreate"
      header="新建账户"
      :on-confirm="doCreate"
      :confirm-btn="{ loading: savingAcc }"
    >
      <t-form :data="createForm" label-width="90px">
        <t-form-item label="用户名"><t-input v-model="createForm.username" placeholder="至少 3 个字符" /></t-form-item>
        <t-form-item label="密码"
          ><t-input v-model="createForm.password" type="password" placeholder="至少 6 个字符"
        /></t-form-item>
        <t-form-item label="角色">
          <t-select v-model="createForm.role">
            <t-option value="admin" label="管理员（全部权限）" />
            <t-option value="operator" label="运维（可操作，不能管账户）" />
            <t-option value="viewer" label="只读" />
          </t-select>
        </t-form-item>
        <t-form-item label="显示名"><t-input v-model="createForm.display_name" placeholder="可选" /></t-form-item>
      </t-form>
    </t-dialog>
    <t-dialog
      v-model:visible="showEdit"
      :header="`编辑账户 ${editingAcc?.username ?? ''}`"
      :on-confirm="doUpdate"
      :confirm-btn="{ loading: savingAcc }"
    >
      <t-form :data="editForm" label-width="90px">
        <t-form-item label="角色">
          <t-select v-model="editForm.role">
            <t-option value="admin" label="管理员" />
            <t-option value="operator" label="运维" />
            <t-option value="viewer" label="只读" />
          </t-select>
        </t-form-item>
        <t-form-item label="重置密码"
          ><t-input v-model="editForm.password" type="password" placeholder="留空则不修改"
        /></t-form-item>
      </t-form>
    </t-dialog>

    <!-- 用户组编辑 -->
    <t-dialog
      v-model:visible="showUG"
      :header="editingUG?.id ? '编辑用户组' : '新建用户组'"
      width="560px"
      :on-confirm="saveUG"
      :confirm-btn="{ loading: saving }"
    >
      <t-form :data="ugForm" label-width="90px">
        <t-form-item label="名称"><t-input v-model="ugForm.name" placeholder="如：运维组 / 值班组" /></t-form-item>
        <t-form-item label="描述"><t-input v-model="ugForm.description" placeholder="可选" /></t-form-item>
        <t-form-item label="成员">
          <t-select
            v-model="ugForm.members"
            multiple
            clearable
            filterable
            placeholder="选择成员账户"
            :options="memberOptions"
            style="width: 100%"
          />
        </t-form-item>
      </t-form>
    </t-dialog>

    <!-- 组织部门编辑 -->
    <t-dialog
      v-model:visible="showOrg"
      :header="editingOrg?.id ? '编辑部门' : '新建部门'"
      width="560px"
      :on-confirm="saveOrg"
      :confirm-btn="{ loading: saving }"
    >
      <t-form :data="orgForm" label-width="90px">
        <t-form-item label="名称"
          ><t-input v-model="orgForm.name" placeholder="如：基础平台部 / 运维一组"
        /></t-form-item>
        <t-form-item label="上级部门">
          <t-select
            v-model="orgForm.parent_id"
            clearable
            placeholder="顶级部门（可选）"
            :options="parentOptions"
            style="width: 100%"
          />
        </t-form-item>
        <t-form-item label="描述"><t-input v-model="orgForm.description" placeholder="可选" /></t-form-item>
        <t-form-item label="成员">
          <t-select
            v-model="orgForm.members"
            multiple
            clearable
            filterable
            placeholder="部门成员（成员可见本部门及下级部门主机）"
            :options="memberOptions"
            style="width: 100%"
          />
        </t-form-item>
      </t-form>
    </t-dialog>

    <!-- 主机分组编辑 -->
    <t-dialog
      v-model:visible="showGroup"
      :header="editingGroup?.id ? '编辑分组' : '新建分组'"
      width="640px"
      :on-confirm="saveGroup"
      :confirm-btn="{ loading: saving }"
    >
      <t-form :data="groupForm" label-width="90px">
        <t-form-item label="名称"
          ><t-input v-model="groupForm.name" placeholder="如：生产环境 / 测试环境"
        /></t-form-item>
        <t-form-item label="描述"><t-input v-model="groupForm.description" placeholder="可选" /></t-form-item>
        <t-form-item label="包含主机">
          <t-transfer
            v-model="groupForm.agents"
            :data="agentTransferData"
            @change="(v: any) => (groupForm.agents = v as string[])"
          />
        </t-form-item>
      </t-form>
    </t-dialog>

    <!-- 授权编辑（用户/用户组） -->
    <t-dialog
      v-model:visible="showGrant"
      :header="`授权：${grantSubjectLabel}`"
      width="720px"
      :on-confirm="saveGrantFn"
      :confirm-btn="{ loading: saving }"
    >
      <t-form :data="grantForm" label-width="100px">
        <t-form-item label="授权对象">
          <t-radio-group v-model="grantType" :disabled="!!editingGrant" @change="onGrantTypeChange">
            <t-radio value="user">用户</t-radio>
            <t-radio value="group">用户组</t-radio>
          </t-radio-group>
          <t-select
            v-if="grantType === 'user'"
            v-model="grantForm.username"
            :disabled="!!editingGrant"
            :options="accountGrantOptions"
            style="margin-top: 8px; width: 100%"
          />
          <t-select
            v-else
            v-model="grantForm.username"
            :disabled="!!editingGrant"
            :options="ugGrantOptions"
            style="margin-top: 8px; width: 100%"
          />
        </t-form-item>
        <t-form-item label="权限点">
          <div class="perm-picker">
            <t-checkbox :model-value="grantForm.permissions.includes('system.all')" @change="onToggleAll"
              >全部权限（超管）</t-checkbox
            >
            <div class="perm-grid">
              <t-checkbox
                v-for="p in allPerms.filter((x) => x !== 'system.all')"
                :key="p"
                :model-value="grantForm.permissions.includes(p)"
                @change="(v: any) => onTogglePerm(p, !!v)"
              >
                {{ permText(p) }}
              </t-checkbox>
            </div>
          </div>
        </t-form-item>
        <t-form-item label="机器范围">
          <t-radio-group v-model="scopeMode">
            <t-radio value="all">全部主机</t-radio>
            <t-radio value="partial">指定范围</t-radio>
          </t-radio-group>
          <div v-if="scopeMode === 'partial'" class="scope-picker">
            <div>
              <div class="scope-label">允许的分组：</div>
              <t-checkbox-group v-model="grantForm.scopeGroups">
                <t-checkbox v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</t-checkbox>
              </t-checkbox-group>
            </div>
            <div>
              <div class="scope-label">额外指定的主机：</div>
              <t-checkbox-group v-model="grantForm.scopeAgents">
                <t-checkbox v-for="a in agentList" :key="a.agent_id" :value="a.agent_id">{{ a.hostname }}</t-checkbox>
              </t-checkbox-group>
            </div>
          </div>
        </t-form-item>
        <t-form-item label="有效期">
          <t-date-picker v-model="expiryDate" placeholder="留空表示永不过期" enable-time-picker clearable />
        </t-form-item>
      </t-form>
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import { MessagePlugin, DialogPlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';
import dayjs from 'dayjs';

import { hasPerm, loadAuth } from '@/utils/auth';
import {
  createAccount,
  deleteAccount,
  listAccounts,
  updateAccount,
  createGroup,
  deleteGroup,
  listGroups,
  updateGroup,
  createUserGroup,
  deleteUserGroup,
  listUserGroups,
  updateUserGroup,
  createOrg,
  deleteOrg,
  listOrgs,
  updateOrg,
  deleteGrant,
  getGrant,
  getPermsMeta,
  listAgents,
  listGrants,
  saveGrant,
  listGroupGrants,
  getGroupGrant,
  saveGroupGrant,
  deleteGroupGrant,
  type Account,
  type AgentGroup,
  type UserGroup,
  type OrgUnit,
  type Grant,
  type Agent,
} from '@/api/agent';

// RBAC 权限已并入本页：账户/授权需 system.accounts，用户组/组织架构/主机分组需 system.group。
// 页面 perm 为两者任一（见路由），页签按各自权限点显隐
const canAccounts = hasPerm('system.accounts');
const canGroups = hasPerm('system.group');
// 当前登录账户：服务端已拒自删/自禁（唯一管理员自操作会锁死全系统），
// 前端不再对自己显示这两类入口；编辑/自助改密仍可用
const selfName = loadAuth()?.username || '';

const router = useRouter();
const route = useRoute();
const TAB_KEYS = ['users', 'usergroups', 'orgs', 'groups', 'grants'];
// 页签可见性：账户/授权随 system.accounts，其余随 system.group
const tabVisible = (k: string) => (k === 'users' || k === 'grants' ? canAccounts : canGroups);
// 深链页签：/system/accounts?tab=orgs 直达；默认取首个可见页签
const defaultTab = canAccounts ? 'users' : 'usergroups';
const queryTab = String(route.query.tab || '');
const tab = ref(TAB_KEYS.includes(queryTab) && tabVisible(queryTab) ? queryTab : defaultTab);
// 切页签同步 URL（刷新/分享保持）；不可见页签不落 URL
watch(tab, (t) => {
  if (t === defaultTab) router.replace({ query: { ...route.query, tab: undefined } });
  else router.replace({ query: { ...route.query, tab: t } });
});
const now = ref(Date.now());

// ---------- 用户 ----------
const accounts = ref<Account[]>([]);
const loadingAcc = ref(false);
const savingAcc = ref(false);
const showCreate = ref(false);
const showEdit = ref(false);
const createForm = ref({ username: '', password: '', role: 'operator', display_name: '' });
const editForm = ref<{ username?: string; role: string; password: string }>({ role: 'viewer', password: '' });
const editingAcc = ref<Account | null>(null);

const accountColumns: PrimaryTableCol[] = [
  { colKey: 'username', title: '用户名', width: 150 },
  {
    colKey: 'display_name',
    title: '显示名',
    width: 170,
    ellipsis: true,
    cell: (_, { row }: any) => row.display_name || '-',
  },
  { colKey: 'role', title: '角色', width: 120 },
  { colKey: 'status', title: '状态', width: 170 },
  { colKey: 'created', title: '创建时间', width: 160 },
  { colKey: 'last', title: '最后登录', width: 160 },
  { colKey: 'op', title: '操作', width: 160, fixed: 'right' },
];

function roleTheme(r: string): 'danger' | 'warning' | 'primary' | 'default' {
  const m: Record<string, 'danger' | 'warning' | 'primary'> = {
    admin: 'danger',
    operator: 'warning',
    viewer: 'primary',
  };
  return m[r] ?? 'default';
}
function roleText(r: string) {
  return { admin: '管理员', operator: '运维', viewer: '只读' }[r] || r;
}
function formatTime(t: string) {
  return t && t !== '0001-01-01T00:00:00Z' ? dayjs(t).format('YYYY-MM-DD HH:mm') : '-';
}

async function fetchAccounts() {
  loadingAcc.value = true;
  try {
    accounts.value = await listAccounts();
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载账户失败');
  } finally {
    loadingAcc.value = false;
  }
}

function openCreate() {
  createForm.value = { username: '', password: '', role: 'operator', display_name: '' };
  showCreate.value = true;
}

async function doCreate() {
  savingAcc.value = true;
  try {
    await createAccount(createForm.value);
    MessagePlugin.success('创建成功');
    showCreate.value = false;
    fetchAccounts();
  } catch (e: any) {
    MessagePlugin.error(e.message || '创建失败');
  } finally {
    savingAcc.value = false;
  }
}

function openEdit(row: Account) {
  editingAcc.value = row;
  editForm.value = { username: row.username, role: row.role, password: '' };
  showEdit.value = true;
}

async function doUpdate() {
  if (!editingAcc.value) return;
  savingAcc.value = true;
  try {
    const data: any = { role: editForm.value.role };
    if (editForm.value.password) data.password = editForm.value.password;
    await updateAccount(editingAcc.value.username, data);
    MessagePlugin.success('已保存');
    showEdit.value = false;
    fetchAccounts();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    savingAcc.value = false;
  }
}

function onToggle(row: Account) {
  const target = !row.disabled;
  const dlg = DialogPlugin.confirm({
    header: target ? '禁用账户' : '启用账户',
    body: `确定${target ? '禁用' : '启用'} ${row.username} 吗？${target ? '该账户当前会话将被立即踢出。' : ''}`,
    theme: target ? ('warning' as const) : undefined,
    onConfirm: async () => {
      try {
        await updateAccount(row.username, { disabled: target });
        MessagePlugin.success('操作成功');
        fetchAccounts();
      } catch (e: any) {
        MessagePlugin.error(e.message || '操作失败');
      }
      dlg.destroy();
    },
  });
}

function onDelete(row: Account) {
  const dlg = DialogPlugin.confirm({
    header: '删除账户',
    body: `确定删除 ${row.username} 吗？此操作不可恢复。`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        await deleteAccount(row.username);
        MessagePlugin.success('已删除');
        fetchAccounts();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
      dlg.destroy();
    },
  });
}

// ---------- 用户组 ----------
const userGroups = ref<UserGroup[]>([]);
/* 次级页签的加载态：fetch 只在成功时替换数据、失败保留旧快照且无重试
 * 通道，无加载指示时失败的首载会呈现一张无声的空表（假象） */
const loadingUG = ref(false);
const showUG = ref(false);
const editingUG = ref<UserGroup | null>(null);
const ugForm = ref({ name: '', description: '', members: [] as string[] });
const saving = ref(false);

const memberOptions = computed(() =>
  accounts.value
    .filter((a) => !a.disabled)
    .map((a) => ({ label: a.display_name ? `${a.username}（${a.display_name}）` : a.username, value: a.username })),
);

const ugColumns: PrimaryTableCol[] = [
  { colKey: 'name', title: '名称', width: 180 },
  { colKey: 'description', title: '描述', ellipsis: true, cell: (_, { row }: any) => row.description || '-' },
  { colKey: 'members', title: '成员' },
  { colKey: 'op', title: '操作', width: 130, fixed: 'right' },
];

async function fetchUserGroups() {
  loadingUG.value = true;
  try {
    userGroups.value = await listUserGroups();
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载用户组失败');
  } finally {
    loadingUG.value = false;
  }
}

function openUserGroup(row?: UserGroup) {
  editingUG.value = row || null;
  ugForm.value = { name: row?.name || '', description: row?.description || '', members: row ? [...row.members] : [] };
  showUG.value = true;
}

async function saveUG() {
  if (!ugForm.value.name.trim()) {
    MessagePlugin.warning('请填写组名');
    return;
  }
  saving.value = true;
  try {
    if (editingUG.value) {
      await updateUserGroup(editingUG.value.id, { ...ugForm.value });
    } else {
      await createUserGroup({ ...ugForm.value });
    }
    MessagePlugin.success('已保存');
    showUG.value = false;
    fetchUserGroups();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    saving.value = false;
  }
}

function onDelUserGroup(row: UserGroup) {
  const dlg = DialogPlugin.confirm({
    header: '删除用户组',
    body: `确定删除用户组 ${row.name} 吗？其组授权将一并删除，成员个人授权不受影响。`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        await deleteUserGroup(row.id);
        MessagePlugin.success('已删除');
        fetchAll();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
      dlg.destroy();
    },
  });
}

// ---------- 组织架构 ----------
const orgs = ref<OrgUnit[]>([]);
const loadingOrgs = ref(false);
const showOrg = ref(false);
const editingOrg = ref<OrgUnit | null>(null);
const orgForm = ref({ name: '', parent_id: '', description: '', members: [] as string[] });

const orgColumns: PrimaryTableCol[] = [
  { colKey: 'name', title: '部门', width: 220 },
  { colKey: 'parent', title: '上级部门', width: 140 },
  { colKey: 'description', title: '描述', ellipsis: true, cell: (_, { row }: any) => row.description || '-' },
  { colKey: 'members', title: '成员' },
  { colKey: 'op', title: '操作', width: 130, fixed: 'right' },
];

async function fetchOrgs() {
  loadingOrgs.value = true;
  try {
    orgs.value = await listOrgs();
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载组织架构失败');
  } finally {
    loadingOrgs.value = false;
  }
}

function orgName(id?: string): string {
  if (!id) return '';
  return orgs.value.find((o) => o.id === id)?.name || '';
}

/** 部门深度（用于树形缩进展示） */
function orgDepth(row: OrgUnit): number {
  let d = 0;
  let cur = row;
  const seen = new Set<string>();
  while (cur.parent_id && !seen.has(cur.parent_id) && d < 8) {
    seen.add(cur.parent_id);
    const p = orgs.value.find((o) => o.id === cur.parent_id);
    if (!p) break;
    cur = p;
    d += 1;
  }
  return d;
}

function orgLabel(row: OrgUnit): string {
  const d = orgDepth(row);
  return d > 0 ? `${'　'.repeat(d)}└ ${row.name}` : row.name;
}

/** 上级部门候选：排除自身与自身后代（防环，与服务端校验一致） */
const parentOptions = computed(() => {
  const excluded = new Set<string>([editingOrg.value?.id || '']);
  if (editingOrg.value) {
    // 沿 parent 链把自己的后代加入排除集
    let changed = true;
    while (changed) {
      changed = false;
      for (const o of orgs.value) {
        if (o.parent_id && excluded.has(o.parent_id) && !excluded.has(o.id)) {
          excluded.add(o.id);
          changed = true;
        }
      }
    }
  }
  return orgs.value.filter((o) => !excluded.has(o.id)).map((o) => ({ label: o.name, value: o.id }));
});

function openOrg(row?: OrgUnit) {
  editingOrg.value = row || null;
  orgForm.value = {
    name: row?.name || '',
    parent_id: row?.parent_id || '',
    description: row?.description || '',
    members: row ? [...row.members] : [],
  };
  showOrg.value = true;
}

async function saveOrg() {
  if (!orgForm.value.name.trim()) {
    MessagePlugin.warning('请填写部门名称');
    return;
  }
  saving.value = true;
  try {
    if (editingOrg.value) {
      await updateOrg(editingOrg.value.id, { ...orgForm.value });
    } else {
      await createOrg({ ...orgForm.value });
    }
    MessagePlugin.success('已保存');
    showOrg.value = false;
    fetchOrgs();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    saving.value = false;
  }
}

function onDelOrg(row: OrgUnit) {
  const dlg = DialogPlugin.confirm({
    header: '删除部门',
    body: `确定删除部门 ${row.name} 吗？下级部门将上提到其上级；归属该部门的主机将解除部门归属（不影响责任人）。`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        await deleteOrg(row.id);
        MessagePlugin.success('已删除');
        fetchAll();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
      dlg.destroy();
    },
  });
}

// ---------- 主机分组 ----------
const groups = ref<AgentGroup[]>([]);
const agentList = ref<Agent[]>([]);
const loadingGroups = ref(false);
const showGroup = ref(false);
const editingGroup = ref<AgentGroup | null>(null);
const groupForm = ref({ name: '', description: '', agents: [] as string[] });

const agentTransferData = computed(() =>
  agentList.value.map((a) => ({ label: a.remark || a.hostname, value: a.agent_id })),
);

const groupColumns: PrimaryTableCol[] = [
  { colKey: 'name', title: '名称', width: 180 },
  { colKey: 'description', title: '描述', ellipsis: true, cell: (_, { row }: any) => row.description || '-' },
  { colKey: 'agents', title: '主机' },
  { colKey: 'op', title: '操作', width: 130, fixed: 'right' },
];

async function fetchGroups() {
  loadingGroups.value = true;
  try {
    const [gs, ags] = await Promise.all([listGroups(), listAgents()]);
    groups.value = gs;
    agentList.value = ags;
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载分组失败');
  } finally {
    loadingGroups.value = false;
  }
}

function openGroup(row?: AgentGroup) {
  editingGroup.value = row || null;
  groupForm.value = { name: row?.name || '', description: row?.description || '', agents: row ? [...row.agents] : [] };
  showGroup.value = true;
}

async function saveGroup() {
  if (!groupForm.value.name.trim()) {
    MessagePlugin.warning('请填写分组名');
    return;
  }
  saving.value = true;
  try {
    if (editingGroup.value) {
      await updateGroup(editingGroup.value.id, { ...groupForm.value });
    } else {
      await createGroup({ ...groupForm.value });
    }
    MessagePlugin.success('已保存');
    showGroup.value = false;
    fetchGroups();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    saving.value = false;
  }
}

function onDelGroup(row: AgentGroup) {
  const dlg = DialogPlugin.confirm({
    header: '删除分组',
    body: `确定删除主机分组 ${row.name} 吗？相关授权中的该分组引用将被移除。`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        await deleteGroup(row.id);
        MessagePlugin.success('已删除');
        fetchAll();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
      dlg.destroy();
    },
  });
}

// ---------- 授权 ----------
const grants = ref<Grant[]>([]);
const groupGrants = ref<Grant[]>([]);
const loadingGrants = ref(false);
const showGrant = ref(false);
const editingGrant = ref<{ type: 'user' | 'group'; key: string } | null>(null);
const grantType = ref<'user' | 'group'>('user');
const grantForm = ref({
  username: '',
  permissions: [] as string[],
  scopeGroups: [] as string[],
  scopeAgents: [] as string[],
});
const scopeMode = ref('all');
const expiryDate = ref('');

const allPerms = ref<string[]>([]);
const permTextMap: Record<string, string> = {
  'agent.view': '查看主机',
  'agent.metrics': '查看指标',
  'agent.logs': '查看日志',
  'agent.terminal': '远程终端',
  'agent.file.view': '查看文件',
  'agent.file.edit': '编辑文件',
  'agent.cmd.exec': '执行命令',
  'agent.service': '服务管理',
  'agent.pkg': '软件包管理',
  'agent.sysuser': '系统账户',
  'agent.syslog': '系统日志',
  'agent.security': '安全审计',
  'agent.portfwd': '端口转发',
  'agent.upgrade': '远程升级',
  'agent.uninstall': '远程卸载',
  'agent.docker': 'Docker 容器',
  'agent.libvirt': '虚拟机管理',
  'system.cmdb': '资产信息(CMDB)',
  'system.deploy': '部署客户端',
  'system.approval': '批准客户端',
  'system.task': '定时任务',
  'system.alert': '告警管理',
  'system.notify': '通知配置',
  'system.accounts': '账户管理',
  'system.audit': '审计日志',
  'system.stats': '统计',
  'system.topology': '拓扑',
  'system.ai': 'AI 分析',
  'system.group': '分组管理',
};
const permText = (p: string) => permTextMap[p] || p;

const ugNameOf = (id: string) => userGroups.value.find((g) => g.id === id)?.name || id;
const accNameOf = (u: string) => {
  const a = accounts.value.find((x) => x.username === u);
  return a?.display_name ? `${u}（${a.display_name}）` : u;
};

const allGrantRows = computed(() => [
  ...grants.value.map((g) => ({ key: `u:${g.username}`, type: 'user' as const, label: accNameOf(g.username), g })),
  ...groupGrants.value.map((g) => ({ key: `g:${g.username}`, type: 'group' as const, label: ugNameOf(g.username), g })),
]);

const grantColumns: PrimaryTableCol[] = [
  { colKey: 'subject', title: '授权对象', width: 210 },
  { colKey: 'perms', title: '权限', ellipsis: true },
  { colKey: 'scope', title: '机器范围', width: 160 },
  { colKey: 'expires', title: '有效期', width: 160 },
  { colKey: 'op', title: '操作', width: 120, fixed: 'right' },
];

const accountGrantOptions = computed(() =>
  accounts.value
    .filter((a) => a.username !== 'admin')
    .map((a) => ({ label: accNameOf(a.username), value: a.username })),
);
const ugGrantOptions = computed(() => userGroups.value.map((g) => ({ label: g.name, value: g.id })));

async function fetchGrants() {
  loadingGrants.value = true;
  try {
    const [us, gs] = await Promise.all([listGrants(), listGroupGrants()]);
    grants.value = us;
    groupGrants.value = gs;
  } catch (e: any) {
    MessagePlugin.error(e.message || '加载授权失败');
  } finally {
    loadingGrants.value = false;
  }
}

function onGrantTypeChange() {
  grantForm.value.username = '';
}

function openGrant(row?: { type: 'user' | 'group'; key: string; g: Grant }) {
  if (row) {
    editingGrant.value = { type: row.type, key: row.g.username };
    grantType.value = row.type;
    scopeMode.value = row.g.scope.all ? 'all' : 'partial';
    grantForm.value = {
      username: row.g.username,
      permissions: [...row.g.permissions],
      scopeGroups: [...(row.g.scope.groups || [])],
      scopeAgents: [...(row.g.scope.agents || [])],
    };
    expiryDate.value = row.g.expires_at ? dayjs(row.g.expires_at).format('YYYY-MM-DD HH:mm:ss') : '';
  } else {
    editingGrant.value = null;
    grantType.value = 'user';
    scopeMode.value = 'all';
    grantForm.value = { username: '', permissions: [], scopeGroups: [], scopeAgents: [] };
    expiryDate.value = '';
  }
  showGrant.value = true;
}

function onToggleAll(v: any) {
  if (v) grantForm.value.permissions = ['system.all'];
  else grantForm.value.permissions = [];
}

function onTogglePerm(p: string, on: boolean) {
  /* 勾选与取消都从干净基线重建：同时剔除 system.all 与目标项，再按需加回。
   * 只剔 system.all 时取消勾选会被旧列表吞掉（受控复选框弹回，无法单独移除权限） */
  const list = grantForm.value.permissions.filter((x) => x !== 'system.all' && x !== p);
  if (on) list.push(p);
  grantForm.value.permissions = list;
}

const grantSubjectLabel = computed(() =>
  editingGrant.value
    ? editingGrant.value.type === 'group'
      ? `用户组 ${ugNameOf(editingGrant.value.key)}`
      : accNameOf(editingGrant.value.key)
    : '新增授权',
);

async function saveGrantFn() {
  if (!grantForm.value.username) {
    MessagePlugin.warning('请选择授权对象');
    return;
  }
  saving.value = true;
  try {
    const g: Partial<Grant> & { subject_type?: string } = {
      permissions: grantForm.value.permissions,
      scope:
        scopeMode.value === 'all'
          ? { all: true }
          : { all: false, groups: grantForm.value.scopeGroups, agents: grantForm.value.scopeAgents },
      expires_at: expiryDate.value ? dayjs(expiryDate.value).valueOf() : 0,
      subject_type: grantType.value,
    };
    if (grantType.value === 'user') {
      await saveGrant(grantForm.value.username, g);
    } else {
      await saveGroupGrant(grantForm.value.username, g);
    }
    MessagePlugin.success('授权已保存');
    showGrant.value = false;
    fetchGrants();
  } catch (e: any) {
    MessagePlugin.error(e.message || '保存失败');
  } finally {
    saving.value = false;
  }
}

function onDelGrant(row: { type: 'user' | 'group'; g: Grant }) {
  const label = row.type === 'group' ? `用户组 ${ugNameOf(row.g.username)}` : accNameOf(row.g.username);
  const dlg = DialogPlugin.confirm({
    header: '删除授权',
    body: `确定删除 ${label} 的授权吗？`,
    theme: 'danger',
    onConfirm: async () => {
      try {
        if (row.type === 'group') await deleteGroupGrant(row.g.username);
        else await deleteGrant(row.g.username);
        MessagePlugin.success('已删除');
        fetchGrants();
      } catch (e: any) {
        MessagePlugin.error(e.message || '删除失败');
      }
      dlg.destroy();
    },
  });
}

function formatMs(ms: number) {
  return dayjs(ms).format('YYYY-MM-DD HH:mm');
}

// ---------- 权限元信息 ----------
async function fetchPermsMeta() {
  try {
    const meta = await getPermsMeta();
    allPerms.value = meta.perms || [];
  } catch {
    /* 权限点元信息加载失败不阻塞页面 */
  }
}

function fetchAll() {
  fetchAccounts();
  fetchUserGroups();
  fetchOrgs();
  fetchGroups();
  fetchGrants();
}

// now 定时器：授权页签的过期判断每 30s 走一格；离开页面须停止
let nowTimer: number | undefined;
onMounted(() => {
  fetchPermsMeta();
  fetchAll();
  nowTimer = window.setInterval(() => (now.value = Date.now()), 30000);
});
onUnmounted(() => {
  if (nowTimer) window.clearInterval(nowTimer);
});
</script>

<style scoped>
.more {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.dim {
  color: var(--td-text-color-placeholder);
  font-size: 12px;
}

.expired {
  color: var(--td-error-color);
}

.perm-picker {
  width: 100%;
}

.perm-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 4px 12px;
  margin-top: 6px;
}
/* 手机端：弹窗收窄后权限点三列太挤，降为单列顺排 */
@media (max-width: 639px) {
  .perm-grid {
    grid-template-columns: 1fr;
  }
}

.scope-picker {
  width: 100%;
  margin-top: 8px;
  padding: 8px 12px;
  background: var(--td-bg-color-container-hover, #f5f5f5);
  border-radius: 6px;
}

.scope-label {
  font-size: 12px;
  color: var(--td-text-color-secondary);
  margin-bottom: 4px;
}
</style>
