<template>
  <div class="cmdb-panel">
    <!-- 展示卡：四项登记信息 + 维护元数据 -->
    <t-card :bordered="false" title="资产信息(CMDB)">
      <template #actions>
        <t-space :size="8">
          <t-tag v-if="asset?.updated_at" variant="outline" size="small">
            {{ new Date(asset!.updated_at! * 1000).toLocaleString() }} 由 {{ asset!.updated_by || '-' }} 更新
          </t-tag>
          <t-button
            v-if="canEdit"
            size="small"
            theme="primary"
            variant="outline"
            :disabled="!meta"
            @click="openEdit"
          >登记 / 编辑</t-button>
        </t-space>
      </template>

      <t-descriptions :column="2" layout="horizontal" item-bordered>
        <t-descriptions-item label="所属组织">
          <t-tag v-if="orgName" theme="primary" variant="light" size="small">{{ orgName }}</t-tag>
          <span v-else class="dim">未登记</span>
        </t-descriptions-item>
        <t-descriptions-item label="部门 / 业务线">
          <span v-if="asset?.department">{{ asset.department }}</span>
          <span v-else class="dim">未登记</span>
        </t-descriptions-item>
        <t-descriptions-item label="业务架构">
          <span v-if="asset?.arch_tier">{{ asset.arch_tier }}</span>
          <span v-else class="dim">未登记</span>
        </t-descriptions-item>
        <t-descriptions-item label="所属项目">
          <span v-if="asset?.project">{{ asset.project }}</span>
          <span v-else class="dim">未登记</span>
        </t-descriptions-item>
      </t-descriptions>

      <t-alert v-if="!asset" theme="info" style="margin-top: 12px">
        <template #icon><t-icon name="info-circle" /></template>
        本主机尚未登记资产信息；登记后可在系统管理 → CMDB 资产中统一查阅。
      </t-alert>
    </t-card>

    <!-- 编辑对话框：四字段登记 -->
    <t-dialog
      v-model:visible="editVisible"
      header="登记资产信息(CMDB)"
      width="520px"
      :confirm-btn="{ content: '保存', loading: saving }"
      :on-confirm="doSave"
      :close-on-overlay-click="false"
    >
      <t-form label-align="top">
        <t-form-item label="所属组织（组织架构部门，部门成员可见本主机）">
          <t-select
            v-model="editForm.org_id"
            :options="orgOptions"
            placeholder="选择组织部门（可留空）"
            clearable
          />
        </t-form-item>
        <t-form-item label="部门 / 业务线">
          <t-input v-model="editForm.department" placeholder="如：基础平台部 / 安全业务线" clearable />
        </t-form-item>
        <t-form-item label="业务架构（部署层级）">
          <t-input v-model="editForm.arch_tier" placeholder="如：接入层 / 逻辑层 / 数据层" clearable />
        </t-form-item>
        <t-form-item label="所属项目">
          <t-input v-model="editForm.project" placeholder="如：ctforge / tdesign" clearable />
        </t-form-item>
      </t-form>
    </t-dialog>
  </div>
</template>

<script setup lang="ts">
// 主机详情资产信息(CMDB)面板：登记本机的组织归属（部门/架构/组织/项目）。
// 数据源为主机元数据内嵌的 asset（getAgent 返回），保存走系统 CMDB
// 的 PUT 通道（system.cmdb 权限），保存成功后通知父页刷新元数据。
import { computed, onMounted, reactive, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';

import { updateCMDB } from '@/api/cmdb';
import type { Agent } from '@/api/agent';
import { listOrgs, type OrgUnit } from '@/api/agent';
import { hasPerm } from '@/utils/auth';

const props = defineProps<{ agentId: string; meta?: Agent | null }>();
const emit = defineEmits<{ (e: 'refresh'): void }>();

const canEdit = hasPerm('system.cmdb');
const orgs = ref<OrgUnit[]>([]);
const editVisible = ref(false);
/* 编辑对话框锚定的主机：打开时捕获，确认保存时不再读 live prop，
 * 防止对话框开着切主机后把资产信息写到新选中的主机上 */
const editAid = ref('');
const saving = ref(false);
const editForm = reactive({ org_id: '', department: '', arch_tier: '', project: '' });

const asset = computed(() => props.meta?.asset || null);
const orgName = computed(() => {
  const id = asset.value?.org_id;
  if (!id) return '';
  return orgs.value.find((o) => o.id === id)?.name || id;
});
const orgOptions = computed(() =>
  orgs.value.map((o) => ({ label: o.name, value: o.id })),
);

onMounted(async () => {
  try {
    orgs.value = await listOrgs();
  } catch {
    // 组织列表拿不到仅影响下拉与名称回显，不阻塞登记
  }
});

function openEdit(): void {
  const a = asset.value;
  editForm.org_id = a?.org_id || '';
  editForm.department = a?.department || '';
  editForm.arch_tier = a?.arch_tier || '';
  editForm.project = a?.project || '';
  editAid.value = props.agentId;
  editVisible.value = true;
}

async function doSave(): Promise<void> {
  saving.value = true;
  try {
    await updateCMDB(editAid.value, {
      org_id: editForm.org_id,
      department: editForm.department.trim(),
      arch_tier: editForm.arch_tier.trim(),
      project: editForm.project.trim(),
    });
    MessagePlugin.success('资产信息已保存');
    editVisible.value = false;
    emit('refresh');
  } catch (e: unknown) {
    MessagePlugin.error(`保存失败: ${(e as Error).message}`);
  } finally {
    saving.value = false;
  }
}
</script>

<style scoped>
.cmdb-panel {
  max-width: 860px;
}

.dim {
  color: var(--td-text-color-placeholder);
}
</style>
