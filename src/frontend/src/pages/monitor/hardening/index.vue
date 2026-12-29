<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <!-- 独立页可切换主机；嵌入详情页时主机已绑定，标题由功能视图头提供 -->
          <template v-if="!props.agentId">
            <span>主机加固</span>
            <HostSelect v-model="currentAgent" width="min(360px, 100%)" @change="onHostChange" />
          </template>
        </t-space>
      </template>
      <template #actions>
        <t-space v-if="tab === 'hardening'">
          <t-button theme="default" variant="outline" :disabled="!currentAgent" :loading="checking" @click="checkAll">
            检查全部
          </t-button>
          <t-button v-if="canOperate" theme="primary" :disabled="!currentAgent" :loading="hardening" @click="hardenAll"
            >一键加固</t-button
          >
        </t-space>
      </template>

      <t-tabs v-model="tab" style="margin-bottom: 16px">
        <t-tab-panel value="hardening" label="基线加固" />
        <t-tab-panel value="scan" label="实时扫描" />
      </t-tabs>

      <template v-if="tab === 'hardening'">
        <t-alert theme="info" style="margin-bottom: 16px">
          <template #icon><t-icon name="info-circle" /></template>
          对目标主机执行基线加固：内核参数（sysctl 持久化）、SSH 服务、关键文件权限与会话超时。
          「检查」只执行只读命令并比对期望值，不改动主机；「加固」执行写入命令（SSH 项写入 /etc/ssh/sshd_config.d/ 后
          reload，不中断现有会话）。
        </t-alert>

        <t-table
          :data="items"
          :columns="columns"
          :loading="checking"
          row-key="key"
          hover
          :pagination="{ defaultCurrent: 1, defaultPageSize: 20, total: items.length, showJumper: true }"
        >
          <template #status="{ row }">
            <t-tag v-if="row.state === 'pass'" theme="success" variant="light">已加固</t-tag>
            <t-tag v-else-if="row.state === 'fail'" theme="warning" variant="light">未加固</t-tag>
            <t-tag v-else-if="row.state === 'error'" theme="danger" variant="light">检查失败</t-tag>
            <t-tag v-else theme="default" variant="light">未检查</t-tag>
          </template>
          <template #detail="{ row }">
            <t-tooltip v-if="row.detail" :content="row.detail">
              <span class="detail-cell">{{ row.detail }}</span>
            </t-tooltip>
            <span v-else>-</span>
          </template>
          <template #op="{ row }">
            <t-link
              v-if="canOperate && row.state !== 'pass'"
              theme="primary"
              hover="color"
              :disabled="hardening || !currentAgent"
              @click="hardenOne(row, currentAgent)"
              >加固</t-link
            >
            <span v-else>-</span>
          </template>
          <template #empty>
            <t-empty description="加固项清单加载中" />
          </template>
        </t-table>
      </template>

      <ScanPanel v-else :agent-id="currentAgent" />
    </t-card>
  </div>
</template>

<script setup lang="tsx">
import { computed, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { execCommand } from '@/api/agent';
import { hasPerm } from '@/utils/auth';
import { PLAYBOOK, type HardItem } from './playbook';
import HostSelect from './HostSelect.vue';
import ScanPanel from './ScanPanel.vue';

const items = ref<HardItem[]>(PLAYBOOK.map((p) => ({ ...p, state: 'none', detail: '' })));
// 嵌入主机详情功能视图时由 agentId 指定目标主机（优先于手动选择）
const props = defineProps<{ agentId?: string }>();
const currentAgent = ref(props.agentId || '');
const tab = ref('hardening');
const checking = ref(false);
const hardening = ref(false);
const canOperate = hasPerm('agent.cmd.exec');

// 换主机即清空上一台的检查结果与在飞状态（在飞批次的收尾不再触碰新主机面板）
function onHostChange(): void {
  items.value = PLAYBOOK.map((p) => ({ ...p, state: 'none', detail: '' }));
  checking.value = false;
  hardening.value = false;
}

/* 嵌入主机详情页时，父组件切主机会更新 props.agentId（keep-alive 下
 * query 变化不重挂载组件）：同步选择并作废旧主机的检查结果 */
watch(
  () => props.agentId,
  (aid) => {
    if (!aid || aid === currentAgent.value) return;
    currentAgent.value = aid;
    onHostChange();
  },
);

const columns: PrimaryTableCol[] = [
  { colKey: 'group', title: '分类', width: 80 },
  { colKey: 'name', title: '加固项', width: 180 },
  { colKey: 'desc', title: '基线', width: 260, ellipsis: true },
  { colKey: 'status', title: '状态', width: 100 },
  { colKey: 'detail', title: '检查输出', ellipsis: true },
  { colKey: 'op', title: '操作', width: 80 },
];

const failedKeys = computed(() => items.value.filter((i) => i.state === 'fail').map((i) => i.key));

function brief(stdout: string, stderr: string): string {
  const s = (stdout || stderr || '').trim().split('\n')[0] || '';
  return s.slice(0, 80);
}

/** 检查单项：只读命令 stdout 比对期望值（退出码非 0 也可能只是值不符）。
 * aid 为发起时锚定的主机，不读 live 状态（防批量在飞期间切主机拆散到两台） */
async function checkOne(item: HardItem, aid: string): Promise<void> {
  try {
    const r = await execCommand(aid, item.check, 20);
    const out = (r.stdout || '').trim();
    if (r.exit_code === 0 && out === item.expect) {
      item.state = 'pass';
      item.detail = out || '（符合基线）';
    } else {
      item.state = 'fail';
      item.detail = out ? `当前值: ${out}` : brief(r.stdout, r.stderr) || '不符合基线';
    }
  } catch (e: any) {
    item.state = 'error';
    item.detail = e?.message || '执行失败';
  }
}

async function checkAll(): Promise<void> {
  if (!currentAgent.value) return;
  /* 锚定本次检查的主机：在飞期间主机可能已切换，全部命令仍指向发起时
   * 的目标；迟到的状态写入已作废的行对象（切主机已换新表），不落新主机 */
  const aid = currentAgent.value;
  checking.value = true;
  try {
    await Promise.all(items.value.map((i) => checkOne(i, aid)));
    const pass = items.value.filter((i) => i.state === 'pass').length;
    MessagePlugin.info(`检查完成：${pass}/${items.value.length} 项已符合基线`);
  } finally {
    if (aid === currentAgent.value) checking.value = false;
  }
}

/** 加固单项：执行写入命令，成功后立即复检确认。aid 为发起时锚定的
 * 主机——写入命令与复检必须落在同一台主机上，中途切主机不得改写目标 */
async function hardenOne(item: HardItem, aid: string): Promise<boolean> {
  try {
    const r = await execCommand(aid, item.harden, 60);
    if (r.exit_code !== 0) {
      item.detail = `加固失败: ${brief(r.stdout, r.stderr) || `exit ${r.exit_code}`}`;
      return false;
    }
    await checkOne(item, aid);
    return item.state === 'pass';
  } catch (e: any) {
    item.state = 'error';
    item.detail = e?.message || '加固执行失败';
    return false;
  }
}

async function hardenAll(): Promise<void> {
  if (!currentAgent.value) return;
  // 未检查过先全量检查，只加固未达标项
  const targets = items.value.filter((i) => i.state !== 'pass');
  if (!targets.length) {
    MessagePlugin.success('全部项已符合基线，无需加固');
    return;
  }
  /* 锚定本次加固的主机：逐项加固是长链路（每项最长 60s），中途切主机
   * 后续写入命令绝不能跟着切到新主机——全部命令仍指向发起时的目标 */
  const aid = currentAgent.value;
  hardening.value = true;
  try {
    let ok = 0;
    let bad = 0;
    for (const item of targets) {
      // eslint-disable-next-line no-await-in-loop
      if (await hardenOne(item, aid)) ok += 1;
      else bad += 1;
    }
    if (bad === 0) MessagePlugin.success(`加固完成：${ok} 项全部达标`);
    else MessagePlugin.warning(`加固完成：成功 ${ok} 项，失败 ${bad} 项（悬停查看原因）`);
  } finally {
    if (aid === currentAgent.value) hardening.value = false;
  }
}
</script>

<style scoped>
.detail-cell {
  max-width: 320px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  display: inline-block;
  vertical-align: middle;
}
</style>
