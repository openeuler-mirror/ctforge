<template>
  <div>
    <t-card :bordered="false">
      <template #title>
        <t-space align="center">
          <span>主机加固</span>
          <t-select
            v-model="currentAgent"
            :options="agentOptions"
            placeholder="选择主机"
            style="width: 260px"
            :loading="loadingAgents"
          />
        </t-space>
      </template>
      <template #actions>
        <t-space>
          <t-button theme="default" variant="outline" :disabled="!currentAgent" :loading="checking" @click="checkAll">
            检查全部
          </t-button>
          <t-button
            v-if="canOperate"
            theme="primary"
            :disabled="!currentAgent"
            :loading="hardening"
            @click="hardenAll"
          >一键加固</t-button>
        </t-space>
      </template>

      <t-alert theme="info" style="margin-bottom: 16px">
        <template #icon><t-icon name="info-circle" /></template>
        对目标主机执行基线加固：内核参数（sysctl 持久化）、SSH 服务、关键文件权限与会话超时。
        「检查」只执行只读命令并比对期望值，不改动主机；「加固」执行写入命令（SSH 项写入
        /etc/ssh/sshd_config.d/ 后 reload，不中断现有会话）。
      </t-alert>

      <t-table
        :data="items"
        :columns="columns"
        :loading="checking"
        row-key="key"
        hover
        :pagination="{ pageSize: 20 }"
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
            @click="hardenOne(row)"
          >加固</t-link>
          <span v-else>-</span>
        </template>
        <template #empty>
          <t-empty description="加固项清单加载中" />
        </template>
      </t-table>
    </t-card>
  </div>
</template>

<script setup lang="tsx">
import { computed, onMounted, ref } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { execCommand, listAgents, type Agent } from '@/api/agent';
import { hasPerm } from '@/utils/auth';

interface HardItem {
  key: string;
  group: string;
  name: string;
  desc: string;
  check: string;   // 只读检查命令：stdout 与 expect 比对
  expect: string;  // 期望 stdout（trim 后全等）
  harden: string;  // 加固命令（exit 0 视为成功）
  state: 'none' | 'pass' | 'fail' | 'error';
  detail: string;  // 检查/加固输出摘要
}

/* 加固项清单（温和项：绝不锁死主机——不禁用密码登录、不 chattr） */
const PLAYBOOK: Omit<HardItem, 'state' | 'detail'>[] = [
  // ---- 内核参数 ----
  {
    key: 'kptr_restrict', group: '内核', name: '内核指针泄露限制', desc: 'kernel.kptr_restrict=2',
    check: 'sysctl -n kernel.kptr_restrict', expect: '2',
    harden: "sysctl -w kernel.kptr_restrict=2 && grep -q '^kernel.kptr_restrict' /etc/sysctl.conf || echo 'kernel.kptr_restrict = 2' >> /etc/sysctl.conf",
  },
  {
    key: 'dmesg_restrict', group: '内核', name: 'dmesg 限制', desc: 'kernel.dmesg_restrict=1',
    check: 'sysctl -n kernel.dmesg_restrict', expect: '1',
    harden: "sysctl -w kernel.dmesg_restrict=1 && grep -q '^kernel.dmesg_restrict' /etc/sysctl.conf || echo 'kernel.dmesg_restrict = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'bpf_disabled', group: '内核', name: '非特权 BPF 禁用', desc: 'kernel.unprivileged_bpf_disabled=1',
    check: 'sysctl -n kernel.unprivileged_bpf_disabled', expect: '1',
    harden: "sysctl -w kernel.unprivileged_bpf_disabled=1 && grep -q '^kernel.unprivileged_bpf_disabled' /etc/sysctl.conf || echo 'kernel.unprivileged_bpf_disabled = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'ptrace_scope', group: '内核', name: 'ptrace 范围限制', desc: 'kernel.yama.ptrace_scope=1',
    check: 'sysctl -n kernel.yama.ptrace_scope', expect: '1',
    harden: "sysctl -w kernel.yama.ptrace_scope=1 && grep -q '^kernel.yama.ptrace_scope' /etc/sysctl.conf || echo 'kernel.yama.ptrace_scope = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'protected_symlinks', group: '内核', name: '符号链接保护', desc: 'fs.protected_symlinks=1',
    check: 'sysctl -n fs.protected_symlinks', expect: '1',
    harden: "sysctl -w fs.protected_symlinks=1 && grep -q '^fs.protected_symlinks' /etc/sysctl.conf || echo 'fs.protected_symlinks = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'protected_hardlinks', group: '内核', name: '硬链接保护', desc: 'fs.protected_hardlinks=1',
    check: 'sysctl -n fs.protected_hardlinks', expect: '1',
    harden: "sysctl -w fs.protected_hardlinks=1 && grep -q '^fs.protected_hardlinks' /etc/sysctl.conf || echo 'fs.protected_hardlinks = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'suid_dumpable', group: '内核', name: 'SUID 核心转储禁用', desc: 'fs.suid_dumpable=0',
    check: 'sysctl -n fs.suid_dumpable', expect: '0',
    harden: "sysctl -w fs.suid_dumpable=0 && grep -q '^fs.suid_dumpable' /etc/sysctl.conf || echo 'fs.suid_dumpable = 0' >> /etc/sysctl.conf",
  },
  // ---- 网络参数 ----
  {
    key: 'rp_filter', group: '网络', name: '反向路径校验', desc: 'net.ipv4.conf.all.rp_filter=1',
    check: 'sysctl -n net.ipv4.conf.all.rp_filter', expect: '1',
    harden: "sysctl -w net.ipv4.conf.all.rp_filter=1 && grep -q '^net.ipv4.conf.all.rp_filter' /etc/sysctl.conf || echo 'net.ipv4.conf.all.rp_filter = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'accept_redirects', group: '网络', name: 'ICMP 重定向拒绝', desc: 'net.ipv4.conf.all.accept_redirects=0',
    check: 'sysctl -n net.ipv4.conf.all.accept_redirects', expect: '0',
    harden: "sysctl -w net.ipv4.conf.all.accept_redirects=0 && grep -q '^net.ipv4.conf.all.accept_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.all.accept_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: 'source_route', group: '网络', name: '源路由拒绝', desc: 'net.ipv4.conf.all.accept_source_route=0',
    check: 'sysctl -n net.ipv4.conf.all.accept_source_route', expect: '0',
    harden: "sysctl -w net.ipv4.conf.all.accept_source_route=0 && grep -q '^net.ipv4.conf.all.accept_source_route' /etc/sysctl.conf || echo 'net.ipv4.conf.all.accept_source_route = 0' >> /etc/sysctl.conf",
  },
  {
    key: 'syncookies', group: '网络', name: 'SYN Cookie 防护', desc: 'net.ipv4.tcp_syncookies=1',
    check: 'sysctl -n net.ipv4.tcp_syncookies', expect: '1',
    harden: "sysctl -w net.ipv4.tcp_syncookies=1 && grep -q '^net.ipv4.tcp_syncookies' /etc/sysctl.conf || echo 'net.ipv4.tcp_syncookies = 1' >> /etc/sysctl.conf",
  },
  // ---- SSH 服务 ----
  {
    key: 'ssh_root', group: 'SSH', name: 'root 密码登录禁用', desc: 'PermitRootLogin prohibit-password',
    check: "sshd -T 2>/dev/null | awk '$1==\"permitrootlogin\"{print $2}' || grep -E '^PermitRootLogin' /etc/ssh/sshd_config",
    expect: 'prohibit-password',
    harden: "mkdir -p /etc/ssh/sshd_config.d && echo 'PermitRootLogin prohibit-password' > /etc/ssh/sshd_config.d/50-hardening.conf && systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: 'ssh_maxauth', group: 'SSH', name: '认证尝试上限', desc: 'MaxAuthTries 4',
    check: "sshd -T 2>/dev/null | awk '$1==\"maxauthtries\"{print $2}'",
    expect: '4',
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^MaxAuthTries' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'MaxAuthTries 4' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  // ---- 文件权限 ----
  {
    key: 'shadow_perm', group: '文件', name: 'shadow 权限收敛', desc: '/etc/shadow 600',
    check: 'stat -c %a /etc/shadow', expect: '600',
    harden: 'chmod 600 /etc/shadow',
  },
  {
    key: 'gshadow_perm', group: '文件', name: 'gshadow 权限收敛', desc: '/etc/gshadow 600',
    check: 'stat -c %a /etc/gshadow', expect: '600',
    harden: 'chmod 600 /etc/gshadow',
  },
  // ---- 会话 ----
  {
    key: 'tmout', group: '会话', name: '登录会话超时', desc: 'TMOUT=600（10 分钟无操作自动登出）',
    check: 'test -f /etc/profile.d/tmout.sh && grep -q TMOUT=600 /etc/profile.d/tmout.sh && echo yes',
    expect: 'yes',
    harden: "echo 'export TMOUT=600' > /etc/profile.d/tmout.sh && chmod 644 /etc/profile.d/tmout.sh",
  },
];

const items = ref<HardItem[]>(PLAYBOOK.map((p) => ({ ...p, state: 'none', detail: '' })));
const currentAgent = ref('');
const agentOptions = ref<{ label: string; value: string }[]>([]);
const loadingAgents = ref(false);
const checking = ref(false);
const hardening = ref(false);
const canOperate = hasPerm('agent.cmd.exec');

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

/** 检查单项：只读命令 stdout 比对期望值（退出码非 0 也可能只是值不符） */
async function checkOne(item: HardItem): Promise<void> {
  try {
    const r = await execCommand(currentAgent.value, item.check, 20);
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
  checking.value = true;
  try {
    await Promise.all(items.value.map((i) => checkOne(i)));
    const pass = items.value.filter((i) => i.state === 'pass').length;
    MessagePlugin.info(`检查完成：${pass}/${items.value.length} 项已符合基线`);
  } finally {
    checking.value = false;
  }
}

/** 加固单项：执行写入命令，成功后立即复检确认 */
async function hardenOne(item: HardItem): Promise<boolean> {
  try {
    const r = await execCommand(currentAgent.value, item.harden, 60);
    if (r.exit_code !== 0) {
      item.detail = `加固失败: ${brief(r.stdout, r.stderr) || `exit ${r.exit_code}`}`;
      return false;
    }
    await checkOne(item);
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
  hardening.value = true;
  try {
    let ok = 0;
    let bad = 0;
    for (const item of targets) {
      // eslint-disable-next-line no-await-in-loop
      if (await hardenOne(item)) ok += 1;
      else bad += 1;
    }
    if (bad === 0) MessagePlugin.success(`加固完成：${ok} 项全部达标`);
    else MessagePlugin.warning(`加固完成：成功 ${ok} 项，失败 ${bad} 项（悬停查看原因）`);
  } finally {
    hardening.value = false;
  }
}

onMounted(async () => {
  loadingAgents.value = true;
  try {
    const list: Agent[] = await listAgents();
    agentOptions.value = list
      .filter((a) => a.online)
      .map((a) => ({ label: a.name || a.agent_id, value: a.agent_id }));
  } catch {
    MessagePlugin.error('主机列表加载失败');
  } finally {
    loadingAgents.value = false;
  }
});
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
