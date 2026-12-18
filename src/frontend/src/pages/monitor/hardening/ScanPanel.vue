<template>
  <div>
    <t-alert theme="info" style="margin-bottom: 16px">
      <template #icon><t-icon name="scan" /></template>
      实时扫描：对目标主机执行 34 项只读安全探测（账户/SSH/网络/文件/防护/进程），
      自动生成扫描报告，支持下载 markdown 原文。扫描不改动主机；发现的风险项可切到
      「基线加固」页一键处置。
    </t-alert>

    <t-card :bordered="false" style="margin-bottom: 16px">
      <div style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap">
        <t-button
          theme="primary"
          :disabled="!agentId"
          :loading="scanning"
          @click="runScan"
        >{{ scanning ? '扫描中…' : '开始扫描' }}</t-button>
        <t-button
          v-if="outcomes.length"
          theme="default"
          variant="outline"
          :disabled="scanning"
          @click="download"
        >下载报告（.md）</t-button>
        <t-button
          v-if="outcomes.length"
          theme="default"
          variant="outline"
          :disabled="scanning"
          @click="reportVisible = true"
        >查看报告原文</t-button>

        <template v-if="scanning">
          <t-progress
            :value="progressPercent"
            :label="`已扫描 ${done}/${items.length}`"
            style="flex: 1; min-width: 220px"
          />
        </template>

        <template v-else-if="outcomes.length">
          <t-tag theme="success" variant="light">通过 {{ count.pass }}</t-tag>
          <t-tag theme="warning" variant="light">警告 {{ count.warn }}</t-tag>
          <t-tag theme="danger" variant="light">风险 {{ count.fail }}</t-tag>
          <t-tag theme="default" variant="light">信息 {{ count.info }}</t-tag>
        </template>
      </div>
    </t-card>

    <t-card v-if="outcomes.length" :bordered="false">
      <template #title>扫描结果</template>
      <t-collapse expand-mutex>
        <t-collapse-panel
          v-for="cat in categories"
          :key="cat"
          :value="cat"
          :default-expanded="catExpanded(cat)"
          :header="`${cat}（${countIn(cat)} 项）`"
        >
          <template #default>
            <t-list :split="true">
              <t-list-item v-for="o in outcomesIn(cat)" :key="o.item.id">
                <t-list-item-meta
                  :title="o.item.name"
                  :description="o.result.detail"
                >
                  <template #image>
                    <t-tag
                      :theme="tagTheme(o.result.status)"
                      variant="light"
                    >{{ statusLabel(o.result.status) }}</t-tag>
                  </template>
                </t-list-item-meta>
              </t-list-item>
            </t-list>
          </template>
        </t-collapse-panel>
      </t-collapse>
    </t-card>

    <t-drawer
      v-model:visible="reportVisible"
      size="60%"
      header="扫描报告（markdown 原文）"
      :footer="false"
    >
      <pre style="white-space: pre-wrap; word-break: break-all; margin: 0">{{ reportText }}</pre>
    </t-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { MessagePlugin } from 'tdesign-vue-next';

import { execCommand } from '@/api/agent';
import { SCAN_ITEMS, type ScanItem, type ScanStatus } from './scan';
import { buildReport, reportFileName, type ScanOutcome } from './report';

const props = withDefaults(defineProps<{
  agentId: string;
  /** 本次扫描的探测清单：缺省全量；自定义扫描页传入勾选子集 */
  items?: ScanItem[];
  /** 报告署名的主机名（缺省用 agentId 前缀） */
  hostLabel?: string;
}>(), {
  items: () => [...SCAN_ITEMS],
  hostLabel: '',
});

const scanning = ref(false);
const done = ref(0);
const outcomes = ref<ScanOutcome[]>([]);
const reportText = ref('');
const reportVisible = ref(false);
const propsItems = computed(() => props.items);

/* 扫描代数：换主机/换清单即作废本次扫描，在飞批次不落表、不提示 */
let scanGen = 0;

watch(propsItems, () => {
  // 探测清单变化（勾选变更）即作废上一次的扫描结果
  scanGen++;
  scanning.value = false;
  outcomes.value = [];
  reportText.value = '';
  reportVisible.value = false;
  done.value = 0;
}, { deep: true });

watch(() => props.agentId, () => {
  // 换主机即作废上一次的扫描结果（父页保持挂载时由该 watch 兜底）
  scanGen++;
  scanning.value = false;
  outcomes.value = [];
  reportText.value = '';
  reportVisible.value = false;
  done.value = 0;
});

const count = computed(() => {
  const c = { pass: 0, warn: 0, fail: 0, info: 0 };
  for (const o of outcomes.value) c[o.result.status] += 1;
  return c;
});
const progressPercent = computed(() =>
  Math.round((done.value / props.items.length) * 100));
const categories = computed(() =>
  [...new Set(outcomes.value.map((o) => o.item.category))]);

function outcomesIn(cat: string): ScanOutcome[] {
  return outcomes.value.filter((o) => o.item.category === cat);
}
function countIn(cat: string): number {
  return outcomes.value.filter((o) => o.item.category === cat).length;
}
function catExpanded(cat: string): boolean {
  return outcomesIn(cat).some((o) => o.result.status === 'fail'
    || o.result.status === 'warn');
}
function tagTheme(s: ScanStatus): 'success' | 'warning' | 'danger' | 'default' {
  return ({ pass: 'success', warn: 'warning', fail: 'danger', info: 'default' } as const)[s];
}
function statusLabel(s: ScanStatus): string {
  return ({ pass: '通过', warn: '警告', fail: '风险', info: '信息' } as const)[s];
}

/** 执行单项：任何执行异常都归为 fail（detail 带原因），不中断整体扫描。
 * aid 为本次扫描锚定的主机，不读 live prop（防扫中途切主机拆散到两台） */
async function execOne(aid: string, item: ScanItem): Promise<ScanOutcome> {
  try {
    const r = await execCommand(aid, item.cmd, 45);
    const out = `${r.stdout || ''}${r.stderr ? `\n${r.stderr}` : ''}`;
    return { item, result: item.evaluate(out, r.exit_code) };
  } catch (e: any) {
    return {
      item,
      result: { status: 'fail', detail: `探测失败: ${e?.message || '执行异常'}` },
    };
  }
}

async function runScan(): Promise<void> {
  if (!props.agentId || scanning.value) return;
  const targets = props.items;
  if (!targets.length) {
    MessagePlugin.warning('未选择任何扫描项');
    return;
  }
  /* 锚定本次扫描的主机与清单；gen 不再匹配（中途换主机/换清单）即中止，
   * 在飞结果不落入已作废的展示 */
  const aid = props.agentId;
  const gen = ++scanGen;
  scanning.value = true;
  outcomes.value = [];
  reportText.value = '';
  done.value = 0;
  try {
    // 分批并发（每批 6）：单主机 exec 排队压力可控
    const BATCH = 6;
    for (let i = 0; i < targets.length; i += BATCH) {
      const batch = targets.slice(i, i + BATCH);
      // eslint-disable-next-line no-await-in-loop
      const rs = await Promise.all(batch.map((it) => execOne(aid, it)));
      if (gen !== scanGen) return;
      outcomes.value.push(...rs);
      done.value += batch.length;
    }
    reportText.value = buildReport(
      props.hostLabel || aid.slice(0, 12), aid, outcomes.value);
    const c = count.value;
    MessagePlugin.success(`扫描完成：${targets.length} 项，风险 ${c.fail}，警告 ${c.warn}`);
  } catch (e: any) {
    if (gen !== scanGen) return;
    MessagePlugin.error(`扫描中断: ${e?.message || '未知错误'}`);
  } finally {
    if (gen === scanGen) scanning.value = false;
  }
}

function download(): void {
  if (!reportText.value) return;
  const blob = new Blob([reportText.value], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = reportFileName(props.hostLabel || props.agentId.slice(0, 12));
  /* 锚点必须挂在文档里再触发点击：游离锚点在部分环境（含 headless 浏览器）
   * 会得到 0 字节下载；blob 读取是异步的，revoke 也要延迟释放 */
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
</script>
