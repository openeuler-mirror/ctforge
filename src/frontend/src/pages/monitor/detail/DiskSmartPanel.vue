<template>
  <t-loading :loading="loading" :text="loadingHint">
    <t-alert v-if="error" theme="error" style="margin-bottom: 12px">
      <div class="ds-err-row">
        <span>{{ friendlyError }}</span>
        <t-button size="small" variant="text" theme="primary" :loading="loading" @click="retry">重试</t-button>
      </div>
    </t-alert>
    <template v-if="disks.length">
      <t-card :bordered="false">
        <template #title>
          <t-icon name="hard-drive" style="margin-right:4px" /> 磁盘（{{ disks.length }}）
          <span v-if="collectTimeText" class="ds-collect">采集于 {{ collectTimeText }}</span>
          <t-tag v-if="staleMinutes >= 15" theme="warning" variant="light" size="small">缓存已 {{ staleMinutes }} 分钟</t-tag>
        </template>
        <t-table :data="disks" :columns="diskColumns" row-key="device" size="small" hover>
          <template #health="{ row }">
            <t-tag :theme="healthTheme(row.health)" variant="light" size="small">{{ healthText(row.health) }}</t-tag>
          </template>
          <template #size="{ row }">{{ formatSize(row.size_bytes) }}</template>
          <template #kind="{ row }">{{ row.ata_identify?.is_ssd ? 'SSD' : row.rotational ? 'HDD' : 'SSD' }}</template>
          <template #transport="{ row }">{{ transportText(row.transport) }}</template>
          <template #serial="{ row }"><span class="mono">{{ row.serial || '-' }}</span></template>
          <template #expanded-row="{ row }">
            <div class="ds-expand" @click.stop>
              <!-- 健康结论与采集失败原因 -->
              <div v-if="row.reasons?.length" class="ds-reasons">
                <t-tag v-for="(r, i) in row.reasons" :key="i" size="small" variant="outline" class="ds-reason">{{ r }}</t-tag>
              </div>
              <t-alert v-if="row.error" theme="warning" :message="`SMART 采集失败：${row.error}`" style="margin-bottom: 8px" />
              <!-- NVMe 健康日志磁贴 -->
              <template v-if="row.nvme">
                <div class="ds-sub">NVMe 健康日志</div>
                <div class="ds-tiles">
                  <div class="ds-tile"><span class="ds-k">温度</span><b>{{ row.nvme.temperature_c }} ℃</b></div>
                  <div class="ds-tile"><span class="ds-k">寿命已用</span><b :style="{ color: pctColor(row.nvme.percentage_used) }">{{ row.nvme.percentage_used }}%</b></div>
                  <div class="ds-tile"><span class="ds-k">备用空间</span><b>{{ row.nvme.available_spare }}%</b></div>
                  <div class="ds-tile"><span class="ds-k">通电时长</span><b>{{ row.nvme.power_on_hours }} h</b></div>
                  <div class="ds-tile"><span class="ds-k">通电次数</span><b>{{ row.nvme.power_cycles }}</b></div>
                  <div class="ds-tile"><span class="ds-k">异常断电</span><b>{{ row.nvme.unsafe_shutdowns }}</b></div>
                  <div class="ds-tile"><span class="ds-k">读取量</span><b>{{ formatSize(row.nvme.bytes_read) }}</b></div>
                  <div class="ds-tile"><span class="ds-k">写入量</span><b>{{ formatSize(row.nvme.bytes_written) }}</b></div>
                  <div class="ds-tile"><span class="ds-k">介质错误</span><b>{{ row.nvme.media_errors }}</b></div>
                  <div class="ds-tile"><span class="ds-k">错误日志</span><b>{{ row.nvme.err_log_entries }}</b></div>
                </div>
              </template>
              <!-- ATA SMART 属性表 -->
              <template v-if="row.ata_attrs?.length">
                <div class="ds-sub">SMART 属性</div>
                <t-table :data="row.ata_attrs" :columns="attrColumns" row-key="id" size="small" hover>
                  <template #value="{ row: a }"><span :style="{ color: a.warn ? '#D9494B' : 'inherit' }">{{ a.value }}</span></template>
                  <template #raw="{ row: a }">{{ a.raw_text || a.raw }}</template>
                  <template #status="{ row: a }">
                    <t-tag v-if="a.warn" theme="danger" variant="light" size="small">告警</t-tag>
                    <t-tag v-else theme="success" variant="light" size="small">正常</t-tag>
                  </template>
                </t-table>
              </template>
              <!-- 基础信息 -->
              <div class="ds-kvs">
                <div class="ds-kv"><span>序列号</span><b class="mono">{{ row.serial || '-' }}</b></div>
                <div class="ds-kv"><span>固件</span><b>{{ row.firmware || '-' }}</b></div>
                <div class="ds-kv"><span>挂载点</span><b>{{ row.mount_on || '-' }}</b></div>
                <div class="ds-kv" v-if="row.ata_threshold">
                  <span>阈值自检</span>
                  <b>
                    <t-tag v-if="row.ata_threshold === 'passed'" theme="success" variant="light" size="small">通过</t-tag>
                    <t-tag v-else theme="danger" variant="light" size="small">已超出</t-tag>
                  </b>
                </div>
              </div>
            </div>
          </template>
        </t-table>
      </t-card>
    </template>
    <t-empty v-else-if="firstCollecting" description="正在采集磁盘 SMART 数据（首次约需数秒，慢盘可能更久）…" />
    <t-empty v-else-if="!loading && !error" :description="offline ? '主机离线，磁盘 SMART 需在线实时采集' : '暂无磁盘信息'" />
  </t-loading>
</template>

<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import type { PrimaryTableCol } from 'tdesign-vue-next';

import { getDiskSmart, type Agent, type DiskSmartDisk } from '@/api/agent';

/**
 * 磁盘监控面板：磁盘清单 + SMART 健康状态。
 * agent 上报原始数据，服务端解析为统一健康视图；此处仅做展示。
 */
const props = defineProps<{
  agentId: string;
  /** 详情页已加载的主机对象（离线时不发起采集） */
  meta?: Agent | null;
}>();

const loading = ref(false);
const disks = ref<DiskSmartDisk[]>([]);
const error = ref('');
const collectedAt = ref(0);
/** agent 刚启动、首个 SMART 快照尚未完成（disks 空 + collected_at=0） */
const firstCollecting = ref(false);
let pollTimer: ReturnType<typeof setTimeout> | null = null;
let pollLeft = 0;

const offline = computed(() => (props.meta ? !props.meta.online : false));

/** 采集时刻 HH:mm:ss（0 表示未知） */
const collectTimeText = computed(() => (collectedAt.value
  ? new Date(collectedAt.value * 1000).toLocaleTimeString('zh-CN', { hour12: false })
  : ''));

/** 快照年龄（分钟）；超过 3 个刷新周期视为过期，提示用户 */
const staleMinutes = computed(() => (collectedAt.value
  ? Math.max(0, Math.floor((Date.now() / 1000 - collectedAt.value) / 60))
  : 0));

function clearPoll(): void {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  pollLeft = 0;
  firstCollecting.value = false;
}

const diskColumns: PrimaryTableCol[] = [
  { colKey: 'name', title: '设备', width: 110 },
  { colKey: 'health', title: '健康', width: 90 },
  { colKey: 'model', title: '型号', ellipsis: true },
  { colKey: 'size', title: '容量', width: 100 },
  { colKey: 'kind', title: '介质', width: 70 },
  { colKey: 'transport', title: '传输', width: 90 },
  { colKey: 'serial', title: '序列号', width: 160, ellipsis: true },
];

const attrColumns: PrimaryTableCol[] = [
  { colKey: 'id', title: 'ID', width: 60 },
  { colKey: 'name', title: '属性', ellipsis: true },
  { colKey: 'value', title: '当前值', width: 80 },
  { colKey: 'worst', title: '最差', width: 70 },
  { colKey: 'raw', title: '原始值', ellipsis: true },
  { colKey: 'status', title: '状态', width: 80 },
];

function healthText(h: string): string {
  const map: Record<string, string> = {
    ok: '健康', warn: '警告', fail: '故障', unknown: '未知', unsupported: '不支持',
  };
  return map[h] || h;
}

function healthTheme(h: string): 'success' | 'warning' | 'danger' | 'default' {
  const map: Record<string, 'success' | 'warning' | 'danger' | 'default'> = {
    ok: 'success', warn: 'warning', fail: 'danger',
  };
  return map[h] || 'default';
}

function transportText(t: string): string {
  const map: Record<string, string> = { nvme: 'NVMe', sata: 'SATA', virtio: 'virtio', usb: 'USB' };
  return map[t] || t;
}

/** 字节数转可读容量 */
function formatSize(bytes?: number): string {
  if (!bytes) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

/** 寿命百分比着色 */
function pctColor(v: number): string {
  if (v >= 90) return '#D9494B';
  if (v >= 70) return '#E37318';
  return '#2BA471';
}

async function fetchDisks(): Promise<void> {
  if (!props.agentId || offline.value) {
    disks.value = [];
    clearPoll();
    return;
  }
  /* 捕获发起时的主机：迟到响应（已切主机）直接丢弃——不覆盖新主机数据、
   * 不提前关掉新主机的加载态、也不替新主机重启轮询 */
  const aid = props.agentId;
  if (!firstCollecting.value) loading.value = true;
  error.value = '';
  try {
    const res = await getDiskSmart(aid);
    if (aid !== props.agentId) return;
    disks.value = res.disks || [];
    collectedAt.value = res.collected_at || 0;
    if (!disks.value.length && !collectedAt.value) {
      /* agent 后台首个快照还在采集：稍后自动重取，不甩给用户报错 */
      if (pollLeft > 0) {
        firstCollecting.value = true;
        pollLeft--;
        pollTimer = setTimeout(() => { void fetchDisks(); }, 1500);
      } else {
        firstCollecting.value = false;
      }
    } else {
      clearPoll();
    }
  } catch (e: any) {
    if (aid !== props.agentId) return;
    disks.value = [];
    clearPoll();
    error.value = e.message || '磁盘 SMART 信息获取失败';
  } finally {
    if (aid === props.agentId) loading.value = false;
  }
}

function retry(): void {
  clearPoll();
  pollLeft = 25;
  void fetchDisks();
}

/** 超时多半是休眠盘唤醒慢：首次请求往往已触发唤醒，重试通常即成功 */
const friendlyError = computed(() => {
  const raw = error.value || '';
  if (/timeout|超时/i.test(raw)) {
    return '磁盘 SMART 采集超时（可能正在唤醒休眠磁盘），磁盘唤醒后重试即可';
  }
  return raw;
});

const loadingHint = '正在采集磁盘 SMART 数据…';

watch(() => props.agentId, () => {
  /* 切主机先清旧磁盘数据与错误态，避免新数据回来前短暂显示旧主机行 */
  clearPoll();
  pollLeft = 25;
  disks.value = [];
  collectedAt.value = 0;
  error.value = '';
  void fetchDisks();
}, { immediate: true });

onUnmounted(clearPoll);
</script>

<style scoped>
.ds-err-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.ds-collect { margin-left: 8px; font-size: 12px; font-weight: 400; color: var(--td-text-color-placeholder); }
.ds-expand { padding: 8px 4px; }
.ds-reasons { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
.ds-sub { font-size: 12px; font-weight: 600; color: var(--td-text-color-secondary); margin: 10px 0 6px; }
.ds-tiles { display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); gap: 8px; }
.ds-tile { border: 1px solid var(--td-component-border); border-radius: 6px; padding: 8px 10px; display: flex; flex-direction: column; gap: 4px; }
.ds-tile .ds-k { font-size: 11px; color: var(--td-text-color-placeholder); }
.ds-tile b { font-size: 14px; }
.ds-kvs { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 4px 24px; margin-top: 8px; }
.ds-kv { display: flex; justify-content: space-between; padding: 4px 0; font-size: 12px; align-items: center; gap: 8px; border-bottom: 1px dashed var(--td-component-border); }
.ds-kv span { color: var(--td-text-color-secondary); flex-shrink: 0; }
.ds-kv b { color: var(--td-text-color-primary); text-align: right; word-break: break-all; }
.mono { font-family: 'SF Mono', Consolas, monospace; font-size: 12px; }
</style>
