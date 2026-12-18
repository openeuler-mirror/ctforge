<template>
  <div>
    <div class="grafana-bar">
      <span>Grafana 时序视图 · 数据保留 30 天 · 粒度 30 秒</span>
      <t-button v-if="unsupported" variant="text" theme="primary" size="small" disabled>
        服务端未启用 Grafana（CTF_GRAFANA_URL 未配置）
      </t-button>
    </div>
    <!-- kiosk 模式：隐藏 Grafana 侧栏/顶栏，纯仪表盘嵌入。
         ?var-agent 锁定当前主机；时间轴（15m~7d 预设与自定义区间）由 Grafana 原生提供 -->
    <div v-if="!unsupported" class="grafana-frame-wrap">
      <iframe
        v-if="frameSrc"
        title="主机监控图表"
        :src="frameSrc"
        class="grafana-frame"
        referrerpolicy="no-referrer"
        allow="fullscreen"
        @load="onLoad"
      ></iframe>
      <div v-if="loading" class="grafana-loading">
        <t-loading text="时序面板加载中..." size="small" />
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { getToken } from '@/utils/auth';
import { useSettingStore } from '@/store';

const props = defineProps<{ agentId: string }>();

const settingStore = useSettingStore();
const loading = ref(true);
const unsupported = ref(false);

/**
 * 会话桥：iframe 无法携带 localStorage 里的 Bearer token（Authorization 头），
 * 按 /grafana 路径写入 SameSite=Lax cookie，服务端反代校验后转发 Grafana。
 * cookie 不设过期（会话 cookie），登出即失效；token 本身过期时反代拒收，
 * 用户回到控制台重新登录即可。
 */
function bridgeSessionCookie() {
  const token = getToken();
  if (!token) return;
  document.cookie = `ctf_grafana=${encodeURIComponent(token)}; path=/grafana; SameSite=Lax`;
}

const frameSrc = computed(() => {
  if (!props.agentId) return '';
  // d/ctforge-host 为 provision 的「主机详情」仪表盘 uid
  // 主题跟随控制台（dark 下 Grafana 用 dark；亮色用 light）
  const theme = settingStore.displayMode === 'dark' ? 'dark' : 'light';
  return `/grafana/d/ctforge-host?orgId=1&refresh=30s&kiosk&var-agent=${encodeURIComponent(props.agentId)}&theme=${theme}`;
});

function onLoad() {
  loading.value = false;
}

onMounted(() => {
  bridgeSessionCookie();
  // 探测反代是否挂载（服务端未配置 CTF_GRAFANA_URL 时 /grafana 回落到 SPA）
  fetch('/grafana/api/health', { credentials: 'include' })
    .then((r) => {
      // 反代已挂：健康检查 200（匿名 Viewer 也可访问）
      if (r.ok) return;
      unsupported.value = true;
    })
    .catch(() => {
      unsupported.value = true;
    });
});
</script>

<style scoped>
.grafana-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 12px;
  margin-bottom: 12px;
  border-radius: 6px;
  background: var(--td-brand-color-light, #ecf2ff);
  color: var(--td-text-color-secondary, rgba(0, 0, 0, 0.6));
  font-size: 13px;
}
.grafana-frame-wrap {
  position: relative;
  min-height: 1400px;
  border-radius: 6px;
  overflow: hidden;
  background: var(--td-bg-color-container, #fff);
}
.grafana-frame {
  width: 100%;
  height: 1400px;
  border: 0;
  display: block;
}
.grafana-loading {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--td-bg-color-container, #fff);
  pointer-events: none;
}
</style>
