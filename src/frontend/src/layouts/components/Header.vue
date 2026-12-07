<template>
  <div :class="layoutCls">
    <t-head-menu :class="menuCls" :theme="menuTheme" expand-type="popup" :value="active">
      <template #logo>
        <span v-if="showLogo" class="header-logo-container" @click="handleNav('/monitor/dashboard')">
          <img class="header-brand-logo" :src="logoUrl" alt="CTForge" />
          <span class="header-brand-name">CTForge</span>
        </span>
        <div v-else class="header-operate-left"></div>
      </template>
      <template v-if="layout !== 'side'" #default>
        <menu-content class="header-menu" :nav-data="menu" />
      </template>
      <template #operations>
        <div class="operations-container">
          <!-- 搜索框 -->

          <!-- 手机端汉堡：侧栏在 ≤639px 隐藏，导航入口收进此抽屉 -->
          <t-button class="nav-drawer-btn" theme="default" variant="text" shape="square" @click="showNavDrawer = true">
            <template #icon><t-icon name="view-list" /></template>
          </t-button>

          <!-- 全局通知 -->
          <notice />

          <t-dropdown :min-column-width="120" trigger="click">
            <template #dropdown>
              <t-dropdown-item class="operations-dropdown-container-item" @click="showPwd = true">
                <user-circle-icon />修改密码
              </t-dropdown-item>
              <t-dropdown-item class="operations-dropdown-container-item" @click="() => handleLogout()">
                <poweroff-icon />{{ t('layout.header.signOut') }}
              </t-dropdown-item>
              <t-dropdown-item class="operations-dropdown-container-item" @click="showAbout = true">
                <info-circle-icon />关于
              </t-dropdown-item>
            </template>
            <t-button class="header-user-btn" theme="default" variant="text">
              <template #icon>
                <t-icon class="header-user-avatar" name="user-circle" />
              </template>
              <div class="header-user-account">{{ authAccount?.username || user.userInfo.name }}</div>
              <template #suffix><chevron-down-icon /></template>
            </t-button>
          </t-dropdown>
        </div>
      </template>
    </t-head-menu>

    <!-- 手机端导航抽屉：隐藏侧栏后的菜单入口（与侧栏同款 MenuContent）。
     * 品牌头与侧栏 logo 同源；分组展开受控——打开时自动展开当前页
     * 所在分组；底部用户卡承载修改密码/退出登录（移动端一步直达，
     * 不必去 header 头像下拉里找）；菜单行高 44px 触屏最小触达目标 -->
    <t-drawer v-model:visible="showNavDrawer" placement="left" size="260px" :footer="false">
      <template #header>
        <div class="nav-drawer-brand" @click="goHomeFromDrawer">
          <img class="nav-drawer-logo" :src="logoUrl" alt="CTForge" />
          <span class="nav-drawer-name">CTForge</span>
        </div>
      </template>
      <div class="nav-drawer-body">
        <t-menu
          class="nav-drawer-menu"
          :value="active"
          :expanded="navExpanded"
          theme="light"
          @change="showNavDrawer = false"
          @expand="onNavExpand"
          @click.capture="onDrawerMenuClick"
        >
          <menu-content :nav-data="menu" />
        </t-menu>
        <div class="nav-drawer-user">
          <div class="ndu-line">
            <t-icon name="user-circle" class="ndu-avatar" />
            <div class="ndu-meta">
              <div class="ndu-name">{{ authAccount?.username || '未登录' }}</div>
              <t-tag class="ndu-role" size="small" variant="light" theme="primary">{{ roleText }}</t-tag>
            </div>
          </div>
          <div class="ndu-actions">
            <t-button variant="text" size="small" @click="onDrawerPwd">
              <template #icon><t-icon name="lock-on" /></template>
              修改密码
            </t-button>
            <t-button variant="text" size="small" theme="danger" @click="onDrawerLogout">
              <template #icon><t-icon name="poweroff" /></template>
              退出登录
            </t-button>
          </div>
        </div>
      </div>
    </t-drawer>

    <!-- 修改密码 -->
    <t-dialog
      v-model:visible="showPwd"
      header="修改密码"
      :on-confirm="doChangePwd"
      :confirm-btn="{ loading: pwdSaving }"
    >
      <t-form :data="pwdForm" label-width="90px">
        <t-form-item label="当前密码"><t-input v-model="pwdForm.old" type="password" /></t-form-item>
        <t-form-item label="新密码"
          ><t-input v-model="pwdForm.new1" type="password" placeholder="至少 6 位"
        /></t-form-item>
        <t-form-item label="确认新密码"><t-input v-model="pwdForm.new2" type="password" /></t-form-item>
      </t-form>
    </t-dialog>
    <!-- 关于：logo 主视觉 + 版本徽标 + 归属页脚 -->
    <t-dialog
      v-model:visible="showAbout"
      :header="false"
      width="480px"
      :cancel-btn="null"
      :confirm-btn="{ content: '关 闭' }"
      :on-confirm="() => (showAbout = false)"
    >
      <div class="about-panel">
        <div class="about-hero">
          <img class="about-logo" :src="logoUrl" alt="CTForge" />
          <div class="about-name">CTForge</div>
          <div class="about-tagline">主机运维与安全一体化控制台</div>
          <div class="about-version">v{{ buildDate }}</div>
        </div>
        <p class="about-desc">
          面向大规模主机场景，将可观测监控、日常运维与安全检测统一到一套控制台：轻量 Agent
          常驻主机，负责指标采集、告警上报与运维指令执行；eBPF
          内核级模块提供入侵检测能力；结合大模型做威胁研判与值班运营，
          让主机的运维与安全在同一套数据、权限与告警体系下闭环，降低大规模主机场景的运营成本。
        </p>
        <div class="about-owner">
          <t-icon name="secured" size="15px" />
          <span>归属</span>
          <b>CTyunOS 安全团队</b>
        </div>
      </div>
    </t-dialog>
  </div>
</template>
<script setup lang="ts">
import { ChevronDownIcon, InfoCircleIcon, PoweroffIcon, UserCircleIcon } from 'tdesign-icons-vue-next';
import type { PropType } from 'vue';
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { MessagePlugin } from 'tdesign-vue-next';

import { prefix } from '@/config/global';
import logoUrl from '@/assets/ctforge-logo.svg?url';
import { t } from '@/locales';
import { getActive } from '@/router';
import { useUserStore } from '@/store';
import type { MenuRoute, ModeType } from '@/types/interface';
import { clearAuth, getToken, loadAuth } from '@/utils/auth';

import MenuContent from './MenuContent.vue';
import Notice from './Notice.vue';

const { theme, layout, showLogo, menu, isFixed, isCompact } = defineProps({
  theme: {
    type: String,
    default: 'light',
  },
  layout: {
    type: String,
    default: 'top',
  },
  showLogo: {
    type: Boolean,
    default: true,
  },
  menu: {
    type: Array as PropType<MenuRoute[]>,
    default: () => [],
  },
  isFixed: {
    type: Boolean,
    default: false,
  },
  isCompact: {
    type: Boolean,
    default: false,
  },
  maxLevel: {
    type: Number,
    default: 3,
  },
});

const router = useRouter();
const user = useUserStore();

const active = computed(() => getActive());

const layoutCls = computed(() => [`${prefix}-header-layout`]);

const menuCls = computed(() => {
  return [
    {
      [`${prefix}-header-menu`]: !isFixed,
      [`${prefix}-header-menu-fixed`]: isFixed,
      [`${prefix}-header-menu-fixed-side`]: layout === 'side' && isFixed,
      [`${prefix}-header-menu-fixed-side-compact`]: layout === 'side' && isFixed && isCompact,
    },
  ];
});
const menuTheme = computed(() => theme as ModeType);

const handleNav = (url: string) => {
  router.push(url);
};

// ---- 修改密码 ----
const showPwd = ref(false);
const showAbout = ref(false);
const showNavDrawer = ref(false);
/* 抽屉分组展开态：路由变化即重算（打开抽屉时当前页所在分组已展开），
 * 路由跳转后随手关门 */
const navExpanded = ref<string[]>([]);
const route = useRoute();
watch(
  () => route.fullPath,
  () => {
    const parts = route.path.split('/').filter(Boolean);
    navExpanded.value = parts.length > 1 ? [`/${parts[0]}`] : [];
    showNavDrawer.value = false;
  },
  { immediate: true },
);

/* t-menu expand 受控同步：用户手动展开/收起分组 */
function onNavExpand(value: unknown) {
  navExpanded.value = value as string[];
}

/* 抽屉品牌头：回首页（与侧栏 logo 行为一致）并随手关门 */
function goHomeFromDrawer() {
  showNavDrawer.value = false;
  router.push('/monitor/dashboard');
}

/* 抽屉用户卡：登录名/角色取本地凭据（user store 的 userInfo 是脚手架
 * mock，从未被真实数据填充——header 用户名同样依赖它，一并修正） */
const authAccount = computed(() => loadAuth());
const roleText = computed(() => {
  const r = authAccount.value?.role || 'viewer';
  return { admin: '管理员', operator: '运维', viewer: '只读' }[r] || r;
});

/* 抽屉内修改密码：先关门再弹密码框（弹窗不被抽屉遮罩压住） */
function onDrawerPwd() {
  showNavDrawer.value = false;
  showPwd.value = true;
}

/* 抽屉内退出：与 header 头像下拉同一条退出链路 */
function onDrawerLogout() {
  showNavDrawer.value = false;
  handleLogout();
}

/* 兜底：点击「当前页」菜单项路由不变、t-menu change 不触发——
 * 事件委托按落点是否菜单项关门（submenu 标题的展开点击不受影响） */
function onDrawerMenuClick(e: MouseEvent) {
  const hit = (e.target as HTMLElement).closest('.t-menu__item');
  if (hit) showNavDrawer.value = false;
}
// 构建日期版本号（与页脚一致）：随前端产物更新
const buildDate = __APP_BUILD_DATE__;
const pwdSaving = ref(false);
const pwdForm = ref({ old: '', new1: '', new2: '' });

async function doChangePwd() {
  if (!pwdForm.value.old || !pwdForm.value.new1) {
    MessagePlugin.warning('请填写完整');
    return;
  }
  if (pwdForm.value.new1 !== pwdForm.value.new2) {
    MessagePlugin.error('两次新密码不一致');
    return;
  }
  if (pwdForm.value.new1.length < 6) {
    MessagePlugin.error('新密码至少 6 位');
    return;
  }
  pwdSaving.value = true;
  try {
    const { changePassword } = await import('@/api/agent');
    await changePassword(pwdForm.value.old, pwdForm.value.new1);
    MessagePlugin.success('密码已修改，请重新登录');
    showPwd.value = false;
    pwdForm.value = { old: '', new1: '', new2: '' };
    setTimeout(() => handleLogout(true), 800);
  } catch (e: any) {
    MessagePlugin.error(e.message || '修改失败');
  } finally {
    pwdSaving.value = false;
  }
}

const handleLogout = (silent = false) => {
  // 下拉项 @click="handleLogout" 会把 MouseEvent 传入首参，须用 !== true 判别
  if (silent !== true) MessagePlugin.success('退出成功');
  user.logout();
  // 服务端吊销 token：先取 token 用原生 fetch 显式携带（keepalive 跨页面卸载可靠送达），
  // 不依赖 axios 拦截器读 localStorage——clearAuth 之后拦截器只会拿到空 token
  const tk = getToken();
  if (tk) {
    fetch('/api/auth/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tk}` },
      keepalive: true,
    }).catch(() => {});
  }
  // 同步清除本地登录态：必须先于路由导航，否则守卫读到旧 token 会把
  // /login 弹回首页，且"冗余导航"被静默中止，页面停留在原处（退出失效）
  clearAuth();
  router.replace({
    path: '/login',
    query: { redirect: router.currentRoute.value.fullPath },
  });
};
</script>
<style lang="less" scoped>
.@{starter-prefix}-header {
  &-menu-fixed {
    position: fixed;
    top: 0;
    z-index: 1001;

    :deep(.t-head-menu__inner) {
      padding-right: var(--td-comp-margin-xl);
    }

    &-side {
      left: 232px;
      right: 0;
      z-index: 10;
      width: auto;
      transition: all 0.3s;

      &-compact {
        left: 64px;
      }
    }
  }

  &-logo-container {
    cursor: pointer;
    display: inline-flex;
  }
}

.header-menu {
  flex: 1 1 auto;
  display: inline-flex;

  :deep(.t-menu__item) {
    min-width: unset;
  }
}

.operations-container {
  display: flex;
  align-items: center;

  .t-popup__reference {
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .t-button {
    margin-left: var(--td-comp-margin-l);
  }
}

.header-operate-left {
  display: flex;
  align-items: normal;
  line-height: 0;
}

.header-logo-container {
  display: flex;
  align-items: center;
  margin-left: 24px;
  gap: 8px;
  color: var(--td-text-color-primary);

  .header-brand-logo {
    width: 26px;
    height: 26px;
    flex-shrink: 0;
  }

  .header-brand-name {
    font-size: 16px;
    font-weight: 600;
    letter-spacing: 0.2px;
    white-space: nowrap;
  }

  &:hover {
    cursor: pointer;
  }
}

.header-user-account {
  display: inline-flex;
  align-items: center;
  color: var(--td-text-color-primary);
}

:deep(.t-head-menu__inner) {
  border-bottom: 1px solid var(--td-component-stroke);
}

.t-menu--light {
  .header-user-account {
    color: var(--td-text-color-primary);
  }
}

.t-menu--dark {
  .t-head-menu__inner {
    border-bottom: 1px solid var(--td-gray-color-10);
  }

  .header-user-account {
    color: rgb(255 255 255 / 55%);
  }
}

.operations-dropdown-container-item {
  width: 100%;
  display: flex;
  align-items: center;
  :deep(.t-dropdown__item-text) {
    display: flex;
    align-items: center;
  }

  .t-icon {
    font-size: var(--td-comp-size-xxxs);
    margin-right: var(--td-comp-margin-s);
  }

  :deep(.t-dropdown__item) {
    width: 100%;
    margin-bottom: 0;
  }

  &:last-child {
    :deep(.t-dropdown__item) {
      margin-bottom: 8px;
    }
  }
}
</style>
<!-- eslint-disable-next-line vue-scoped-css/enforce-style-type -->
<style lang="less">
.operations-dropdown-container-item {
  .t-dropdown__item-text {
    display: flex;
    align-items: center;
  }
}

/* 关于弹窗：logo 主视觉高端版式（径向光晕 / 发光徽标 / 版本胶囊 / 归属页脚） */
.about-panel {
  .about-hero {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 8px 0 18px;
    background: radial-gradient(circle at 50% 32%, rgba(14, 124, 230, 0.09), transparent 68%);
  }

  .about-logo {
    width: 76px;
    height: 76px;
    filter: drop-shadow(0 10px 24px rgba(14, 124, 230, 0.35));
  }

  .about-name {
    margin-top: 12px;
    font-size: 24px;
    font-weight: 700;
    letter-spacing: 0.5px;
    color: var(--td-text-color-primary);
  }

  .about-tagline {
    margin-top: 4px;
    font-size: 13px;
    color: var(--td-text-color-secondary);
    letter-spacing: 2px;
  }

  .about-version {
    margin-top: 12px;
    padding: 2px 12px;
    border: 1px solid var(--td-component-stroke);
    border-radius: 999px;
    font-family: 'SF Mono', Consolas, monospace;
    font-size: 12px;
    color: var(--td-text-color-placeholder);
  }

  .about-desc {
    margin-top: 6px;
    font-size: 13px;
    line-height: 1.9;
    color: var(--td-text-color-secondary);
    text-align: justify;
  }

  .about-owner {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    margin-top: 14px;
    padding-top: 14px;
    border-top: 1px solid var(--td-component-stroke);
    font-size: 13px;
    color: var(--td-text-color-placeholder);

    b {
      color: var(--td-brand-color);
      font-weight: 600;
    }
  }
}

/* 手机/窄屏汉堡（≤991：侧栏在该断点整体隐藏，平板竖屏与手机横屏
 * 与手机竖屏同走抽屉导航）；≥992 桌面有侧栏，汉堡不需要。
 * 与侧栏隐藏用同一断点互斥控制显隐（不依赖特异性叠层——
 * scoped 块里的前缀选择器特异性更高，覆盖不可靠） */
.nav-drawer-btn {
  margin-right: 4px;
  font-size: 20px;
}
@media (max-width: 991px) {
  .operations-container .nav-drawer-btn {
    display: inline-flex;
  }
}
@media (min-width: 992px) {
  .nav-drawer-btn {
    display: none;
  }
}
/* 抽屉品牌头：与侧栏 logo 同款视觉（图标 + 项目名） */
.nav-drawer-brand {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  font-size: 16px;
  font-weight: 600;
  color: var(--td-text-color-primary);
}
.nav-drawer-logo {
  width: 26px;
  height: 26px;
  flex-shrink: 0;
}
/* 抽屉内容：菜单滚动区（flex 撑满）+ 用户卡贴底 */
.nav-drawer-body {
  display: flex;
  flex-direction: column;
  height: 100%;
}
.nav-drawer-menu {
  flex: 1 1 auto;
  overflow-y: auto;

  /* 触屏可点性：行高抬到 44px 最小触达目标（TDesign flex 对齐，只改高度） */
  .t-menu__item,
  .t-submenu .t-submenu__title {
    height: 44px;
  }
}
/* 底部用户卡：当前登录人 + 修改密码/退出登录一步直达 */
.nav-drawer-user {
  flex: none;
  border-top: 1px solid var(--td-component-stroke);
  padding: 12px 16px 10px;
}
.ndu-line {
  display: flex;
  align-items: center;
  gap: 10px;
}
.ndu-avatar {
  font-size: 34px;
  color: var(--td-brand-color);
  flex-shrink: 0;
}
.ndu-meta {
  min-width: 0;
}
.ndu-name {
  font-size: 14px;
  font-weight: 600;
  color: var(--td-text-color-primary);
  line-height: 1.3;
}
.ndu-role {
  margin-top: 2px;
}
.ndu-actions {
  display: flex;
  gap: 8px;
  margin-top: 10px;

  .t-button {
    flex: 1;
  }
}
</style>
