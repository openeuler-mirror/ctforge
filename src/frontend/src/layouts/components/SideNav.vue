<template>
  <div :class="sideNavCls">
    <t-menu
      :class="menuCls"
      :theme="theme"
      :value="active"
      :collapsed="collapsed"
      :expanded="expanded"
      :expand-mutex="menuAutoCollapsed"
      @expand="onExpanded"
    >
      <template #logo>
        <t-popup placement="right-top" trigger="hover" :show-arrow="true">
          <template #content>
            <div class="logo-pop">
              <img class="logo-pop-img" :src="logoUrl" alt="CTForge" />
              <div class="logo-pop-text">
                <div class="logo-pop-name">CTForge</div>
                <div class="logo-pop-sub">天翼云操作系统研发中心 · 安全组 · 开源项目</div>
              </div>
            </div>
          </template>
          <span v-if="showLogo" :class="[`${prefix}-side-nav-logo-wrapper`, { 'logo-wrapper-collapsed': collapsed }]" @click="goHome">
            <img class="side-nav-brand-logo" :src="logoUrl" alt="CTForge" />
            <span v-if="!collapsed" class="side-nav-brand-name">CTForge</span>
          </span>
        </t-popup>
      </template>
      <menu-content :nav-data="menu" />
      <template #operations>
        <t-button variant="text" shape="square" @click="changeCollapsed">
          <template #icon><t-icon name="view-list" /></template>
        </t-button>
        <span v-show="!isCompact" :class="versionCls">
          {{ !collapsed ? t('common.appName') : '' }} {{ pgk.version }}
        </span>
      </template>
    </t-menu>
    <div :class="`${prefix}-side-nav-placeholder${collapsed ? '-hidden' : ''}`"></div>
  </div>
</template>
<script setup lang="ts">
import difference from 'lodash/difference';
import remove from 'lodash/remove';
import union from 'lodash/union';
import type { MenuValue } from 'tdesign-vue-next';
import type { PropType } from 'vue';
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';

import { prefix } from '@/config/global';
import logoUrl from '@/assets/ctforge-logo.svg?url';
import { t } from '@/locales';
import { getActive } from '@/router';
import { useSettingStore } from '@/store';
import type { MenuRoute, ModeType } from '@/types/interface';

import pgk from '../../../package.json';
import MenuContent from './MenuContent.vue';

const { menu, showLogo, isFixed, layout, theme, isCompact } = defineProps({
  menu: {
    type: Array as PropType<MenuRoute[]>,
    default: () => [],
  },
  showLogo: {
    type: Boolean as PropType<boolean>,
    default: true,
  },
  isFixed: {
    type: Boolean as PropType<boolean>,
    default: true,
  },
  layout: {
    type: String as PropType<string>,
    default: '',
  },
  headerHeight: {
    type: String as PropType<string>,
    default: '64px',
  },
  theme: {
    type: String as PropType<ModeType>,
    default: 'light',
  },
  isCompact: {
    type: Boolean as PropType<boolean>,
    default: false,
  },
});

const MIN_POINT = 992 - 1;

const collapsed = computed(() => useSettingStore().isSidebarCompact);
const menuAutoCollapsed = computed(() => useSettingStore().menuAutoCollapsed);

const active = computed(() => getActive());

const expanded = ref<MenuValue[]>([]);

const getExpanded = () => {
  const path = getActive();
  const parts = path.split('/').slice(1);
  const result = parts.map((_, index) => `/${parts.slice(0, index + 1).join('/')}`);

  const allRoutes = router.getRoutes();
  const allRoutesExpanded = allRoutes.filter((item) => item.meta?.expanded).map((item) => item.path);

  expanded.value = menuAutoCollapsed.value
    ? union(result, allRoutesExpanded)
    : union(result, expanded.value, allRoutesExpanded);
};

watch(
  () => active.value,
  () => {
    getExpanded();
  },
);

const onExpanded = (value: MenuValue[]) => {
  const currentOperationMenu = difference(expanded.value, value);
  const allExpanded = union(value, expanded.value);
  remove(allExpanded, (item) => currentOperationMenu.includes(item));
  expanded.value = allExpanded;
};

const changeCollapsed = () => {
  settingStore.updateConfig({
    isSidebarCompact: !settingStore.isSidebarCompact,
  });
};
const sideMode = computed(() => {
  return theme === 'dark';
});
const versionCls = computed(() => {
  return [
    `version-container`,
    {
      [`${prefix}-side-nav-dark`]: sideMode.value,
    },
  ];
});
const sideNavCls = computed(() => {
  return [
    `${prefix}-sidebar-layout`,
    {
      [`${prefix}-sidebar-compact`]: isCompact,
    },
  ];
});
const menuCls = computed(() => {
  return [
    `${prefix}-side-nav`,
    {
      [`${prefix}-side-nav-no-logo`]: !showLogo,
      [`${prefix}-side-nav-no-fixed`]: !isFixed,
      [`${prefix}-side-nav-mix-fixed`]: layout === 'mix' && isFixed,
    },
  ];
});

const router = useRouter();
const settingStore = useSettingStore();

const autoCollapsed = () => {
  const isCompact = window.innerWidth <= MIN_POINT;
  settingStore.updateConfig({
    isSidebarCompact: isCompact,
  });
};

onMounted(() => {
  getExpanded();
  autoCollapsed();

  window.addEventListener('resize', autoCollapsed);
});

onUnmounted(() => {
  window.removeEventListener('resize', autoCollapsed);
});

const goHome = () => {
  router.push('/monitor/dashboard');
};
</script>
<style lang="less" scoped>
/* 折叠态（窄窗口自动收起，仅图标）：恢复居中，避免图标贴边 */
.logo-wrapper-collapsed {
  justify-content: center;
  margin-left: 0;
  padding-left: 0;
}

.side-nav-brand-logo {
  width: 26px;
  height: 26px;
  flex-shrink: 0;
}

/* logo 悬停弹层：放大图标 + 项目名（与折叠菜单 tooltip 同为右侧弹出） */
.logo-pop {
  display: flex;
  align-items: center;
}

.logo-pop-img {
  width: 48px;
  height: 48px;
  flex-shrink: 0;
}

.logo-pop-text {
  margin-left: 12px;
}

.logo-pop-name {
  font-size: 16px;
  font-weight: 600;
  line-height: 22px;
  color: var(--td-text-color-primary);
}

.logo-pop-sub {
  margin-top: 2px;
  font-size: 12px;
  line-height: 16px;
  color: var(--td-text-color-secondary);
  white-space: nowrap;
}

.side-nav-brand-name {
  margin-left: 10px;
  font-size: 16px;
  font-weight: 600;
  letter-spacing: 0.2px;
  color: var(--td-text-color-primary);
  white-space: nowrap;
}
</style>
