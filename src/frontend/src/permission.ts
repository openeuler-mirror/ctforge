import 'nprogress/nprogress.css';

import NProgress from 'nprogress';
import { MessagePlugin } from 'tdesign-vue-next';

import router from '@/router';
import { getPermissionStore } from '@/store';
import { clearAuth, getToken, hasPerm, hasValidLocalAuth, loadPerms } from '@/utils/auth';

NProgress.configure({ showSpinner: false });

const PUBLIC_PATHS = ['/login'];

router.beforeEach(async (to, from, next) => {
  NProgress.start();

  const permissionStore = getPermissionStore();
  if (permissionStore.routers.length === 0 || loadPerms().length === 0) {
    // 菜单初始化依赖权限点：/login 阶段（无 token）初始化过一次会得到空权限面，
    // 登录成功后首次跳转必须重拉（/api/me/grant），否则 meta.perm 校验会把人误弹 403
    await permissionStore.initStaticRoutes();
  }

  const token = getToken();

  // 已登录访问登录页 → 回首页
  if (token && to.path === '/login') {
    next({ path: '/', replace: true });
    return;
  }

  if (PUBLIC_PATHS.includes(to.path)) {
    next();
    return;
  }

  if (!token || !hasValidLocalAuth()) {
    clearAuth();
    // 静默跳转，不弹警告（避免刷新页面时打扰）
    next({ path: '/login', query: { redirect: to.fullPath } });
    NProgress.done();
    return;
  }

  // 角色校验：meta.roles 指定允许的角色
  const required = (to.meta?.roles as string[] | undefined) ?? null;
  const role = localStorage.getItem('ctc_role') || 'viewer';
  if (required && !required.includes(role)) {
    next({ path: '/result/403', replace: true });
    NProgress.done();
    return;
  }

  // 功能权限点校验：直接输 URL 访问无权限页面 → 403（菜单隐藏只是第一道防线）。
  // meta.perm 支持单权限点或数组（数组 = 任一命中即可通过）
  const rawPerm: string | string[] | undefined = to.meta?.perm;
  const needPerms = Array.isArray(rawPerm) ? rawPerm : rawPerm ? [rawPerm] : [];
  if (needPerms.length && !needPerms.some((p) => hasPerm(p))) {
    next({ path: '/result/403', replace: true });
    NProgress.done();
    return;
  }

  next();
});

router.afterEach(() => {
  NProgress.done();
});
