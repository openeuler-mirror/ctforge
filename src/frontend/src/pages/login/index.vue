<template>
  <div class="login-wrapper">
    <div class="login-container">
      <div class="title-container">
        <div class="brand-line">
          <h1 class="title">CTForge</h1>
          <span class="subtitle">智能安全系统</span>
        </div>

        <div class="brand-stage">
          <img class="stage-logo" :src="logoUrl" alt="CTForge" />
        </div>

        <div class="slogan">
          <span class="slogan-item">安全可靠</span>
          <span class="slogan-dot"></span>
          <span class="slogan-item">智能防护</span>
          <span class="slogan-dot"></span>
          <span class="slogan-item">权限管控</span>
          <span class="slogan-dot"></span>
          <span class="slogan-item">资产管理</span>
          <span class="slogan-dot"></span>
          <span class="slogan-item">主机安全</span>
        </div>
      </div>

      <t-form ref="form" class="item-container" :data="formData" :rules="FORM_RULES" label-width="0" @submit="onSubmit">
        <t-form-item name="account">
          <t-input v-model="formData.account" size="large" placeholder="用户名">
            <template #prefix-icon><t-icon name="user" /></template>
          </t-input>
        </t-form-item>

        <t-form-item name="password">
          <t-input
            v-model="formData.password"
            size="large"
            :type="showPsw ? 'text' : 'password'"
            clearable
            placeholder="密码"
            @enter="onSubmit"
          >
            <template #prefix-icon><t-icon name="lock-on" /></template>
            <template #suffix-icon>
              <t-icon :name="showPsw ? 'browse' : 'browse-off'" @click="showPsw = !showPsw" />
            </template>
          </t-input>
        </t-form-item>

        <t-form-item class="btn-container">
          <t-button block size="large" type="submit" :loading="loading">登 录</t-button>
        </t-form-item>
      </t-form>
    </div>

    <footer class="copyright">
      <div class="copyright-project">CTForge 是 CTyunOS 安全团队的开源项目</div>
      <div class="copyright-line">© 2019-{{ new Date().getFullYear() }} CTForge. All rights reserved.</div>
    </footer>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import { useRouter } from 'vue-router';
import { MessagePlugin } from 'tdesign-vue-next';

import { login } from '@/api/agent';
import logoUrl from '@/assets/ctforge-logo-light.svg?url';

import { getPermissionStore } from '@/store';
import { saveAuth } from '@/utils/auth';

defineOptions({ name: 'LoginIndex' });

const router = useRouter();
const form = ref();
const loading = ref(false);
const showPsw = ref(false);
const formData = ref({ account: '', password: '' });

const FORM_RULES = {
  account: [{ required: true, message: '请输入用户名', type: 'error' as const }],
  password: [{ required: true, message: '请输入密码', type: 'error' as const }],
};

async function onSubmit(ctx: any) {
  if (ctx?.validateResult === false) return;
  loading.value = true;
  try {
    const res = await login(formData.value.account, formData.value.password);
    saveAuth(res.token, res.username, res.role, res.expires_at);
    // 登录后立即刷新权限面（/api/me/grant → ctc_perms）：
    // 路由守卫的 meta.perm 校验与菜单过滤都依赖它，不能沿用上一次会话的缓存
    await getPermissionStore().initStaticRoutes();
    MessagePlugin.success('登录成功');
    const redirect = (router.currentRoute.value.query.redirect as string) || '/monitor/dashboard';
    router.push(redirect);
  } catch (e: any) {
    MessagePlugin.error(e.message || '登录失败');
  } finally {
    loading.value = false;
  }
}
</script>

<style lang="less" scoped>
@import './index.less';
</style>
