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

        <t-form-item name="captcha">
          <div class="captcha-row">
            <t-input v-model="formData.captcha" size="large" placeholder="校验码" @enter="onSubmit">
              <template #prefix-icon><t-icon name="secured" /></template>
            </t-input>
            <img
              v-if="captchaImg"
              class="captcha-img"
              :src="captchaImg"
              alt="校验码"
              title="看不清？点击换一张"
              @click="refreshCaptcha"
            />
          </div>
        </t-form-item>

        <t-form-item class="btn-container">
          <t-button block size="large" type="submit" :loading="loading">登 录</t-button>
        </t-form-item>
      </t-form>
    </div>

    <footer class="copyright">© 2019-{{ new Date().getFullYear() }} CTForge · CTyunOS 安全团队开源项目</footer>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import { useRouter } from 'vue-router';
import { MessagePlugin } from 'tdesign-vue-next';

import { getCaptcha, login } from '@/api/agent';
import logoUrl from '@/assets/ctforge-logo-light.svg?url';

import { getPermissionStore } from '@/store';
import { saveAuth } from '@/utils/auth';

defineOptions({ name: 'LoginIndex' });

const router = useRouter();
const form = ref();
const loading = ref(false);
const showPsw = ref(false);
const formData = ref({ account: '', password: '', captcha: '' });
const captchaId = ref('');
const captchaImg = ref('');

const FORM_RULES = {
  account: [{ required: true, message: '请输入用户名', type: 'error' as const }],
  password: [{ required: true, message: '请输入密码', type: 'error' as const }],
  captcha: [{ required: true, message: '请输入校验码', type: 'error' as const }],
};

/** 拉一枚新校验码：后端用后即焚，任何登录失败后都要换新图 */
async function refreshCaptcha() {
  try {
    const c = await getCaptcha();
    captchaId.value = c.captcha_id;
    captchaImg.value = c.image;
    formData.value.captcha = '';
  } catch {
    /* 取码失败不打断页面：点图可重试；登录时后端会兜底拒绝 */
  }
}

async function onSubmit(ctx: any) {
  if (ctx?.validateResult === false) return;
  loading.value = true;
  try {
    const res = await login(formData.value.account, formData.value.password, captchaId.value, formData.value.captcha);
    saveAuth(res.token, res.username, res.role, res.expires_at);
    // 登录后立即刷新权限面（/api/me/grant → ctc_perms）：
    // 路由守卫的 meta.perm 校验与菜单过滤都依赖它，不能沿用上一次会话的缓存
    await getPermissionStore().initStaticRoutes();
    MessagePlugin.success('登录成功');
    const redirect = (router.currentRoute.value.query.redirect as string) || '/monitor/dashboard';
    router.push(redirect);
  } catch (e: any) {
    // 服务端文案优先：axios 错误对象带 response.data.message（如「验证码错误或已过期」）
    MessagePlugin.error(e?.response?.data?.message || e.message || '登录失败');
    // 校验码已被后端消耗：无论失败原因，换新图再试
    refreshCaptcha();
  } finally {
    loading.value = false;
  }
}

// 进入页面即取码；点击图片可随时换一张
refreshCaptcha();
</script>

<style lang="less" scoped>
@import './index.less';
</style>
