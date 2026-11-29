<template>
  <header class="login-header">
    <div class="brand">
      <img class="brand-logo" :src="logoUrl" alt="CTForge" />
      <span class="brand-name">CTForge</span>
      <span class="brand-divider"></span>
      <span class="brand-sub">智能安全系统</span>
    </div>
  </header>
</template>
<script setup lang="ts">
import logoUrl from '@/assets/ctforge-logo.svg?url';
</script>
<style lang="less" scoped>
.login-header {
  padding: 0 var(--td-comp-paddingLR-xl);
  display: flex;
  justify-content: space-between;
  align-items: center;
  backdrop-filter: blur(10px);
  color: #eaf4ff;
  height: var(--td-comp-size-xxxl);

  .brand {
    display: flex;
    align-items: center;
    gap: 8px;
    user-select: none;

    .brand-logo {
      width: 26px;
      height: 26px;
    }

    .brand-name {
      font-size: 16px;
      font-weight: 600;
      letter-spacing: 0.2px;
      color: #eaf4ff;
    }

    .brand-divider {
      width: 1px;
      height: 12px;
      background: rgba(148, 197, 255, 0.35);
    }

    .brand-sub {
      font-size: 12px;
      color: rgba(190, 214, 252, 0.75);
    }
  }
}
</style>
