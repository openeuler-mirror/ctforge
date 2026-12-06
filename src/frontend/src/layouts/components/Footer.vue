<template>
  <div :class="`${prefix}-footer`">
    Copyright © 2019-{{ new Date().getFullYear() }} CTForge. All Rights Reserved · CTyunOS 安全团队开源项目 · v{{
      buildDate
    }}
  </div>
</template>
<script setup lang="ts">
import { prefix } from '@/config/global';

// 构建日期版本号：随前端产物更新（仅前端源码变化触发重建时前进）
const buildDate = __APP_BUILD_DATE__;
</script>
<style lang="less" scoped>
.@{starter-prefix}-footer {
  color: var(--td-text-color-placeholder);
  line-height: 20px;
  text-align: center;
}
</style>
