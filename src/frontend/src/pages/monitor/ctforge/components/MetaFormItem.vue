<template>
  <t-form label-align="top" @submit.prevent>
    <t-grid :column="3" :gap="16">
      <t-grid-item v-for="v in form.vars" :key="v.k">
        <!-- enum → 单选 -->
        <t-form-item v-if="v.type === 'enum'" :label="v.label" :required-mark="v.req">
          <t-radio-group
            :value="values?.[v.k]"
            variant="default-filled"
            :disabled="disabled"
            @change="(val: any) => emit('change', v.k, String(val))"
          >
            <t-radio-button v-for="o in v.enum" :key="o.v" :value="o.v" :disabled="disabled">
              {{ o.l }}
            </t-radio-button>
          </t-radio-group>
        </t-form-item>
        <!-- int → 数字输入 -->
        <t-form-item v-else-if="v.type === 'int'" :label="v.label" :required-mark="v.req">
          <t-input-number
            :value="numValue(v.k)"
            :placeholder="v.ph"
            :disabled="disabled"
            style="width: 100%"
            @change="(val: any) => emit('change', v.k, val === null || val === undefined ? '' : String(val))"
          />
        </t-form-item>
        <!-- string/path → 文本输入 -->
        <t-form-item v-else :label="v.label" :required-mark="v.req">
          <t-input
            :value="values?.[v.k]"
            :placeholder="v.ph || (v.type === 'path' ? '绝对路径' : '')"
            :disabled="disabled"
            clearable
            @change="(val: any) => emit('change', v.k, String(val ?? ''))"
          />
        </t-form-item>
      </t-grid-item>
    </t-grid>
  </t-form>
</template>

<script setup lang="ts">
/* 按表单变量类型渲染控件：enum → 单选按钮组，int → 数字输入，string/path → 文本输入 */

import type { MetaForm } from '@/api/ctforge';

interface Props {
  form: MetaForm;
  values?: Record<string, string>;
  disabled?: boolean;
}

const props = defineProps<Props>();
const emit = defineEmits<{ (e: 'change', k: string, v: string): void }>();

function numValue(k: string): number | undefined {
  const raw = props.values?.[k];
  if (raw === undefined || raw === null || raw === '') return undefined;
  const n = Number(raw);
  return Number.isNaN(n) ? undefined : n;
}
</script>
