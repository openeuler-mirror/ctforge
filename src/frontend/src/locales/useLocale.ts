import type { GlobalConfigProvider } from 'tdesign-vue-next';
import { computed } from 'vue';

import { i18n } from '@/locales/index';

export function useLocale() {
  const locale = computed(() => i18n.global.locale.value);

  const getComponentsLocale = computed(() => {
    return (i18n.global.getLocaleMessage(locale.value) as Record<string, any>).componentsLocale as GlobalConfigProvider;
  });

  return {
    getComponentsLocale,
    locale,
  };
}
