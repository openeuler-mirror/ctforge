import * as echarts from 'echarts/core';
import type { Ref, ShallowRef } from 'vue';
import { onMounted, onUnmounted, ref, shallowRef, watch } from 'vue';

/**
 * eChart hook
 * @param domId
 */
export const useChart = (domId: string): ShallowRef<echarts.ECharts> => {
  let chartContainer: HTMLCanvasElement;
  const selfChart = shallowRef<echarts.ECharts | any>();
  const updateContainer = () => {
    selfChart.value.resize({
      width: chartContainer.clientWidth,
      height: chartContainer.clientHeight,
    });
  };

  onMounted(() => {
    if (!chartContainer) {
      chartContainer = document.getElementById(domId) as HTMLCanvasElement;
    }
    selfChart.value = echarts.init(chartContainer);
  });

  window.addEventListener('resize', updateContainer, false);

  onUnmounted(() => {
    window.removeEventListener('resize', updateContainer);
  });

  return selfChart;
};

/**
 * counter utils
 * @param duration
 * @returns counter
 */
export const useCounter = (duration = 60): [Ref<number>, () => void] => {
  let intervalTimer: ReturnType<typeof setInterval>;
  onUnmounted(() => {
    clearInterval(intervalTimer);
  });
  const countDown = ref(0);

  return [
    countDown,
    () => {
      countDown.value = duration;
      intervalTimer = setInterval(() => {
        if (countDown.value > 0) {
          countDown.value -= 1;
        } else {
          clearInterval(intervalTimer);
          countDown.value = 0;
        }
      }, 1000);
    },
  ];
};

/**
 * 自动轮询 hook：间隔秒数（0 = 停止）。
 *
 * - 自调度：上一轮 fetch 未完成（慢请求/堆积）时跳过本轮，绝不并发重入；
 * - 后台标签页暂停轮询（省服务端与本机开销），切回时若数据已过期立即补一次；
 * - fetch 抛错不影响下一轮（面板保持旧数据，不因一次抖动整页报错）；
 * - lastRefreshAt 暴露给页面做「上次刷新 xx 秒前」的活体指示。
 */
export const useAutoRefresh = (
  fetcher: () => Promise<unknown>,
  intervalSec: number | Ref<number>,
) => {
  const lastRefreshAt = ref<number>(0);
  let timer: ReturnType<typeof setInterval> | undefined;
  let busy = false;
  let disposed = false;

  const sec = () => (typeof intervalSec === 'number' ? intervalSec : intervalSec.value);

  async function tick(immediate = false) {
    if (busy || disposed) return; // 上一轮未结束：跳过，防请求堆积
    const iv = sec();
    if (!immediate && (iv <= 0 || document.hidden)) return; // 停止态或后台标签页：不刷
    busy = true;
    try {
      await fetcher();
      if (!disposed) lastRefreshAt.value = Date.now();
    } catch {
      /* 单次失败不打断轮询：面板保留上一次数据 */
    } finally {
      busy = false;
    }
  }

  function restart() {
    if (timer) clearInterval(timer);
    timer = undefined;
    const iv = sec();
    if (iv <= 0) return;
    timer = setInterval(() => tick(), iv * 1000);
  }

  function onVisible() {
    // 切回标签页：距上次刷新已超过一个周期 → 立即补一次
    if (!document.hidden) {
      const iv = sec();
      if (iv > 0 && lastRefreshAt.value && Date.now() - lastRefreshAt.value > iv * 1000) {
        tick(true);
      }
    }
  }

  // Ref 间隔变化时重建定时器（固定间隔则无开销）
  if (typeof intervalSec !== 'number') {
    watch(intervalSec, restart);
  }

  onMounted(() => {
    tick(true); // 挂载即拉一次
    restart();
    document.addEventListener('visibilitychange', onVisible);
  });
  onUnmounted(() => {
    disposed = true;
    if (timer) clearInterval(timer);
    document.removeEventListener('visibilitychange', onVisible);
  });

  return { lastRefreshAt, refresh: () => tick(true) };
};
