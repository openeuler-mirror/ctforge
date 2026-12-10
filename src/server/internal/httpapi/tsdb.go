// 时序查询转发：/api/agents/{id}/tsdb?range=1h、?range=live 或 ?start=...&end=...
//
// 主机详情「监控」面板的数据源（对标全量时序视图）：从 VictoriaMetrics
// 拉该主机的指标家族矩阵，按家族分组返回。前端一次请求拿到全部序列。
//
// 设计要点：
//   - range 预设白名单（1m/3m/5m/10m/1h/6h/12h/24h/7d/30d），step 阶梯随区间放大
//     （1m~10m→1s … 30d→1h），点数恒 ~60-720，大区间不失真靠保峰聚合
//   - range=live 实时档：固定 60s 滑动窗口 + 1s 步长，数据不走
//     VictoriaMetrics 而走内存快照环（store.SeriesSince）——VM 摄入
//     缓冲对新样本有几秒查询不可见（官方行为），实时曲线必须零落库
//     延迟直出；未配置 TSDB 也可用
//   - start+end（epoch 秒）自定义事件区间：回看任意时间窗口，基础步长按
//     跨度归入最小能覆盖的预设档（跨度≤预设时长→点数不超该档上限），
//     跨度边界 1 分钟 ~ 31 天
//   - 分级上报后各族采集节奏不同（fast 1s / temp 5s / disk 30s / host 60s），
//     步长低于采集间隔只会拉回重复采样点，故每族设步长下限（tsdbFamilyStep），
//     实际步长 = max(区间步长, 族下限)
//   - 查询用 max_over_time(m[step])：每桶取峰值（尖峰不因降采样抹平）
//   - 指标家族为白名单 map（不透传 promql——查询注入面为零）
//   - 未配置 TSDB 的非 live 查询返回 503，面板降级提示
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"ctforge/server/internal/perms"
	"ctforge/server/internal/tsdb"
)

// tsdbRange 预设区间与步长阶梯（区间越大步长越粗，保峰聚合保尖峰）。
// 分级上报后 fast 族 1s 采样，1m/3m/5m/10m/1h 区间可达秒级粒度。
var tsdbRanges = map[string]struct {
	dur  time.Duration
	step time.Duration
}{
	"1m":  {time.Minute, time.Second},
	"3m":  {3 * time.Minute, time.Second},
	"5m":  {5 * time.Minute, time.Second},
	"10m": {10 * time.Minute, time.Second},
	"1h":  {time.Hour, 5 * time.Second},
	"6h":  {6 * time.Hour, 30 * time.Second},
	"12h": {12 * time.Hour, time.Minute},
	"24h": {24 * time.Hour, 2 * time.Minute},
	"7d":  {7 * 24 * time.Hour, 15 * time.Minute},
	"30d": {30 * 24 * time.Hour, time.Hour},
}

// tsdbFamilies 指标家族白名单：key → 指标名。
// 标量家族返回单序列；net/disk/tcp/temp 为多序列（label 拆组）。
var tsdbFamilies = map[string]string{
	"cpu":       "ctforge_cpu_usage_percent",
	"steal":     "ctforge_cpu_steal_percent",
	"load1":     "ctforge_load1",
	"mem":       "ctforge_mem_usage_percent",
	"mem_avail": "ctforge_mem_available_bytes",
	"swap":      "ctforge_swap_usage_percent",
	"disk":      "ctforge_disk_usage_percent",
	"procs":     "ctforge_procs",
	"net_rx":    "ctforge_net_rx_bytes_per_sec",
	"net_tx":    "ctforge_net_tx_bytes_per_sec",
	"disk_r":    "ctforge_disk_read_bytes_per_sec",
	"disk_w":    "ctforge_disk_write_bytes_per_sec",
	"disk_util": "ctforge_disk_util_percent",
	"tcp":       "ctforge_tcp_connections",
	"temp":      "ctforge_temperature_celsius",
}

// tsdbFamilyStep 家族步长下限 = 该族的采集间隔（分级上报节奏）。
// fast 族 1s、温度 5s、磁盘容量 30s、host 计数 60s；区间步长小于下限时
// 取下限——按 1s 步长查 30s 才采一分的磁盘容量只会拉回一串重复点。
var tsdbFamilyStep = map[string]time.Duration{
	"cpu": time.Second, "steal": time.Second,
	"mem": time.Second, "mem_avail": time.Second, "swap": time.Second,
	"net_rx": time.Second, "net_tx": time.Second,
	"disk_r": time.Second, "disk_w": time.Second, "disk_util": time.Second,
	"tcp":   time.Second,
	"temp":  5 * time.Second,
	"disk":  30 * time.Second,
	"load1": time.Minute, "procs": time.Minute,
}

// tsdbStepFor 家族实际查询步长：区间基础步长与族下限取较大者。
func tsdbStepFor(key string, base time.Duration) time.Duration {
	if min, ok := tsdbFamilyStep[key]; ok && min > base {
		return min
	}
	return base
}

// tsdbRangeKeys 预设区间按跨度升序：自定义窗口按跨度归入最小能覆盖
// 的预设档，取该档步长（跨度≤预设时长 → 点数不超该档的点数上限）。
var tsdbRangeKeys = []string{"1m", "3m", "5m", "10m", "1h", "6h", "12h", "24h", "7d", "30d"}

// 自定义窗口边界：下限避免 start≈end 的退化查询（步长下限之下无意义），
// 上限与最大预设同量级（31 天），防超大窗口把单次响应撑爆。
const (
	tsdbCustomMinSpan = time.Minute
	tsdbCustomMaxSpan = 31 * 24 * time.Hour
)

// tsdbLiveSpan 实时档窗口：固定 60 秒滑动（右端跟随服务端时钟），
// 1s 步长。数据走内存快照环而非 VictoriaMetrics——VM 摄入缓冲对新
// 样本有几秒查询不可见（官方行为），实时曲线必须零落库延迟直出。
const tsdbLiveSpan = time.Minute

// tsdbQueryBudget 面板单批查询（15 族串行）的整批时间预算。健康 VM
// 全批通常 <1s，预算只在病态上游介入：VM 黑洞型不可达（SYN 丢弃/
// 挂起不回）时每族查询各自耗满 5s 客户端超时，无预算则单次轮询挂死
// 75s 且每轮重来。预算到点：在途查询被 ctx 中止，余族即刻返回错误
// 并按既有语义留空——坏局面 ~10s 交出部分/空矩阵。var 供测试收窄。
var tsdbQueryBudget = 10 * time.Second

// tsdbBaseStep 自定义跨度的基础步长：归入最小能覆盖的预设档取其步长，
// 超出 30d 档的跨度用 1h。与预设阶梯共用一张表，不另设一套映射。
func tsdbBaseStep(span time.Duration) time.Duration {
	for _, k := range tsdbRangeKeys {
		rg := tsdbRanges[k]
		if span <= rg.dur {
			return rg.step
		}
	}
	return tsdbRanges["30d"].step
}

// tsdbResolveWindow 解析查询窗口：range 预设，或 start+end（epoch 秒）
// 自定义事件区间（二者同时出现时自定义优先）。errMsg 非空即参数不合法，
// handler 直接转 400——返回值零值不可用。
func tsdbResolveWindow(q url.Values, now time.Time) (start, end time.Time, base time.Duration, label, errMsg string) {
	sStart, sEnd := q.Get("start"), q.Get("end")
	if sStart != "" || sEnd != "" {
		if sStart == "" || sEnd == "" {
			return now, now, 0, "", "自定义区间需要同时提供 start 与 end（epoch 秒）"
		}
		nStart, err1 := strconv.ParseInt(sStart, 10, 64)
		nEnd, err2 := strconv.ParseInt(sEnd, 10, 64)
		if err1 != nil || err2 != nil {
			return now, now, 0, "", "无效 start/end（应为 epoch 秒）"
		}
		start, end = time.Unix(nStart, 0), time.Unix(nEnd, 0)
		span := end.Sub(start)
		if span < tsdbCustomMinSpan {
			return now, now, 0, "", "自定义区间跨度不能小于 1 分钟"
		}
		if span > tsdbCustomMaxSpan {
			return now, now, 0, "", "自定义区间跨度不能超过 31 天"
		}
		return start, end, tsdbBaseStep(span), "custom", ""
	}
	if q.Get("range") == "live" {
		return now.Add(-tsdbLiveSpan), now, time.Second, "live", ""
	}
	rg, found := tsdbRanges[q.Get("range")]
	if !found {
		return now, now, 0, "", "无效 range（支持 live/1m/3m/5m/10m/1h/6h/12h/24h/7d/30d 或 start+end 自定义区间）"
	}
	return now.Add(-rg.dur), now, rg.step, q.Get("range"), ""
}

// GET /api/agents/{id}/tsdb?range=1h（或 ?range=live 实时档 / ?start=...&end=... 自定义事件区间）
// 填充响应：{range, step_sec, series: {family: [{name, points}]}}
func (s *Server) handleTSDb(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentMetrics, id) == nil {
		return
	}

	start, end, baseStep, label, errMsg := tsdbResolveWindow(r.URL.Query(), time.Now())
	if errMsg != "" {
		fail(w, http.StatusBadRequest, 40002, errMsg)
		return
	}

	// 实时档：内存快照环直出（agent 上报即写入，零落库延迟；VM 摄入
	// 缓冲对新样本有几秒查询不可见，实时等不起）。不依赖 TSDB 配置，
	// 未配置 CTF_TSD_URL 也可用。
	if label == "live" {
		series := tsdb.LiveConvert(s.st.SeriesSince(id, start))
		ok(w, map[string]any{
			"range":    label,
			"step_sec": int64(baseStep.Seconds()),
			"series":   series,
		})
		return
	}

	if s.tsdb == nil {
		fail(w, http.StatusServiceUnavailable, 50300, "时序库未启用（CTF_TSD_URL 未配置）")
		return
	}

	series := make(map[string][]tsdb.Series, len(tsdbFamilies))
	// 整批预算（见 tsdbQueryBudget）：VM 半死时 15 族串行最坏 15×5s=75s
	// 轮询挂死；预算到点在途中止、余族速断（ctx 已过期，构造请求即返
	// 错）——失败家族留空走既有降级语义。浏览器断开（r.Context() 取消）
	// 沿同一路径立即止损，不再白打满。
	ctx, cancel := context.WithTimeout(r.Context(), tsdbQueryBudget)
	defer cancel()
	for key, metric := range tsdbFamilies {
		step := tsdbStepFor(key, baseStep)
		expr := fmt.Sprintf("max_over_time(%s{agent_id=%q}[%s])", metric, id, formatStep(step))
		ss, err := s.tsdb.QueryRange(ctx, expr, start, end, step)
		if err != nil {
			// 家族级失败不整体 500：该家族留空（无数据/无此指标），
			// 面板各自空态。整体性错误（禁用/断连）上面已拦。
			continue
		}
		series[key] = ss
	}

	ok(w, map[string]any{
		"range":    label,
		"step_sec": int64(baseStep.Seconds()),
		"series":   series,
	})
}

func formatStep(d time.Duration) string {
	if d >= time.Hour {
		return fmt.Sprintf("%dh", int64(d/time.Hour))
	}
	if d >= time.Minute {
		return fmt.Sprintf("%dm", int64(d/time.Minute))
	}
	return fmt.Sprintf("%ds", int64(d/time.Second))
}
