// 时序查询转发：/api/agents/{id}/tsdb?range=1h
//
// 主机详情「监控」面板的数据源（对标全量时序视图）：从 VictoriaMetrics
// 拉该主机的指标家族矩阵，按家族分组返回。前端一次请求拿到全部序列。
//
// 设计要点：
//   - range 预设白名单（10m/1h/6h/12h/24h/7d/30d），step 阶梯随区间放大
//     （10m→1s … 30d→1h），点数恒 ~600-720，大区间不失真靠保峰聚合
//   - 分级上报后各族采集节奏不同（fast 1s / temp 5s / disk 30s / host 60s），
//     步长低于采集间隔只会拉回重复采样点，故每族设步长下限（tsdbFamilyStep），
//     实际步长 = max(区间步长, 族下限)
//   - 查询用 max_over_time(m[step])：每桶取峰值（尖峰不因降采样抹平）
//   - 指标家族为白名单 map（不透传 promql——查询注入面为零）
//   - 未配置 TSDB 返回 503，面板降级提示
package httpapi

import (
	"fmt"
	"net/http"
	"time"

	"ctforge/server/internal/perms"
	"ctforge/server/internal/tsdb"
)

// tsdbRange 预设区间与步长阶梯（区间越大步长越粗，保峰聚合保尖峰）。
// 分级上报后 fast 族 1s 采样，10m/1h 区间可达秒级粒度。
var tsdbRanges = map[string]struct {
	dur  time.Duration
	step time.Duration
}{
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
	"cpu":        "ctforge_cpu_usage_percent",
	"steal":      "ctforge_cpu_steal_percent",
	"load1":      "ctforge_load1",
	"mem":        "ctforge_mem_usage_percent",
	"mem_avail":  "ctforge_mem_available_bytes",
	"swap":       "ctforge_swap_usage_percent",
	"disk":       "ctforge_disk_usage_percent",
	"procs":      "ctforge_procs",
	"net_rx":     "ctforge_net_rx_bytes_per_sec",
	"net_tx":     "ctforge_net_tx_bytes_per_sec",
	"disk_r":     "ctforge_disk_read_bytes_per_sec",
	"disk_w":     "ctforge_disk_write_bytes_per_sec",
	"disk_util":  "ctforge_disk_util_percent",
	"tcp":        "ctforge_tcp_connections",
	"temp":       "ctforge_temperature_celsius",
}

// tsdbFamilyStep 家族步长下限 = 该族的采集间隔（分级上报节奏）。
// fast 族 1s、温度 5s、磁盘容量 30s、host 计数 60s；区间步长小于下限时
// 取下限——按 1s 步长查 30s 才采一分的磁盘容量只会拉回一串重复点。
var tsdbFamilyStep = map[string]time.Duration{
	"cpu": time.Second, "steal": time.Second,
	"mem": time.Second, "mem_avail": time.Second, "swap": time.Second,
	"net_rx": time.Second, "net_tx": time.Second,
	"disk_r": time.Second, "disk_w": time.Second, "disk_util": time.Second,
	"tcp": time.Second,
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

// GET /api/agents/{id}/tsdb?range=1h
// 填充响应：{range, step_sec, series: {family: [{name, points}]}}
func (s *Server) handleTSDb(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentMetrics, id) == nil {
		return
	}
	if s.tsdb == nil {
		fail(w, http.StatusServiceUnavailable, 50300, "时序库未启用（CTF_TSD_URL 未配置）")
		return
	}

	rg, found := tsdbRanges[r.URL.Query().Get("range")]
	if !found {
		fail(w, http.StatusBadRequest, 40002, "无效 range（支持 10m/1h/6h/12h/24h/7d/30d）")
		return
	}
	end := time.Now()
	start := end.Add(-rg.dur)

	series := make(map[string][]tsdb.Series, len(tsdbFamilies))
	for key, metric := range tsdbFamilies {
		step := tsdbStepFor(key, rg.step)
		expr := fmt.Sprintf("max_over_time(%s{agent_id=%q}[%s])", metric, id, formatStep(step))
		ss, err := s.tsdb.QueryRange(expr, start, end, step)
		if err != nil {
			// 家族级失败不整体 500：该家族留空（无数据/无此指标），
			// 面板各自空态。整体性错误（禁用/断连）上面已拦。
			continue
		}
		series[key] = ss
	}

	ok(w, map[string]any{
		"range":     r.URL.Query().Get("range"),
		"step_sec":  int64(rg.step.Seconds()),
		"series":    series,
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
