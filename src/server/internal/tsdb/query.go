// VictoriaMetrics 查询：query_range（Prometheus 兼容 API）。
//
// 写入走 Writer.flush，读取走这里——同一 http 客户端/URL。
// max_over_time 保峰聚合由调用方在 promql 里自带（阶梯 step 与窗口一致），
// 本层只做裸查询与矩阵解析。
package tsdb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// SeriesPoint 单点：t = 毫秒时间戳（与前端约定一致），v = 值。
type SeriesPoint struct {
	T int64   `json:"t"`
	V float64 `json:"v"`
}

// Series 一条序列：Name 为展示名（label 值拼接；标量家族为空）。
type Series struct {
	Name   string        `json:"name"`
	Points []SeriesPoint `json:"points"`
}

// vmQueryResponse /api/v1/query_range 响应结构
type vmQueryResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Values [][2]any          `json:"values"`
		} `json:"result"`
	} `json:"data"`
	Error string `json:"error"`
}

// QueryRange 执行一次 query_range，返回按 label 拆组的序列。
// ctx 贯穿底层 HTTP 请求：调用方（面板 handler 的整批预算/浏览器断开）
// 取消即立刻中止在途查询，不再各自干等满 5s 客户端超时。
// disabled/网络错误返回错误——调用方决定降级（面板显示「时序库不可用」）。
func (w *Writer) QueryRange(ctx context.Context, expr string, start, end time.Time, step time.Duration) ([]Series, error) {
	if w.disabled {
		return nil, ErrDisabled
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("query", expr)
	q.Set("start", strconv.FormatInt(start.Unix(), 10))
	q.Set("end", strconv.FormatInt(end.Unix(), 10))
	q.Set("step", formatPromStep(step))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.url+"/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("tsdb query http %s", resp.Status)
	}

	var out vmQueryResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	if out.Status != "success" {
		return nil, fmt.Errorf("tsdb query error: %s", out.Error)
	}

	series := make([]Series, 0, len(out.Data.Result))
	for _, r := range out.Data.Result {
		s := Series{Name: labelName(r.Metric), Points: make([]SeriesPoint, 0, len(r.Values))}
		for _, v := range r.Values {
			ts, ok1 := toFloat(v[0])
			val, ok2 := toFloat(v[1])
			if !ok1 || !ok2 {
				continue
			}
			s.Points = append(s.Points, SeriesPoint{T: int64(ts * 1000), V: val})
		}
		if len(s.Points) > 0 {
			series = append(series, s)
		}
	}
	return series, nil
}

// labelName 从序列 labels 拼展示名：
// iface/device/state 单标签；temp 为 chip/sensor 双标签。
func labelName(m map[string]string) string {
	if v := m["iface"]; v != "" {
		return v
	}
	if v := m["device"]; v != "" {
		return v
	}
	if v := m["state"]; v != "" {
		return v
	}
	chip, sensor := m["chip"], m["sensor"]
	if chip != "" && sensor != "" {
		return chip + "/" + sensor
	}
	if chip != "" {
		return chip
	}
	return ""
}

// toFloat 解析 VM 返回的 number（json number 或字符串数字）。
// NaN/Inf 一律拒绝：Prometheus/VM 序列化 NaN 为 "NaN" 字符串，
// ParseFloat 照单全收——而 encoding/json 无法序列化 NaN，一个坏点
// 就能让整个面板 API 响应损坏。与写侧（convert.go isFinite）对称。
func toFloat(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case string:
		parsed, err := strconv.ParseFloat(x, 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// formatPromStep 把 Duration 转成 Prometheus step 字符串（30s/2m/2h）。
func formatPromStep(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	}
	if d >= time.Minute && d%time.Minute == 0 {
		return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
	}
	return strconv.FormatInt(int64(d/time.Second), 10) + "s"
}
