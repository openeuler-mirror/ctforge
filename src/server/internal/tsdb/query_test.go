package tsdb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueryRangeParsesMatrix(t *testing.T) {
	// VM 掷回 matrix：两条序列（eth0 按_iface 标签拆组），值混用数字/字符串
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("query") == "" || q.Get("step") == "" || q.Get("start") == "" || q.Get("end") == "" {
			t.Errorf("missing query params: %v", q)
		}
		_, _ = w.Write([]byte(`{
			"status": "success",
			"data": {
				"resultType": "matrix",
				"result": [
					{"metric": {"__name__": "ctforge_net_rx_bytes_per_sec", "agent_id": "a1", "iface": "eth0"},
					 "values": [[1700000000, "1024"], [1700000030, 2048]]},
					{"metric": {"__name__": "ctforge_temperature_celsius", "agent_id": "a1", "chip": "k10temp", "sensor": "Tctl"},
					 "values": [[1700000000, 45.5]]}
				]
			}
		}`))
	}))
	defer srv.Close()

	w := NewWriter(srv.URL)
	series, err := w.QueryRange(context.Background(), `ctforge_net_rx_bytes_per_sec{agent_id="a1"}`,
		time.Unix(1700000000, 0), time.Unix(1700000100, 0), 30*time.Second)
	if err != nil {
		t.Fatalf("QueryRange: %v", err)
	}
	if len(series) != 2 {
		t.Fatalf("series = %d, want 2", len(series))
	}
	if series[0].Name != "eth0" {
		t.Errorf("series0 name = %q, want eth0", series[0].Name)
	}
	if len(series[0].Points) != 2 || series[0].Points[1].T != 1700000030000 {
		t.Errorf("series0 points = %+v (t 应为毫秒)", series[0].Points)
	}
	if series[0].Points[0].V != 1024 {
		t.Errorf("string-typed value not parsed: %+v", series[0].Points[0])
	}
	if series[1].Name != "k10temp/Tctl" {
		t.Errorf("series1 name = %q, want k10temp/Tctl", series[1].Name)
	}
}

func TestQueryRangeDisabled(t *testing.T) {
	w := NewWriter("")
	if _, err := w.QueryRange(context.Background(), "x", time.Now(), time.Now(), time.Minute); err != ErrDisabled {
		t.Errorf("disabled query err = %v, want ErrDisabled", err)
	}
}

func TestFormatPromStep(t *testing.T) {
	cases := map[time.Duration]string{
		30 * time.Second: "30s",
		2 * time.Minute:  "2m",
		8 * time.Minute:  "8m",
		30 * time.Minute: "30m",
		2 * time.Hour:    "2h",
		90 * time.Second: "90s",
	}
	for d, want := range cases {
		if got := formatPromStep(d); got != want {
			t.Errorf("formatPromStep(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestQueryRangeSkipsNonFinite VM 可掷回 "NaN"/"Inf" 字符串值（Prometheus
// 序列化惯例；共享时序库的外部写入者也能把坏值写进去）。toFloat 原样放行
// 的话——encoding/json 无法序列化 NaN，一个坏点就让整个面板 API 响应损坏。
// 读侧必须与写侧（convert.go isFinite）对称地丢弃非有限值。
func TestQueryRangeSkipsNonFinite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"status": "success",
			"data": {
				"resultType": "matrix",
				"result": [
					{"metric": {"agent_id": "a1", "iface": "eth0"},
					 "values": [[1700000000, "NaN"], [1700000030, "1024"], [1700000060, "+Inf"]]}
				]
			}
		}`))
	}))
	defer srv.Close()

	w := NewWriter(srv.URL)
	series, err := w.QueryRange(context.Background(), `x`, time.Unix(1700000000, 0), time.Unix(1700000100, 0), 30*time.Second)
	if err != nil {
		t.Fatalf("QueryRange: %v", err)
	}
	if len(series) != 1 {
		t.Fatalf("series = %d, want 1", len(series))
	}
	if len(series[0].Points) != 1 {
		t.Fatalf("非有限值必须被丢弃，实际 points = %+v", series[0].Points)
	}
	if series[0].Points[0].V != 1024 {
		t.Errorf("唯一存活点应为 1024，实际 %+v", series[0].Points[0])
	}
}

// TestQueryRangeHonorsContext ctx 取消必须立刻中止查询：此前查询完全
// 无视 ctx（裸 http.Get），上游黑洞时只能干等满 5s 客户端超时——面板
// 整批 15 族最坏挂 75s，浏览器断开后服务端仍继续白打满。
func TestQueryRangeHonorsContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // 黑洞上游：收下请求，永不回应
	}))
	defer srv.Close()
	w := NewWriter(srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := w.QueryRange(ctx, `x`, time.Unix(1700000000, 0), time.Unix(1700000100, 0), 30*time.Second)
	if err == nil {
		t.Fatal("黑洞上游 + ctx 超时应返回错误")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ctx 到点应立刻中止查询，实际耗时 %v（干等满 5s 客户端超时＝无视 ctx）", elapsed)
	}

	// 预先过期的 ctx：连上游都不该碰，立即返回错误
	var hits atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()
	w2 := NewWriter(srv2.URL)
	expired, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := w2.QueryRange(expired, `x`, time.Unix(1700000000, 0), time.Unix(1700000100, 0), 30*time.Second); err == nil {
		t.Fatal("已取消的 ctx 应立即返回错误")
	}
	if hits.Load() != 0 {
		t.Error("已取消的 ctx 不应发起上游请求")
	}
}
