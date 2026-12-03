package tsdb

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"ctforge/server/internal/proto"
)

// importRow /api/v1/import 的 NDJSON 行结构
type importRow struct {
	Metric     map[string]string `json:"metric"`
	Values     []float64         `json:"values"`
	Timestamps []float64         `json:"timestamps"`
}

func TestFlushWritesNDJSON(t *testing.T) {
	var rows []importRow
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		body, _ := io.ReadAll(r.Body)
		for _, ln := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			if ln == "" {
				continue
			}
			var row importRow
			if err := json.Unmarshal([]byte(ln), &row); err != nil {
				t.Errorf("bad ndjson line: %v", err)
				continue
			}
			rows = append(rows, row)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	w := NewWriter(srv.URL)
	lines := []Line{
		{Name: "ctforge_cpu_usage_percent", Labels: map[string]string{"agent_id": "a1", "host": "h1"}, Value: 12.5, TS: 1700000000},
		{Name: "ctforge_tcp_connections", Labels: map[string]string{"agent_id": "a1", "state": "established"}, Value: 7, TS: 1700000000},
	}
	w.flush(lines)

	if got := atomic.LoadInt64(&n); got != 1 {
		t.Fatalf("expected 1 import call, got %d", got)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}
	if rows[0].Metric["__name__"] != "ctforge_cpu_usage_percent" || rows[0].Metric["agent_id"] != "a1" {
		t.Errorf("row0 metric = %v", rows[0].Metric)
	}
	if rows[0].Values[0] != 12.5 || int64(rows[0].Timestamps[0]) != 1700000000000 {
		t.Errorf("row0 values = %v ts = %v (import protocol timestamps must be milliseconds)", rows[0].Values, rows[0].Timestamps)
	}
	if rows[1].Metric["state"] != "established" {
		t.Errorf("row1 metric = %v", rows[1].Metric)
	}
	if sent, _ := w.Stats(); sent != 2 {
		t.Errorf("Stats sent = %d, want 2", sent)
	}
}

func TestFlushHTTPErrorDropsBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	w := NewWriter(srv.URL)
	w.flush([]Line{{Name: "x", Labels: map[string]string{"agent_id": "a"}, Value: 1, TS: 1}})
	if _, dropped := w.Stats(); dropped != 1 {
		t.Errorf("dropped = %d, want 1", dropped)
	}
}

func TestDisabledWriterIsNoOp(t *testing.T) {
	w := NewWriter("")
	if !w.disabled {
		t.Fatal("empty url should disable writer")
	}
	w.Start()  // no-op，不得 panic / 起协程
	w.Stop()   // no-op
	w.Enqueue([]Line{{Name: "x", Labels: nil, Value: 1, TS: 1}})
	if sent, dropped := w.Stats(); sent != 0 || dropped != 0 {
		t.Errorf("disabled writer stats = %d/%d, want 0/0", sent, dropped)
	}
}

func TestEnqueueDropsWhenQueueFull(t *testing.T) {
	w := NewWriter("http://127.0.0.1:1") // 不可达也无妨：不起 run()，永远不消费
	one := []Line{{Name: "x", Labels: map[string]string{"agent_id": "a"}, Value: 1, TS: 1}}
	for i := 0; i < queueDepth+100; i++ {
		w.Enqueue(one)
	}
	if _, dropped := w.Stats(); dropped < 100 {
		t.Errorf("dropped = %d, want >= 100 (queue depth %d)", dropped, queueDepth)
	}
}

func TestConvertFullPayload(t *testing.T) {
	m := &proto.MetricsPayload{
		Timestamp: 1700000123000, UptimeSec: 86400,
		CPUPercent: 33.3, CPUStealPct: 0.5,
		Load1: 1.5, Load5: 1.2, Load15: 1.0, Procs: 123,
		MemTotalKB: 1000, MemUsedKB: 500, MemPercent: 50,
		MemAvailableKB: 400, MemCachedKB: 300, MemBuffersKB: 200,
		SwapTotalKB: 2048, SwapUsedKB: 1024, SwapPercent: 50,
		DiskTotalKB: 4096, DiskUsedKB: 1024, DiskPercent: 25,
		Net:    []proto.NetRateItem{{Name: "eth0", RxBps: 1024, TxBps: 512}},
		DiskIO: []proto.DiskIOItem{{Name: "sda", ReadKbps: 10, WriteKbps: 20, ReadIops: 1, WriteIops: 2, UtilPct: 3}},
		TCP:    &proto.TCPStates{Total: 10, Established: 4, TimeWait: 3, CloseWait: 2, Listen: 1},
		Temps:  []proto.TempItem{{Name: "k10temp", Label: "Tctl", TempIndex: 1, Celsius: 45.5}},
	}
	lines := Convert("agent-1", "host-1", m)
	if len(lines) == 0 {
		t.Fatal("no lines")
	}

	byname := map[string][]Line{}
	for _, l := range lines {
		byname[l.Name] = append(byname[l.Name], l)
	}

	// 基础标量：kb→bytes、时间戳毫秒→秒
	if l := byname["ctforge_mem_total_bytes"]; len(l) != 1 || l[0].Value != 1000*1024 {
		t.Errorf("mem_total_bytes = %+v", l)
	}
	if l := byname["ctforge_cpu_usage_percent"]; len(l) != 1 || l[0].TS != 1700000123 {
		t.Errorf("cpu ts/value = %+v", l)
	}
	// 扩展数组 + 标签
	if l := byname["ctforge_net_rx_bytes_per_sec"]; len(l) != 1 || l[0].Labels["iface"] != "eth0" || l[0].Value != 1024 {
		t.Errorf("net rx = %+v", l)
	}
	if l := byname["ctforge_disk_read_bytes_per_sec"]; len(l) != 1 || l[0].Labels["device"] != "sda" || l[0].Value != 10*1024 {
		t.Errorf("disk read = %+v", l)
	}
	if l := byname["ctforge_tcp_connections"]; len(l) != 7 {
		t.Errorf("tcp lines = %d, want 7 (零值状态也写库，保证堆叠曲线连续)", len(l))
	}
	if l := byname["ctforge_temperature_celsius"]; len(l) != 1 || l[0].Labels["chip"] != "k10temp" || l[0].Labels["sensor"] != "Tctl" || l[0].Value != 45.5 {
		t.Errorf("temp = %+v", l)
	}
	// 公共标签
	if lines[0].Labels["agent_id"] != "agent-1" || lines[0].Labels["host"] != "host-1" {
		t.Errorf("common labels = %v", lines[0].Labels)
	}
}

func TestConvertEdgeCases(t *testing.T) {
	if Convert("", "h", &proto.MetricsPayload{}) != nil {
		t.Error("empty agent id should yield nil")
	}
	if Convert("a", "h", nil) != nil {
		t.Error("nil payload should yield nil")
	}
	// NaN 值跳过（不进时序库污染序列）；零值正常写库
	lines := Convert("a", "h", &proto.MetricsPayload{Timestamp: 1000, CPUPercent: math.NaN(), Load1: 1})
	var hasLoad bool
	for _, l := range lines {
		if l.Name == "ctforge_cpu_usage_percent" {
			t.Error("NaN value should be filtered")
		}
		if l.Name == "ctforge_load1" && l.Value == 1 {
			hasLoad = true
		}
	}
	if !hasLoad {
		t.Error("load1 line missing")
	}
	// label 缺省的传感器用 tempN 兜底
	lines = Convert("a", "", &proto.MetricsPayload{Timestamp: 1000, Temps: []proto.TempItem{{Name: "coretemp", TempIndex: 2, Celsius: 40}}})
	var tempLine *Line
	for i := range lines {
		if lines[i].Name == "ctforge_temperature_celsius" {
			tempLine = &lines[i]
			break
		}
	}
	if tempLine == nil || tempLine.Labels["sensor"] != "temp2" {
		t.Errorf("sensor fallback = %+v", tempLine)
	}
	if _, ok := lines[0].Labels["host"]; ok {
		t.Errorf("empty hostname should not set host label: %v", lines[0].Labels)
	}
}

func TestNormalizeTS(t *testing.T) {
	if normalizeTS(1700000123000) != 1700000123 {
		t.Error("ms->s conversion failed")
	}
	if normalizeTS(0) <= 0 {
		t.Error("fallback should use server now")
	}
}

// countLines 按指标名统计行数
func countLines(lines []Line) map[string]int {
	n := map[string]int{}
	for _, l := range lines {
		n[l.Name]++
	}
	return n
}

// TestConvertClassFilter 分级上报的族过滤：每级报文只输出本级族，
// 不得把零值字段写成伪序列（fast 级尤其不能带磁盘容量/host 计数）。
func TestConvertClassFilter(t *testing.T) {
	// fast：cpu/mem/swap + net/disk_io/tcp，不带 host/disk/temps
	fast := &proto.MetricsPayload{
		Class: proto.MetricsClassFast, Timestamp: 1700000000000,
		CPUPercent: 11, MemPercent: 22,
		Net:    []proto.NetRateItem{{Name: "eth0", RxBps: 1, TxBps: 2}},
		DiskIO: []proto.DiskIOItem{{Name: "sda", ReadKbps: 1, WriteKbps: 1, ReadIops: 1, WriteIops: 1, UtilPct: 1}},
		TCP:    &proto.TCPStates{Total: 5, Established: 2},
	}
	n := countLines(Convert("a", "h", fast))
	for _, want := range []string{"ctforge_cpu_usage_percent", "ctforge_mem_usage_percent",
		"ctforge_net_rx_bytes_per_sec", "ctforge_disk_read_iops", "ctforge_tcp_connections"} {
		if n[want] == 0 {
			t.Errorf("fast missing %s", want)
		}
	}
	for _, not := range []string{"ctforge_load1", "ctforge_uptime_seconds", "ctforge_procs",
		"ctforge_disk_total_bytes", "ctforge_disk_used_bytes", "ctforge_disk_usage_percent",
		"ctforge_temperature_celsius"} {
		if n[not] != 0 {
			t.Errorf("fast must not emit %s (%d lines)", not, n[not])
		}
	}

	// temp：只有温度族
	temp := &proto.MetricsPayload{
		Class: proto.MetricsClassTemp, Timestamp: 1700000000000, CPUPercent: 99,
		Temps: []proto.TempItem{{Name: "k10temp", Label: "Tctl", Celsius: 45}},
	}
	n = countLines(Convert("a", "h", temp))
	if n["ctforge_temperature_celsius"] != 1 {
		t.Errorf("temp tier: temperature lines = %d", n["ctforge_temperature_celsius"])
	}
	if n["ctforge_cpu_usage_percent"] != 0 {
		t.Error("temp tier must not emit cpu")
	}

	// disk：只有容量族
	disk := &proto.MetricsPayload{
		Class: proto.MetricsClassDisk, Timestamp: 1700000000000, CPUPercent: 99,
		DiskTotalKB: 100, DiskUsedKB: 50, DiskPercent: 50,
	}
	n = countLines(Convert("a", "h", disk))
	if n["ctforge_disk_usage_percent"] != 1 || n["ctforge_disk_total_bytes"] != 1 {
		t.Errorf("disk tier lines = %v", n)
	}
	if n["ctforge_cpu_usage_percent"] != 0 || n["ctforge_mem_usage_percent"] != 0 {
		t.Error("disk tier must not emit cpu/mem")
	}

	// host：只有 load/uptime/procs
	host := &proto.MetricsPayload{
		Class: proto.MetricsClassHost, Timestamp: 1700000000000, CPUPercent: 99,
		Load1: 1, Load5: 1, Load15: 1, UptimeSec: 100, Procs: 10,
	}
	n = countLines(Convert("a", "h", host))
	for _, want := range []string{"ctforge_load1", "ctforge_load5", "ctforge_load15", "ctforge_uptime_seconds", "ctforge_procs"} {
		if n[want] != 1 {
			t.Errorf("host tier: %s = %d", want, n[want])
		}
	}
	if n["ctforge_cpu_usage_percent"] != 0 {
		t.Error("host tier must not emit cpu")
	}
}
