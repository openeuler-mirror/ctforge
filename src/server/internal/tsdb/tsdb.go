// Package tsdb 把周期指标写入外部时序库（VictoriaMetrics，Prometheus
// 兼容协议），供 Grafana 长周期查询。
//
// 设计原则：时序写入是纯旁路——核心监控/告警/eBPF 链路绝不因 TSDB
// 慢或不可达而受影响：
//   - Enqueue 非阻塞：队列满直接丢弃（30s 后新样本自来，丢窗口无伤）
//   - 写入协程批量 flush（1s 周期或攒满 8192 行——监控页实时档按秒看
//     曲线，落库节奏必须跟上采样节奏，批量只兜突发）
//   - TSDB 不可达：丢弃当批（数据 30s 自愈），节流记日志
//   - URL 为空 = 禁用（no-op），零开销
package tsdb

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

// Line 单条时序样本。Labels 至少含识别标签（agent_id/host）。
type Line struct {
	Name   string
	Labels map[string]string
	Value  float64
	TS     int64 // 秒（Prometheus/VM 语义）
}

// Writer 异步批量写入器。
type Writer struct {
	url       string
	disabled  bool
	http      *http.Client
	ch        chan []Line
	dropped   atomic.Int64
	sent      atomic.Int64
	lastWarn  atomic.Int64 // 节流告警的上次毫秒时间
	stopCh    chan struct{}
	stoppedCh chan struct{}
}

const (
	// flushInterval 1s：fast 族 1s 采样 + 监控页实时档按秒轮询，flush
	// 周期必须与采样同拍，否则实时曲线右端恒落后一个批量周期
	flushInterval = time.Second
	flushBatch    = 8192 // 攒满立即 flush 的行数
	queueDepth    = 4096 // 待写消息数（每条消息一批行）
	warnEveryMs   = 30_000
)

// ErrDisabled 未配置 TSDB 地址时的查询哨兵（面板层据此提示「时序库未启用」）。
var ErrDisabled = errors.New("tsdb disabled")

// NewWriter 创建写入器；url 为空返回禁用态（Start/Enqueue 均 no-op）。
func NewWriter(url string) *Writer {
	w := &Writer{
		url:       url,
		disabled:  url == "",
		http:      &http.Client{Timeout: 5 * time.Second},
		ch:        make(chan []Line, queueDepth),
		stopCh:    make(chan struct{}),
		stoppedCh: make(chan struct{}),
	}
	return w
}

// Start 启动后台写入协程。
func (w *Writer) Start() {
	if w.disabled {
		return
	}
	go w.run()
	log.Printf("[tsdb] writer started, target %s", w.url)
}

// Stop 停止（排空在途批次后退出）。
func (w *Writer) Stop() {
	if w.disabled {
		return
	}
	close(w.stopCh)
	<-w.stoppedCh
}

// Enqueue 非阻塞入队；队列满丢弃整批（调用方无需处理错误）。
func (w *Writer) Enqueue(lines []Line) {
	if w.disabled || len(lines) == 0 {
		return
	}
	select {
	case w.ch <- lines:
	default:
		w.dropped.Add(int64(len(lines)))
		w.warnDropped("queue full")
	}
}

// Stats 返回（已写入行数, 丢弃行数），供健康诊断。
func (w *Writer) Stats() (sent, dropped int64) {
	return w.sent.Load(), w.dropped.Load()
}

func (w *Writer) run() {
	defer close(w.stoppedCh)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	var buf []Line
	for {
		// 攒批：收满即刷，否则按 tick 周期刷
		select {
		case <-w.stopCh:
			if len(buf) > 0 {
				w.flush(buf)
			}
			return
		case batch := <-w.ch:
			buf = append(buf, batch...)
			if len(buf) < flushBatch {
				continue
			}
		case <-ticker.C:
		}
		if len(buf) > 0 {
			w.flush(buf)
			buf = buf[:0]
		}
	}
}

func (w *Writer) warnDropped(reason string) {
	now := time.Now().UnixMilli()
	last := w.lastWarn.Load()
	if now-last < warnEveryMs {
		return
	}
	if w.lastWarn.CompareAndSwap(last, now) {
		log.Printf("[tsdb] dropped samples (%s), total dropped=%d", reason, w.dropped.Load())
	}
}

// flush 写一批到 VictoriaMetrics /api/v1/import（NDJSON）。
func (w *Writer) flush(lines []Line) {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, l := range lines {
		metric := make(map[string]string, len(l.Labels)+1)
		for k, v := range l.Labels {
			metric[k] = v
		}
		metric["__name__"] = l.Name
		row := struct {
			Metric     map[string]string `json:"metric"`
			Values     []float64         `json:"values"`
			Timestamps []float64         `json:"timestamps"`
		}{metric, []float64{l.Value}, []float64{float64(l.TS) * 1000}} // import 协议时间戳为毫秒（查询协议才是秒）
		if err := enc.Encode(row); err != nil {
			continue
		}
	}
	if body.Len() == 0 {
		return
	}
	resp, err := w.http.Post(w.url+"/api/v1/import", "application/x-ndjson", &body)
	if err != nil {
		w.dropped.Add(int64(len(lines)))
		w.warnDropped("import: " + err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		w.dropped.Add(int64(len(lines)))
		w.warnDropped("import http " + resp.Status)
		return
	}
	w.sent.Add(int64(len(lines)))
}

// Ping 探活（TSDB /health），用于启动时诊断与测试。
func (w *Writer) Ping() error {
	resp, err := w.http.Get(w.url + "/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return httpErrorStatus(resp.Status)
	}
	return nil
}

func httpErrorStatus(s string) error {
	return &statusError{s}
}

type statusError struct{ status string }

func (e *statusError) Error() string { return "tsdb health: " + e.status }

// 时间基准：agent 上报毫秒墙钟；缺省/异常回退服务端当前时间。
func normalizeTS(ms int64) int64 {
	if ms <= 0 {
		return time.Now().Unix()
	}
	return ms / 1000
}
