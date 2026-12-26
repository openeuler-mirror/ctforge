package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestAnalyzeStripsMarkdownFence 端到端：模型把合同 JSON 包进 ```json 围栏
// （人设明令禁止，但这是实践中最常见的违约形态）。围栏剥掉后必须仍能
// 解析出 summary/issues/suggests——旧实现直接落进非 JSON 回退，把整段
// 围栏原文塞进 summary，issues/suggests 全空。
func TestAnalyzeStripsMarkdownFence(t *testing.T) {
	fenced := "```json\n" +
		`{"summary":"disk nearly full","issues":[{"title":"disk","level":"warning","detail":"92% on /data","metric":"92%"}],"suggests":["clean /data"]}` +
		"\n```"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": fenced}},
			},
		})
	}))
	defer srv.Close()

	a := NewAnalyzer(&Config{Enabled: true, APIKey: "k", BaseURL: srv.URL, Model: "m"})
	out, err := a.Analyze(context.Background(), "metrics")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if out.Summary != "disk nearly full" {
		t.Fatalf("围栏 JSON 应被解析出 summary，实际整段原文进了 summary: %q", out.Summary) // RED on HEAD
	}
	if len(out.Issues) != 1 || out.Issues[0].Title != "disk" {
		t.Fatalf("围栏 JSON 应被解析出 issues，实际: %+v", out.Issues) // RED on HEAD
	}
	if len(out.Suggests) != 1 || out.Suggests[0] != "clean /data" {
		t.Fatalf("围栏 JSON 应被解析出 suggests，实际: %+v", out.Suggests) // RED on HEAD
	}
}

// TestAnalysisNeverSpeaksFromCache Analysis 的线上 JSON 契约不含 from_cache。
// FromCache 是从未落地的缓存设计的残留：采集→分析链路上没有任何缓存层
// （全仓审计确认），该字段从未被赋值/读取，唯一作用是在 API 表面误导
// 消费方"响应可能来自缓存"。即便对端把这个键塞进输入 JSON，Analysis
// 也不得复述它。
func TestAnalysisNeverSpeaksFromCache(t *testing.T) {
	var a Analysis
	in := []byte(`{"ok":true,"summary":"s","analyzed_at":1,"from_cache":true}`)
	if err := json.Unmarshal(in, &a); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(out, []byte("from_cache")) {
		t.Fatalf("Analysis 不得复述 from_cache 键（链路上不存在任何缓存层）: %s", out) // RED on HEAD
	}
}

// TestAnalyzeAsAbortsOnContextCancel 端到端：浏览器断开（请求 ctx 取消）必须
// 中止上游 AI 调用——否则 handler goroutine 被钉住跑满 client 60s 超时。
// 注意：只断言我方调用的快速返回。Go 的 http1 栈在 ctx 取消时不主动
// 拆 TCP 连接，对端 handler 是否感知断开取决于对端实现，不是本包契约。
func TestAnalyzeAsAbortsOnContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done(): // 对端友好：连接若被拆则提前退出
		case <-time.After(3 * time.Second): // 旧行为：无 ctx 时调用跑满上游全程
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
	}))
	defer srv.Close()

	a := NewAnalyzer(&Config{Enabled: true, APIKey: "k", BaseURL: srv.URL, Model: "m"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel() // 模拟浏览器中途断开
	}()
	start := time.Now()
	_, _ = a.AnalyzeAs(ctx, "sys", "prompt")
	if d := time.Since(start); d >= 2*time.Second {
		t.Fatalf("上游 AI 调用应随 ctx 取消快速中止，实际耗时 %v", d) // RED on HEAD
	}
	// 主动拆掉被放弃的连接，让 defer 的 srv.Close() 不必等满 3s
	srv.CloseClientConnections()
}

// TestAnalyzeWrapsTransportCause 传输层错误必须以 %w 包装：errors.Is/As
// 需要穿透包装看见原因——浏览器断开时 r.Context() 取消 → client.Do
// 返回 context.Canceled，调用方靠 errors.Is(err, context.Canceled) 区分
// “上游故障”与“客户端已走”。旧实现用 %v 嵌入，包装链断裂，探测全盲。
func TestAnalyzeWrapsTransportCause(t *testing.T) {
	boom := errors.New("rt-boom")
	a := NewAnalyzer(&Config{Enabled: true, APIKey: "k", BaseURL: "http://127.0.0.1:1", Model: "m"})
	a.client = &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) { return nil, boom })}
	_, err := a.Analyze(context.Background(), "metrics")
	if err == nil {
		t.Fatal("expected transport failure")
	}
	if !errors.Is(err, boom) { // RED on HEAD
		t.Fatalf("rt-unwrap-broken: errors.Is cannot see the cause through the wrap: %v", err)
	}
}

// rtFunc 让测试注入传输层失败（同包直写未导出的 client 字段）。
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAnalyzeGlobalRateLimit 四个 AI 端点共用配置里的同一把计费 Key：
// 全局滑动窗口预算（默认 6 次/分）必须真实限住出站调用次数。缺陷实现
// （无限流）下本测试跑红：第 7 次调用仍打向端点（hits>6）。
func TestAnalyzeGlobalRateLimit(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": `{"summary":"s","issues":[],"suggests":[]}`}}},
		})
	}))
	defer srv.Close()

	a := NewAnalyzer(&Config{Enabled: true, APIKey: "k", BaseURL: srv.URL, Model: "m"})
	var limited, ok200 int
	for i := 0; i < 10; i++ {
		if _, err := a.Analyze(context.Background(), "p"); err != nil {
			if !errors.Is(err, ErrRateLimited) {
				t.Fatalf("第 %d 次调用错误非限流哨兵: %v", i+1, err)
			}
			limited++
		} else {
			ok200++
		}
	}
	if ok200 != aiBudgetPerMin {
		t.Fatalf("成功调用数应为预算 %d，实际 %d", aiBudgetPerMin, ok200) // RED on HEAD
	}
	if limited != 10-aiBudgetPerMin {
		t.Fatalf("被限流数应为 %d，实际 %d", 10-aiBudgetPerMin, limited)
	}
	if got := hits.Load(); got != aiBudgetPerMin {
		t.Fatalf("出站调用必须被限到预算内，端点实际被打了 %d 次", got) // RED on HEAD
	}
}

// TestAnalyzeRateLimitWindowSlides 窗口滑动：预算满后等窗口过期，调用
// 应恢复（拒绝本身不占窗口——否则一次风暴后预算被拒绝锁死）。
func TestAnalyzeRateLimitWindowSlides(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": `{"summary":"s","issues":[],"suggests":[]}`}}},
		})
	}))
	defer srv.Close()

	a := NewAnalyzer(&Config{Enabled: true, APIKey: "k", BaseURL: srv.URL, Model: "m"})
	for i := 0; i < aiBudgetPerMin; i++ {
		if _, err := a.Analyze(context.Background(), "p"); err != nil {
			t.Fatalf("预算内第 %d 次不应失败: %v", i+1, err)
		}
	}
	if _, err := a.Analyze(context.Background(), "p"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("预算耗尽后应被限流，实际: %v", err)
	}
	// 拒绝本身不占窗口：被拒调用不得记账（否则风暴后预算被拒绝锁死）
	if n := len(a.called); n != aiBudgetPerMin {
		t.Fatalf("被拒调用不得占预算，窗口内应仍为 %d，实际 %d", aiBudgetPerMin, n)
	}
	// 收窄窗口加速测试：预算时刻距今已 > 窗口，必须恢复。先 sleep 再
	// 恢复调用——sleep 保证时钟前进越过窗口宽，不依赖前段耗时（快速
	// 机器上 6 连发仅 ~1ms，不 sleep 的话最后记账距恢复调用 <1ms 窗口，
	// 时间戳尚未滑出，恢复断言会 flake）
	old := aiBudgetWindow
	aiBudgetWindow = time.Millisecond
	defer func() { aiBudgetWindow = old }()
	time.Sleep(5 * time.Millisecond)
	if _, err := a.Analyze(context.Background(), "p"); err != nil {
		t.Fatalf("窗口滑过后调用应恢复: %v", err) // RED on HEAD
	}
}
