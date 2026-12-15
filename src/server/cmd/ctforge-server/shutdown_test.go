package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"ctforge/server/internal/history"
)

// newDrainTestServer 起一个真实 http.Server 在内核选定的端口上。
func newDrainTestServer(t *testing.T, handler http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, ln.Addr().String()
}

// waitDialable 轮询拨号直到成功或超时。
func waitDialable(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// TestDrainOnSignalShutsDownServers 信号到达后两个 server 都要被优雅
// 关停：在途请求排空完成、监听端口不再接受新连接。RED on HEAD：关停
// 逻辑不存在（信号被吞、server 原样运行），关停后端口仍然可连。
// 信号直接写 channel（无需真信号），drain 的可测性由此而来。
func TestDrainOnSignalShutsDownServers(t *testing.T) {
	started := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{} // 请求已进入 handler：此刻起信号面对的是真在途请求
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	})
	s1, a1 := newDrainTestServer(t, handler)
	s2, a2 := newDrainTestServer(t, handler)

	for _, a := range []string{a1, a2} {
		if !waitDialable(a, 2*time.Second) {
			t.Fatalf("server not dialable: %s", a)
		}
	}

	// 在途请求：handler 入口信号到位后才发信号，消除调度时序假设。
	reqDone := make(chan int, 1)
	go func() {
		resp, err := http.Get("http://" + a1)
		if err != nil {
			reqDone <- 0
			return
		}
		defer resp.Body.Close()
		reqDone <- resp.StatusCode
	}()
	<-started

	sigCh := make(chan os.Signal, 1)
	drainDone := make(chan struct{})
	go func() {
		drainOnSignal(sigCh, nil, s1, s2) // nil 位＝TLS 关闭时的 httpsSrv
		close(drainDone)
	}()

	sigCh <- syscall.SIGTERM
	select {
	case <-drainDone:
	case <-time.After(5 * time.Second):
		t.Fatal("drainOnSignal did not return after signal")
	}

	// 在途请求必须排空完成，不是被硬杀。
	if code := <-reqDone; code != http.StatusOK {
		t.Fatalf("in-flight request status = %d, want 200", code)
	}
	// 关停后监听端口关闭：新连接被拒绝（RED on HEAD：仍可连）。
	for _, a := range []string{a1, a2} {
		conn, err := net.DialTimeout("tcp", a, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("server still accepting after drain: %s", a)
		}
	}
}

// blockingHandler 报告请求进入 handler，随后阻塞直到 release，完成
// 后写 done —— 排空面对的是真在途请求，时序由 channel 保证。
func blockingHandler(started chan struct{}, release chan struct{}, done chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
		done <- struct{}{}
	})
}

func TestFinishShutdownWaitsForFullDrainAndFlushesHistory(t *testing.T) {
	h1started := make(chan struct{}, 1)
	h2started := make(chan struct{}, 1)
	release1 := make(chan struct{})
	release2 := make(chan struct{})
	done1 := make(chan struct{}, 1)
	done2 := make(chan struct{}, 1)

	s1, a1 := newDrainTestServer(t, blockingHandler(h1started, release1, done1))
	s2, a2 := newDrainTestServer(t, blockingHandler(h2started, release2, done2))
	for _, a := range []string{a1, a2} {
		if !waitDialable(a, 2*time.Second) {
			t.Fatalf("server not dialable: %s", a)
		}
	}

	// 历史管理器：记录一条事件（触发一次 saveAsync）
	histDir := t.TempDir()
	histPath := filepath.Join(histDir, "history.json")
	hist, err := history.NewManager(histPath)
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	hist.Record(&history.Event{AgentID: "r361-drain-agent", Hostname: "r361-host", Kind: "online"})

	// 两台 server 各压一个在途请求
	go func() {
		resp, err := http.Get("http://" + a1)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-h1started
	go func() {
		resp, err := http.Get("http://" + a2)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-h2started

	// main 同款接线：drainDone 在两台都排空后才关闭
	sigCh := make(chan os.Signal, 1)
	drainDone := make(chan struct{})
	go func() {
		drainOnSignal(sigCh, s1, s2)
		close(drainDone)
	}()

	returned := make(chan struct{}, 1)
	go func() {
		finishShutdown(drainDone, hist)
		close(returned)
	}()

	sigCh <- syscall.SIGTERM
	release1 <- struct{}{} // 第一台排空完成

	// RED 观察点：此刻第二台仍有在途请求，finishShutdown 不得返回。
	select {
	case <-returned:
		t.Fatalf("RED-LIGHT: finishShutdown returned before second server drained")
	case <-done2:
		t.Fatalf("unexpected: second request completed without release")
	case <-time.After(400 * time.Millisecond):
	}

	release2 <- struct{}{} // 第二台排空完成
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatalf("finishShutdown did not return after full drain")
	}
	<-done1
	<-done2

	// 排空收尾后历史必须已在磁盘（flush 语义的端到端 sanity）
	data, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("history file not persisted after shutdown: %v", err)
	}
	var evs []history.Event
	if err := json.Unmarshal(data, &evs); err != nil {
		t.Fatalf("history file not valid JSON: %v", err)
	}
	found := false
	for _, e := range evs {
		if e.AgentID == "r361-drain-agent" {
			found = true
		}
	}
	if !found {
		t.Fatalf("recorded event missing from persisted history")
	}
}
