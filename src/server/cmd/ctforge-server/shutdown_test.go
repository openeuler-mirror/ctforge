package main

import (
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"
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
