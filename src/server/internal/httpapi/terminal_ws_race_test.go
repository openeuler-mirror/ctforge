package httpapi

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// TestAttachBacklogWriteRacesPump 重挂正在跑输出泵的会话：backlog 回放写必须与
// appendOutput 的实时推送共用同一把锁——两条路径都向同一个 ws 写帧，而
// gorilla 只允许单并发写者（服务端帧头在共享 writeBuf 上拼装），锁外回放
// 与泵的锁内推送并发即共享写缓冲上的数据竞争（-race 在 HEAD 命中）。
// RED on HEAD：attach 的 backlog 写在锁外，与活跃泵的实时推送重叠。
func TestAttachBacklogWriteRacesPump(t *testing.T) {
	out := make(chan []byte, 64)
	ac := &fakeTermAC{onClose: make(chan struct{})}
	ts := &TermSession{ID: "term-ws-race-1", AgentID: "a1", ac: ac, sshOut: out}
	ts.StartPump()
	termReg.add(ts)
	defer termReg.remove("term-ws-race-1")
	defer ts.StopPump()

	// 回放缓冲预填到 256KB 上限：让每次 attach 的 backlog 写足够长，
	// 与泵的连续推送必然重叠（重叠即竞争窗口，非概率性时序依赖）
	ts.mu.Lock()
	ts.buffer = bytes.Repeat([]byte("R"), maxTermBuffer)
	ts.mu.Unlock()

	srv := newTermAttachServer(t, ts)
	defer srv.Close()

	// 客户端持续读取丢弃，避免 TCP 背压把服务端写阻塞成串行
	client := dialTerm(t, srv)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := client.ReadMessage(); err != nil {
				return
			}
		}
	}()
	defer client.Close()

	// 泵持续推送 4KB 块：每次写入都经持锁的 appendOutput
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		chunk := bytes.Repeat([]byte("P"), 4096)
		for {
			select {
			case <-stop:
				return
			case out <- chunk:
			}
		}
	}()

	// 连续重挂数次：每次 attach 的 256KB 回放都在泵活跃期进行
	for i := 0; i < 5; i++ {
		c := dialTerm(t, srv)
		time.Sleep(30 * time.Millisecond)
		_ = c.Close()
	}

	close(stop)
	wg.Wait()
	_ = client.Close()
	<-done
}
