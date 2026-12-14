package httpapi

import (
	"testing"
	"time"
)

// TestTerminalKeepaliveDropsSilentClient 空闲终端的静默死链回收：
// 读 deadline + pong 续期 + 服务端周期 ping。无 pong 续期的读超时到期
// → 读循环退出 → 既有 defer 单点拆除（CloseTerm+remove）。
// A 阶段（回归守卫，防过激拆活线）：持续读的客户端协议栈自动回 pong，
// 超过 termPongWait 会话仍在注册表。
// B 阶段（缺陷可观察量）：只拨不读的客户端不回 pong。
// RED on HEAD：无任何 deadline/ping，读 goroutine 在打开的连接上永久
// 阻塞，会话永不拆除，waitFor 超时失败。
func TestTerminalKeepaliveDropsSilentClient(t *testing.T) {
	oldPong, oldWrite := termPongWait, termWriteWait
	termPongWait, termWriteWait = 3*time.Second, 2*time.Second
	t.Cleanup(func() { termPongWait, termWriteWait = oldPong, oldWrite })

	// —— A 阶段：持续读＝自动回 pong 的活客户端，不得被误拆 ——
	acA := &fakeTermAC{onClose: make(chan struct{})}
	outA := make(chan []byte, 4)
	tsA := &TermSession{ID: "term-keepalive-a", AgentID: "a1", ac: acA, sshOut: outA}
	tsA.StartPump()
	termReg.add(tsA)
	defer termReg.remove("term-keepalive-a")

	srvA := newTermAttachServer(t, tsA)
	defer srvA.Close()
	ca := dialTerm(t, srvA)
	defer func() { _ = ca.Close() }()
	go func() {
		for {
			if _, _, err := ca.ReadMessage(); err != nil {
				return
			}
		}
	}()

	time.Sleep(termPongWait + termPongWait/3)
	if termReg.get("term-keepalive-a") == nil {
		t.Fatal("live ponging client was dropped by the keepalive reaper")
	}

	// 正常关闭：拆除应随之发生（该路径与修复前行为一致）
	_ = ca.Close()
	waitFor(t, 3*time.Second, func() bool {
		return acA.closeCalls.Load() >= 1 && termReg.get("term-keepalive-a") == nil
	})

	// —— B 阶段：只拨不读＝不回 pong 的静默客户端 ——
	acB := &fakeTermAC{onClose: make(chan struct{})}
	tsB := &TermSession{ID: "term-keepalive-b", AgentID: "a1", ac: acB}
	termReg.add(tsB)
	defer termReg.remove("term-keepalive-b")

	srvB := newTermAttachServer(t, tsB)
	defer srvB.Close()
	cb := dialTerm(t, srvB)
	defer func() { _ = cb.Close() }() // RED 分支下由 Goexit 兜底，避免泄漏读 goroutine

	// RED on HEAD：读永久阻塞，拆除永不发生
	waitFor(t, termPongWait*3, func() bool {
		return acB.closeCalls.Load() >= 1 && termReg.get("term-keepalive-b") == nil
	})
}
