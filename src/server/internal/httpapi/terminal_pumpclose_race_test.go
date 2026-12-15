package httpapi

import (
	"testing"
	"time"
)

// TestPumpClosePathWriteIsSerialized 通道关闭路径的 CloseMessage 写持锁后的
// 回归守卫：关闭路径在写之前清 pumping，SSH resume 接管／通道关闭后的快速
// 重启都会密集走 StartPump——本测试关闭输出通道后连启 200 代泵，
// 验证重启风暴下写严格串行、无 gorilla 并发写 panic、各代干净收尾。
// （该写点的锁外形状在 HEAD 上无法确定性触发运行时 panic：持锁写者全程
// 持锁，锁外写必然排在其后——红灯由 mega 的静态形状门承担，见 r347。）
func TestPumpClosePathWriteIsSerialized(t *testing.T) {
	out := make(chan []byte, 4)
	ac := &fakeTermAC{onClose: make(chan struct{})}
	ts := &TermSession{ID: "term-pumpclose-1", AgentID: "a1", ac: ac, sshOut: out}
	ts.StartPump()
	termReg.add(ts)
	defer termReg.remove("term-pumpclose-1")

	srv := newTermAttachServer(t, ts)
	defer srv.Close()
	c := dialTerm(t, srv) // attach：置 s.ws（首个关闭写会顺带关掉该连接）
	defer func() { _ = c.Close() }()

	close(out) // 通道关闭：此后每次 StartPump 立即走关闭路径

	for i := 0; i < 200; i++ {
		ts.StartPump()
	}
	waitFor(t, 5*time.Second, func() bool {
		_, pumping := pumpState(ts)
		return !pumping
	})
}
