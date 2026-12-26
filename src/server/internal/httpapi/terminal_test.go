package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ctforge/server/internal/auth"
	"github.com/gorilla/websocket"
)

// fakeTermAC 记录 CloseTerm 调用的假 agent 连接
type fakeTermAC struct {
	closeCalls atomic.Int32
	onClose    chan struct{}
	once       sync.Once
}

func (f *fakeTermAC) SendNoWait(t, sid string, p any) error { return nil }
func (f *fakeTermAC) CloseTerm(sid string) {
	f.closeCalls.Add(1)
	f.once.Do(func() { close(f.onClose) })
}
func (f *fakeTermAC) AgentID() string { return "a1" }

// newTermAttachServer 起 WS 服务：每个连接 attach 到同一会话
func newTermAttachServer(t *testing.T, ts *TermSession) *httptest.Server {
	t.Helper()
	srv := &Server{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		srv.attach(ts, ws, false)
	}))
}

func dialTerm(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	url := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return c
}

// TestAttachReplacementKeepsSession 同一 session 的第二个连接 attach 时，
// 旧连接被踢掉——但旧连接的清理 defer 不得 CloseTerm/remove 会话：
// 此前无条件走 keep=suspended 判定，非挂起会话必被拆台，
// 新连接刚接上就 "session ended"（两标签页/快速重连必现）。
// 会话存活的决定权移交给新连接：它正常断开时仍应拆除（无回归）。
func TestAttachReplacementKeepsSession(t *testing.T) {
	ac := &fakeTermAC{onClose: make(chan struct{})}
	ts := &TermSession{ID: "term-repl-1", AgentID: "a1", ac: ac}
	termReg.add(ts)
	defer termReg.remove("term-repl-1")

	srv := newTermAttachServer(t, ts)
	defer srv.Close()

	wsA := dialTerm(t, srv)
	defer wsA.Close()
	wsB := dialTerm(t, srv) // 第二个连接：替换 A
	defer wsB.Close()

	// A 的读循环因服务端踢掉而退出；旧逻辑的 defer 会立刻 CloseTerm
	select {
	case <-ac.onClose:
		t.Fatalf("被替换的旧连接不得拆除会话：CloseTerm 被调用（第 %d 次）——新连接刚接上就被杀",
			ac.closeCalls.Load())
	case <-time.After(700 * time.Millisecond):
	}
	if termReg.get("term-repl-1") == nil {
		t.Fatal("被新连接接管的会话应留在注册表")
	}

	// 正常生命周期不回归：新连接主动断开（非挂起）→ 拆除会话
	_ = wsB.Close()
	select {
	case <-ac.onClose:
	case <-time.After(2 * time.Second):
		t.Fatal("新连接断开后应正常拆除会话（CloseTerm 未被调用——keep 守卫误伤正常清理）")
	}
	deadline := time.Now().Add(time.Second)
	for termReg.get("term-repl-1") != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if termReg.get("term-repl-1") != nil {
		t.Fatal("会话拆除后应从注册表移除")
	}
}

// TestTerminalCloseOwnerPrefix 归属校验按登录名同口径剥前缀：
// SSH 网关注册的挂起会话 owner 为 "ssh:alice"，此前直接字符串比较
// ts.owner != sess.Username，alice 本人经网页关闭自己的 SSH 挂起
// 会话被误判为"其他用户"而 403——list() 对同一批会话早已剥前缀
// 匹配（ssh:admin / sess:admin / admin 都取 admin）。
func TestTerminalCloseOwnerPrefix(t *testing.T) {
	s := &Server{}
	closeAs := func(sess *auth.Session, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if sess != nil {
			req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		}
		rec := httptest.NewRecorder()
		s.handleTerminalByID(rec, req)
		return rec
	}
	newSuspended := func(id, owner string) *fakeTermAC {
		ac := &fakeTermAC{onClose: make(chan struct{})}
		ts := &TermSession{ID: id, AgentID: "a1", ac: ac, owner: owner, suspended: true}
		termReg.add(ts)
		return ac
	}

	// 本人关闭自己的 SSH 挂起会话：此前 403（缺陷）
	ac := newSuspended("term-ssh-1", "ssh:alice")
	rec := closeAs(&auth.Session{Username: "alice", Role: auth.RoleOperator}, "/api/terminals/term-ssh-1/close")
	if rec.Code != http.StatusOK {
		t.Fatalf("本人应能关闭自己的 SSH 挂起会话，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case <-ac.onClose:
	case <-time.After(time.Second):
		t.Fatal("关闭应触发 CloseTerm")
	}
	if termReg.get("term-ssh-1") != nil {
		t.Fatal("会话应已从注册表移除")
	}

	// 他人关闭：403 且会话保留
	ac2 := newSuspended("term-ssh-2", "ssh:alice")
	rec = closeAs(&auth.Session{Username: "bob", Role: auth.RoleOperator}, "/api/terminals/term-ssh-2/close")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("他人关闭应 403，实际 %d", rec.Code)
	}
	if termReg.get("term-ssh-2") == nil {
		t.Fatal("被拒的关闭不得移除会话")
	}
	if ac2.closeCalls.Load() != 0 {
		t.Fatal("被拒的关闭不得触发 CloseTerm")
	}
	termReg.remove("term-ssh-2")

	// admin 关闭任意会话：200
	ac3 := newSuspended("term-ssh-3", "ssh:carol")
	rec = closeAs(&auth.Session{Username: "root", Role: auth.RoleAdmin}, "/api/terminals/term-ssh-3/close")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin 关闭应 200，实际 %d", rec.Code)
	}
	_ = ac3

	// 网页创建的裸名会话（无前缀）行为不变
	ac4 := newSuspended("term-web-1", "alice")
	rec = closeAs(&auth.Session{Username: "alice", Role: auth.RoleOperator}, "/api/terminals/term-web-1/close")
	if rec.Code != http.StatusOK {
		t.Fatalf("裸名会话本人关闭应保持 200，实际 %d", rec.Code)
	}
	_ = ac4
}

// seedOwnedTerm 播种一个指定 owner 的会话并登记清理
func seedOwnedTerm(t *testing.T, id, owner string) *fakeTermAC {
	t.Helper()
	ac := &fakeTermAC{onClose: make(chan struct{})}
	ts := &TermSession{ID: id, AgentID: "a1", ac: ac, owner: owner, suspended: true}
	termReg.add(ts)
	t.Cleanup(func() { termReg.remove(id) })
	return ac
}

// TestTerminalsListExactOwnerMatch 网页终端列表的 owner 匹配必须精确三形态：
// 用户名允许含冒号（CreateAccount 只校验长度）且大小写敏感——此前
// list 的「剥最后冒号后缀 + EqualFold」让字面用户 evil 列出
// ssh:dave:evil 的会话、bob 列出 BOB 的会话（id/备注/缓冲可见）。
func TestTerminalsListExactOwnerMatch(t *testing.T) {
	seedOwnedTerm(t, "w-v-ssh", "ssh:dave:evil")
	seedOwnedTerm(t, "w-v-sess", "sess:dave:evil")
	seedOwnedTerm(t, "w-v-case", "sess:BOB")
	seedOwnedTerm(t, "w-own", "sess:evil")

	mine := termReg.list("evil")
	if len(mine) != 1 {
		ids := []string{}
		for _, m := range mine {
			ids = append(ids, m["id"].(string))
		}
		t.Fatalf("evil 应只见自己的 1 个会话（后缀/大小写越权），实际 %v", ids)
	}
	if mine[0]["id"] != "w-own" {
		t.Fatalf("evil 的会话应为 w-own，实际 %v", mine[0]["id"])
	}
	if got := termReg.list("bob"); len(got) != 0 {
		t.Fatalf("bob 不应看到 BOB 的会话（大小写越权），实际 %d 个", len(got))
	}
	// 属主本人（含冒号用户名/大小写变体）精确可见
	if got := termReg.list("dave:evil"); len(got) != 2 {
		t.Fatalf("dave:evil 应看到自己的 2 个会话，实际 %d 个", len(got))
	}
	if got := termReg.list("BOB"); len(got) != 1 {
		t.Fatalf("BOB 应看到自己的 1 个会话，实际 %d 个", len(got))
	}
}

// TestTerminalCloseExactOwnerMatch 网页关闭终端的属主校验必须精确三形态：
// 此前「剥最后冒号后缀 + EqualFold」——字面用户 evil 能关闭 dave:evil
// 的会话（关闭直达：踢 ws、关 agent 侧终端、移除注册表）、bob 能关
// BOB 的会话；而真正的属主 dave:evil 反而 403（两端都错）。
func TestTerminalCloseExactOwnerMatch(t *testing.T) {
	ac := seedOwnedTerm(t, "w-v-close", "ssh:dave:evil")
	s := &Server{}

	doClose := func(user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/api/terminals/w-v-close", nil)
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, &auth.Session{Username: user, Role: auth.RoleOperator}))
		rec := httptest.NewRecorder()
		s.handleTerminalByID(rec, req)
		return rec
	}

	if rec := doClose("evil"); rec.Code != http.StatusForbidden {
		t.Fatalf("evil 关闭他人会话应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if termReg.get("w-v-close") == nil {
		t.Fatal("越权关闭不得移除会话")
	}
	if ac.closeCalls.Load() != 0 {
		t.Fatal("越权关闭不得触发 CloseTerm")
	}
	// 属主（含冒号用户名，ssh: 形态）可关；关闭动作到达 agent 侧
	if rec := doClose("dave:evil"); rec.Code != http.StatusOK {
		t.Fatalf("属主关闭应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if termReg.get("w-v-close") != nil {
		t.Fatal("属主关闭后应移除会话")
	}
	if ac.closeCalls.Load() != 1 {
		t.Fatalf("应向 agent 恰好发送一次 terminal_close，实际 %d 次", ac.closeCalls.Load())
	}
}

// newPumpSession 构造一个输出泵已在运行的会话并注册。out 是无人 close、
// 无人投递的孤儿通道（CloseTerm 后 deliverTermOutput 找不到通道）——
// 泵只能靠 StopPump 退出，正是销毁路径的真实形态。
func newPumpSession(t *testing.T, id, agentID string) chan []byte {
	t.Helper()
	// 缓冲 1：探测字节先进通道再由泵抽走（HEAD），或永留通道（修复树）。
	// 无缓冲通道 len 恒 0，探测将永远观察不到「字节滞留」信号。
	out := make(chan []byte, 1)
	ts := &TermSession{
		ID:        id,
		AgentID:   agentID,
		owner:     "alice",
		suspended: true,
		ac:        &fakeTermAC{onClose: make(chan struct{})},
		sshOut:    out,
	}
	ts.StartPump()
	termReg.add(ts)
	return out
}

// probePumpExited 探测泵是否已退出：向孤儿通道投一个字节，留 100ms 让
// 阻塞在 select 上的泵抽走它。泵存活（HEAD）时字节微秒级被消费进回放
// 缓冲（len==0 持续成立）；泵已退出（修复树）时字节永远留在通道里。
func probePumpExited(t *testing.T, label string, out chan []byte) {
	t.Helper()
	exited := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case out <- []byte("probe"):
		default:
		}
		time.Sleep(100 * time.Millisecond)
		if len(out) != 0 {
			exited = true
			break
		}
	}
	if !exited {
		t.Fatalf("%s：会话已销毁但输出泵仍存活（孤儿通道探测字节被持续抽走）——泵 goroutine 连同 256KB 回放缓冲的会话一起永久泄漏", label) // RED on HEAD
	}
}

// TestAPICloseStopsPump API 主动关闭（POST /api/terminals/{id}/close）销毁会话必须停泵。
// CloseTerm 只把输出通道从 agent 连接的 term map 里删掉而不 close 它，
// 此前该路径只摘注册表条目：泵 goroutine 永远阻塞在通道接收上。
func TestAPICloseStopsPump(t *testing.T) {
	out := newPumpSession(t, "term-pump-api", "pa1")
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/terminals/term-pump-api/close", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, &auth.Session{Username: "alice", Role: auth.RoleOperator}))
	rec := httptest.NewRecorder()
	s.handleTerminalByID(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("本人关闭应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if termReg.get("term-pump-api") != nil {
		t.Fatal("API close 后会话应已从注册表移除")
	}
	probePumpExited(t, "API close", out)
}

// TestAgentOfflineStopsPump agent 掉线清理（main.go 回调）必须停泵：
// agent 已不在，其输出通道永远无人 close。
func TestAgentOfflineStopsPump(t *testing.T) {
	out := newPumpSession(t, "term-pump-off", "pa2")
	CleanupTermByAgent("pa2")
	if termReg.get("term-pump-off") != nil {
		t.Fatal("agent 掉线清理后应移除其全部会话")
	}
	probePumpExited(t, "agent offline", out)
}

// TestAgentOfflineClosesAttachedWS agent 掉线清理必须关闭仍附着的网页 WS：
// closeByAgent 走 remove（停泵＋摘注册表），但附着中的 WS 从未被关闭——
// 浏览器侧终端静默僵死：无输出无报错，输入继续写向已死会话，直到用户
// 敲键触发写失败或 TCP 超时才见分晓。会话销毁＝浏览器必须立刻知情；
// SSH 网关 deleteSuspended 委托同一 remove，一并覆盖。
func TestAgentOfflineClosesAttachedWS(t *testing.T) {
	ac := &fakeTermAC{onClose: make(chan struct{})}
	ts := &TermSession{ID: "term-off-ws", AgentID: "pa-off", ac: ac, buffer: []byte("boot\n")}
	termReg.add(ts)
	defer termReg.remove("term-off-ws")

	srv := newTermAttachServer(t, ts)
	defer srv.Close()
	c := dialTerm(t, srv)
	defer func() { _ = c.Close() }()

	// 回放帧到达＝attach 临界区已把本连接挂上会话（ts.ws 已置）
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := c.ReadMessage(); err != nil {
		t.Fatalf("应先收到回放帧证明 attach 完成: %v", err)
	}

	CleanupTermByAgent("pa-off")
	if termReg.get("term-off-ws") != nil {
		t.Fatal("agent 掉线清理后应移除会话")
	}

	// 浏览器必须收到服务端正常关闭帧（1000 session ended）。
	// 缺陷实现：WS 永不关闭，客户端只能等读超时。
	if _, _, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("agent 掉线后客户端应收到关闭帧，实际: %v ——附着 WS 未随会话销毁关闭，浏览器终端静默僵死", err) // RED on HEAD
	}
}

// TestSSHDeleteStopsPump SSH 网关 deleteSuspended 走的导出 Remove 同样必须停泵。
func TestSSHDeleteStopsPump(t *testing.T) {
	out := newPumpSession(t, "term-pump-ssh", "pa3")
	termReg.Remove("term-pump-ssh")
	if termReg.get("term-pump-ssh") != nil {
		t.Fatal("Remove 后会话应已移除")
	}
	probePumpExited(t, "ssh delete", out)
}
