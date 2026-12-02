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
