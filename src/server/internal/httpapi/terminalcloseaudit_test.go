package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ctforge/server/internal/auth"
)

// TestTerminalCloseAudited 关闭终端会话必须记审计。
// 正常退出走 WS 断开不经 handleTerminalByID，走到这里的都是刻意动作：
// 用户清自己的挂起会话，或 admin 踢他人会话——尤其后者是对他人活动
// 终端的强制干预，此前审计页零留痕。修复后成功关闭记 terminal_close
// （actor=操作者，target=会话 ID，detail=会话属主）。
func TestTerminalCloseAudited(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	s := &Server{auth: authMgr}

	// dave 的挂起会话；boss（admin）跨用户关闭它
	ac := &fakeTermAC{onClose: make(chan struct{})}
	ts := &TermSession{ID: "term-audit-1", AgentID: "a1", owner: "dave", ac: ac}
	termReg.add(ts)
	defer termReg.remove("term-audit-1")

	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}
	req := httptest.NewRequest(http.MethodPost, "/api/terminals/term-audit-1/close", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleTerminalByID(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin 关闭会话应成功，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var entry *auth.AuditEntry
	for _, e := range authMgr.Audit(10) {
		if e.Action == "terminal_close" {
			entry = &e
			break
		}
	}
	if entry == nil {
		t.Fatal("关闭终端会话必须记审计（terminal_close）")
	}
	if entry.User != "boss" || entry.Target != "term-audit-1" || !entry.OK || entry.Detail != "dave" {
		t.Fatalf("terminal_close 应为 boss 关闭 dave 的会话，实际 %+v", entry)
	}
	if termReg.get("term-audit-1") != nil {
		t.Fatal("会话应已从注册表移除")
	}
}
