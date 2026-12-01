package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"ctforge/server/internal/auth"
)

// TestReconnectRejectsNonPost /api/agents/{id}/reconnect 是变更型端点（让客户端
// 断开重连），必须与其他兄弟处理器一致只接受 POST。此前没有方法检查：GET/PUT/
// DELETE 一样能触发重连（无方法约束的变更端点）。非 POST 应在触碰 agent 连接
// 前就被 405 拦下。
func TestReconnectRejectsNonPost(t *testing.T) {
	s := &Server{} // perms 未配置 → hasPerm 兜底放行，聚焦方法约束本身
	sess := &auth.Session{Username: "tester", Role: auth.RoleAdmin}
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req := httptest.NewRequest(m, "/api/agents/a1/reconnect", nil)
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleReconnect(rec, req, "a1")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /reconnect: status = %d, want 405", m, rec.Code)
		}
	}
}
