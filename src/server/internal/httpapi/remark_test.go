package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/store"
)

// TestSetRemarkRejectsOversizedRemark 备注长度必须在 HTTP 边界设限：
// 备注会持久化进 agents.json，并随每次主机列表/统计/拓扑轮询广播给
// 所有查看者——一条近 8MB（body cap 上限）的备注被一次写入后会持续
// 放大每一次响应。前端是 window.prompt 无长度约束，API 调用方可直接
// 越界。512 字节上限与 ctforge 子命令 cap 同口径；空串（清除）不受影响。
func TestSetRemarkRejectsOversizedRemark(t *testing.T) {
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "rm-1", Hostname: "h1", MachineID: "m-1", Approval: "approved"})
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	// perms 为 nil：hasPerm 兜底放行（管理员模式），聚焦长度门本身
	s := &Server{st: st, auth: authMgr}
	sess := &auth.Session{Username: "op", Role: auth.RoleAdmin}

	doPut := func(remark string) (int, int) {
		body := fmt.Sprintf(`{"remark":%q}`, remark)
		req := httptest.NewRequest(http.MethodPost, "/api/agents/rm-1/remark", strings.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleSetRemark(rec, req, "rm-1")
		var out struct {
			Code int `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.Code
	}

	// 边界内（512 字节）照常放行：非回归
	if sc, code := doPut(strings.Repeat("a", 512)); sc != http.StatusOK || code != 0 {
		t.Fatalf("512 字节备注应放行，实际 HTTP %d code=%d", sc, code)
	}
	// 超限（513 字节）必须拒绝：HTTP 400 + 业务码 40004
	if sc, code := doPut(strings.Repeat("a", 513)); sc != http.StatusBadRequest || code != 40004 {
		t.Fatalf("513 字节备注应 400/40004，实际 HTTP %d code=%d——近 8MB 备注可进存储并随每次轮询向全体用户广播", sc, code) // RED on HEAD
	}
	// 空串（清除备注）不受影响
	if sc, code := doPut(""); sc != http.StatusOK || code != 0 {
		t.Fatalf("清除备注应放行，实际 HTTP %d code=%d", sc, code)
	}
}
