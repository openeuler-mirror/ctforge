package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/history"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// TestReadHandlersRejectNonGet 锁定 5 个 GET-only 只读端点的方法门：
// /api/perms/meta、/api/me/grant、/api/history/stats、/api/stats/overview、
// /api/stats/agents。这些路由经 ServeMux 注册时不带方法前缀（任意动词都
// 会被路由进 handler），而 handler 此前又缺显式方法门——非 GET 动词会
// 一路执行只读语义（perm/auth 门照常生效，但 POST 得 200 违反本包其余
// handler 的门纪律）。本测试要求：非 GET 一律 405（code 40500）；GET
// 行为不变（200，或 /api/me/grant 原有的 40100 鉴权门）。
func TestReadHandlersRejectNonGet(t *testing.T) {
	hm, err := history.NewManager(filepath.Join(t.TempDir(), "history.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{
		AgentID:    "lab-host",
		Hostname:   "lab",
		IP:         "10.0.0.2",
		Approval:   "approved",
		Online:     true,
		LatencyMs:  4,
		LastMetric: &proto.MetricsPayload{CPUPercent: 11.5, MemPercent: 22.5, DiskPercent: 33.5},
	})
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("boss", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{hist: hm, st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}

	paths := []struct {
		name    string
		path    string
		handler func(w http.ResponseWriter, r *http.Request)
	}{
		{"perms-meta", "/api/perms/meta", s.handlePermsMeta},
		{"my-grant", "/api/me/grant", s.handleMyGrant},
		{"history-stats", "/api/history/stats?hours=24", s.handleHistoryStats},
		{"stats-overview", "/api/stats/overview", s.handleStatsOverview},
		{"stats-agents", "/api/stats/agents?hours=24", s.handleStatsAgents},
	}

	// 非 GET 动词必须被方法门拒绝：HTTP 405 + 业务码 40500。
	for _, v := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		for _, p := range paths {
			t.Run(p.name+"/"+v, func(t *testing.T) {
				req := httptest.NewRequest(v, p.path, nil)
				req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
				rec := httptest.NewRecorder()
				p.handler(rec, req)
				var resp struct {
					Code int `json:"code"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("%s %s 应返回 JSON 错误帧（40500），实际 HTTP %d body=%s",
						v, p.path, rec.Code, rec.Body.String())
				}
				if rec.Code != http.StatusMethodNotAllowed || resp.Code != 40500 {
					t.Fatalf("%s %s 必须被方法门拒绝：want HTTP 405/code 40500，实际 HTTP %d/code %d",
						v, p.path, rec.Code, resp.Code)
				}
			})
		}
	}

	// GET 行为锁：方法门不得改变 GET 语义。
	t.Run("perms-meta/get", func(t *testing.T) {
		rec := httptest.NewRecorder()
		s.handlePermsMeta(rec, httptest.NewRequest(http.MethodGet, "/api/perms/meta", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET perms/meta 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
		}
	})
	t.Run("my-grant/get", func(t *testing.T) {
		rec := httptest.NewRecorder()
		s.handleMyGrant(rec, httptest.NewRequest(http.MethodGet, "/api/me/grant", nil))
		var resp struct {
			Code int `json:"code"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
			rec.Code != http.StatusUnauthorized || resp.Code != 40100 {
			t.Fatalf("GET me/grant 无 token 应 401/40100，实际 HTTP %d body=%s",
				rec.Code, rec.Body.String())
		}
	})
	for _, p := range paths[2:] {
		t.Run(p.name+"/get", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, p.path, nil)
			req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
			rec := httptest.NewRecorder()
			p.handler(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s admin 会话应 200，实际 %d body=%s", p.path, rec.Code, rec.Body.String())
			}
		})
	}
}
