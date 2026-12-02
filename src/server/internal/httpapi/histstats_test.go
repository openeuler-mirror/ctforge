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
	"ctforge/server/internal/store"
)

// TestHistoryStatsVisibility 非空 agent_id 且无可见性 → 403（既有行为，
// 回归保护）。受限用户查他人主机统计：hasPerm(agent.view, id) 在
// 默认策略下走 agentVisible，不可见主机必须拒绝。
func TestHistoryStatsDeniedInvisibleAgent(t *testing.T) {
	hm, err := history.NewManager(filepath.Join(t.TempDir(), "history.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "lab-host", Hostname: "lab", IP: "10.0.0.2"})
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("viewer", "passwd123", auth.RoleViewer, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{hist: hm, st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "viewer", Role: auth.RoleViewer}

	// 受限用户查不可见主机的统计 → 403（hasPerm 默认策略含可见性）
	req := httptest.NewRequest(http.MethodGet, "/api/history/stats?agent_id=lab-host&hours=24", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleHistoryStats(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("受限用户查不可见主机统计应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// TestHistoryStatsAggregateLimitedToVisibleAgents 空参聚合统计必须按
// 会话可见集合隔离：受限用户只看到可见主机的事件计数。此前空参路径
// 无可见性过滤——不可见主机的上下线次数/离线时长/延迟全部泄进聚合
// 结果（同一 handler 的指定 agent_id 路径有 hasPerm 可见性判定，
// handleHistory 的事件列表也早已按 visibleAgentSet 过滤，唯独聚合
// 统计漏了）。
func TestHistoryStatsAggregateLimitedToVisibleAgents(t *testing.T) {
	hm, err := history.NewManager(filepath.Join(t.TempDir(), "history.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	hm.Record(&history.Event{AgentID: "my-host", Kind: "online", LatencyMs: 3})
	hm.Record(&history.Event{AgentID: "my-host", Kind: "offline"})
	hm.Record(&history.Event{AgentID: "secret-host", Kind: "online", LatencyMs: 1})
	hm.Record(&history.Event{AgentID: "secret-host", Kind: "offline"})
	if err := hm.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	st := store.New(t.TempDir())
	// 两台已注册主机；my-host 的资产责任人 = viewer（可见），secret-host 默认 admin（不可见）
	st.Register(&store.Agent{AgentID: "my-host", Hostname: "mine", IP: "10.0.0.1"})
	st.Register(&store.Agent{AgentID: "secret-host", Hostname: "secret", IP: "10.0.0.2"})
	st.SetAsset("my-host", &store.AssetInfo{Owner: "viewer"})

	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("viewer", "passwd123", auth.RoleViewer, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{hist: hm, st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "viewer", Role: auth.RoleViewer}

	req := httptest.NewRequest(http.MethodGet, "/api/history/stats?hours=24", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleHistoryStats(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("聚合统计应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data struct {
			OnlineCount  int `json:"online_count"`
			OfflineCount int `json:"offline_count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// 只统计可见主机 my-host：1 上线 + 1 下线。旧代码无过滤时是 2+2
	// （secret-host 的事件也计入）。
	if resp.Data.OnlineCount != 1 || resp.Data.OfflineCount != 1 {
		t.Fatalf("受限用户的聚合统计应只含可见主机（online=1 offline=1），实际 online=%d offline=%d（不可见主机事件泄入）",
			resp.Data.OnlineCount, resp.Data.OfflineCount)
	}

	// admin 无可见集合（nil=全量）：两台主机的事件都计入
	adminSess := &auth.Session{Username: "admin", Role: auth.RoleAdmin}
	req = httptest.NewRequest(http.MethodGet, "/api/history/stats?hours=24", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, adminSess))
	rec = httptest.NewRecorder()
	s.handleHistoryStats(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Data.OnlineCount != 2 || resp.Data.OfflineCount != 2 {
		t.Fatalf("admin 聚合统计应全量（online=2 offline=2），实际 online=%d offline=%d",
			resp.Data.OnlineCount, resp.Data.OfflineCount)
	}
}
