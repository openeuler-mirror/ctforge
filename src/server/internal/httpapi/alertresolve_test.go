package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// TestAlertResolveScopedToGrant 告警处置必须按机器级 scope 校验。
// 此前 requirePerm 只传 PermAlert（agentID 空传）——perms.Check 在
// agentID 为空时忽略 scope：受限授权用户（PermAlert 仅授权 my-host）
// 在列表里看不到 other-host 的告警（handleAlerts 已按 visibleAgentSet
// 过滤），却能 POST /api/alerts/other-host/* 盲 resolve 任意主机的告警。
// 与同文件 handleUninstallDecide 的约定一致：路径里的 agentID 传给
// requirePerm 做机器级判定。
func TestAlertResolveScopedToGrant(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("scoped-op", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	// 仅授权 my-host 的告警处置权
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "scoped-op",
		Permissions: []string{perms.PermAlert},
		Scope:       perms.MachineScope{Agents: []string{"my-host"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}

	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "my-host", Hostname: "mine", IP: "10.0.0.1"})
	st.Register(&store.Agent{AgentID: "other-host", Hostname: "other", IP: "10.0.0.2"})
	st.AddAlert(&store.Alert{AgentID: "my-host", Kind: "cpu_high", Level: "warn"})
	st.AddAlert(&store.Alert{AgentID: "other-host", Kind: "cpu_high", Level: "warn"})

	s := &Server{st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "scoped-op", Role: auth.RoleOperator}

	// 对照（在 resolve 之前查，避免处置后告警被 resolved 过滤）：
	// 同一用户在告警列表里本就看不到 other-host 的告警（handleAlerts
	// 按 visibleAgentSet 过滤）——处置能力不应宽于可见性
	req := httptest.NewRequest(http.MethodGet, "/api/alerts", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleAlerts(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("告警列表应 200，实际 %d", rec.Code)
	}
	var resp struct {
		Data []*store.Alert `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, a := range resp.Data {
		if a.AgentID != "my-host" {
			t.Fatalf("受限用户的告警列表不应包含范围外主机，发现 %s", a.AgentID)
		}
	}
	if len(resp.Data) == 0 {
		t.Fatal("告警列表应包含范围内主机的告警")
	}

	doResolve := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleAlertResolve(rec, req)
		return rec
	}

	// 范围内主机：200（修复前后都通过，守卫既有能力）
	if rec := doResolve("/api/alerts/my-host/cpu_high"); rec.Code != http.StatusOK {
		t.Fatalf("授权范围内主机 resolve 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	// 范围外主机：403——旧代码此处 200（盲 resolve 泄洞）
	if rec := doResolve("/api/alerts/other-host/cpu_high"); rec.Code != http.StatusForbidden {
		t.Fatalf("授权范围外主机 resolve 应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// TestAlertResolveAdminBypassesScope admin 无可见集合（nil=全量）：
// 机器级校验不影响 admin 处置任意主机的告警。
func TestAlertResolveAdminBypassesScope(t *testing.T) {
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
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "any-host", Hostname: "any", IP: "10.0.0.1"})
	st.AddAlert(&store.Alert{AgentID: "any-host", Kind: "disk_full", Level: "critical"})

	s := &Server{st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}
	req := httptest.NewRequest(http.MethodPost, "/api/alerts/any-host/disk_full", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleAlertResolve(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin 处置任意主机告警应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}
