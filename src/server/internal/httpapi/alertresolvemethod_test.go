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

// TestAlertResolveRejectsUnsafeVerbs 锁定告警处置端点的方法门：
// /api/alerts/{agentID}/{kind} 是状态变更端点（ResolveAlert 写 store +
// 审计），前端唯一消费者用 POST（/alerts/{id}/{kind}/resolve）。handler
// 此前没有任何方法引用——GET 即触发处置，违反 RFC 9110 安全方法语义。
// 本测试要求：GET/PUT/DELETE 一律 405（code 40500）且不改变告警状态；
// POST 行为不变（200 ok:true，告警转为已解决）。
func TestAlertResolveRejectsUnsafeVerbs(t *testing.T) {
	st := store.New(t.TempDir())
	st.Register(&store.Agent{
		AgentID:  "lab-host",
		Hostname: "lab",
		IP:       "10.0.0.2",
		Approval: "approved",
		Online:   true,
	})
	st.AddAlert(&store.Alert{
		ID: "a1", AgentID: "lab-host", Kind: "cpu_high",
		Level: "warn", Title: "cpu high", CreatedAt: 1,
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
	s := &Server{st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}

	unresolved := func() int {
		n := 0
		for _, al := range st.AllAlerts(false) {
			if al.AgentID == "lab-host" && al.Kind == "cpu_high" {
				n++
			}
		}
		return n
	}

	// 安全方法不得触发状态变更：GET/PUT/DELETE 一律 40500，且告警状态不变。
	for _, v := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		t.Run(v, func(t *testing.T) {
			before := unresolved()
			req := httptest.NewRequest(v, "/api/alerts/lab-host/cpu_high/resolve", nil)
			req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
			rec := httptest.NewRecorder()
			s.handleAlertResolve(rec, req)
			var resp struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
				rec.Code != http.StatusMethodNotAllowed || resp.Code != 40500 {
				t.Fatalf("%s 必须被方法门拒绝：want HTTP 405/code 40500，实际 HTTP %d body=%s",
					v, rec.Code, rec.Body.String())
			}
			if unresolved() != before {
				t.Fatalf("%s 被拒绝后告警状态不得变化（未解决数 %d -> %d）",
					v, before, unresolved())
			}
		})
	}

	// POST 行为锁：前端契约不变——处置成功，告警转为已解决。
	t.Run(http.MethodPost, func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/alerts/lab-host/cpu_high/resolve", nil)
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleAlertResolve(rec, req)
		var resp struct {
			Code int `json:"code"`
			Data struct {
				OK bool `json:"ok"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
			rec.Code != http.StatusOK || !resp.Data.OK {
			t.Fatalf("POST 处置应 200/ok:true，实际 HTTP %d body=%s", rec.Code, rec.Body.String())
		}
		if unresolved() != 0 {
			t.Fatalf("POST 处置后告警应已解决，剩余未解决 %d", unresolved())
		}
	})
}
