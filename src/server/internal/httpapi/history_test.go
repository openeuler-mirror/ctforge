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

// TestHandleHistorySpendsFetchQuotaOnVisibleHosts /api/history 聚合路径的
// fetch 配额必须只花在可见主机。旧实现先 List(agentID, limit) 再在 handler
// 里按可见集过滤：List 尾向取「最新 limit 条」不看可见性，窗口内不可见
// 主机刷满配额时可见主机的事件整批被挤出 fetch 结果——受限用户的历史
// 列表里可见主机凭空消失（与值班摘要事件段同款缺陷，聚合路径同修）。
// 修复＝改走 ListVisible，可见集在锁内遍历中生效，配额只花在可见主机。
// 构造：可见主机 1 条事件最先记录（切片最旧位）＋不可见主机 250 条后
// 记录——默认 limit=200 的 newest-200 全是 no-see。旧实现：受限用户
// 拿到空列表；修复树：恰 1 条 can-see。admin（可见集 nil）非回归：
// 照常拿到 200 条。
func TestHandleHistorySpendsFetchQuotaOnVisibleHosts(t *testing.T) {
	dir := t.TempDir()
	hm, err := history.NewManager(filepath.Join(dir, "history.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	st := store.New(dir)
	st.Register(&store.Agent{AgentID: "can-see", Hostname: "can-see", IP: "10.0.0.1", Approval: "approved"})
	st.Register(&store.Agent{AgentID: "no-see", Hostname: "no-see", IP: "10.0.0.2", Approval: "approved"})
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("rootadmin", "pw-test", auth.RoleAdmin, "", "test"); err != nil {
		t.Fatalf("CreateAccount rootadmin: %v", err)
	}
	if err := authMgr.CreateAccount("restricted", "pw-test", auth.RoleOperator, "", "test"); err != nil {
		t.Fatalf("CreateAccount restricted: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(dir, "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	// restricted 有授权配置（hasPerm 走严格判定）但 scope 只含 can-see——
	// no-see 不在可见集
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "restricted",
		Permissions: []string{perms.PermAgentView},
		Scope:       perms.MachineScope{Agents: []string{"can-see"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	s := &Server{hist: hm, st: st, auth: authMgr, perms: permsMgr}

	// can-see 最先记录（切片最旧位）；no-see 250 条后记录（更新）。
	// Record 自盖时间戳，记录先后即新旧顺序。
	hm.Record(&history.Event{AgentID: "can-see", Hostname: "can-see", Kind: "online"})
	for i := 0; i < 250; i++ {
		hm.Record(&history.Event{AgentID: "no-see", Hostname: "no-see", Kind: "offline"})
	}
	// 收口 Record 触发的异步落盘：在途 saveAsync 会与 t.TempDir 的
	// RemoveAll 竞争（"directory not empty" 假 FAIL）。
	if err := hm.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	list := func(sess *auth.Session) []*history.Event {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/history", nil)
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleHistory(rec, req)
		var out struct {
			Code int              `json:"code"`
			Data []*history.Event `json:"data"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v body=%s", err, rec.Body.String())
		}
		if rec.Code != http.StatusOK || out.Code != 0 {
			t.Fatalf("GET /api/history 应 200（code=0），实际 %d code=%d body=%s", rec.Code, out.Code, rec.Body.String())
		}
		return out.Data
	}

	// 非回归：admin 可见集 nil，行为与 List 一致——250 条 no-see 中
	// newest-200 照常返回（两树同形）
	adm := list(&auth.Session{Username: "rootadmin", Role: auth.RoleAdmin})
	if len(adm) != 200 {
		t.Fatalf("admin 应拿到默认 limit=200 条事件，实际 %d", len(adm)) // both trees
	}

	// 受限用户：配额只花在可见主机——恰 1 条 can-see
	rest := list(&auth.Session{Username: "restricted", Role: auth.RoleOperator})
	if len(rest) != 1 {
		t.Fatalf("受限用户的历史列表应恰含可见主机的 1 条事件，实际 %d 条——默认 limit=200 被不可见主机刷满，可见主机事件被挤出 fetch 结果（fetch 后过滤救不回没取到的数据）", len(rest)) // RED on HEAD
	}
	if rest[0].AgentID != "can-see" {
		t.Fatalf("事件应属于可见主机 can-see，实际 %s", rest[0].AgentID) // RED on HEAD
	}
}
