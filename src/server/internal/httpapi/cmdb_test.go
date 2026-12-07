package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// newCmdbTestServer 最小可测构造：perms 置 nil（hasPerm 兜底放行），
// 注册一台主机，admin 会话直接调 handler
func newCmdbTestServer(t *testing.T) (*Server, *auth.Session) {
	t.Helper()
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "h1", Hostname: "host1", IP: "10.0.0.1"})
	s := &Server{st: st, auth: authMgr}
	return s, &auth.Session{Username: "admin", Role: auth.RoleAdmin}
}

func doCmdbPut(s *Server, sess *auth.Session, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleCMDBByAgent(rec, req)
	return rec
}

// TestCmdbProjectArchTierMerge：PUT 合并语义——未提供的字段保留存量，
// project/arch_tier 与既有字段走同一条合并路径
func TestCmdbProjectArchTierMerge(t *testing.T) {
	s, sess := newCmdbTestServer(t)

	// 首次登记：部门 + 项目 + 架构层级
	rec := doCmdbPut(s, sess, "/api/cmdb/h1",
		`{"department":"基础平台部","project":"ctforge","arch_tier":"逻辑层"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("首次登记应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	a := s.st.GetAsset("h1")
	if a == nil || a.Department != "基础平台部" || a.Project != "ctforge" || a.ArchTier != "逻辑层" {
		t.Fatalf("登记后字段不符: %+v", a)
	}

	// 部分更新：只改项目——部门与架构层级必须原样保留
	rec = doCmdbPut(s, sess, "/api/cmdb/h1", `{"project":"tdesign"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("部分更新应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	a = s.st.GetAsset("h1")
	if a.Project != "tdesign" {
		t.Fatalf("项目未更新: %+v", a)
	}
	if a.Department != "基础平台部" || a.ArchTier != "逻辑层" {
		t.Fatalf("未提供的字段被清空（违反合并语义）: %+v", a)
	}

	// 列表行回显两字段（连同既有字段）
	req := httptest.NewRequest(http.MethodGet, "/api/cmdb", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec2 := httptest.NewRecorder()
	s.handleCMDB(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("列表应 200，实际 %d", rec2.Code)
	}
	var resp struct {
		Data []struct {
			AgentID  string `json:"agent_id"`
			Arch     string `json:"arch"`      // CPU 架构（agent 上报）
			Project  string `json:"project"`   // 所属项目（asset）
			ArchTier string `json:"arch_tier"` // 业务架构层级（asset）
		} `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("应 1 行，实际 %d", len(resp.Data))
	}
	row := resp.Data[0]
	if row.Project != "tdesign" || row.ArchTier != "逻辑层" {
		t.Fatalf("列表行未回显 asset 字段: %+v", row)
	}
}

// TestCmdbPutBindsMachineScope：PUT 的权限校验必须绑定目标主机——
// system.cmdb 按机器范围授权的运维者，改范围外主机的资产信息必须 403。
// 回归锚点：曾用 requirePerm(perm, "") 只查权限点不查范围，越权可写；
// GET 列表做可见性隔离而 PUT 不做，读写两侧不对称。
func TestCmdbPutBindsMachineScope(t *testing.T) {
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "h1", Hostname: "host1", IP: "10.0.0.1"})
	st.Register(&store.Agent{AgentID: "h2", Hostname: "host2", IP: "10.0.0.2"})
	s := &Server{st: st, auth: authMgr, perms: permsMgr}

	// op1：持有 system.cmdb，但机器范围仅 h1
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "op1",
		Permissions: []string{perms.PermCMDB},
		Scope:       perms.MachineScope{Agents: []string{"h1"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	sess := &auth.Session{Username: "op1", Role: auth.RoleOperator}

	// 范围内主机：放行
	rec := doCmdbPut(s, sess, "/api/cmdb/h1", `{"env":"生产"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("范围内主机应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 范围外主机：必须 403，不得写入
	rec = doCmdbPut(s, sess, "/api/cmdb/h2", `{"env":"生产"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("范围外主机应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if a := s.st.GetAsset("h2"); a != nil && a.Env != "" {
		t.Fatalf("越权写入已生效，资产被篡改: %+v", a)
	}
}

// TestAccountDeleteClearsAssetOwner 删除账户必须级联清理资产责任人引用：
// PUT 时校验"责任人须为存在且启用的账户"，但删除侧若不回收，资产悬挂
// 已删用户名——CMDB 列表展示幽灵责任人，且同名新账户重建时静默继承
// 全部遗产资产。与删除部门清 OrgID（ClearOrgRefs）对称。
func TestAccountDeleteClearsAssetOwner(t *testing.T) {
	s, sess := newCmdbTestServer(t)

	// 建 alice 并登记为 h1 责任人
	if err := s.auth.CreateAccount("alice", "pass123", auth.RoleViewer, "alice", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	rec := doCmdbPut(s, sess, "/api/cmdb/h1", `{"owner":"alice"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("登记责任人应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if a := s.st.GetAsset("h1"); a == nil || a.Owner != "alice" {
		t.Fatalf("登记后责任人不符: %+v", a)
	}

	// 删除账户 alice
	req := httptest.NewRequest(http.MethodDelete, "/api/accounts/alice", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec2 := httptest.NewRecorder()
	s.handleAccountByName(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("删除账户应 200，实际 %d body=%s", rec2.Code, rec2.Body.String())
	}

	// 责任人必须已级联清空（回落 admin），不得悬挂已删用户名
	if a := s.st.GetAsset("h1"); a == nil || a.Owner != "" {
		t.Fatalf("删除账户后资产责任人仍悬挂已删用户: %+v", a)
	}
	req3 := httptest.NewRequest(http.MethodGet, "/api/cmdb", nil)
	req3 = req3.WithContext(context.WithValue(req3.Context(), ctxSession, sess))
	rec3 := httptest.NewRecorder()
	s.handleCMDB(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("列表应 200，实际 %d", rec3.Code)
	}
	var resp struct {
		Data []struct {
			Owner string `json:"owner"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Data) != 1 || resp.Data[0].Owner != "admin" {
		t.Fatalf("列表责任人应为 admin（默认回落），实际 %+v", resp.Data)
	}
}
