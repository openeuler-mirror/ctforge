package httpapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/captcha"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// newRBACRouteTestServer 装配真实路由层（mux + routes()）并返回真实
// 登录 token：权限语义必须经完整路由链验证——路由层角色门（withAuth
// 先 requireAuth 再 requireRole）与 handler 内部的 requirePerm 精细门
// 叠加时，只有全链测试才能发现「路由层粗门把细门永远挡死」的矛盾。
func newRBACRouteTestServer(t *testing.T) (*Server, string, string) {
	t.Helper()
	st := store.New(t.TempDir())
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	// 运维角色 + 显式 system.accounts / system.group 授权：
	// RBAC 语义下这就是合法的账户/分组管理员（非 admin 角色）
	if err := authMgr.CreateAccount("opboss", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if err := authMgr.CreateAccount("plainop", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "opboss",
		Permissions: []string{perms.PermAccounts, perms.PermGroup},
		Scope:       perms.MachineScope{All: true},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	s := &Server{st: st, auth: authMgr, perms: permsMgr, settings: store.NewSettings(""), captcha: captcha.NewManager()}
	s.mux = http.NewServeMux()
	s.routes()
	// 生产链路里 requireAuth 只认 s.auth.Verify 能认可的真实 token。
	// 登录端点带校验码（图像识别），测试改为直接调 auth.Login 取
	// 同源 token —— Verify 认的是 Login 签发的会话，语义等价。
	login := func(u string) string {
		sess, err := authMgr.Login(u, "passwd123", "test", "test")
		if err != nil {
			t.Fatalf("login %s: %v", u, err)
		}
		return sess.Token
	}
	return s, login("opboss"), login("plainop")
}

func serveRBAC(s *Server, token, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	return rec
}

// TestRBACRouteGateHonorsPermPoints：RBAC 授予非 admin 用户
// system.accounts / system.group 后，账户与授权管理面必须可达——
// 路由层不得再用纯角色门（RoleAdmin）把这些精细门挡死。
func TestRBACRouteGateHonorsPermPoints(t *testing.T) {
	s, grantedToken, plainToken := newRBACRouteTestServer(t)

	for _, tc := range []struct {
		path string
		desc string
	}{
		{"/api/grants", "授权列表"},
		{"/api/accounts", "账户列表"},
		{"/api/group-grants", "组授权列表"},
		{"/api/user-groups", "用户组列表"},
		{"/api/groups", "主机分组列表"},
		{"/api/orgs", "组织架构列表"},
	} {
		if rec := serveRBAC(s, grantedToken, http.MethodGet, tc.path); rec.Code != http.StatusOK {
			t.Fatalf("%s：带 system.accounts/system.group 授权的运维应 200，实际 %d body=%s", tc.desc, rec.Code, rec.Body.String())
		}
	}

	// 未授权的运维（plainop）：写路径必须仍被内部 requirePerm 拦下（403）——
	// 路由层放宽后细门是唯一防线，此处证明细门真实生效。
	if rec := serveRBAC(s, plainToken, http.MethodPost, "/api/user-groups"); rec.Code != http.StatusForbidden {
		t.Fatalf("无授权用户的写路径应 403（内部 requirePerm 生效），实际 %d body=%s", rec.Code, rec.Body.String())
	}
	// 无授权的运维读列表（登录即可读的引用数据）可达
	if rec := serveRBAC(s, plainToken, http.MethodGet, "/api/user-groups"); rec.Code != http.StatusOK {
		t.Fatalf("无授权用户读用户组列表应 200（登录即可读），实际 %d body=%s", rec.Code, rec.Body.String())
	}
}
