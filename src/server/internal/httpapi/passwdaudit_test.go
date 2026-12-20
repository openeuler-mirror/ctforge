package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
)

// TestPasswordChangeAudited 自改密码必须记审计。
// 此前 handleChangePassword 不留任何审计条目：密码轮换是安全关键的凭据
// 变更，会话被劫持后攻击者改密固化访问权，审计页（管理员取证工具）却
// 看不到这次轮换。同类管理员侧改密（sys_user_passwd）与登录失败都有
// 审计，唯独自改密码零留痕。修复后成功与失败都记 passwd_change，失败
// 条目带原因（原密码错误＝有人在拿偷来的会话试探，也是安全信号）。
func TestPasswordChangeAudited(t *testing.T) {
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("auditor", "oldpass123", auth.RoleOperator, "", "test"); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := authMgr.Login("auditor", "oldpass123", "10.0.0.9", "test"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	s := &Server{auth: authMgr}

	// 成功路径：改密后审计页应有 passwd_change 成功条目
	drivePasswordChange := func(loginPwd, oldPwd, newPwd string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/password",
			strings.NewReader(`{"old_password":"`+oldPwd+`","new_password":"`+newPwd+`"}`))
		req.Header.Set("Authorization", "Bearer "+tokenFor(t, authMgr, "auditor", loginPwd))
		rec := httptest.NewRecorder()
		s.handleChangePassword(rec, req)
		return rec
	}

	rec := drivePasswordChange("oldpass123", "oldpass123", "newpass456")
	if rec.Code != http.StatusOK {
		t.Fatalf("改密应成功，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var success *auth.AuditEntry
	for _, e := range authMgr.Audit(20) {
		if e.Action == "passwd_change" {
			success = &e
			break
		}
	}
	if success == nil {
		t.Fatal("改密成功必须记审计（passwd_change）")
	}
	if success.User != "auditor" || success.Target != "auditor" || !success.OK {
		t.Fatalf("审计应为 auditor 的 passwd_change 成功条目，实际 %+v", success)
	}

	// 失败路径：原密码错误也必须记审计（ok=false，带原因）
	rec2 := drivePasswordChange("newpass456", "wrongpasswd", "whatever12")
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("错误原密码应 400，实际 %d", rec2.Code)
	}
	var failed *auth.AuditEntry
	for _, e := range authMgr.Audit(20) {
		if e.Action == "passwd_change" && !e.OK {
			failed = &e
			break
		}
	}
	if failed == nil {
		t.Fatal("改密失败必须记审计（ok=false 的 passwd_change）")
	}
	if failed.Detail == "" {
		t.Fatal("失败条目应带失败原因（原密码错误是安全信号）")
	}
}

// tokenFor 登录取真实 Bearer token（requireAuth 验签，不接受会话注入）。
func tokenFor(t *testing.T, m *auth.Manager, user, pwd string) string {
	t.Helper()
	sess, err := m.Login(user, pwd, "10.0.0.9", "test")
	if err != nil {
		t.Fatalf("Login for token: %v", err)
	}
	return sess.Token
}
