package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// TestAccountSelfGuard 禁止对「当前登录账户」自删/自禁：
// 唯一管理员自删（或自禁）后系统不再有任何可登录的管理员，
// 只能落盘改存储文件自救。守卫按「调用者==目标」判定，删/禁
// 其他管理员必须仍然可行；自助改密必须不受影响。
func TestAccountSelfGuard(t *testing.T) {
	st := store.New(t.TempDir())
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	// 第二个管理员：证明守卫是自作用域，不是一刀切保护所有管理员
	if err := authMgr.CreateAccount("admin2", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{st: st, auth: authMgr, perms: permsMgr, settings: store.NewSettings("")}

	withSession := func(r *http.Request, u string) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), ctxSession,
			&auth.Session{Username: u, Role: auth.RoleAdmin}))
	}
	do := func(method, target, body, caller string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.handleAccountByName(rec, withSession(httptest.NewRequest(method, target, strings.NewReader(body)), caller))
		return rec
	}

	// 自删 → 400
	if rec := do(http.MethodDelete, "/api/accounts/admin2", "", "admin2"); rec.Code != http.StatusBadRequest {
		t.Fatalf("删除当前登录账户应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	// 自禁 → 400
	if rec := do(http.MethodPut, "/api/accounts/admin2", `{"disabled":true}`, "admin2"); rec.Code != http.StatusBadRequest {
		t.Fatalf("禁用当前登录账户应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 防过紧：其他管理员删/禁 admin2 必须仍可行
	if rec := do(http.MethodDelete, "/api/accounts/admin2", "", "admin"); rec.Code != http.StatusOK {
		t.Fatalf("其他管理员删除 admin2 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if err := authMgr.CreateAccount("admin2", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("重建 admin2: %v", err)
	}
	if rec := do(http.MethodPut, "/api/accounts/admin2", `{"disabled":true}`, "admin"); rec.Code != http.StatusOK {
		t.Fatalf("其他管理员禁用 admin2 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 防误伤合法自操作：自助改密放行（重置后用新密码重登即可，无锁死）
	if rec := do(http.MethodPut, "/api/accounts/admin2", `{"password":"newpass456"}`, "admin2"); rec.Code != http.StatusOK {
		t.Fatalf("自助改密应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}
