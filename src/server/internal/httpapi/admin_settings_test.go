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

// TestSettingsGetRequiresManagePerm 系统设置的 GET 与 PUT 必须同门
// （菜单 perm: system.all）。此前仅 PUT 校验，GET 对任何已登录会话
// 直接放行——viewer 也能读到 auto_approve 准入策略开关，向无关角色
// 暴露安全态势；同族 handleNotifyConfig / handleDeployConfig 均在
// 函数顶对双方法统一校验，本 handler 对齐。
func TestSettingsGetRequiresManagePerm(t *testing.T) {
	st := store.New(t.TempDir())
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	// 只建非 admin 账户：NewManager 自动创建 admin，重复创建会撞"用户名已存在"
	if err := authMgr.CreateAccount("viewer", "passwd123", auth.RoleViewer, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{st: st, auth: authMgr, perms: permsMgr, settings: store.NewSettings("")}

	// viewer GET → 必须拒绝（HEAD 上无门直接 200 泄露 auto_approve）
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession,
		&auth.Session{Username: "viewer", Role: auth.RoleViewer}))
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer 读系统设置应 403（此前 GET 无权限门泄露 auto_approve），实际 %d body=%s",
			rec.Code, rec.Body.String())
	}

	// admin GET → 正常返回开关值（防过紧：管理面必须可读）
	adminReq := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	adminReq = adminReq.WithContext(context.WithValue(adminReq.Context(), ctxSession,
		&auth.Session{Username: "admin", Role: auth.RoleAdmin}))
	adminRec := httptest.NewRecorder()
	s.handleSettings(adminRec, adminReq)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin 读系统设置应 200，实际 %d body=%s",
			adminRec.Code, adminRec.Body.String())
	}
	var resp struct {
		Data struct {
			AutoApprove bool `json:"auto_approve"`
		} `json:"data"`
	}
	if err := json.Unmarshal(adminRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败: %v body=%s", err, adminRec.Body.String())
	}
}
