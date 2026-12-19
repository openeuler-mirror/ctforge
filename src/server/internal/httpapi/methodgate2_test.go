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
	"ctforge/server/internal/tasks"
)

// TestCtforgeRejectsNonPost 锁定 ctforge 子命令面的方法门。该面含内核模块
// 变更（insmod/rmmod/mod/ttl）与部署域读，前端 11 个调用全部使用 POST，
// 而分发器此前没有任何方法引用——裸 GET 即触发（含模块装载/卸载）。
// 本测试走无会话判别式：pristine 上 GET 命中权限门 40100；加门后命中
// 方法门 40500（method-first 顺序）。agent RPC 层不在本单元接线面内。
func TestCtforgeRejectsNonPost(t *testing.T) {
	s := &Server{}
	for _, v := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		t.Run(v, func(t *testing.T) {
			req := httptest.NewRequest(v, "/api/agents/lab-host/ctforge/lsmod", nil)
			rec := httptest.NewRecorder()
			s.handleCtforge(rec, req, "lab-host", "lsmod")
			var resp struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
				rec.Code != http.StatusMethodNotAllowed || resp.Code != 40500 {
				t.Fatalf("%s 必须被方法门拒绝：want HTTP 405/code 40500，实际 HTTP %d body=%s",
					v, rec.Code, rec.Body.String())
			}
		})
	}
}

// TestLogoutRejectsNonPost 锁定登出端点的方法门（行为级）：/api/auth/logout
// 使 token 失效，是状态变更端点；前端唯一消费者用 POST。GET 不得注销
// （405 且 token 存活）；POST 照常注销（前端契约两侧锁定）。
func TestLogoutRejectsNonPost(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("boss", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	s := &Server{auth: authMgr}
	login := func() string {
		sess, err := authMgr.Login("boss", "passwd123", "1.1.1.1", "test-ua")
		if err != nil {
			t.Fatalf("Login: %v", err)
		}
		return sess.Token
	}

	t.Run(http.MethodGet, func(t *testing.T) {
		token := login()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.handleLogout(rec, req)
		var resp struct {
			Code int `json:"code"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
			rec.Code != http.StatusMethodNotAllowed || resp.Code != 40500 {
			t.Fatalf("GET 登出必须被方法门拒绝：want HTTP 405/code 40500，实际 HTTP %d body=%s",
				rec.Code, rec.Body.String())
		}
		if _, valid := authMgr.Verify(token); !valid {
			t.Fatalf("GET 被拒绝后 token 必须存活")
		}
	})

	t.Run(http.MethodPost, func(t *testing.T) {
		token := login()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.handleLogout(rec, req)
		var resp struct {
			Code int    `json:"code"`
			Data struct {
				OK bool `json:"ok"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
			rec.Code != http.StatusOK || !resp.Data.OK {
			t.Fatalf("POST 登出应 200/ok:true，实际 HTTP %d body=%s", rec.Code, rec.Body.String())
		}
		if _, valid := authMgr.Verify(token); valid {
			t.Fatalf("POST 登出后 token 必须已失效")
		}
	})
}

// TestMeAndTaskRecordsRejectNonGet 锁定两个 GET-only 读端点的方法门：
// /api/auth/me（会话自省，Bearer 头）与 /api/tasks/records（任务记录，GET）。
// 非 GET 一律 405/40500；GET 行为不变（200）。
func TestMeAndTaskRecordsRejectNonGet(t *testing.T) {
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
	taskMgr, err := tasks.NewManager(filepath.Join(t.TempDir(), "tasks.json"))
	if err != nil {
		t.Fatalf("tasks.NewManager: %v", err)
	}
	s := &Server{auth: authMgr, perms: permsMgr, tasks: taskMgr}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}
	lsess, err := authMgr.Login("boss", "passwd123", "1.1.1.1", "test-ua")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	// /api/auth/me：Bearer 头鉴权
	t.Run("me", func(t *testing.T) {
		for _, v := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(v, "/api/auth/me", nil)
			req.Header.Set("Authorization", "Bearer "+lsess.Token)
			rec := httptest.NewRecorder()
			s.handleMe(rec, req)
			var resp struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
				rec.Code != http.StatusMethodNotAllowed || resp.Code != 40500 {
				t.Fatalf("%s /auth/me 必须被方法门拒绝：want HTTP 405/code 40500，实际 HTTP %d body=%s",
					v, rec.Code, rec.Body.String())
			}
		}
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+lsess.Token)
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /auth/me 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// /api/tasks/records：会话上下文鉴权
	t.Run("task-records", func(t *testing.T) {
		for _, v := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(v, "/api/tasks/records?limit=10", nil)
			req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
			rec := httptest.NewRecorder()
			s.handleTaskRecords(rec, req)
			var resp struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil ||
				rec.Code != http.StatusMethodNotAllowed || resp.Code != 40500 {
				t.Fatalf("%s /tasks/records 必须被方法门拒绝：want HTTP 405/code 40500，实际 HTTP %d body=%s",
					v, rec.Code, rec.Body.String())
			}
		}
		req := httptest.NewRequest(http.MethodGet, "/api/tasks/records?limit=10", nil)
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleTaskRecords(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /tasks/records 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
		}
	})
}
