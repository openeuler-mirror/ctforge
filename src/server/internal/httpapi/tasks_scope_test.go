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
	"ctforge/server/internal/tasks"
)

// newTasksScopeTestServer 任务机器范围测试的最小构造：perms 授权
// op1 仅 pf-h1、op2 仅 pf-h2、op3 全量（Scope.All）。
func newTasksScopeTestServer(t *testing.T) (*Server, *auth.Session, *auth.Session, *auth.Session) {
	t.Helper()
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "pf-h1", Hostname: "h1", IP: "10.0.0.1"})
	st.Register(&store.Agent{AgentID: "pf-h2", Hostname: "h2", IP: "10.0.0.2"})
	for _, g := range []*perms.Grant{
		{Username: "op1", Permissions: []string{perms.PermTask}, Scope: perms.MachineScope{Agents: []string{"pf-h1"}}},
		{Username: "op2", Permissions: []string{perms.PermTask}, Scope: perms.MachineScope{Agents: []string{"pf-h2"}}},
		{Username: "op3", Permissions: []string{perms.PermTask}, Scope: perms.MachineScope{All: true}},
	} {
		if err := permsMgr.UpsertGrant(g); err != nil {
			t.Fatalf("UpsertGrant %s: %v", g.Username, err)
		}
	}
	tasksMgr, err := tasks.NewManager(filepath.Join(t.TempDir(), "tasks.json"))
	if err != nil {
		t.Fatalf("tasks.NewManager: %v", err)
	}
	s := &Server{st: st, auth: authMgr, perms: permsMgr, tasks: tasksMgr}
	return s,
		&auth.Session{Username: "op1", Role: auth.RoleOperator},
		&auth.Session{Username: "op2", Role: auth.RoleOperator},
		&auth.Session{Username: "op3", Role: auth.RoleOperator}
}

func doTasksPost(s *Server, sess *auth.Session, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleTasks(rec, req)
	return rec
}

func doTaskByID(s *Server, sess *auth.Session, method, path string, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleTaskByID(rec, req)
	return rec
}

// TestTasksBindMachineScope 定时任务按机器范围绑定授权（r198 portfwd
// 同族）：任务端点只查空目标 requirePerm——任意 scope 有授权即过，
// 而任务在目标主机上执行命令（空 agents 更是执行时解析为全部在线
// 主机），目标越权即命令执行越权。create/update/run/delete 四路
// 必须对目标列表精确校验。
func TestTasksBindMachineScope(t *testing.T) {
	s, op1, op2, opAll := newTasksScopeTestServer(t)

	// op1 越权建任务（目标 h2）：必须 403
	rec := doTasksPost(s, op1, `{"name":"t1","cron":"*/5 * * * *","command":"echo hi","agents":["pf-h2"]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("范围外主机建任务应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op1 空目标建任务（执行时＝全部在线主机）：必须 403
	rec = doTasksPost(s, op1, `{"name":"t2","cron":"*/5 * * * *","command":"echo hi"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("空目标（全部主机）建任务应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op1 范围内建任务（目标 h1）：放行
	rec = doTasksPost(s, op1, `{"name":"t3","cron":"*/5 * * * *","command":"echo hi","agents":["pf-h1"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("范围内主机建任务应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data tasks.Task `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析创建响应: %v", err)
	}
	taskID := resp.Data.ID
	if taskID == "" {
		t.Fatalf("创建响应缺少任务 ID: %s", rec.Body.String())
	}

	// op1 把自己的任务改指 h2：必须 403
	rec = doTaskByID(s, op1, http.MethodPut, "/api/tasks/"+taskID, `{"agents":["pf-h2"]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("改指范围外主机应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op2 触发 op1 的 h1 任务：必须 403（触发即执行）
	rec = doTaskByID(s, op2, http.MethodPost, "/api/tasks/"+taskID+"/run", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("范围外用户触发任务应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op2 删除 op1 的任务：必须 403
	rec = doTaskByID(s, op2, http.MethodDelete, "/api/tasks/"+taskID, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("范围外用户删任务应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op1 删除自己的任务：放行
	rec = doTaskByID(s, op1, http.MethodDelete, "/api/tasks/"+taskID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("范围内用户删自己的任务应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// opAll（Scope.All）空目标建任务：放行
	rec = doTasksPost(s, opAll, `{"name":"t9","cron":"*/5 * * * *","command":"echo hi"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("全量范围用户建空目标任务应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}
