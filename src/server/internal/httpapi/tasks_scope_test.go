package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/history"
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

// doTaskRecordsGet 读取任务执行记录
func doTaskRecordsGet(s *Server, sess *auth.Session) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/records", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleTaskRecords(rec, req)
	return rec
}

// waitForTaskRecords 轮询等待执行记录条数达标（RunNow 异步执行）
func waitForTaskRecords(t *testing.T, s *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(s.tasks.Records(0)) >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("执行记录未生成: 期望 %d 实际 %d", want, len(s.tasks.Records(0)))
}

// TestTaskRecordsBindMachineScope 任务执行记录按用户可见主机集合过滤：
// 记录的 Stdout/Stderr 是命令在目标主机上的输出，此前 /api/tasks/records
// 与值班摘要（collectDutyData）都不过滤——仅授权 h1 的用户可读 h2 上
// 命令的完整输出（可能含敏感内容）；AgentID=="*"（空目标任务的执行
// 扇出）也与全部主机相关，仅不受限用户可见。
func TestTaskRecordsBindMachineScope(t *testing.T) {
	s, op1, _, opAll := newTasksScopeTestServer(t)
	hm, err := history.NewManager(filepath.Join(t.TempDir(), "hist.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	s.hist = hm

	// stub runner：按 agent 生成可辨识输出
	s.tasks.SetRunner(func(aid, command string, timeoutSec int) (bool, int, string, string, int64, bool, error) {
		return true, 0, "out-" + aid, "", 5, false, nil
	})

	// opAll（全量范围）建混合任务（h1+h2）与空目标任务并触发——
	// 生成 3 条记录：pf-h1、pf-h2、*
	rec := doTasksPost(s, opAll, `{"name":"mix","cron":"*/5 * * * *","command":"echo hi","agents":["pf-h1","pf-h2"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("全量范围用户建混合任务应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data tasks.Task `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析创建响应: %v", err)
	}
	mixID := resp.Data.ID
	rec = doTasksPost(s, opAll, `{"name":"fan","cron":"*/5 * * * *","command":"echo hi"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("全量范围用户建空目标任务应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析创建响应: %v", err)
	}
	fanID := resp.Data.ID
	for _, id := range []string{mixID, fanID} {
		rec = doTaskByID(s, opAll, http.MethodPost, "/api/tasks/"+id+"/run", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("触发任务应 200，实际 %d body=%s", rec.Code, rec.Body.String())
		}
	}
	waitForTaskRecords(t, s, 3)

	// op1 读记录：只应见 pf-h1（无 pf-h2、无 *）
	rec = doTaskRecordsGet(s, op1)
	if rec.Code != http.StatusOK {
		t.Fatalf("读记录应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Data []*tasks.RunRecord `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("解析记录响应: %v", err)
	}
	if len(list.Data) == 0 {
		t.Fatal("op1 应看到范围内（pf-h1）记录")
	}
	for _, r := range list.Data {
		if r.AgentID != "pf-h1" {
			t.Fatalf("op1 读到范围外记录: agent=%s task=%s", r.AgentID, r.TaskName)
		}
	}

	// op1 的值班摘要：Tasks 同口径过滤（无 h2 记录、无 * 记录）
	d := s.collectDutyData(op1, 24*time.Hour)
	if d.TaskTotal != len(list.Data) {
		t.Fatalf("值班摘要任务计数应与过滤后记录一致: %d vs %d", d.TaskTotal, len(list.Data))
	}
	for _, tb := range d.Tasks {
		if tb.Host != "h1" {
			t.Fatalf("值班摘要含范围外主机任务: %+v", tb)
		}
	}

	// opAll（不受限）读记录：3 条全见（含 * 扇出记录）
	rec = doTaskRecordsGet(s, opAll)
	if rec.Code != http.StatusOK {
		t.Fatalf("读记录应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	list.Data = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("解析记录响应: %v", err)
	}
	if len(list.Data) != 3 {
		t.Fatalf("不受限用户应见全部 3 条记录，实际 %d", len(list.Data))
	}
}
