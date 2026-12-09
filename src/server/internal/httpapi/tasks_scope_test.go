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

// doTasksGet 读取任务定义列表
func doTasksGet(s *Server, sess *auth.Session) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleTasks(rec, req)
	return rec
}

// TestTaskListBindsMachineScope 任务定义列表按用户可见主机集合过滤：
// GET /api/tasks 此前返回全部任务定义——范围外主机的任务带着命令文本
// 与目标列表直接可见。整单规则：混合范围任务整体隐藏（部分展示既泄
// 漏隐藏主机 ID，又会被前端编辑表单的 PUT 回写静默改写定义）；空目标
// 任务仅不受限用户可见（与执行记录同规则）。
func TestTaskListBindsMachineScope(t *testing.T) {
	s, op1, _, opAll := newTasksScopeTestServer(t)

	// opAll 建四类任务：仅 h1、仅 h2、混合 h1+h2、空目标
	for name, agents := range map[string]string{
		"t-h1":  `["pf-h1"]`,
		"t-h2":  `["pf-h2"]`,
		"t-mix": `["pf-h1","pf-h2"]`,
		"t-fan": ``,
	} {
		body := `{"name":"` + name + `","cron":"*/5 * * * *","command":"echo hi"`
		if agents != "" {
			body += `,"agents":` + agents
		}
		body += `}`
		rec := doTasksPost(s, opAll, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("opAll 建任务 %s 应 200，实际 %d body=%s", name, rec.Code, rec.Body.String())
		}
	}

	// op1（可见集仅 pf-h1）读列表：只应见 t-h1——无 t-h2（范围外）、
	// 无 t-mix（混合范围整单隐藏）、无 t-fan（空目标仅不受限可见）
	rec := doTasksGet(s, op1)
	if rec.Code != http.StatusOK {
		t.Fatalf("读任务列表应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var tl struct {
		Data []*tasks.Task `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tl); err != nil {
		t.Fatalf("解析列表响应: %v", err)
	}
	if len(tl.Data) != 1 {
		names := []string{}
		for _, t := range tl.Data {
			names = append(names, t.Name)
		}
		t.Fatalf("op1 应只见 1 个任务（t-h1），实际 %d 个: %v", len(tl.Data), names)
	}
	if tl.Data[0].Name != "t-h1" {
		t.Fatalf("op1 可见任务应为 t-h1，实际 %s", tl.Data[0].Name)
	}

	// opAll（不受限）读列表：4 个全见
	rec = doTasksGet(s, opAll)
	if rec.Code != http.StatusOK {
		t.Fatalf("读任务列表应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	tl.Data = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &tl); err != nil {
		t.Fatalf("解析列表响应: %v", err)
	}
	if len(tl.Data) != 4 {
		t.Fatalf("不受限用户应见全部 4 个任务，实际 %d", len(tl.Data))
	}
}

// TestTaskUpdateKeepsEnabledWhenAbsent 部分更新不得静默禁用任务：
// Task.Enabled 是 bool，PUT {"name":"x"} 不带 enabled 解码后恒为 false，
// 此前直接覆盖存量——任务被无声禁用（前端表单/开关两条流程都带全量
// 或单字段 {enabled} 所以无感，纯 API 调用方一脚踩空）。缺省=保持存量，
// 显式 true/false 才变更。
func TestTaskUpdateKeepsEnabledWhenAbsent(t *testing.T) {
	s, op1, _, _ := newTasksScopeTestServer(t)
	rec := doTasksPost(s, op1, `{"name":"t-keep","cron":"*/5 * * * *","command":"echo hi","enabled":true,"agents":["pf-h1"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var id string
	for _, tk := range s.tasks.List() {
		if tk.Name == "t-keep" {
			id = tk.ID
		}
	}
	if id == "" {
		t.Fatal("创建后应能找到任务")
	}

	// 部分更新：只改名字，不带 enabled —— 启用态必须保持
	rec = doTaskByID(s, op1, http.MethodPut, "/api/tasks/"+id, `{"name":"t-keep-renamed"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	tk := s.findTask(id)
	if tk.Name != "t-keep-renamed" {
		t.Fatalf("名字应更新，实际 %q", tk.Name)
	}
	if !tk.Enabled {
		t.Fatal("PUT 不带 enabled 不得静默禁用任务（零值覆盖陷阱）")
	}

	// 显式开关语义不变：{"enabled":false} 禁用、{"enabled":true} 恢复
	if rec = doTaskByID(s, op1, http.MethodPut, "/api/tasks/"+id, `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("toggle off: %d %s", rec.Code, rec.Body.String())
	}
	if tk = s.findTask(id); tk.Enabled {
		t.Fatal("显式 false 应禁用任务")
	}
	if rec = doTaskByID(s, op1, http.MethodPut, "/api/tasks/"+id, `{"enabled":true}`); rec.Code != http.StatusOK {
		t.Fatalf("toggle on: %d %s", rec.Code, rec.Body.String())
	}
	if tk = s.findTask(id); !tk.Enabled {
		t.Fatal("显式 true 应恢复启用")
	}
}
