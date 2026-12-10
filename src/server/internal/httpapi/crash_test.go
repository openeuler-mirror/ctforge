package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/ai"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/crash"
	"ctforge/server/internal/monitor"
	"ctforge/server/internal/notify"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

func newCrashTestServer(t *testing.T) (*Server, *auth.Session, *auth.Session) {
	t.Helper()
	dir := t.TempDir()
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	if err := authMgr.CreateAccount("cboss", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if err := authMgr.CreateAccount("cview", "passwd123", auth.RoleViewer, "", ""); err != nil {
		t.Fatalf("CreateAccount viewer: %v", err)
	}
	sess, err := authMgr.Login("cboss", "passwd123", "127.0.0.1", "crash-test")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	viewerSess, err := authMgr.Login("cview", "passwd123", "127.0.0.1", "crash-test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(dir, "perms.json"))
	if err != nil {
		t.Fatalf("perms: %v", err)
	}
	st := store.New(dir)
	st.Register(&store.Agent{AgentID: "cr-host", Hostname: "cr", IP: "10.0.0.1", Approval: "approved"})
	kb, err := crash.NewManager(filepath.Join(dir, "crash_patterns.json"))
	if err != nil {
		t.Fatalf("crash kb: %v", err)
	}
	rm, _ := rules.NewManager(filepath.Join(dir, "rules.json"))
	s := &Server{
		st:      st,
		auth:    authMgr,
		perms:   permsMgr,
		engine:  monitor.NewEngine(st, rm, notify.NewSender()),
		agent:   agentconn.NewServer(st, "test-token"),
		crashKB: kb,
	}
	s.mux = http.NewServeMux()
	s.routes()
	return s, sess, viewerSess
}

func doCrashReq(s *Server, sess *auth.Session, method, path, body string) (*httptest.ResponseRecorder, *http.Request) {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	return httptest.NewRecorder(), req
}

func serveCrash(s *Server, sess *auth.Session, method, path, body string) *httptest.ResponseRecorder {
	rec, req := doCrashReq(s, sess, method, path, body)
	req.Header.Set("Authorization", "Bearer "+sess.Token)
	s.mux.ServeHTTP(rec, req)
	return rec
}

// TestCrashPatternsCRUDHTTP：知识库端点全链——列表含内置、创建自定义、
// 启停、改写、删除、内置保护与低角色拒绝。
func TestCrashPatternsCRUDHTTP(t *testing.T) {
	s, admin, viewer := newCrashTestServer(t)

	rec := serveCrash(s, admin, http.MethodGet, "/api/crash/patterns", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表应 200，实际 %d", rec.Code)
	}
	var list []crash.Pattern
	if err := json.Unmarshal(mustData(t, rec), &list); err != nil {
		t.Fatalf("列表解码: %v", err)
	}
	if len(list) < 10 {
		t.Fatalf("列表应包含全部内置模式，实际 %d", len(list))
	}

	// viewer 不能写
	rec = serveCrash(s, viewer, http.MethodPost, "/api/crash/patterns",
		`{"name":"x","severity":"info","keywords":["k"]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer 写入应 403，实际 %d", rec.Code)
	}

	// 创建自定义
	rec = serveCrash(s, admin, http.MethodPost, "/api/crash/patterns",
		`{"name":"自定义","severity":"warning","keywords":["boom"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("创建应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var created crash.Pattern
	if err := json.Unmarshal(mustData(t, rec), &created); err != nil {
		t.Fatalf("创建结果解码: %v", err)
	}
	if created.ID == "" || created.Builtin {
		t.Fatalf("创建结果异常: %+v", created)
	}

	// 非法载荷 400
	rec = serveCrash(s, admin, http.MethodPost, "/api/crash/patterns", `not-json`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法载荷应 400，实际 %d", rec.Code)
	}

	// 启停内置
	rec = serveCrash(s, admin, http.MethodPost, "/api/crash/patterns/kb-oom/disable", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("停用内置应 200，实际 %d", rec.Code)
	}
	rec = serveCrash(s, admin, http.MethodDelete, "/api/crash/patterns/kb-oom", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("删除内置应 400，实际 %d", rec.Code)
	}

	// 改写 + 删除自定义
	rec = serveCrash(s, admin, http.MethodPut, "/api/crash/patterns/"+created.ID,
		`{"name":"自定义v2","severity":"critical","keywords":["boom2"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("改写自定义应 200，实际 %d", rec.Code)
	}
	rec = serveCrash(s, admin, http.MethodDelete, "/api/crash/patterns/"+created.ID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("删除自定义应 200，实际 %d", rec.Code)
	}
}

// TestCrashMatchOfflineCache：agent 离线 + 缓存现场 → 匹配链路可用。
func TestCrashMatchOfflineCache(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)
	payload := proto.MustPayload(&proto.CrashLogResult{
		Kernel:      "5.10.0-crash",
		CollectedAt: 1700000000000,
		Entries: []proto.CrashLogEntry{{
			Source:  "journal_prev",
			Panic:   "Kernel panic - not syncing: Attempted to kill init",
			Frames:  []proto.CrashFrame{{Func: "do_exit", Raw: "do_exit+0x1/0x2"}},
			Events:  []proto.CrashEvent{{Kind: "oom", Line: "Out of memory: Killed process 1 (init)"}},
			RawTail: "Out of memory: Killed process 1 (init)\nKernel panic - not syncing: Attempted to kill init",
		}},
	})
	s.st.CacheCrashLog("cr-host", payload)

	rec := serveCrash(s, admin, http.MethodPost, "/api/agents/cr-host/crash-log/match", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("离线缓存匹配应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var rep crash.MatchReport
	if err := json.Unmarshal(mustData(t, rec), &rep); err != nil {
		t.Fatalf("匹配报告解码: %v", err)
	}
	if rep.Stale != true || rep.AgentID != "cr-host" {
		t.Fatalf("报告头异常: stale=%v agent=%s", rep.Stale, rep.AgentID)
	}
	if rep.Matched != 1 || len(rep.Reports) != 1 {
		t.Fatalf("应命中 1 个现场，实际 matched=%d", rep.Matched)
	}
	hits := rep.Reports[0].Hits
	if len(hits) == 0 {
		t.Fatal("现场应至少命中一条内置模式（panic/oom）")
	}
	// panic 关键词与 oom 都应出现（0.95 双线索不强制，但至少一条命中）
	found := false
	for _, h := range hits {
		if h.PatternID == "kb-kernel-panic" || h.PatternID == "kb-oom" {
			found = true
		}
	}
	if !found {
		t.Fatalf("未命中预期内置模式：%v", hits)
	}
}

// TestCrashLogNoCacheOffline：离线且无缓存 → 50201。
func TestCrashLogNoCacheOffline(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)
	rec := serveCrash(s, admin, http.MethodGet, "/api/agents/cr-host/crash-log", "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("离线无缓存应 502，实际 %d", rec.Code)
	}
}

// TestCrashLogCacheFirst：有缓存时 GET 直接回放缓存（不触发拉取链路），
// agent 离线回放补标 stale；refresh=1 走拉取链路但离线降级同样回放缓存。
func TestCrashLogCacheFirst(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)
	s.st.CacheCrashLog("cr-host", proto.MustPayload(&proto.CrashLogResult{
		Kernel:      "5.10.0-cache",
		CollectedAt: 1700000000000,
		Entries:     []proto.CrashLogEntry{{Source: "vmcore", Panic: "Kernel panic - not syncing: cache"}},
	}))

	for _, q := range []string{"", "?refresh=1"} {
		rec := serveCrash(s, admin, http.MethodGet, "/api/agents/cr-host/crash-log"+q, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("q=%q 应回放缓存 200，实际 %d body=%s", q, rec.Code, rec.Body.String())
		}
		var res proto.CrashLogResult
		if err := json.Unmarshal(mustData(t, rec), &res); err != nil {
			t.Fatalf("q=%q 解码: %v", q, err)
		}
		if res.Kernel != "5.10.0-cache" || len(res.Entries) != 1 {
			t.Fatalf("q=%q 回放内容不符: %+v", q, res)
		}
		if !res.Stale {
			t.Fatalf("q=%q agent 离线，回放应标 stale", q)
		}
	}
}

func mustData(t *testing.T, rec *httptest.ResponseRecorder) json.RawMessage {
	t.Helper()
	var env struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应信封解码: %v body=%s", err, rec.Body.String())
	}
	if env.Code != 0 {
		t.Fatalf("业务码非 0: %d body=%s", env.Code, rec.Body.String())
	}
	return env.Data
}

// TestCrashAnalyzeWithFakeGateway：假 OpenAI 网关走完 crash-analyze 全链——
// 缓存现场 → 知识库匹配 → prompt 组装 → 网关调用 → analysis+match 一并返回。
// 同时断言喂给网关的 prompt 里带上了堆栈函数与未命中提示（prompt 组装回归）。
func TestCrashAnalyzeWithFakeGateway(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)

	var gotSys, gotUser string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "system" {
				gotSys = m.Content
			} else {
				gotUser = m.Content
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"OOM 引发 panic\",\"issues\":[{\"title\":\"内存耗尽\",\"level\":\"critical\",\"detail\":\"stress-ng 触发\",\"metric\":\"4GB\"}],\"suggests\":[\"限制内存压力\"]}"}}]}`))
	}))
	defer gw.Close()
	s.ai = ai.NewAnalyzer(&ai.Config{Enabled: true, BaseURL: gw.URL, APIKey: "test-key", Model: "fake-model"})

	s.st.CacheCrashLog("cr-host", proto.MustPayload(&proto.CrashLogResult{
		Kernel:      "5.10.0-crash",
		CollectedAt: 1700000000000,
		Entries: []proto.CrashLogEntry{{
			Source:  "journal_prev",
			Panic:   "Kernel panic - not syncing: Attempted to kill init",
			Frames:  []proto.CrashFrame{{Func: "do_exit", Raw: "do_exit+0x1/0x2"}},
			Events:  []proto.CrashEvent{{Kind: "oom", Line: "Out of memory: Killed process 1 (init)"}},
			RawTail: "Out of memory: Killed process 1 (init)",
		}},
	}))

	rec := serveCrash(s, admin, http.MethodPost, "/api/agents/cr-host/crash-analyze", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("AI 分析应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Analysis ai.Analysis       `json:"analysis"`
		Match    crash.MatchReport `json:"match"`
	}
	if err := json.Unmarshal(mustData(t, rec), &out); err != nil {
		t.Fatalf("解码: %v", err)
	}
	if out.Analysis.Summary != "OOM 引发 panic" || len(out.Analysis.Suggests) != 1 {
		t.Fatalf("analysis 不符: %+v", out.Analysis)
	}
	if out.Match.Matched != 1 || len(out.Match.Reports[0].Hits) == 0 {
		t.Fatalf("match 不符: %+v", out.Match)
	}
	if !strings.Contains(gotSys, "内核") {
		t.Fatalf("system prompt 应为内核工程师人设：%q", gotSys[:min(60, len(gotSys))])
	}
	if !strings.Contains(gotUser, "do_exit") || !strings.Contains(gotUser, "Out of memory") {
		t.Fatalf("user prompt 应携带堆栈与事件线索：%q", gotUser[:min(120, len(gotUser))])
	}
}

// TestCrashAnalyzeDisabledGateway：AI 未启用 → 40010，提示配置 API Key。
func TestCrashAnalyzeDisabledGateway(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)
	s.ai = nil
	rec := serveCrash(s, admin, http.MethodPost, "/api/agents/cr-host/crash-analyze", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("AI 未启用应 400，实际 %d", rec.Code)
	}
	var env struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Code != 40010 {
		t.Fatalf("业务码应 40010，实际 %d", env.Code)
	}
}

// TestCrashAnalyzeNoSites：缓存里没有崩溃现场 → 40011（无可分析内容）。
func TestCrashAnalyzeNoSites(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
	}))
	defer gw.Close()
	s.ai = ai.NewAnalyzer(&ai.Config{Enabled: true, BaseURL: gw.URL, APIKey: "k", Model: "m"})
	s.st.CacheCrashLog("cr-host", proto.MustPayload(&proto.CrashLogResult{Kernel: "k", Entries: nil}))
	rec := serveCrash(s, admin, http.MethodPost, "/api/agents/cr-host/crash-analyze", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("无现场应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// TestCrashPatternResetRoute：恢复出厂是文档与前端调用的单段端点
// POST /api/crash/patterns/reset——切段后 id="reset"、action 为空。
// 旧守卫误要求双段（action=="reset" && id=="reset"），单段路径全部
// 落进 method switch 吃 405，UI 的恢复出厂按钮完全不可用。
func TestCrashPatternResetRoute(t *testing.T) {
	s, admin, _ := newCrashTestServer(t)

	// 先停用一个内置，让 reset 有东西可清
	rec := serveCrash(s, admin, http.MethodPost, "/api/crash/patterns/kb-oom/disable", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("停用内置应 200，实际 %d", rec.Code)
	}

	// 前端调用的单段文档路径：恢复出厂必须可用
	rec = serveCrash(s, admin, http.MethodPost, "/api/crash/patterns/reset", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("恢复出厂应 200，实际 %d body=%s", rec.Code, rec.Body.String()) // RED on HEAD: 405
	}
	var list []crash.Pattern
	if err := json.Unmarshal(mustData(t, rec), &list); err != nil {
		t.Fatalf("出厂列表解码: %v", err)
	}
	for _, p := range list {
		if p.ID == "kb-oom" && !p.Enabled {
			t.Fatalf("恢复出厂后停用记录应被清空，kb-oom 应恢复启用，实际 %+v", p)
		}
	}

	// 旧守卫下反而能触发破坏性 reset 的未文档化双段路径必须关死
	rec = serveCrash(s, admin, http.MethodPost, "/api/crash/patterns/reset/reset", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未文档化双段路径不应触发 reset，应 404，实际 %d", rec.Code)
	}
}
