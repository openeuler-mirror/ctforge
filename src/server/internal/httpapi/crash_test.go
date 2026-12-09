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
