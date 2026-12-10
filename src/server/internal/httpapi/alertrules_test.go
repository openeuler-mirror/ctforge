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
	"ctforge/server/internal/monitor"
	"ctforge/server/internal/notify"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

// newAlertTestServer 告警规则接口测试装配：admin 会话 + 引擎（SSH 状态）。
func newAlertTestServer(t *testing.T) (*Server, *auth.Session) {
	t.Helper()
	dir := t.TempDir()
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("boss", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(dir, "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	st := store.New(dir)
	st.Register(&store.Agent{AgentID: "ar-host", Hostname: "ar", IP: "10.0.0.1", Approval: "approved"})
	rm, err := rules.NewManager(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	s := &Server{st: st, auth: authMgr, perms: permsMgr, engine: monitor.NewEngine(st, rm, notify.NewSender())}
	return s, &auth.Session{Username: "boss", Role: auth.RoleAdmin}
}

func doAgentReq(s *Server, sess *auth.Session, method, path string, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleAlertRules(rec, req, "ar-host")
	return rec
}

// TestAlertRulesGetPut 规则读写：未配置回默认（延续既有内置行为的值），
// PUT 落库后 GET 返回保存值 + SSH 状态快照；非法配置 400。
func TestAlertRulesGetPut(t *testing.T) {
	s, sess := newAlertTestServer(t)

	// 未配置：默认规则（SSH 开 20/60，流量关）
	rec := doAgentReq(s, sess, http.MethodGet, "/api/agents/ar-host/alert-rules", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET default: %d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Data struct {
			Rule      store.AlertRule   `json:"rule"`
			SSHStatus monitor.SSHStatus `json:"ssh_status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !got.Data.Rule.SSHEnabled || got.Data.Rule.SSHFailLimit != 20 || got.Data.Rule.SSHWindowSec != 60 {
		t.Fatalf("default rule wrong: %+v", got.Data.Rule)
	}
	if got.Data.SSHStatus.WindowSec != 60 {
		t.Fatalf("ssh status window = %d, want 60", got.Data.SSHStatus.WindowSec)
	}

	// PUT：合法规则
	body := `{"traffic_enabled":true,"traffic_rx_bps":10485760,"traffic_tx_bps":20971520,"traffic_sec":15,` +
		`"ssh_enabled":true,"ssh_fail_limit":5,"ssh_window_sec":120,"ssh_notify_login":true}`
	if rec := doAgentReq(s, sess, http.MethodPut, "/api/agents/ar-host/alert-rules", body); rec.Code != http.StatusOK {
		t.Fatalf("PUT: %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doAgentReq(s, sess, http.MethodGet, "/api/agents/ar-host/alert-rules", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if !got.Data.Rule.TrafficEnabled || got.Data.Rule.TrafficRxBps != 10485760 || got.Data.Rule.TrafficSec != 15 ||
		!got.Data.Rule.SSHNotifyLogin || got.Data.Rule.SSHFailLimit != 5 {
		t.Fatalf("saved rule wrong: %+v", got.Data.Rule)
	}

	// 非法：开启流量但阈值全 0 → 400
	bad := `{"traffic_enabled":true,"traffic_rx_bps":0,"traffic_tx_bps":0,"traffic_sec":10,` +
		`"ssh_enabled":true,"ssh_fail_limit":5,"ssh_window_sec":60}`
	if rec := doAgentReq(s, sess, http.MethodPut, "/api/agents/ar-host/alert-rules", bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("zero-threshold rule should 400, got %d", rec.Code)
	}
	// 非法：窗口越界 → 400
	bad2 := `{"traffic_enabled":false,"traffic_sec":10,"ssh_enabled":true,"ssh_fail_limit":5,"ssh_window_sec":5}`
	if rec := doAgentReq(s, sess, http.MethodPut, "/api/agents/ar-host/alert-rules", bad2); rec.Code != http.StatusBadRequest {
		t.Fatalf("tiny window should 400, got %d", rec.Code)
	}
}

// TestAgentAlertsListAndResolveByID 主机告警视图：按主机返回（新在前），
// 事件型条目（同 kind 多条）可带 id 逐条解决，kind 级解决不受影响。
func TestAgentAlertsListAndResolveByID(t *testing.T) {
	s, sess := newAlertTestServer(t)
	st := s.st
	st.AddAlert(&store.Alert{ID: "l1", AgentID: "ar-host", Kind: "ssh_login", Level: "info", Detail: "root from 1.1.1.1", CreatedAt: 1000})
	st.AddAlert(&store.Alert{ID: "l2", AgentID: "ar-host", Kind: "ssh_login", Level: "info", Detail: "root from 2.2.2.2", CreatedAt: 2000})
	st.AddAlert(&store.Alert{ID: "n1", AgentID: "ar-host", Kind: "net_spike", Level: "warning", CreatedAt: 3000})

	req := httptest.NewRequest(http.MethodGet, "/api/agents/ar-host/alerts", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleAgentAlerts(rec, req, "ar-host")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d", rec.Code)
	}
	var list struct {
		Data []*store.Alert `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(list.Data) != 3 || list.Data[0].CreatedAt != 3000 {
		t.Fatalf("list order/size wrong: %+v", list.Data)
	}

	// 按 id 解决 l1（不影响 l2）
	req = httptest.NewRequest(http.MethodPost, "/api/alerts/ar-host/ssh_login/resolve", strings.NewReader(`{"id":"l1"}`))
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec = httptest.NewRecorder()
	s.handleAlertResolve(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve by id: %d body=%s", rec.Code, rec.Body.String())
	}
	a, _ := st.GetAgent("ar-host")
	byID := map[string]bool{}
	for _, al := range a.Alerts {
		byID[al.ID+"\x00"+itoaBool(al.Resolved)] = true
	}
	if !byID["l1\x00true"] || !byID["l2\x00false"] {
		t.Fatalf("resolve by id wrong: %+v", a.Alerts)
	}

	// kind 级解决（无 body）：l2 也解决
	req = httptest.NewRequest(http.MethodPost, "/api/alerts/ar-host/ssh_login/resolve", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec = httptest.NewRecorder()
	s.handleAlertResolve(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve by kind: %d", rec.Code)
	}
	a, _ = st.GetAgent("ar-host")
	for _, al := range a.Alerts {
		if al.Kind == "ssh_login" && !al.Resolved {
			t.Fatal("kind resolve should clear remaining ssh_login")
		}
	}
}

func itoaBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
