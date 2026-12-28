package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

func secAuditJSON(pass, warn, fail int, firewallActive, sshRoot, sshPwd bool) json.RawMessage {
	checks := []proto.SecCheck{}
	for i := 0; i < pass; i++ {
		checks = append(checks, proto.SecCheck{Item: "项-P", Status: "pass"})
	}
	for i := 0; i < warn; i++ {
		checks = append(checks, proto.SecCheck{Item: "项-W", Status: "warn"})
	}
	for i := 0; i < fail; i++ {
		checks = append(checks, proto.SecCheck{Item: "项-F", Status: "fail"})
	}
	b, _ := json.Marshal(proto.SecurityAuditResult{
		Firewall: proto.FirewallInfo{Active: firewallActive},
		SSH:      proto.SSHInfo{PermitRootLogin: sshRoot, PasswordAuth: sshPwd},
		Checks:   checks,
	})
	return b
}

// TestBuildPosture 聚合正确性：计数、通过率、检查项聚合、主机风险排序。
func TestBuildPosture(t *testing.T) {
	agents := []*store.Agent{
		{
			AgentID: "a1", Hostname: "host-clean", Online: true, CtforgeState: "running",
			Security: secAuditJSON(3, 0, 0, true, false, false), SecurityAt: 1700000000000,
		},
		{
			AgentID: "a2", Hostname: "host-risky", Online: false, CtforgeState: "failed",
			Security: secAuditJSON(1, 1, 2, false, true, true), SecurityAt: 1700000000001,
		},
		{AgentID: "a3", Hostname: "host-never", Online: true},
	}
	p := buildPosture(agents)

	if len(p.Hosts) != 3 {
		t.Fatalf("hosts 应为 3，实际 %d", len(p.Hosts))
	}
	// 风险排序：a2（2 fail）> a1（0 fail）> a3（未巡检）
	if p.Hosts[0].AgentID != "a2" || p.Hosts[1].AgentID != "a1" || p.Hosts[2].AgentID != "a3" {
		t.Fatalf("风险排序错误：%s %s %s", p.Hosts[0].AgentID, p.Hosts[1].AgentID, p.Hosts[2].AgentID)
	}
	h := p.Hosts[0]
	if h.Pass != 1 || h.Warn != 1 || h.Fail != 2 || h.FirewallActive || !h.SSHRootLogin || !h.SSHPasswordAuth {
		t.Fatalf("host-risky 聚合错误: %+v", h)
	}
	if p.Hosts[2].AuditAt != 0 || p.Hosts[2].Pass+p.Hosts[2].Warn+p.Hosts[2].Fail != 0 {
		t.Fatalf("host-never 应无审计数据: %+v", p.Hosts[2])
	}
	// 概要
	s := p.Summary
	if s.HostsTotal != 3 || s.HostsOnline != 2 || s.HostsAudited != 2 || s.HostsWithFail != 1 {
		t.Fatalf("summary 错误: %+v", s)
	}
	if s.CtforgeRunning != 1 {
		t.Fatalf("ctforge running 应为 1: %+v", s)
	}
	if s.ChecksTotal != 3 { // 项-P / 项-W / 项-F 去重后 3 项
		t.Fatalf("检查项去重应为 3: %+v", s)
	}
	// 通过率：总检查 7 次（3+4），pass 4 次（3+1）→ 57.1%
	if s.PassRate != 57.1 {
		t.Fatalf("通过率应为 57.1: %v", s.PassRate)
	}
	// 检查项聚合：项-F = 2 fail
	for _, it := range p.Items {
		if it.Item == "项-F" && (it.Fail != 2 || it.Total != 2) {
			t.Fatalf("项-F 聚合错误: %+v", it)
		}
	}
	// 基线矩阵原料：a1 有 3 条检查（3 pass），a2 有 4 条（1+1+2），a3 未巡检
	if len(p.ItemsRaw["a1"]) != 3 || len(p.ItemsRaw["a2"]) != 4 || len(p.ItemsRaw["a3"]) != 0 {
		t.Fatalf("items_raw 错误: a1=%d a2=%d a3=%d", len(p.ItemsRaw["a1"]), len(p.ItemsRaw["a2"]), len(p.ItemsRaw["a3"]))
	}
}

// TestBuildPostureEmpty 空主机集不 panic，返回空结构。
// TestBuildPostureCarriesDiscovered 待接入主机必须带着 discovered 标记进入
// 态势表：buildPosture 不过滤 discovered（与 /api/agents 同可见性口径），
// 前端状态列靠这个字段区分「待接入」与「离线」——此前 PostureHost 不带
// 该字段，态势页两态渲染把局域网发现的主机误标为红色「离线」。
func TestBuildPostureCarriesDiscovered(t *testing.T) {
	agents := []*store.Agent{
		{AgentID: "a1", Hostname: "host-managed", Online: true},
		{AgentID: "a2", Hostname: "host-lan", Online: false, Discovered: true},
	}
	p := buildPosture(agents)
	if len(p.Hosts) != 2 {
		t.Fatalf("hosts 应为 2，实际 %d", len(p.Hosts))
	}
	byID := map[string]PostureHost{}
	for _, h := range p.Hosts {
		byID[h.AgentID] = h
	}
	if !byID["a2"].Discovered {
		t.Fatalf("局域网发现主机应带 discovered=true，实际 %+v", byID["a2"])
	}
	if byID["a1"].Discovered {
		t.Fatalf("已接入主机不应带 discovered=true，实际 %+v", byID["a1"])
	}
}

func TestBuildPostureEmpty(t *testing.T) {
	p := buildPosture([]*store.Agent{})
	if len(p.Hosts) != 0 || len(p.Items) != 0 || p.Summary.HostsTotal != 0 || p.Summary.PassRate != 0 {
		t.Fatalf("空聚合应全零: %+v", p)
	}
}

// TestFilterAgentsNilSetAll 可见集合 nil（admin/scope.all）必须放行全量——
// 回归：visibleAgentSet 对 admin 返回 nil，直接以 map 索引过滤会把一切
// 过滤成空（posture 全零）。
func TestFilterAgentsNilSetAll(t *testing.T) {
	agents := []*store.Agent{
		{AgentID: "a1", Hostname: "h1"},
		{AgentID: "a2", Hostname: "h2"},
	}
	if got := filterAgents(agents, nil); len(got) != 2 {
		t.Fatalf("nil 集合应返回全量，实际 %d", len(got))
	}
	got := filterAgents(agents, map[string]bool{"a2": true})
	if len(got) != 1 || got[0].AgentID != "a2" {
		t.Fatalf("受限集合应只剩 a2: %+v", got)
	}
}

// TestBuildPostureBadJSON 坏缓存不 panic，按未巡检处理。
func TestBuildPostureBadJSON(t *testing.T) {
	agents := []*store.Agent{{AgentID: "bad", Hostname: "bad", Security: json.RawMessage("{not-json")}}
	p := buildPosture(agents)
	if p.Summary.HostsAudited != 0 || p.Summary.HostsTotal != 1 {
		t.Fatalf("坏 JSON 应按未巡检: %+v", p.Summary)
	}
}

// TestBaselineRefreshRejectsGrantless 全量复检对无 agent.security 授权的
// 用户不得静默扫 0 台回 ok=true（假绿）。HEAD 上：有授权配置（HasAnyGrant）
// 但不含 agent.security 的用户逐主机 hasPerm 全拒 → jobs=0 → 仍回
// 200 {ok:true,total:0}——用户以为"全部通过"；被回收授权的老用户更会
// 误以为所有主机都在线且安全。修复树：无授权→40300"无授权"；授权被回收
// （历史 perm_denied 审计行为证）→40300"已被回收"；有授权但本轮无可见
// 在线主机→200 + skipped=true（扫 0 台如实呈现，不再伪装成功）。
func TestBaselineRefreshRejectsGrantless(t *testing.T) {
	dir := t.TempDir()
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(dir, "perms.json"))
	if err != nil {
		t.Fatalf("perms: %v", err)
	}
	rm, err := rules.NewManager(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	st := store.New(dir)
	s := New(Deps{
		Store:   st,
		Agent:   agentconn.NewServer(st, "test-token"),
		Auth:    authMgr,
		Perms:   permsMgr,
		Rules:   rm,
		DataDir: dir,
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	if err := authMgr.CreateAccount("rootadmin", "pw-test", auth.RoleAdmin, "", "test"); err != nil {
		t.Fatalf("CreateAccount rootadmin: %v", err)
	}
	// freshop/revokedop：operator——授权配置存在（HasAnyGrant=true，
	// hasPerm 走严格判定），但只有 agent.view——不含 agent.security
	if err := authMgr.CreateAccount("freshop", "pw-test", auth.RoleOperator, "", "test"); err != nil {
		t.Fatalf("CreateAccount freshop: %v", err)
	}
	if err := authMgr.CreateAccount("revokedop", "pw-test", auth.RoleOperator, "", "test"); err != nil {
		t.Fatalf("CreateAccount revokedop: %v", err)
	}
	if err := permsMgr.UpsertGrant(&perms.Grant{Username: "freshop", Permissions: []string{perms.PermAgentView}}); err != nil {
		t.Fatalf("UpsertGrant freshop: %v", err)
	}
	if err := permsMgr.UpsertGrant(&perms.Grant{Username: "revokedop", Permissions: []string{perms.PermAgentView}}); err != nil {
		t.Fatalf("UpsertGrant revokedop: %v", err)
	}
	// revokedop 的历史：曾持有 agent.security 并被拒过（单主机安全审计
	// 端点 requirePerm 留下的 perm_denied 审计行）——授权随后被回收
	authMgr.AddAudit("revokedop", "perm_denied", "agent.security:agent-1", "127.0.0.1", false, "")

	post := func(user string) (code int, body struct {
		Code int `json:"code"`
		Data struct {
			Total   int  `json:"total"`
			OK      int  `json:"ok"`
			Skipped bool `json:"skipped"`
		} `json:"data"`
	}) {
		sess, err := authMgr.Login(user, "pw-test", "127.0.0.1", "test")
		if err != nil {
			t.Fatalf("Login %s: %v", user, err)
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/security/baseline/refresh", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+sess.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return resp.StatusCode, body
	}

	// freshop：无 agent.security 授权——HEAD 静默扫 0 台回 ok=true（假绿），
	// 修复树 403 明确拒绝
	if sc, b := post("freshop"); sc != http.StatusForbidden || b.Code != 40300 {
		t.Fatalf("无 agent.security 授权的复检应 403（40300），实际 status=%d code=%d——HEAD 上该请求静默扫 0 台回 ok=true，像全部通过", sc, b.Code) // RED on HEAD
	}
	// revokedop：授权被回收（历史拒绝行为证）——同样 403，且不误伤
	if sc, b := post("revokedop"); sc != http.StatusForbidden || b.Code != 40300 {
		t.Fatalf("agent.security 授权被回收用户的复检应 403（40300），实际 status=%d code=%d——HEAD 上该请求静默扫 0 台回 ok=true，老用户误以为主机都在线且安全", sc, b.Code) // RED on HEAD
	}
	// 非回归：admin（无授权配置，角色兜底）不被新门拦截
	sc, b := post("rootadmin")
	if sc != http.StatusOK || b.Code != 0 {
		t.Fatalf("admin 复检应照常 200，实际 status=%d code=%d", sc, b.Code) // both trees
	}
	// 修复树的诚实呈现：admin 本轮无在线主机 → 扫 0 台带 skipped=true，
	// 不再与"全部通过"混淆（HEAD 无此字段；payload 在信封 data 内）
	if !b.Data.Skipped || b.Data.Total != 0 {
		t.Fatalf("无在线主机的复检应 skipped=true total=0，实际 skipped=%v total=%d", b.Data.Skipped, b.Data.Total) // RED on HEAD（字段缺失）
	}
}
