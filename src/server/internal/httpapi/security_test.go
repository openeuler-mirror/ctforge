package httpapi

import (
	"encoding/json"
	"testing"

	"ctforge/server/internal/proto"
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
