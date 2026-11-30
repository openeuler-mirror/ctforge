package store

import (
	"testing"
	"time"
)

// PruneDiscovered 只应清理「从未被决策的待接入记录」：
// 已批准（无论是否上线过）的主机保留——批准状态、绑定、告警史都不能丢
func TestPruneKeepsApprovedAgents(t *testing.T) {
	s := New()

	// 场景 1：待接入（发现预创建）→ 批准，从未上线，广播停止
	s.Discover(&Agent{AgentID: "a1", Hostname: "h1", IP: "10.0.0.1"})
	s.SetApproval("a1", "approved", "srv-1")

	// 场景 2：上线过的已批准主机下线（LastSeen 停更）
	s.Discover(&Agent{AgentID: "a2", Hostname: "h2", IP: "10.0.0.2"})
	s.SetApproval("a2", "approved", "srv-1")
	s.SetOnline("a2", true)

	// 场景 3：纯待接入未批准，广播停止 —— 这才是 prune 的清理对象
	s.Discover(&Agent{AgentID: "a3", Hostname: "h3", IP: "10.0.0.3"})

	// 时间流逝：把 LastSeen 全部拨到 cutoff 之前
	s.agentsMu.Lock()
	for _, a := range s.agents {
		a.LastSeen = time.Now().Add(-10 * time.Minute)
	}
	s.agentsMu.Unlock()

	s.PruneDiscovered(3 * time.Minute)

	if _, ok := s.GetAgent("a1"); !ok {
		t.Fatalf("已批准但从未上线的主机被 prune 删除（批准状态丢失）")
	}
	if a, ok := s.GetAgent("a2"); !ok || a.Approval != "approved" {
		t.Fatalf("已批准且上过线的主机被 prune 删除或状态丢失")
	}
	if _, ok := s.GetAgent("a3"); ok {
		t.Fatalf("未批准的待接入过期记录未被清理")
	}
}
