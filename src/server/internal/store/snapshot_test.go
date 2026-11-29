package store

import (
	"sync"
	"testing"
	"time"

	"ctforge/server/internal/proto"
)

// 快照副本不得与活 agent 共享可变内存：
// AddAlert/ResolveAlert 原地改既有告警元素、ClearOrgRefs 原地改资产 OrgID，
// 若 ListAgents/GetAgent 只做浅拷贝，handler 锁外读到的就是被并发改写的对象
func TestAgentSnapshotIsolation(t *testing.T) {
	s := New()
	s.Register(&Agent{AgentID: "a1", Hostname: "h1", MachineID: "m1", Approval: "approved"})
	s.SetAsset("a1", &AssetInfo{Owner: "ops", OrgID: "org-1"})

	// 造一条未解决告警（AddAlert 对既有同 kind 告警走原地更新分支）
	s.AddAlert(&Alert{AgentID: "a1", Kind: "high_cpu", Level: "warning", Detail: "v1", CreatedAt: time.Now().UnixMilli()})

	// 快照后原地改活对象：告警字段 + 资产 OrgID + hist 追加
	snapAgents := s.ListAgents()
	snap := snapAgents[0]

	s.AddAlert(&Alert{AgentID: "a1", Kind: "high_cpu", Level: "critical", Detail: "v2", CreatedAt: time.Now().UnixMilli()})
	s.ResolveAlert("a1", "high_cpu")
	s.ClearOrgRefs("org-1")

	if snap.Alerts[0].Level != "warning" || snap.Alerts[0].Detail != "v1" || snap.Alerts[0].Resolved {
		t.Fatalf("快照的告警元素被活对象改写泄漏（Level/Detail/Resolved 应保持快照值）")
	}
	if snap.Asset == nil || snap.Asset.OrgID != "org-1" {
		t.Fatalf("快照的资产与活对象共享（OrgID 应保持快照值）")
	}

	// GetAgent / AgentByMachineID 同为快照出口
	ga, ok := s.GetAgent("a1")
	if !ok || ga.Asset == nil || ga.Asset.OrgID != "" {
		t.Fatalf("GetAsset 快照异常") // ClearOrgRefs 后活对象 OrgID 已清，新快照应看到新值
	}
	ma, ok := s.AgentByMachineID("m1")
	if !ok || ma.AgentID != "a1" {
		t.Fatalf("AgentByMachineID 快照异常")
	}

	// hist：快照长度应固定，不被后续 RecordLatency 的 append 改变
	s.RecordLatency("a1", 12.5)
	if n := len(snap.LatencyHist); n != 0 {
		t.Fatalf("快照 LatencyHist 长度 = %d, want 0（共享底层数组被 append 影响）", n)
	}
}

// 并发压测：读快照（ListAgents/GetAgent）与写路径（AddAlert/ResolveAlert/
// ClearOrgRefs/RecordLatency/UpdateHeartbeat）并行，-race 下保持干净
func TestStoreConcurrentSnapshotVsWriters(t *testing.T) {
	s := New()
	s.Register(&Agent{AgentID: "a1", Hostname: "h1", MachineID: "m1", Approval: "approved"})
	s.SetAsset("a1", &AssetInfo{Owner: "ops", OrgID: "org-1"})
	s.AddAlert(&Alert{AgentID: "a1", Kind: "high_cpu", Level: "warning", Detail: "v1", CreatedAt: time.Now().UnixMilli()})

	var wg sync.WaitGroup
	for w := 0; w < 3; w++ {
		wg.Add(2)
		go func() { // 持续读快照
			defer wg.Done()
			for i := 0; i < 300; i++ {
				for _, a := range s.ListAgents() {
					for _, al := range a.Alerts {
						_ = al.Resolved
					}
					if a.Asset != nil {
						_ = a.Asset.OrgID
					}
					_ = a.LatencyHist
				}
				if ga, ok := s.GetAgent("a1"); ok {
					_ = ga
				}
			}
		}()
		go func() { // 持续原地改写
			defer wg.Done()
			for i := 0; i < 300; i++ {
				s.AddAlert(&Alert{AgentID: "a1", Kind: "high_cpu", Level: "critical", Detail: "v2", CreatedAt: time.Now().UnixMilli()})
				s.ResolveAlert("a1", "high_cpu")
				s.ClearOrgRefs("org-1")
				s.RecordLatency("a1", float64(i))
				s.UpdateHeartbeat("a1", &proto.HeartbeatPayload{Timestamp: int64(i), Load1: float64(i)})
			}
		}()
	}
	wg.Wait()
}
