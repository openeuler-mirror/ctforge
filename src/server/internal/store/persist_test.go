package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestPersisterRecordsAssetIsolation PersistRecord 快照不得与活 agent 共享
// 资产指针：Save 的 marshal 在 agentsMu 外跑，共享指针会读到 ClearOrgRefs
// 原地改写的撕裂状态（-race 下即数据竞争）。store.go 自己的快照出口
// （ListAgents/GetAgent 的 cloneAgent）都为此深拷贝了 Asset，持久化快照
// 此前漏了同一处理。
func TestPersisterRecordsAssetIsolation(t *testing.T) {
	s := New()
	s.Register(&Agent{AgentID: "a1", Hostname: "h1", MachineID: "m1", Approval: "approved"})
	s.SetAsset("a1", &AssetInfo{Owner: "ops", OrgID: "org-1"})

	p := NewPersister(filepath.Join(t.TempDir(), "persist.json"), s)

	recs := p.records()     // 快照（Save 的锁内构造部分）
	s.ClearOrgRefs("org-1") // 真实路径：原地改写活对象的 OrgID

	if len(recs) != 1 {
		t.Fatalf("记录数 = %d, want 1", len(recs))
	}
	if recs[0].Asset == nil || recs[0].Asset.OrgID != "org-1" {
		t.Fatal("PersistRecord 的资产与活对象共享（OrgID 应保持快照值）")
	}
}

// TestPersisterSaveVsWriters 并发压测：Save（锁外 marshal 共享 Asset）与
// ClearOrgRefs（原地改 OrgID 的真实写路径）并行，-race 下保持干净。
// 写方对 50 台主机先 SetAsset 重设 OrgID 再 ClearOrgRefs 批量原地清写，
// 保证每轮都有真实路径的字段写发生。
func TestPersisterSaveVsWriters(t *testing.T) {
	s := New()
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("a%d", i)
		s.Register(&Agent{AgentID: id, Hostname: id, MachineID: id, Approval: "approved"})
		s.SetAsset(id, &AssetInfo{Owner: "ops", OrgID: "org-1"})
	}
	p := NewPersister(filepath.Join(t.TempDir(), "persist.json"), s)

	deadline := time.Now().Add(1500 * time.Millisecond)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // 写路径：重设 OrgID，再对全部资产原地清写
		defer wg.Done()
		for time.Now().Before(deadline) {
			for i := 0; i < 50; i++ {
				s.SetAsset(fmt.Sprintf("a%d", i), &AssetInfo{Owner: "ops", OrgID: "org-1"})
			}
			s.ClearOrgRefs("org-1")
		}
	}()
	for time.Now().Before(deadline) { // 读路径：Save 在锁外 marshal 50 条记录
		if err := p.Save(); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
	wg.Wait()
}
