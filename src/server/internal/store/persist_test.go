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

// TestPersisterIdentityRoundtrip 身份字段（name/hostname/ip/os/arch/version）
// 随批准态一起落盘恢复：agent 注册后掉线，服务端重启，主机列表不应出现
// 一批"无名"离线主机——身份只有 agent 重连注册才会重报，离线期间只能靠持久化。
func TestPersisterIdentityRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "persist.json")

	s1 := New()
	s1.Register(&Agent{
		AgentID: "id-1", MachineID: "mid-1", Approval: "approved",
		Name: "vm-a", Hostname: "vm-a.host", IP: "192.168.121.11",
		OS: "linux", Arch: "x86_64", Version: "0.2.1",
		OSVersion: "CTyunOS 4", Kernel: "6.6.0",
	})
	NewPersister(path, s1).Save()

	// 模拟服务端重启：全新 store + Load 恢复
	s2 := New()
	if err := NewPersister(path, s2).Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	a, ok := s2.GetAgent("id-1")
	if !ok {
		t.Fatal("agent not restored")
	}
	if a.Name != "vm-a" || a.Hostname != "vm-a.host" || a.IP != "192.168.121.11" {
		t.Errorf("identity lost: name=%q hostname=%q ip=%q", a.Name, a.Hostname, a.IP)
	}
	if a.OS != "linux" || a.Arch != "x86_64" || a.Version != "0.2.1" {
		t.Errorf("platform lost: os=%q arch=%q version=%q", a.OS, a.Arch, a.Version)
	}
	if a.Approval != "approved" || a.MachineID != "mid-1" {
		t.Errorf("approval state lost: %+v", a)
	}
	if a.Online {
		t.Error("restored agent must stay offline until it reconnects")
	}
}

// TestPersisterAlertRuleRoundtrip 主机级告警规则随 PersistRecord 落盘，
// 重启后 Load 回填——规则是运维配置（流量阈值/SSH 阈值），丢了会被
// 误以为规则从未保存过。
func TestPersisterAlertRuleRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "persist.json")

	s1 := New()
	s1.Register(&Agent{AgentID: "ar-1", Approval: "approved"})
	rule := &AlertRule{
		TrafficEnabled: true, TrafficRxBps: 10 << 20, TrafficTxBps: 20 << 20, TrafficSec: 15,
		SSHEnabled: true, SSHFailLimit: 5, SSHWindowSec: 120, SSHNotifyLogin: true,
	}
	if !s1.SetAlertRule("ar-1", rule) {
		t.Fatal("SetAlertRule failed")
	}
	NewPersister(path, s1).Save()

	s2 := New()
	if err := NewPersister(path, s2).Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	a, _ := s2.GetAgent("ar-1")
	if a.AlertRule == nil {
		t.Fatal("alert rule lost across restart")
	}
	if !a.AlertRule.TrafficEnabled || a.AlertRule.TrafficRxBps != 10<<20 || a.AlertRule.TrafficSec != 15 ||
		!a.AlertRule.SSHEnabled || a.AlertRule.SSHFailLimit != 5 || a.AlertRule.SSHWindowSec != 120 || !a.AlertRule.SSHNotifyLogin {
		t.Errorf("alert rule fields lost: %+v", a.AlertRule)
	}
	// 快照隔离：GetAgent 返回的规则与活对象互不共享（改副本不影响源）
	cp := *a.AlertRule
	cp.TrafficSec = 999
	if again, _ := s2.GetAgent("ar-1"); again.AlertRule.TrafficSec == 999 {
		t.Error("GetAgent leaked live alert rule pointer")
	}
}

// TestPersisterDiscoveredRoundtrip Discovered 标志必须随持久化往返保留：
// 恢复丢失后，PruneDiscovered 对「重启前在播、重启后停播」的 pending
// 预记录失效——僵尸「待接入」永不清理。反向保护：已注册未批准（非广播
// 预记录）的 agent 不得因补 True 被误剪——离线 3 分钟批准状态就凭空消失。
func TestPersisterDiscoveredRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.json")

	s1 := New()
	s1.Discover(&Agent{AgentID: "d-1", Hostname: "hd", IP: "10.0.0.9"})  // 广播发现：pending+discovered
	s1.Register(&Agent{AgentID: "e-1", Hostname: "he", MachineID: "me"}) // 注册上线
	s1.SetApproval("e-1", "pending", "")                                 // 已注册未批准：不是广播预记录
	if err := NewPersister(path, s1).Save(); err != nil {
		t.Fatal(err)
	}

	s2 := New()
	if err := NewPersister(path, s2).Load(); err != nil {
		t.Fatal(err)
	}
	d, ok := s2.GetAgent("d-1")
	if !ok {
		t.Fatal("pending 发现记录应随重启恢复")
	}
	if !d.Discovered {
		t.Fatal("Discovered 应随持久化往返保留（丢失即剪枝免疫，僵尸待接入永不清理）")
	}
	e, ok := s2.GetAgent("e-1")
	if !ok {
		t.Fatal("已注册未批准的 agent 应随重启恢复")
	}
	if e.Discovered {
		t.Fatal("已注册（非广播预记录）的 agent 不得被标成 Discovered——会被 PruneDiscovered 误删")
	}

	// 行为后果：停播的 pending 预记录重启后仍可剪；enrolled-pending 保留
	s2.PruneDiscovered(0)
	if _, ok := s2.GetAgent("d-1"); ok {
		t.Fatal("重启后停播的 pending 发现记录应仍可被剪枝")
	}
	if _, ok := s2.GetAgent("e-1"); !ok {
		t.Fatal("已注册未批准的 agent 不得被剪枝误删（批准状态凭空消失）")
	}
}
