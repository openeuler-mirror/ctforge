package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// TestPersisterAlertsRoundtrip 告警环必须随持久化往返：不落盘则重启即
// 无声消警——未解决告警（主机带病运行的可见凭据）与已解决历史（审计
// 窗口）一并蒸发，面板绿灯直到同一故障重新触发。配套触发器：新增/解决
// 即落盘，否则「上次落盘后已解决」的告警会按旧快照复活为未解决（幽灵
// 告警）；状态型合并不触发——监控按心跳重复触发，逐次落盘只有写放大。
func TestPersisterAlertsRoundtrip(t *testing.T) {
	s1 := New()
	s1.Register(&Agent{AgentID: "a1", Hostname: "h1", MachineID: "m1", Approval: "approved"})

	var persists int
	s1.OnPersist = func() { persists++ }
	s1.AddAlert(&Alert{ID: "al-1", AgentID: "a1", Kind: "net_down", Level: "warning", Title: "网络断开", Detail: "链路失联", CreatedAt: 100})
	if persists != 1 {
		t.Fatalf("新增告警应触发落盘，实际 %d 次", persists)
	}
	s1.AddAlert(&Alert{ID: "al-2", AgentID: "a1", Kind: "ssh_login", Level: "info", Title: "SSH 登录", Detail: "u@h", CreatedAt: 200})
	if persists != 2 {
		t.Fatalf("事件型告警逐条新增也应触发落盘，实际 %d 次", persists)
	}
	s1.ResolveAlertByID("a1", "al-2")
	if persists != 3 {
		t.Fatalf("按 ID 解决应触发落盘（防幽灵复活），实际 %d 次", persists)
	}
	s1.AddAlert(&Alert{ID: "al-3", AgentID: "a1", Kind: "net_down", Level: "critical", Title: "网络断开", Detail: "升级详情", CreatedAt: 300})
	if persists != 3 {
		t.Fatalf("状态型合并不应逐次落盘（心跳重复触发写放大），实际 %d 次", persists)
	}
	s1.AddAlert(&Alert{ID: "al-4", AgentID: "a1", Kind: "disk_full", Level: "critical", Title: "磁盘将满", Detail: "95%", CreatedAt: 400})
	if persists != 4 {
		t.Fatalf("新增告警应触发落盘，实际 %d 次", persists)
	}
	s1.ResolveAlert("a1", "disk_full")
	if persists != 5 {
		t.Fatalf("kind 级解决应触发落盘，实际 %d 次", persists)
	}
	s1.ResolveAlert("a1", "no_such_kind")
	if persists != 5 {
		t.Fatalf("空转解决（无匹配）不应触发落盘，实际 %d 次", persists)
	}

	path := filepath.Join(t.TempDir(), "persist.json")
	if err := NewPersister(path, s1).Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "al-1") || !strings.Contains(string(data), "al-2") {
		t.Fatal("告警环（未解决+已解决）必须随持久化落盘")
	}

	s2 := New()
	if err := NewPersister(path, s2).Load(); err != nil {
		t.Fatal(err)
	}
	a, ok := s2.GetAgent("a1")
	if !ok {
		t.Fatal("agent 应随重启恢复")
	}
	var unresolved, resolvedByID, resolvedKind int
	for _, e := range a.Alerts {
		switch e.ID {
		case "al-1":
			if e.Resolved {
				t.Fatal("al-1 应保持未解决")
			}
			if e.Detail != "升级详情" || e.Level != "critical" {
				t.Fatalf("al-1 应为落盘时的合并态，实际 %+v", e)
			}
			unresolved++
		case "al-2":
			if !e.Resolved || e.ResolvedAt == 0 {
				t.Fatalf("al-2 解决历史应保留解决态，实际 %+v", e)
			}
			resolvedByID++
		case "al-4":
			if !e.Resolved || e.ResolvedAt == 0 {
				t.Fatalf("al-4 解决历史应保留解决态，实际 %+v", e)
			}
			resolvedKind++
		case "al-3":
			t.Fatal("状态型合并不得新增条目（al-3 应并入 al-1）")
		}
	}
	if unresolved != 1 {
		t.Fatal("未解决告警应随重启恢复（否则重启即无声消警）")
	}
	if resolvedByID != 1 || resolvedKind != 1 {
		t.Fatal("已解决告警历史应随重启恢复（审计窗口不得蒸发）")
	}
}

// TestPersisterOnlineOfflineAtRoundtrip 上线/掉线时刻必须随持久化往返：
// LastSeen 属易变数据不落盘，离线主机重启后这两个时间戳是仅存的时间
// 锚点——前端 HostHeader「上线/离线」横幅与 OverviewPanel 离线横幅的
// 「最后在线」都锚定它们，丢失即「这主机几点掉的线」无从回答。
func TestPersisterOnlineOfflineAtRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.json")

	s1 := New()
	s1.Register(&Agent{AgentID: "a1", Hostname: "h1", MachineID: "m1", Approval: "approved"})
	s1.SetOnline("a1", true) // false→true 转变：记录上线时刻
	if ev := s1.AddOfflineEvent("a1"); ev == nil {
		t.Fatal("AddOfflineEvent 应成功")
	}
	if a, _ := s1.GetAgent("a1"); a.OnlineAt == 0 || a.OfflineAt == 0 {
		t.Fatal("测试前置失败：上线/掉线时刻应已记录")
	}
	if err := NewPersister(path, s1).Save(); err != nil {
		t.Fatal(err)
	}

	s2 := New()
	if err := NewPersister(path, s2).Load(); err != nil {
		t.Fatal(err)
	}
	a, ok := s2.GetAgent("a1")
	if !ok {
		t.Fatal("agent 应随重启恢复")
	}
	if a.Online {
		t.Fatal("重启后应保持离线态")
	}
	if a.OnlineAt == 0 {
		t.Fatal("上线时刻应随重启恢复（「上线」横幅锚点）") // RED on HEAD
	}
	if a.OfflineAt == 0 {
		t.Fatal("掉线时刻应随重启恢复（离线主机重启后的唯一时间锚点）") // RED on HEAD
	}
	if a.OfflineCount != 1 {
		t.Fatalf("离线计数应恢复为 1，实际 %d", a.OfflineCount)
	}
}

// TestPersisterLoadBacksUpCorruptFile 损坏文件必须先抢救再报错：Load
// 失败后调用方降级为空 store 继续运行，随后的第一次保存会把原文件
// 覆盖成空数据——瞬时坏文件被放大成不可逆毁灭（批准/告警/发现标志/
// 上下线时间戳一并抹掉）。备份在 .corrupt 留最近一代供人工抢救，
// 且降级后的首次保存不得殃及备份。
func TestPersisterLoadBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.json")
	garbage := []byte("{not json")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	st := New()
	if err := NewPersister(path, st).Load(); err == nil {
		t.Fatal("损坏文件应报错")
	}
	bak, err := os.ReadFile(path + ".corrupt")
	if err != nil {
		t.Fatal("损坏文件应被备份为 .corrupt（降级+覆盖=不可逆毁灭，必须留抢救副本）") // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件一致，实际 %q", bak)
	}

	// 降级后的首次保存：只写新快照，备份原样
	if err := NewPersister(path, st).Save(); err != nil {
		t.Fatal(err)
	}
	if bak2, err := os.ReadFile(path + ".corrupt"); err != nil || string(bak2) != string(garbage) {
		t.Fatalf("备份不得被后续保存破坏: %v", err)
	}
	fresh, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(fresh) {
		t.Fatalf("原路径应为新快照（合法 JSON），实际 %q", fresh)
	}
}

// TestPersisterLoadUninstallBacksUpCorruptFile 卸载请求文件同族处理：
// 损坏先备份再报错（调用方同样降级续跑，OnApprovalChange 会顺手
// SaveUninstall 覆盖原文件）。
func TestPersisterLoadUninstallBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.json")
	upath := path + ".uninstall"
	garbage := []byte("[not json")
	if err := os.WriteFile(upath, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	st := New()
	if err := NewPersister(path, st).LoadUninstall(); err == nil {
		t.Fatal("损坏的卸载请求文件应报错")
	}
	bak, err := os.ReadFile(upath + ".corrupt")
	if err != nil {
		t.Fatal("损坏的卸载请求文件应被备份为 .corrupt") // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件一致，实际 %q", bak)
	}
}

// TestOnlineOfflineEventsPersistTimestamps 写时间戳的事件必须即落盘：
// SetOnline 的 false→true 转变与 AddOfflineEvent 此前不触发任何保存，
// OnlineAt/OfflineAt 只能等一次无关的状态变更顺带落盘——静默期（无
// 审批/告警/资产变更）的一次重启会把最近一次上线/掉线时刻留在盘外，
// 重启后离线主机恰好缺失时间锚点（r217 往返修复的完整性缺口）。
func TestOnlineOfflineEventsPersistTimestamps(t *testing.T) {
	s := New()
	s.Register(&Agent{AgentID: "a1", Hostname: "h1", MachineID: "m1", Approval: "approved"})

	var persists int
	s.OnPersist = func() { persists++ }
	s.SetOnline("a1", true) // false→true 转变：写上线时刻，应即落盘
	if persists != 1 {
		t.Fatalf("上线转变应触发落盘，实际 %d 次", persists) // RED on HEAD
	}
	s.SetOnline("a1", true) // 已在线的重复调用：无转变，不触发
	if persists != 1 {
		t.Fatalf("非转变的重复 SetOnline 不应触发落盘，实际 %d 次", persists)
	}
	s.AddOfflineEvent("a1") // 掉线：写掉线时刻与计数，应即落盘
	if persists != 2 {
		t.Fatalf("掉线事件应触发落盘，实际 %d 次", persists) // RED on HEAD
	}
}

// TestSetAgentRemarkTriggersPersist 备注是用户维护数据（OnPersist 字段
// 文档明列"资产/备注"），但 SetAgentRemark 此前不触发任何保存：离线
// 主机设备注后没有指标/告警/资产写入会顺带落盘，静默期一次重启备注
// 即丢——上下线时间戳即落盘修复（TestOnlineOfflineEventsPersistTimestamps）
// 的同族遗漏，变更自身必须即落盘。
func TestSetAgentRemarkTriggersPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.json")

	s1 := New()
	p1 := NewPersister(path, s1)
	s1.Register(&Agent{AgentID: "rmk-1", MachineID: "m-1", Approval: "approved"}) // OnPersist 未接线，注册触发为空操作
	saved := make(chan struct{}, 4)
	s1.OnPersist = func() { // 测试接线用同步 Save：收到信号即已落盘
		if err := p1.Save(); err != nil {
			t.Errorf("Save: %v", err)
		}
		saved <- struct{}{}
	}
	if !s1.SetAgentRemark("rmk-1", "edge-node-7") {
		t.Fatal("SetAgentRemark failed")
	}
	select {
	case <-saved:
	case <-time.After(3 * time.Second):
		t.Fatal("SetAgentRemark 未触发落盘——离线主机的备注静默期重启即丢") // RED on HEAD
	}

	// 重启模拟：全新 store + Load 恢复，备注必须在
	s2 := New()
	if err := NewPersister(path, s2).Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	a, ok := s2.GetAgent("rmk-1")
	if !ok {
		t.Fatal("agent not restored")
	}
	if a.Remark != "edge-node-7" {
		t.Errorf("备注重启丢失: remark=%q", a.Remark)
	}
}

// TestSaveUninstallSerializesWithSave SaveUninstall 的写盘段必须与 Save
// 共享 Persister 互斥锁：两者各自并发触发时（卸载审批回调与状态落盘
// 回调都从 HTTP 处理 goroutine 发起），同名 .uninstall.tmp 上两个
// O_TRUNC+write 互踩——先到者写到一半被截断，rename 把撕裂 JSON 落
// 盘。Save 持 p.mu 正是此纪律；SaveUninstall 此前漏了同款串行化。
// 缺陷实现下本测试跑红：持锁期间写盘照常完成；修复后必须阻塞到释放。
func TestSaveUninstallSerializesWithSave(t *testing.T) {
	st := New()
	p := NewPersister(t.TempDir()+"/agents.json", st)

	p.mu.Lock() // 模拟并发 Save 正处写盘段
	done := make(chan error, 1)
	go func() { done <- p.SaveUninstall() }()
	select {
	case err := <-done:
		p.mu.Unlock()
		t.Fatalf("SaveUninstall 在 Persister 锁持有期间完成落盘（写盘段未串行化）: %v", err)
	case <-time.After(200 * time.Millisecond):
		// 预期阻塞：写盘段在等 p.mu
	}
	p.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("SaveUninstall: %v", err)
	}
}
