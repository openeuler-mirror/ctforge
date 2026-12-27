package store

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ctforge/server/internal/proto"
)

func TestNewStore(t *testing.T) {
	s := New("/tmp/ctforge-test-store")
	if s == nil {
		t.Fatal("New returned nil")
	}
}

func TestAgentCRUD(t *testing.T) {
	s := New("/tmp/ctforge-test-store")

	// 初始无 agent
	agents := s.ListAgents()
	if len(agents) != 0 {
		t.Errorf("expected 0 agents, got %d", len(agents))
	}

	// 注册 agent（Register 会生成 ApprovalKey，需要 ServerID 先设置）
	a := &Agent{
		AgentID:  "test-001",
		Name:     "test-host",
		IP:       "192.168.1.1",
		Hostname: "test-host",
		Online:   true,
	}
	s.Register(a)

	// 查询
	got, found := s.GetAgent("test-001")
	if !found {
		t.Fatal("agent not found after upsert")
	}
	if got.Name != "test-host" {
		t.Errorf("Name mismatch: got %s, want test-host", got.Name)
	}

	// 列表
	agents = s.ListAgents()
	if len(agents) != 1 {
		t.Errorf("expected 1 agent, got %d", len(agents))
	}

	// 删除
	s.RemoveAgent("test-001")
	_, found = s.GetAgent("test-001")
	if found {
		t.Error("agent should be removed")
	}
}

// TestMachineIDResolution machineid（主机唯一标识）的状态解析：
// 沿用/继承/未知三分支 + 双维度墓碑黑名单
func TestMachineIDResolution(t *testing.T) {
	s := New(t.TempDir())

	// 既有主机：approved + machineid
	s.Register(&Agent{AgentID: "a1", Approval: "approved", BoundServerID: "srv", MachineID: "mid-1"})

	// 1. agent_id 已知 → 沿用其状态（machineid 变化不影响 agent_id 维度）
	if got := s.ResolveApproval("a1", "mid-changed"); got != "approved" {
		t.Errorf("agent_id 已知应沿用 approved，got %q", got)
	}
	// 2. agent_id 未知 + machineid 命中 → 继承
	if got := s.ResolveApproval("a2-renamed", "mid-1"); got != "approved" {
		t.Errorf("machineid 命中应继承 approved，got %q", got)
	}
	// 3. 均未知 → 待批准
	if got := s.ResolveApproval("a3", "mid-unknown"); got != "" {
		t.Errorf("均未知应返回空（待批准），got %q", got)
	}
	// 4. AgentByMachineID 命中/未命中
	if a, ok := s.AgentByMachineID("mid-1"); !ok || a.AgentID != "a1" {
		t.Errorf("AgentByMachineID 应命中 a1: %+v ok=%v", a, ok)
	}
	if _, ok := s.AgentByMachineID("mid-unknown"); ok {
		t.Error("AgentByMachineID 不应命中未知 machineid")
	}
	// 5. 删除 → agent_id 与 machineid 双维度黑名单，同机改名重连同样拒绝
	s.RemoveAgent("a1")
	if got := s.ResolveApproval("a4-renamed", "mid-1"); got != "rejected" {
		t.Errorf("machineid 黑名单应 rejected，got %q", got)
	}
	if got := s.ResolveApproval("a1", ""); got != "rejected" {
		t.Errorf("agent_id 黑名单应 rejected，got %q", got)
	}
}

// TestRegisterMachineIDMerge 重连合并：新上报 machineid 为空时保留旧值，
// 重连不丢失备注名/心跳历史等既有字段
func TestRegisterMachineIDMerge(t *testing.T) {
	s := New(t.TempDir())

	s.Register(&Agent{AgentID: "m1", MachineID: "mid-m", Approval: "approved", Remark: "生产机"})
	// 模拟旧版 agent（不上报 machineid）重连
	s.Register(&Agent{AgentID: "m1", Name: "m1-host", Online: true})

	a, ok := s.GetAgent("m1")
	if !ok {
		t.Fatal("agent not found")
	}
	if a.MachineID != "mid-m" {
		t.Errorf("重连不应丢失 machineid，got %q", a.MachineID)
	}
	if a.Remark != "生产机" {
		t.Errorf("重连不应丢失备注名，got %q", a.Remark)
	}
}

// TestRemoveAgentSharedMachineID 同机多记录（改名重连后旧名记录仍在）：
// 删除闲置旧名不得拉黑 machineid 误杀在线新名；删除最后一条记录才拉黑机器
func TestRemoveAgentSharedMachineID(t *testing.T) {
	s := New(t.TempDir())

	// 同一台机器（mid-shared）的两条记录：旧名离线、新名在线
	s.Register(&Agent{AgentID: "old-name", MachineID: "mid-shared", Approval: "approved"})
	s.Register(&Agent{AgentID: "new-name", MachineID: "mid-shared", Approval: "approved", BoundServerID: "srv"})

	// 删除旧名记录：新名仍在持有该 machineid → 机器维度不拉黑
	s.RemoveAgent("old-name")
	if got := s.ResolveApproval("new-name", "mid-shared"); got != "approved" {
		t.Errorf("删除同机另一条记录不应影响在线记录，got %q", got)
	}
	// 同 machineid 的第三身份仍可正常继承
	if got := s.ResolveApproval("renamed-again", "mid-shared"); got != "approved" {
		t.Errorf("machineid 继承应不受影响，got %q", got)
	}
	// agent_id 维度照常拉黑旧名
	if got := s.ResolveApproval("old-name", ""); got != "rejected" {
		t.Errorf("被删 agent_id 应 rejected，got %q", got)
	}

	// 删除最后一条记录（new-name）→ 机器维度拉黑
	s.RemoveAgent("new-name")
	if got := s.ResolveApproval("renamed-again", "mid-shared"); got != "rejected" {
		t.Errorf("删除最后一条记录后 machineid 应拉黑，got %q", got)
	}
}

// TestPersistMachineIDRoundtrip machineid 随 approvals.json 持久化，
// 服务端重启（Load）后恢复，供同机改名重连时继承
func TestPersistMachineIDRoundtrip(t *testing.T) {
	dir := t.TempDir()
	st := New(dir)
	st.Register(&Agent{AgentID: "p1", MachineID: "mid-p", Approval: "approved", BoundServerID: "srv"})
	p := NewPersister(dir+"/approvals.json", st)
	if err := p.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	st2 := New(dir)
	p2 := NewPersister(dir+"/approvals.json", st2)
	if err := p2.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	a, ok := st2.GetAgent("p1")
	if !ok || a.MachineID != "mid-p" || a.Approval != "approved" {
		t.Fatalf("重启后 machineid/approval 应恢复: %+v ok=%v", a, ok)
	}
	// 恢复后按 machineid 继承状态仍可用
	if got := st2.ResolveApproval("p1-renamed", "mid-p"); got != "approved" {
		t.Errorf("恢复后 machineid 继承应可用，got %q", got)
	}
}

// TestUpdateMetricsClassMerge 分级上报的合并语义：
// fast/temp/disk/host 部分报文只覆盖本级字段，不得把其他级归零；
// 时序环只在 fast 与旧版全量上报上追加。
func TestUpdateMetricsClassMerge(t *testing.T) {
	s := New(t.TempDir())
	s.Register(&Agent{AgentID: "tier-001", Hostname: "h1", Online: true})

	// 旧版全量（无 class）：整包替换 + 追加点
	s.UpdateMetrics("tier-001", &proto.MetricsPayload{
		Timestamp: 1000, CPUPercent: 10, MemPercent: 40, DiskPercent: 55, Load1: 1.5, Procs: 100,
	})
	// fast：只动 cpu/mem，磁盘/负载/进程数必须保持
	s.UpdateMetrics("tier-001", &proto.MetricsPayload{
		Class: proto.MetricsClassFast, Timestamp: 2000, CPUPercent: 12, MemPercent: 41,
	})
	a, _ := s.GetAgent("tier-001")
	if a.LastMetric.DiskPercent != 55 || a.LastMetric.Load1 != 1.5 || a.LastMetric.Procs != 100 {
		t.Errorf("fast wiped other tiers: disk=%v load=%v procs=%v",
			a.LastMetric.DiskPercent, a.LastMetric.Load1, a.LastMetric.Procs)
	}
	if a.LastMetric.CPUPercent != 12 || a.LastMetric.MemPercent != 41 {
		t.Errorf("fast did not land: cpu=%v mem=%v", a.LastMetric.CPUPercent, a.LastMetric.MemPercent)
	}
	// temp：temps 落地，其他字段不动
	s.UpdateMetrics("tier-001", &proto.MetricsPayload{
		Class: proto.MetricsClassTemp, Timestamp: 3000,
		Temps: []proto.TempItem{{Name: "k10temp", Label: "Tctl", Celsius: 45}},
	})
	a, _ = s.GetAgent("tier-001")
	if len(a.LastMetric.Temps) != 1 || a.LastMetric.Temps[0].Celsius != 45 {
		t.Errorf("temp did not land: %+v", a.LastMetric.Temps)
	}
	if a.LastMetric.DiskPercent != 55 {
		t.Errorf("temp wiped disk: %v", a.LastMetric.DiskPercent)
	}
	// disk：容量字段更新
	s.UpdateMetrics("tier-001", &proto.MetricsPayload{
		Class: proto.MetricsClassDisk, Timestamp: 4000, DiskTotalKB: 100, DiskUsedKB: 60, DiskPercent: 60,
	})
	a, _ = s.GetAgent("tier-001")
	if a.LastMetric.DiskPercent != 60 || a.LastMetric.CPUPercent != 12 {
		t.Errorf("disk tier wrong merge: disk=%v cpu=%v", a.LastMetric.DiskPercent, a.LastMetric.CPUPercent)
	}
	// host：uptime/load/procs 更新
	s.UpdateMetrics("tier-001", &proto.MetricsPayload{
		Class: proto.MetricsClassHost, Timestamp: 5000, UptimeSec: 999, Load1: 2, Load5: 2, Load15: 2, Procs: 120,
	})
	a, _ = s.GetAgent("tier-001")
	if a.LastMetric.Procs != 120 || a.LastMetric.Load1 != 2 || a.LastMetric.UptimeSec != 999 {
		t.Errorf("host tier did not land: %+v", a.LastMetric)
	}

	// 环：全量 + fast 各追加一点；temp/disk/host 不追加
	pts := s.Series("tier-001")
	if len(pts) != 2 {
		t.Fatalf("series len = %d, want 2 (legacy + fast only)", len(pts))
	}
	// fast 点的 disk/load 取合并态（disk=55 时尚未有 disk 级报文，沿用全量值）
	if pts[1].Disk != 55 || pts[1].CPU != 12 {
		t.Errorf("fast ring point wrong: %+v", pts[1])
	}
}

// TestAlertEventKindAndResolveByID 事件型告警（ssh_login）不按 kind 合并：
// 每次触发都是独立条目、逐条按 ID 解决；状态型告警（high_cpu）保持
// 同 kind 原地更新语义。
func TestAlertEventKindAndResolveByID(t *testing.T) {
	s := New(t.TempDir())
	s.Register(&Agent{AgentID: "ev-1", Approval: "approved"})

	// 事件型：两次登录 → 两条独立告警
	mk := func(id string, at int64) *Alert {
		return &Alert{ID: id, AgentID: "ev-1", Kind: "ssh_login", Level: "info", Detail: id, CreatedAt: at}
	}
	if !s.AddAlert(mk("l1", 1000)) || !s.AddAlert(mk("l2", 2000)) {
		t.Fatal("event alerts should always create new entries")
	}
	a, _ := s.GetAgent("ev-1")
	if len(a.Alerts) != 2 {
		t.Fatalf("event kind merged: %d entries", len(a.Alerts))
	}
	// 逐条解决：只解决第一条
	if !s.ResolveAlertByID("ev-1", "l1") {
		t.Fatal("ResolveAlertByID failed")
	}
	if s.ResolveAlertByID("ev-1", "l1") {
		t.Error("second resolve of same id should be no-op")
	}
	a, _ = s.GetAgent("ev-1")
	if !a.Alerts[0].Resolved || a.Alerts[1].Resolved {
		t.Errorf("resolve by id wrong rows: l1=%v l2=%v", *a.Alerts[0], *a.Alerts[1])
	}
	// 事件型告警再触发仍新增（未解决的旧条目不吞并新条目）
	if !s.AddAlert(mk("l3", 3000)) {
		t.Error("new event after partial resolve should create entry")
	}

	// 状态型：同 kind 未解决 → 原地更新（既有语义不回归）
	s.AddAlert(&Alert{ID: "c1", AgentID: "ev-1", Kind: "high_cpu", Level: "warning", CreatedAt: 1000})
	if s.AddAlert(&Alert{ID: "c2", AgentID: "ev-1", Kind: "high_cpu", Level: "critical", CreatedAt: 2000}) {
		t.Error("state kind should merge in place")
	}
	a, _ = s.GetAgent("ev-1")
	hc := a.Alerts[len(a.Alerts)-1]
	if hc.Kind != "high_cpu" || hc.ID != "c1" || hc.Level != "critical" {
		t.Errorf("state alert merge broken: %+v", hc)
	}
}

// TestMetricsFeedNetRates fast 报文的网卡速率/TCP 状态须喂活
// NetRxRate/NetConns：此前只在打开网络监控面板时按需刷新，服务端
// 流量告警规则读到的是死数据（开了也永不触发）。
func TestMetricsFeedNetRates(t *testing.T) {
	s := New(t.TempDir())
	s.Register(&Agent{AgentID: "net-1", Hostname: "h1", Online: true})

	s.UpdateMetrics("net-1", &proto.MetricsPayload{
		Class: proto.MetricsClassFast, Timestamp: 1000,
		Net: []proto.NetRateItem{{Name: "eth0", RxBps: 2048, TxBps: 1024}, {Name: "eth1", RxBps: 4096, TxBps: 0}},
		TCP: &proto.TCPStates{Total: 42, Established: 40},
	})
	a, _ := s.GetAgent("net-1")
	if a.NetRxRate != 6144 || a.NetTxRate != 1024 {
		t.Errorf("rates not fed: rx=%v tx=%v, want 6144/1024", a.NetRxRate, a.NetTxRate)
	}
	if a.NetConns != 42 {
		t.Errorf("conns not fed: %d, want 42", a.NetConns)
	}

	// 不带 TCP 的报文：连接数保留（不得清零）
	s.UpdateMetrics("net-1", &proto.MetricsPayload{
		Class: proto.MetricsClassFast, Timestamp: 2000,
		Net: []proto.NetRateItem{{Name: "eth0", RxBps: 8192, TxBps: 0}},
	})
	a, _ = s.GetAgent("net-1")
	if a.NetRxRate != 8192 {
		t.Errorf("rates not updated: %v", a.NetRxRate)
	}
	if a.NetConns != 42 {
		t.Errorf("conns must survive TCP-less report: %d", a.NetConns)
	}

	// temp 级报文（无 Net）：速率保留原值
	s.UpdateMetrics("net-1", &proto.MetricsPayload{
		Class: proto.MetricsClassTemp, Timestamp: 3000,
		Temps: []proto.TempItem{{Name: "k10temp", Label: "Tctl", Celsius: 45}},
	})
	a, _ = s.GetAgent("net-1")
	if a.NetRxRate != 8192 {
		t.Errorf("temp report must not touch rates: %v", a.NetRxRate)
	}
}

// TestSeriesSinceSnapshot 环存的是合并态全量快照（非 fast 部分报文）：// SeriesSince 按毫秒时间戳过滤窗口，返回的快照里 temp/disk/host 字段
// 来自最近一次对应级报文——实时视图（tsdb live 档）据此直出全家族。
func TestSeriesSinceSnapshot(t *testing.T) {
	s := New(t.TempDir())
	s.Register(&Agent{AgentID: "live-001", Hostname: "h1", Online: true})

	s.UpdateMetrics("live-001", &proto.MetricsPayload{
		Class: proto.MetricsClassHost, Timestamp: 90_000, Load1: 2, Procs: 120,
	})
	s.UpdateMetrics("live-001", &proto.MetricsPayload{
		Class: proto.MetricsClassTemp, Timestamp: 95_000,
		Temps: []proto.TempItem{{Name: "k10temp", Label: "Tctl", Celsius: 45}},
	})
	s.UpdateMetrics("live-001", &proto.MetricsPayload{
		Class: proto.MetricsClassFast, Timestamp: 100_000,
		CPUPercent: 12, MemPercent: 41,
		Net:    []proto.NetRateItem{{Name: "eth0", RxBps: 1024, TxBps: 512}},
		DiskIO: []proto.DiskIOItem{{Name: "sda", ReadKbps: 10, WriteKbps: 20}},
		TCP:    &proto.TCPStates{Total: 9, Established: 7, TimeWait: 2},
	})
	s.UpdateMetrics("live-001", &proto.MetricsPayload{
		Class: proto.MetricsClassFast, Timestamp: 101_000, CPUPercent: 13, MemPercent: 42,
	})

	// 窗口只含 [100s, ...)：第一条 fast 快照 + 第二条
	got := s.SeriesSince("live-001", time.UnixMilli(100_000))
	if len(got) != 2 {
		t.Fatalf("SeriesSince len = %d, want 2", len(got))
	}
	// 快照是合并态全量：temp/host 字段在场，值来自最近一次对应级报文
	p := got[0]
	if p.CPUPercent != 12 || p.MemPercent != 41 {
		t.Errorf("fast fields wrong: cpu=%v mem=%v", p.CPUPercent, p.MemPercent)
	}
	if len(p.Temps) != 1 || p.Temps[0].Celsius != 45 {
		t.Errorf("temps not in snapshot: %+v", p.Temps)
	}
	if p.Load1 != 2 || p.Procs != 120 {
		t.Errorf("host fields not in snapshot: load=%v procs=%v", p.Load1, p.Procs)
	}
	if len(p.Net) != 1 || p.Net[0].RxBps != 1024 {
		t.Errorf("net not in snapshot: %+v", p.Net)
	}
	if p.TCP == nil || p.TCP.Established != 7 {
		t.Errorf("tcp not in snapshot: %+v", p.TCP)
	}
	// 两条快照独立（浅拷贝语义下互不别名）：后一条 CPU 是自己的值
	if got[1].CPUPercent != 13 {
		t.Errorf("second snapshot aliased: cpu=%v", got[1].CPUPercent)
	}
}

// TestRemoveAgentVsMetricLogWriters RemoveAgent 对 series/logs 的 delete
// 必须持各自的锁。Store 是分锁设计（agentsMu/seriesMu/logsMu 各管各的 map），
// 但 RemoveAgent 只持 agentsMu 就裸 delete series/logs——卸载路径的删除
// 与在线 agent 的 UpdateMetrics（seriesMu 追加）/AddLog（logsMu 追加）
// 天然并发：只持 agentsMu 的裸 delete 与持锁 append 同写一张 map。
// 本测试在 -race 下并发打点，HEAD 上必报 race；修复后（分锁 delete）
// 必须干净通过。写侧批量注册全新主机后持续打点（全新 ID 不会被
// tombstone 拒绝），删侧逐台 RemoveAgent 模拟卸载清理。
func TestRemoveAgentVsMetricLogWriters(t *testing.T) {
	s := New()
	const batch = 60
	ids := make([]string, 0, batch)
	for i := 0; i < batch; i++ {
		id := fmt.Sprintf("race-agent-%02d", i)
		ids = append(ids, id)
		s.Register(&Agent{AgentID: id, Hostname: id})
	}

	var wg sync.WaitGroup
	// 写侧 x2：模拟在线 agent 的 1s 指标节奏与日志吞入
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := 0; round < 3; round++ {
				for i, id := range ids {
					s.UpdateMetrics(id, &proto.MetricsPayload{
						Class:      proto.MetricsClassFast,
						CPUPercent: float64(i),
						MemPercent: float64(i),
						Timestamp:  int64(i),
					})
					s.AddLog(id, LogEntry{Timestamp: int64(i), Level: "info", Message: "tick"})
				}
			}
		}()
	}
	// 删侧：模拟卸载批准后的清理（与写侧并发逐台删除）
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, id := range ids {
			s.RemoveAgent(id)
		}
	}()
	wg.Wait()
}

// TestCloneAgentDoesNotShareLastMetric cloneAgent 曾把 LastMetric 当作
// 「安装后不再改写」的不可变对象共享，但分级合并（mergeMetric）对它
// 逐字段原地改写：克隆读者（monitor 循环/HTTP 序列化）不持 agentsMu，
// 与写者并发访问同一对象——切片头（ptr/len/cap）撕裂可致越界读。
// 克隆必须持有私有拷贝。
func TestCloneAgentDoesNotShareLastMetric(t *testing.T) {
	st := New(t.TempDir())
	st.Register(&Agent{AgentID: "lm1", Name: "lm1", Hostname: "lm1", IP: "127.0.0.1", OS: "linux", Arch: "amd64"})
	st.UpdateMetrics("lm1", &proto.MetricsPayload{Class: proto.MetricsClassFast, Timestamp: 1, CPUPercent: 50,
		Net: []proto.NetRateItem{{Name: "eth0", RxBps: 1, TxBps: 2}}})

	c1, ok := st.GetAgent("lm1")
	if !ok || c1.LastMetric == nil {
		t.Fatalf("agent/metric missing: %v %v", ok, c1.LastMetric)
	}
	c2, _ := st.GetAgent("lm1")
	if c1.LastMetric == c2.LastMetric {
		t.Fatal("克隆共享活 LastMetric 对象：mergeMetric 原地改写它与克隆读者并发（无锁读同一内存）")
	}
	// 私有拷贝内容一致
	if c1.LastMetric.CPUPercent != 50 || len(c1.LastMetric.Net) != 1 {
		t.Fatalf("拷贝内容不一致: cpu=%v net=%d", c1.LastMetric.CPUPercent, len(c1.LastMetric.Net))
	}
	// 活对象后续原地合并不得影响已发出的克隆（读侧稳定）
	st.UpdateMetrics("lm1", &proto.MetricsPayload{Class: proto.MetricsClassFast, Timestamp: 2, CPUPercent: 99})
	if c1.LastMetric.CPUPercent != 50 {
		t.Fatal("早前克隆观察到后续原地合并：它仍别名活对象")
	}
}

// TestCloneAgentLastMetricConcurrentReads -race 下守卫：并发更新与
// 克隆读取不得出现共享内存访问对（修复前此测试在 -race 下必报）。
func TestCloneAgentLastMetricConcurrentReads(t *testing.T) {
	st := New(t.TempDir())
	st.Register(&Agent{AgentID: "lm2", Name: "lm2", Hostname: "lm2", IP: "127.0.0.1", OS: "linux", Arch: "amd64"})
	st.UpdateMetrics("lm2", &proto.MetricsPayload{Class: proto.MetricsClassFast, Timestamp: 1, CPUPercent: 1,
		Net: []proto.NetRateItem{{Name: "eth0", RxBps: 1}}})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 800; i++ {
			st.UpdateMetrics("lm2", &proto.MetricsPayload{Class: proto.MetricsClassFast,
				Timestamp: int64(i), CPUPercent: float64(i % 100),
				Net: []proto.NetRateItem{{Name: "eth0", RxBps: float64(i)}}})
		}
	}()
	for i := 0; i < 800; i++ {
		c, ok := st.GetAgent("lm2")
		if !ok || c.LastMetric == nil {
			continue
		}
		_ = c.LastMetric.CPUPercent
		for _, n := range c.LastMetric.Net {
			_ = n.RxBps
		}
	}
	<-done
}

// TestAddAlertEventFloodKeepsOtherKinds 事件型告警逐次生成（ssh_login
// 每次登录一条，不按 kind 合并）。混合环若按「盲切尾部」裁剪，单 kind
// 洪泛（如脚本化登录的主机开启逐次通知）会逐出其他 kind 的全部条目：
// 面板按 kind 前缀过滤（net_* / ssh_*），受挤 kind 的历史假性清空，
// 活动告警的可见性一并丢失。裁剪必须逐出「持有条目最多的 kind」的
// 最旧一条——洪泛 kind 只让位自己的槽位。
func TestAddAlertEventFloodKeepsOtherKinds(t *testing.T) {
	st := New(t.TempDir())
	st.Register(&Agent{AgentID: "af1", Name: "af1", Hostname: "af1", IP: "127.0.0.1", OS: "linux", Arch: "amd64"})

	// net_spike 告警先在环内：一条已解决历史 + 一条活动
	st.AddAlert(&Alert{AgentID: "af1", ID: "n-old", Kind: "net_spike", Level: "warning", CreatedAt: 1000, Resolved: true})
	st.AddAlert(&Alert{AgentID: "af1", ID: "n-new", Kind: "net_spike", Level: "warning", CreatedAt: 1100})

	// ssh_login 事件洪泛：60 次逐条事件
	for i := 0; i < 60; i++ {
		st.AddAlert(&Alert{AgentID: "af1", ID: fmt.Sprintf("e%02d", i), Kind: "ssh_login", Level: "info", CreatedAt: int64(2000 + i)})
	}

	a, _ := st.GetAgent("af1")
	got := map[string]int{}
	newestNet := false
	for _, al := range a.Alerts {
		got[al.Kind]++
		if al.ID == "n-new" {
			newestNet = true
		}
	}
	if got["net_spike"] != 2 {
		t.Fatalf("洪泛把 net_spike 历史逐出告警环：got %v", got)
	}
	if !newestNet {
		t.Fatal("洪泛把 net_spike 的活动条目逐出：面板可见性丢失")
	}
	if len(a.Alerts) != 50 {
		t.Fatalf("环仍应收敛到上限 50：len=%d", len(a.Alerts))
	}
}

// TestAddAlertSingleKindStillTrims 单 kind 洪泛仍裁到上限且保留最新
// （多数让位裁剪对单 kind 退化为旧的逐条淘汰语义）。
func TestAddAlertSingleKindStillTrims(t *testing.T) {
	st := New(t.TempDir())
	st.Register(&Agent{AgentID: "af2", Name: "af2", Hostname: "af2", IP: "127.0.0.1", OS: "linux", Arch: "amd64"})
	for i := 0; i < 60; i++ {
		st.AddAlert(&Alert{AgentID: "af2", ID: fmt.Sprintf("e%02d", i), Kind: "ssh_login", Level: "info", CreatedAt: int64(i)})
	}
	a, _ := st.GetAgent("af2")
	if len(a.Alerts) != 50 {
		t.Fatalf("单 kind 洪泛应收敛到 50：len=%d", len(a.Alerts))
	}
	oldest, newest := true, false
	for _, al := range a.Alerts {
		if al.ID == "e00" {
			oldest = false
		}
		if al.ID == "e59" {
			newest = true
		}
	}
	if !newest {
		t.Fatal("最新条目必须保留")
	}
	if !oldest {
		t.Fatal("最旧条目应被淘汰")
	}
}

// TestAddAlertTrimsOversizedRestoredRing 恢复态可能带出超过上限的旧环
// （旧版本数据/手工编辑）：下一次 AddAlert 必须一次收敛，且新到的
// 少数 kind 不得在收敛中丢失。
func TestAddAlertTrimsOversizedRestoredRing(t *testing.T) {
	st := New(t.TempDir())
	st.Register(&Agent{AgentID: "af3", Name: "af3", Hostname: "af3", IP: "127.0.0.1", OS: "linux", Arch: "amd64"})
	st.agentsMu.Lock()
	seed := make([]*Alert, 60)
	for i := range seed {
		seed[i] = &Alert{AgentID: "af3", ID: fmt.Sprintf("s%02d", i), Kind: "ssh_login", Level: "info", CreatedAt: int64(i)}
	}
	st.agents["af3"].Alerts = seed
	st.agentsMu.Unlock()

	st.AddAlert(&Alert{AgentID: "af3", ID: "cpu1", Kind: "high_cpu", Level: "critical", CreatedAt: 9999})
	a, _ := st.GetAgent("af3")
	if len(a.Alerts) > 50 {
		t.Fatalf("恢复态超长环未收敛：len=%d", len(a.Alerts))
	}
	foundCPU := false
	for _, al := range a.Alerts {
		if al.ID == "cpu1" {
			foundCPU = true
		}
	}
	if !foundCPU {
		t.Fatal("收敛中把新到的少数 kind 逐出")
	}
}

// TestCrashLogCacheNotSerialized：宕机缓存不进 Agent API 序列化，时间戳保留。
func TestCrashLogCacheNotSerialized(t *testing.T) {
	dir := t.TempDir()
	st := New(dir)
	st.Register(&Agent{AgentID: "cx", Hostname: "cx", IP: "10.0.0.9", Approval: "approved"})
	st.CacheCrashLog("cx", json.RawMessage(`{"entries":[{"source":"vmcore"}],"total":1}`))
	data, _ := json.Marshal(st.ListAgents())
	if strings.Contains(string(data), "vmcore") || strings.Contains(string(data), `"crash_log":`) {
		t.Fatal("宕机缓存泄漏进了 agents 列表序列化")
	}
	if !strings.Contains(string(data), "crash_log_at") {
		t.Fatal("采集时间戳应保留在序列化中（采集新近度提示）")
	}
	// 缓存本体仍可经定向接口取回
	got, at := st.CachedCrashLog("cx")
	if len(got) == 0 || at == 0 {
		t.Fatal("定向缓存读取应可用")
	}
}

// TestCrashCachePersistRoundTrip：宕机缓存落盘 → 新 Store 恢复回读。
func TestCrashCachePersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/crash_cache.json"

	st1 := New(dir)
	st1.Register(&Agent{AgentID: "cx", Hostname: "cx", IP: "10.0.0.9", Approval: "approved"})
	if err := st1.EnableCrashPersist(path); err != nil {
		t.Fatalf("EnableCrashPersist: %v", err)
	}
	payload := json.RawMessage(`{"entries":[{"source":"vmcore","panic":"boom"}],"total":1}`)
	st1.CacheCrashLog("cx", payload)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("缓存应已落盘: %v", err)
	}

	// 重启语义：新 Store + 同路径恢复，主机记录先就位
	st2 := New(dir)
	st2.Register(&Agent{AgentID: "cx", Hostname: "cx", IP: "10.0.0.9", Approval: "approved"})
	if err := st2.EnableCrashPersist(path); err != nil {
		t.Fatalf("恢复: %v", err)
	}
	got, at := st2.CachedCrashLog("cx")
	if string(got) != string(payload) {
		t.Fatalf("恢复内容不符: %s", string(got))
	}
	if at <= 0 {
		t.Fatalf("恢复时间戳应保留: %d", at)
	}
}

// TestCrashCachePersistCorrupt：损坏文件降级为空缓存，不阻塞启动。
func TestCrashCachePersistCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/crash_cache.json"
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := New(dir)
	st.Register(&Agent{AgentID: "cx", Hostname: "cx", IP: "10.0.0.9", Approval: "approved"})
	if err := st.EnableCrashPersist(path); err != nil {
		t.Fatalf("损坏文件应降级继续: %v", err)
	}
	if got, _ := st.CachedCrashLog("cx"); len(got) != 0 {
		t.Fatalf("降级后应为空缓存，实际 %s", string(got))
	}
	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatalf("损坏文件应挪 .corrupt: %v", err)
	}
}

// TestCrashCachePersistUnknownAgent：恢复时主机记录缺失的条目跳过（不建僵尸记录）。
func TestCrashCachePersistUnknownAgent(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/crash_cache.json"
	if err := os.WriteFile(path, []byte(`[{"agent_id":"ghost","data":"{}","at":1700000000000}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	st := New(dir)
	st.Register(&Agent{AgentID: "cx", Hostname: "cx", IP: "10.0.0.9", Approval: "approved"})
	if err := st.EnableCrashPersist(path); err != nil {
		t.Fatalf("EnableCrashPersist: %v", err)
	}
	if _, ok := st.GetAgent("ghost"); ok {
		t.Fatal("不应为未知主机建立记录")
	}
}

// TestSaveTombstonesSerializes 落盘写手段必须经 saveMu 串行化（与
// saveCrashCache/Persister.Save 同纪律）：并发 RemoveAgent 会在共享
// tombstones.json.tmp 上互踩撕裂写。持 saveMu 期间写手必须阻塞。
func TestSaveTombstonesSerializes(t *testing.T) {
	st := New(t.TempDir())

	st.saveMu.Lock()
	done := make(chan error, 1)
	go func() { done <- st.saveTombstones() }()
	select {
	case err := <-done:
		st.saveMu.Unlock()
		t.Fatalf("saveTombstones 在 saveMu 持有期间完成写盘（未串行化）: %v", err)
	case <-time.After(200 * time.Millisecond):
		// 预期阻塞
	}
	st.saveMu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("saveTombstones: %v", err)
	}
}

// TestSaveCrashCacheSerializes 同款纪律的行为钉：宕机采集落盘必须经
// saveMu 串行化，持锁期间阻塞，释放后完成且文件真正落盘。
func TestSaveCrashCacheSerializes(t *testing.T) {
	dir := t.TempDir()
	st := New()
	if err := st.EnableCrashPersist(dir + "/crash_cache.json"); err != nil {
		t.Fatalf("EnableCrashPersist: %v", err)
	}
	st.agentsMu.Lock()
	st.agents["crash-1"] = &Agent{AgentID: "crash-1", CrashLog: json.RawMessage(`{"k":1}`), CrashLogAt: 1}
	st.agentsMu.Unlock()

	st.saveMu.Lock()
	done := make(chan struct{})
	go func() { st.saveCrashCache(); close(done) }()
	select {
	case <-done:
		st.saveMu.Unlock()
		t.Fatal("saveCrashCache 在 saveMu 持有期间完成写盘（未串行化）")
	case <-time.After(200 * time.Millisecond):
		// 预期阻塞
	}
	st.saveMu.Unlock()
	<-done
	if _, err := os.Stat(dir + "/crash_cache.json"); err != nil {
		t.Fatalf("crash cache 未落盘: %v", err)
	}
}

// TestResolveAllAlertsPersists 全量解决告警必须触发落盘：姊妹路径
// ResolveAlert/ResolveAlertByID 都是「解决即落盘」——PersistRecord.Alerts
// 快照含告警环，ResolveAllAlerts 若漏触发，重启后已解决告警按上次
// 快照复活为未解决（幽灵告警），与两条姊妹路径的落盘纪律不一致。
// 缺陷树：fired 不增长 → RED。空转（无未解决项）不得触发，与
// ResolveAlert 同纪律。
func TestResolveAllAlertsPersists(t *testing.T) {
	st := New()
	var fired int
	st.OnPersist = func() { fired++ }
	st.Register(&Agent{AgentID: "a1", Hostname: "h1"})
	st.AddAlert(&Alert{AgentID: "a1", Kind: "net_rx", Level: "warning", CreatedAt: 1})
	st.AddAlert(&Alert{AgentID: "a1", Kind: "ssh_brute", Level: "critical", CreatedAt: 2})
	before := fired // AddAlert 两条各自触发落盘，基线在此

	st.ResolveAllAlerts("a1")
	if fired <= before {
		t.Fatalf("全量解决告警必须触发落盘（防重启幽灵复活）: before=%d after=%d", before, fired) // RED on HEAD
	}
	a, ok := st.GetAgent("a1")
	if !ok {
		t.Fatal("agent 应存在")
	}
	for _, al := range a.Alerts {
		if !al.Resolved {
			t.Fatalf("告警 %s 应已解决", al.Kind)
		}
	}

	// 空转不触发（镜像 ResolveAlert 的 resolved 门）
	before = fired
	st.ResolveAllAlerts("a1")
	if fired != before {
		t.Fatalf("空转（无未解决项）不应触发落盘: before=%d after=%d", before, fired)
	}
}
