package store

import (
	"testing"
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
