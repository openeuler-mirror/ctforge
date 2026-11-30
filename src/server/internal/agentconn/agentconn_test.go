package agentconn

import (
	"encoding/json"
	"net"
	"testing"

	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// dialHandshake 用 pipe 模拟 agent 与服务端完成一次 handshake_req/ack 交换
func dialHandshake(t *testing.T, srv *Server, agentID string) proto.HandshakeAckPayload {
	return dialHandshakeMid(t, srv, agentID, "")
}

// dialHandshakeMid 同 dialHandshake，但可指定 machineid（主机唯一标识）
func dialHandshakeMid(t *testing.T, srv *Server, agentID, machineID string) proto.HandshakeAckPayload {
	return dialHandshakeFull(t, srv, agentID, machineID, "")
}

// dialHandshakeFull 同上，且可指定 agent 自报的 bound_server_id（本地绑定）。
func dialHandshakeFull(t *testing.T, srv *Server, agentID, machineID, boundServerID string) proto.HandshakeAckPayload {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()

	go func() {
		srv.Handle(server)
		server.Close()
	}()

	pl := map[string]any{
		"agent_id": agentID,
		"hostname": "host-" + agentID,
		"ip":       "10.9.8.7",
	}
	if machineID != "" {
		pl["machineid"] = machineID
	}
	if boundServerID != "" {
		pl["bound_server_id"] = boundServerID
	}
	req := &proto.Message{
		ID:      "hs-1",
		Type:    proto.MsgHandshakeReq,
		Payload: proto.MustPayload(pl),
	}
	if err := proto.Encode(client, req); err != nil {
		t.Fatalf("encode handshake_req: %v", err)
	}
	ack, err := proto.Decode(client)
	if err != nil {
		t.Fatalf("decode handshake_ack: %v", err)
	}
	var p proto.HandshakeAckPayload
	if err := json.Unmarshal(ack.Payload, &p); err != nil {
		t.Fatalf("unmarshal ack payload: %v", err)
	}
	return p
}

// TestHandshakeAutoApprove 默认批准开启：未知主机握手即自动准入
func TestHandshakeAutoApprove(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-1", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	ack := dialHandshake(t, srv, "auto-agent-1")
	if !ack.Approved {
		t.Fatalf("默认批准开启时未知主机应自动准入，message=%q", ack.Message)
	}
	if ack.ServerID != "srv-id-1" {
		t.Fatalf("ack 应携带 server_id，实际 %q", ack.ServerID)
	}
	if got := st.ApprovalOf("auto-agent-1"); got != "approved" {
		t.Fatalf("store 中批准状态应为 approved，实际 %q", got)
	}
	if a, ok := st.GetAgent("auto-agent-1"); !ok || a.BoundServerID != "srv-id-1" {
		t.Fatalf("应绑定到当前服务端: %+v", a)
	}

	// 已批准主机再次握手：直接 approved
	ack2 := dialHandshake(t, srv, "auto-agent-1")
	if !ack2.Approved {
		t.Fatalf("已批准主机再握手应 approved，message=%q", ack2.Message)
	}
}

// TestHandshakeManualApprove 默认批准关闭：未知主机注册为 pending，等待人工确认
func TestHandshakeManualApprove(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-2", "test", "127.0.0.1", 9000)
	s := store.NewSettings("")
	if err := s.SetAutoApprove(false); err != nil {
		t.Fatalf("关闭默认批准失败: %v", err)
	}
	srv.SetSettings(s)

	ack := dialHandshake(t, srv, "manual-agent-1")
	if ack.Approved {
		t.Fatalf("默认批准关闭时未知主机不应准入，message=%q", ack.Message)
	}
	if got := st.ApprovalOf("manual-agent-1"); got != "pending" {
		t.Fatalf("store 中批准状态应为 pending，实际 %q", got)
	}
	if a, ok := st.GetAgent("manual-agent-1"); !ok || a.Online {
		t.Fatalf("pending 主机握手重试不应点亮在线状态（无会话、不采集数据）")
	}
}

// TestHandshakeRejectedWinsExplicit 默认批准开启时，被明确拒绝的主机不自动复活
func TestHandshakeRejectedWinsExplicit(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-3", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	// 先准入再由管理员显式拒绝
	_ = dialHandshake(t, srv, "bad-agent")
	st.SetApproval("bad-agent", "rejected", "")
	ack := dialHandshake(t, srv, "bad-agent")
	if ack.Approved {
		t.Fatalf("被明确拒绝的主机不应被默认批准复活，message=%q", ack.Message)
	}
	if got := st.ApprovalOf("bad-agent"); got != "rejected" {
		t.Fatalf("状态应保持 rejected，实际 %q", got)
	}
}

// TestHandshakeOtherServerRejected 绑定到其他服务端的主机：默认批准不覆盖
func TestHandshakeOtherServerRejected(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-4", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	ack := dialHandshake(t, srv, "mine-agent") // 自动准入到 srv-id-4
	if !ack.Approved {
		t.Fatalf("预设失败：应先自动准入")
	}

	// agent 自报绑在其他服务端：拒绝接管（防冒充语义）；store 记录
	// 随自报刷新为旧绑定，主机列表据此显示"绑定他处"。
	ack2 := dialHandshakeFull(t, srv, "mine-agent", "", "another-server")
	if ack2.Approved {
		t.Fatalf("自报绑定其他服务端的主机应被拒绝，message=%q", ack2.Message)
	}
	if a, ok := st.GetAgent("mine-agent"); !ok || a.BoundServerID != "another-server" {
		t.Fatalf("store 应记录自报的旧绑定: %+v", a)
	}

	// 未授权前持续拒绝（换绑授权是消费性的，不能凭空放行）
	ack3 := dialHandshakeFull(t, srv, "mine-agent", "", "another-server")
	if ack3.Approved {
		t.Fatalf("未授权换绑不应放行，message=%q", ack3.Message)
	}

	// 管理员授权换绑：下一次握手放行，ack 携带 rebind 标记
	st.RequestRebind("mine-agent")
	ack4 := dialHandshakeFull(t, srv, "mine-agent", "", "another-server")
	if !ack4.Approved || !ack4.Rebind {
		t.Fatalf("换绑授权后应放行并携带 rebind 标记: %+v", ack4)
	}
	if a, ok := st.GetAgent("mine-agent"); !ok || a.BoundServerID != "srv-id-4" {
		t.Fatalf("换绑后应绑定到本端: %+v", a)
	}
}

// TestHandshakeMachineIDInheritApproval 同一台机器改名重连（agent_id 变、
// machineid 不变）：即使默认批准关闭也继承既有 approved 状态，无需重新人工批准
func TestHandshakeMachineIDInheritApproval(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-5", "test", "127.0.0.1", 9000)
	// 默认批准关闭：新身份不会自动准入，只能靠 machineid 继承
	s := store.NewSettings("")
	if err := s.SetAutoApprove(false); err != nil {
		t.Fatalf("关闭默认批准失败: %v", err)
	}
	srv.SetSettings(s)

	// 既有主机：admin-1 已批准并绑定本服务端
	st.Register(&store.Agent{
		AgentID: "admin-1", MachineID: "mid-aaa", Approval: "approved",
		BoundServerID: "srv-id-5",
	})

	// 同一台机器（machineid=mid-aaa）改名为 admin-1-renamed 重连
	ack := dialHandshakeMid(t, srv, "admin-1-renamed", "mid-aaa")
	if !ack.Approved {
		t.Fatalf("同机改名重连应继承 approved，message=%q", ack.Message)
	}
	if got := st.ApprovalOf("admin-1-renamed"); got != "approved" {
		t.Fatalf("新 agent_id 状态应为 approved，实际 %q", got)
	}
	a, ok := st.GetAgent("admin-1-renamed")
	if !ok || a.MachineID != "mid-aaa" {
		t.Fatalf("新记录应携带 machineid: %+v", a)
	}
	if a.BoundServerID != "srv-id-5" {
		t.Fatalf("新记录应绑定本服务端，实际 %q", a.BoundServerID)
	}
}

// TestHandshakeMachineIDRejectedInherit 被明确拒绝的主机改名重连：
// machineid 命中 rejected 记录 → 同样拒绝，默认批准不复活
func TestHandshakeMachineIDRejectedInherit(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-6", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings("")) // 默认批准开启

	// 既有主机已被明确拒绝
	st.Register(&store.Agent{
		AgentID: "bad-1", MachineID: "mid-bad", Approval: "rejected",
	})

	// 同机改名重连：继承 rejected
	ack := dialHandshakeMid(t, srv, "bad-1-renamed", "mid-bad")
	if ack.Approved {
		t.Fatalf("被拒主机改名重连不应被默认批准复活，message=%q", ack.Message)
	}
	if got := st.ApprovalOf("bad-1-renamed"); got != "rejected" {
		t.Fatalf("新 agent_id 状态应为 rejected，实际 %q", got)
	}
}

// TestHandshakeMachineIDTombstone 被管理员删除的主机（双维度黑名单）：
// 同机改名重连同样拒绝
func TestHandshakeMachineIDTombstone(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-7", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	// 既有主机已批准，随后被管理员删除（进黑名单）
	st.Register(&store.Agent{
		AgentID: "gone-1", MachineID: "mid-gone", Approval: "approved",
		BoundServerID: "srv-id-7",
	})
	st.RemoveAgent("gone-1")

	// 同机改名重连：machineid 黑名单命中 → 拒绝
	ack := dialHandshakeMid(t, srv, "gone-1-renamed", "mid-gone")
	if ack.Approved {
		t.Fatalf("已删除主机改名重连应被拒绝，message=%q", ack.Message)
	}
	// 原 agent_id 也无法再接入
	ack2 := dialHandshakeMid(t, srv, "gone-1", "mid-gone")
	if ack2.Approved {
		t.Fatalf("已删除主机原名重连应被拒绝，message=%q", ack2.Message)
	}
}

// TestHandshakeMachineIDInheritOverDiscovered 发现广播竞态：
// 局域网发现先于握手预创建了新名的 pending 记录——不应阻断
// machineid 继承（pending 不是决策）
func TestHandshakeMachineIDInheritOverDiscovered(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-9", "test", "127.0.0.1", 9000)
	s := store.NewSettings("")
	if err := s.SetAutoApprove(false); err != nil {
		t.Fatalf("关闭默认批准失败: %v", err)
	}
	srv.SetSettings(s)

	// 既有主机（旧名）已批准并绑定本服务端
	st.Register(&store.Agent{
		AgentID: "old-name", MachineID: "mid-disc", Approval: "approved",
		BoundServerID: "srv-id-9",
	})
	// 局域网发现广播预创建了新名的 pending 记录（竞态源头）
	st.Discover(&store.Agent{AgentID: "new-name", IP: "10.1.1.9"})

	ack := dialHandshakeMid(t, srv, "new-name", "mid-disc")
	if !ack.Approved {
		t.Fatalf("发现预创建的 pending 不应阻断 machineid 继承，message=%q", ack.Message)
	}
	a, ok := st.GetAgent("new-name")
	if !ok || a.Approval != "approved" {
		t.Fatalf("记录应物化为 approved（防 Register 合并回退）: %+v", a)
	}
	if a.BoundServerID != "srv-id-9" {
		t.Fatalf("应绑定本服务端，实际 %q", a.BoundServerID)
	}
	if a.MachineID != "mid-disc" {
		t.Fatalf("应携带 machineid: %+v", a)
	}
}

// TestHandshakeAgentIDFallbackMachineID agent_id 未配置时以 machineid 为身份
func TestHandshakeAgentIDFallbackMachineID(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-8", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	// agent_id 为空、machineid 非空：记录应以 machineid 为 agent_id
	ack := dialHandshakeMid(t, srv, "", "mid-fallback")
	if !ack.Approved {
		t.Fatalf("machineid 兜底身份应自动准入，message=%q", ack.Message)
	}
	if got := st.ApprovalOf("mid-fallback"); got != "approved" {
		t.Fatalf("应以 machineid 作为 agent_id 落库，实际状态 %q", got)
	}
	if a, ok := st.GetAgent("mid-fallback"); !ok || a.MachineID != "mid-fallback" {
		t.Fatalf("记录应按 machineid 键落库: %+v", a)
	}
}
