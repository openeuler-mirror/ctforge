package agentconn

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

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

	// agent 自报绑在其他服务端：服务端照常批准接管（批准制即门控），
	// ack 附带 rebind 标记让仍校验身份的旧版 agent 无感换绑。
	ack2 := dialHandshakeFull(t, srv, "mine-agent", "", "another-server")
	if !ack2.Approved {
		t.Fatalf("自报他端绑定应照常批准，message=%q", ack2.Message)
	}
	if !ack2.Rebind {
		t.Fatalf("自报他端绑定的 ack 应携带 rebind 标记: %+v", ack2)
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

// TestReconnectOldConnDoesNotFlapOffline 同一 agentID 重连：
// 新连接注册会关闭旧连接，旧连接的清理 defer 若无条件执行
// SetOnline(false)/OnOffline，会与新版 SetOnline(true) 竞速——
// 刚重连的主机被旧清理打回离线，并误记一条假离线事件
// （OfflineCount 虚增、history 挂账直到下次重连才闭合）。
// 旧连接被顶替后必须静默退场：不动在线状态、不发离线回调。
func TestReconnectOldConnDoesNotFlapOffline(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-recon", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	offlineCh := make(chan string, 4)
	srv.OnOffline = func(agentID string) {
		offlineCh <- agentID
	}
	done := make(chan struct{})

	// Register 路径要求预先批准（ResolveApproval 必须返回 approved，
	// 否则服务端只回 pending_approval 不建立会话）
	st.Register(&store.Agent{
		AgentID: "recon-1", MachineID: "mid-recon",
		Approval: "approved", BoundServerID: "srv-recon",
	})

	// 连接 A：注册并保持
	clientA, serverA := net.Pipe()
	defer clientA.Close()
	go func() {
		srv.Handle(serverA)
		serverA.Close()
		close(done)
	}()
	regA := &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(proto.RegisterPayload{AgentID: "recon-1", Hostname: "h1", IP: "10.0.0.1"})}
	if err := proto.Encode(clientA, regA); err != nil {
		t.Fatalf("encode register A: %v", err)
	}
	if ack, err := proto.Decode(clientA); err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("register A 未确认: %v %v", ack, err)
	}

	// 等 A 的会话进入读循环后再重连（确保 dispatch 侧已就绪）
	time.Sleep(50 * time.Millisecond)

	// 连接 B：同一 agentID 重连 → 服务端关闭 A
	clientB, serverB := net.Pipe()
	defer clientB.Close()
	go func() {
		srv.Handle(serverB)
		serverB.Close()
	}()
	regB := &proto.Message{ID: "reg-2", Type: proto.MsgRegister,
		Payload: proto.MustPayload(proto.RegisterPayload{AgentID: "recon-1", Hostname: "h1", IP: "10.0.0.1"})}
	if err := proto.Encode(clientB, regB); err != nil {
		t.Fatalf("encode register B: %v", err)
	}
	if ack, err := proto.Decode(clientB); err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("register B 未确认: %v %v", ack, err)
	}

	// A 被关闭后其清理 defer 执行完：等它跑完再断言
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("旧连接清理超时未完成")
	}

	// B 仍在会话中：主机必须保持在线，且旧连接退场不得触发离线副作用
	if a, ok := st.GetAgent("recon-1"); !ok || !a.Online {
		t.Fatalf("重连后主机应保持在线（旧连接清理误置离线）: %+v", a)
	}
	select {
	case id := <-offlineCh:
		t.Fatalf("旧连接被顶替仍触发了 OnOffline 回调（误报离线告警）: %s", id)
	default:
	}

	// B 正常断开：这才是一次真正的离线
	clientB.Close()
	select {
	case id := <-offlineCh:
		if id != "recon-1" {
			t.Fatalf("OnOffline 回调的 agentID 应为 recon-1，实际 %s", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("真正断开后未触发 OnOffline（离线告警丢失）")
	}
	waitFor(t, 2*time.Second, func() bool {
		if a, ok := st.GetAgent("recon-1"); ok {
			return !a.Online
		}
		return false
	})
}

// waitFor 轮询等待条件成立（超时 t.Fatal）
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("等待条件超时")
}

// TestHandshakePendingNotifiesPersistence 默认批准关闭：新建 pending 记录必须
// 触发 OnApprovalChange——批准台数据只经该回调 → approvals.json 落盘。
// 旧代码 pending 分支不通知：待批准主机仅存于内存，服务重启后从批准台
// 消失，agent 若不再重试，管理员将永久无从知晓该接入请求。
func TestHandshakePendingNotifiesPersistence(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-pend", "test", "127.0.0.1", 9000)
	s := store.NewSettings("")
	if err := s.SetAutoApprove(false); err != nil {
		t.Fatalf("关闭默认批准失败: %v", err)
	}
	srv.SetSettings(s)

	notified := 0
	srv.OnApprovalChange = func() { notified++ }

	ack := dialHandshake(t, srv, "pend-agent-1")
	if ack.Approved {
		t.Fatalf("默认批准关闭时未知主机不应准入，message=%q", ack.Message)
	}
	if notified == 0 {
		t.Fatal("新建 pending 记录未触发 OnApprovalChange（重启后批准台将丢失该主机）")
	}

	// 状态未变的重复握手不应反复落盘（agent 会周期性重试握手）
	before := notified
	_ = dialHandshake(t, srv, "pend-agent-1")
	if notified != before {
		t.Fatalf("重复 pending 握手不应再次触发持久化（%d → %d）", before, notified)
	}
}

// TestDispatchDropsEmptyPayloadFrames 空 payload 的数据帧不应被执行：
// DecodePayload 对空载荷静默返回零值结构体，dispatch 照常下发会把已入库
// 指标整包替换成零值（Class=="" 走旧版全量替换）、把零值异常送进告警
// 引擎、落一行零值日志、把 ctforge 运行状态清成空串——这些帧应整帧丢弃。
func TestDispatchDropsEmptyPayloadFrames(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-e", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	if ack := dialHandshake(t, srv, "empty-agent-1"); !ack.Approved {
		t.Fatalf("默认批准开启时应自动准入，message=%q", ack.Message)
	}
	ac := &AgentConn{AgentID: "empty-agent-1"}

	// 先喂正常帧建立基线：全量指标（CPU 50）与 running 守护进程状态
	srv.dispatch(ac, &proto.Message{Type: proto.MsgMetrics,
		Payload: proto.MustPayload(proto.MetricsPayload{CPUPercent: 50})})
	srv.dispatch(ac, &proto.Message{Type: proto.MsgCtfDaemon,
		Payload: proto.MustPayload(map[string]any{"state": "running", "message": "ok"})})

	// 空 payload 异常帧不应触发告警回调
	anomalyFired := false
	srv.OnAnomaly = func(agentID string, a proto.AnomalyPayload) { anomalyFired = true }
	srv.dispatch(ac, &proto.Message{Type: proto.MsgAnomaly})
	if anomalyFired {
		t.Fatal("空 payload 异常帧不应触发告警回调")
	}

	// 空 payload 日志帧不应落零值日志行
	srv.dispatch(ac, &proto.Message{Type: proto.MsgLog})
	if logs := st.Logs("empty-agent-1", 10); len(logs) != 0 {
		t.Fatalf("空 payload 日志帧不应落库，实际 %d 行", len(logs))
	}

	// 空 payload 指标帧不应把已入库指标替换成零值
	srv.dispatch(ac, &proto.Message{Type: proto.MsgMetrics})
	if a, ok := st.GetAgent("empty-agent-1"); !ok || a.LastMetric == nil || a.LastMetric.CPUPercent != 50 {
		t.Fatalf("空 payload 指标帧不应清掉已入库指标: %+v", a.LastMetric)
	}

	// 空 payload 守护进程状态帧不应把 running 清成空串
	if a, ok := st.GetAgent("empty-agent-1"); !ok || a.CtforgeState != "running" {
		t.Fatalf("空 payload 守护进程状态帧不应清掉 running 状态: %q", a.CtforgeState)
	}
}

// TestRequestRejectsPayloadlessReply 非错误应答帧不得为空载荷：现网 agent
// 的应答恒带 JSON 载荷（未匹配消息也回显式 error 对象，见 agent.c 通用
// 应答兜底），空载荷 ack 只会来自畸形/半成品帧。Request 若照常放行，
// 调用方拿到零值结果回传浏览器——Ok:false 假失败、空数据假成功。
func TestRequestRejectsPayloadlessReply(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-r", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	// 先握手准入（auto-approve 在握手阶段物化批准），再注册并保留对端连接
	if ack := dialHandshake(t, srv, "empty-reply-1"); !ack.Approved {
		t.Fatalf("默认批准开启时应自动准入，message=%q", ack.Message)
	}
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		srv.Handle(server)
		server.Close()
	}()
	if err := proto.Encode(client, &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(map[string]any{"agent_id": "empty-reply-1", "hostname": "h-1"})}); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	ack, err := proto.Decode(client)
	if err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("注册应答异常: %v type=%s", err, ackType(ack))
	}
	ac, ok := srv.Get("empty-reply-1")
	if !ok {
		t.Fatal("注册后应能取到活动连接")
	}

	// 发起 Request；agent 侧读到请求帧后回一条空载荷 ack
	type result struct {
		resp *proto.Message
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, rerr := ac.Request(context.Background(), "config_get", "", nil, 5*time.Second)
		done <- result{resp, rerr}
	}()
	frame, ferr := proto.Decode(client)
	if ferr != nil {
		t.Fatalf("读取请求帧失败: %v", ferr)
	}
	if err := proto.Encode(client, &proto.Message{ID: frame.ID, Type: proto.MsgAck}); err != nil {
		t.Fatalf("回空载荷 ack 失败: %v", err)
	}
	r := <-done
	if r.err == nil {
		t.Fatal("空载荷 ack 应被 Request 拒绝，不应当作成功应答放行")
	}
}

func ackType(m *proto.Message) string {
	if m == nil {
		return "<nil>"
	}
	return m.Type
}

// TestDispatchPendingSendNeverBlocks dispatch 对 pending 通道的投递不得
// 阻塞。dispatch 在 Handle 的读循环里同步执行：两处应答投递点
// （task_result / ack+error）今日只靠 Request 私有的「cap-1 通道」不变量
// 才没把读循环冻死——不变量归另一个函数所有，通道类型本身不携带容量
// 信息。一旦有调用方注册无缓冲通道（或超时放弃后通道未被及时删除），
// 裸阻塞发送将永久冻结整条 agent 连接：心跳不再被处理、90 秒读超时
// 永远等不来（阻塞点不在 read 里），连接挂死到进程重启。修复后两处
// 均为非阻塞投递（select+default）：LoadAndDelete 保证每个 msgID 只有
// 一个投递者，cap-1 应答永不丢失，行为逐字节等价。
func TestDispatchPendingSendNeverBlocks(t *testing.T) {
	s := &Server{}
	ac := &AgentConn{AgentID: "nbl", term: make(map[string]chan []byte)}

	// 红位：注册无缓冲通道（今日 Request 不会这样，但类型允许），
	// 两个投递点各来一帧——旧树的裸阻塞发送无人接收即永久挂起。
	cTask := make(chan *proto.Message) // 无缓冲
	cAck := make(chan *proto.Message)  // 无缓冲
	ac.pending.Store("req-task", cTask)
	ac.pending.Store("req-ack", cAck)

	done := make(chan struct{}, 2)
	go func() { s.dispatch(ac, &proto.Message{ID: "req-task", Type: proto.MsgTaskResult}); done <- struct{}{} }()
	go func() { s.dispatch(ac, &proto.Message{ID: "req-ack", Type: proto.MsgAck}); done <- struct{}{} }()

	select {
	case <-done:
		<-done // 两帧都返回
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("dispatch 被无缓冲 pending 通道阻塞：读循环冻结，整条 agent 连接挂死") // RED on HEAD
	}

	// 非回归：cap-1 应答的正常路由必须原样工作（两树同绿）。
	cCap := make(chan *proto.Message, 1)
	ac.pending.Store("req-cap", cCap)
	s.dispatch(ac, &proto.Message{ID: "req-cap", Type: proto.MsgAck, Payload: []byte(`{}`)})
	select {
	case got := <-cCap:
		if got == nil || got.ID != "req-cap" {
			t.Fatalf("cap-1 应答被误丢或错投: %+v", got)
		}
	default:
		t.Fatalf("cap-1 pending 应答不得因非阻塞化被丢弃") // both trees
	}
}

// TestRequestAbortsOnContextCancel 端到端：请求上下文取消（浏览器断开）必须
// 中止 agent RPC 等待——否则 handler goroutine 被钉住跑满整个超时。
// 只断言我方等待的快速返回；对端是否感知断开不是本包契约。
func TestRequestAbortsOnContextCancel(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-id-ctx", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	if ack := dialHandshake(t, srv, "ctx-cancel-1"); !ack.Approved {
		t.Fatalf("默认批准开启时应自动准入，message=%q", ack.Message)
	}
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		srv.Handle(server)
		server.Close()
	}()
	if err := proto.Encode(client, &proto.Message{ID: "reg-ctx-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(map[string]any{"agent_id": "ctx-cancel-1", "hostname": "h-ctx"})}); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	ack, err := proto.Decode(client)
	if err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("注册应答异常: %v type=%s", err, ackType(ack))
	}
	ac, ok := srv.Get("ctx-cancel-1")
	if !ok {
		t.Fatal("注册后应能取到活动连接")
	}

	// agent 侧读走请求帧但永不回帧（模拟 agent 卡死）。net.Pipe 无缓冲：
	// 不排空请求帧会阻塞服务端写满 15s 写超时，污染计时窗口。
	go func() {
		_, _ = proto.Decode(client)
	}()

	// 调用方取消 ctx 后，等待必须立刻中止而非跑满 3s
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel() // 模拟浏览器中途断开
	}()
	start := time.Now()
	_, err = ac.Request(ctx, "config_get", "", nil, 3*time.Second)
	if d := time.Since(start); d >= 1500*time.Millisecond {
		t.Fatalf("agent RPC 等待应随 ctx 取消快速中止，实际耗时 %v", d) // RED on HEAD
	}
	if err != context.Canceled {
		t.Fatalf("期望 context.Canceled，实际 %v", err)
	}
}

// TestGracefulOfflineCountsOnce 优雅下线（agent 停机尾部先发 offline 预告帧
// 再 close 连接，见 agent.c）的离线记账必须恰好一次。离线记账入口只能有
// 一个：连接关闭后 Handle 的 defer → OnOffline 回调（OfflineCount/历史
// 事件/端口转发与终端清理全在此路径）。
// 缺陷树：dispatch 收到 offline 预告帧先 AddOfflineEvent 一次，EOF 后
// defer 的 OnOffline 回调（main.go）里再记一次——每次优雅下线
// OfflineCount 双计，offline_count 指标与 offline_total 统计随之虚增。
func TestGracefulOfflineCountsOnce(t *testing.T) {
	st := store.New(t.TempDir())
	srv := NewServer(st, "")
	srv.SetIdentity("srv-grace", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	offlineN := make(chan string, 4)
	// 镜像 main.go 生产接线：OnOffline 回调内调 st.AddOfflineEvent
	// （离线计数/时刻/历史事件源）。缺陷正是 dispatch 预告帧与该回调
	// 各调一次——桩若不调 store 则双计无从复现。
	srv.OnOffline = func(agentID string) {
		if ev := st.AddOfflineEvent(agentID); ev != nil {
			offlineN <- agentID
		}
	}
	done := make(chan struct{})

	// Register 路径要求预先批准（ResolveApproval 返回 approved）
	st.Register(&store.Agent{
		AgentID: "grace-1", MachineID: "mid-grace",
		Approval: "approved", BoundServerID: "srv-grace",
	})

	client, server := net.Pipe()
	go func() {
		srv.Handle(server)
		server.Close()
		close(done)
	}()
	reg := &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(proto.RegisterPayload{AgentID: "grace-1", Hostname: "h1", IP: "10.0.0.1"})}
	if err := proto.Encode(client, reg); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if ack, err := proto.Decode(client); err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("register 未确认: %v %v", ack, err)
	}
	waitFor(t, 2*time.Second, func() bool {
		a, ok := st.GetAgent("grace-1")
		return ok && a.Online
	})

	// 优雅下线时序（agent.c 停机尾部）：offline 预告帧 → close(fd)
	bye := &proto.Message{ID: "bye-1", Type: proto.MsgOffline,
		Payload: proto.MustPayload(map[string]any{})}
	if err := proto.Encode(client, bye); err != nil {
		t.Fatalf("encode offline notice: %v", err)
	}
	client.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("连接关闭后 Handle 未退出")
	}

	// OnOffline（离线告警/端口转发/终端清理入口）仍必须恰好触发一次
	select {
	case id := <-offlineN:
		if id != "grace-1" {
			t.Fatalf("OnOffline agentID 应为 grace-1，实际 %s", id)
		}
	default:
		t.Fatal("优雅下线未触发 OnOffline（离线告警/清理丢失）")
	}
	select {
	case id := <-offlineN:
		t.Fatalf("OnOffline 不应重复触发: %s", id)
	default:
	}

	// RED on HEAD：offline 预告帧与连接关闭各记一次 → OfflineCount=2
	a, ok := st.GetAgent("grace-1")
	if !ok || a.Online {
		t.Fatalf("优雅下线后主机应为离线: %+v", a)
	}
	if a.OfflineCount != 1 {
		t.Fatalf("一次优雅下线 OfflineCount 应为 1，实际 %d（offline 预告帧与连接关闭各计一次）", a.OfflineCount)
	}
}
