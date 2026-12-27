package agentconn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tsdb"
)

type Server struct {
	st       *store.Store
	token    string
	mu       sync.Mutex
	sessions map[string]*AgentConn

	// 全局设置（默认批准开关等；main 注入，可为 nil）
	settings *store.Settings

	// 服务端身份（批准制）
	serverID   string
	serverName string
	serverIP   string
	serverPort int

	// 回调钩子（main 注入）
	OnOffline        func(agentID string)                         // 掉线触发告警
	OnAnomaly        func(agentID string, a proto.AnomalyPayload) // 异常上报（ssh_fail/ssh_login 走结构化字段）
	OnTaskResult     func(taskID, agentID string, ok bool, exitCode int, stdout, stderr string, durMS int64, timedOut bool)
	OnApprovalChange func() // 批准状态变更回调（用于持久化）
	OnPFData         func(p *proto.PortForwardDataPayload)
	OnOnline         func(agentID, hostname, ip string, latency float64)

	// 时序库写入器（main 注入，nil = 未启用时序存储）
	tsdbW *tsdb.Writer
}

// TSDb 返回时序库写入/查询器（httpapi 查询转发用；nil = 未启用）。
func (s *Server) TSDb() *tsdb.Writer { return s.tsdbW }

// SetIdentity 设置服务端身份（批准制握手必需）
func (s *Server) SetIdentity(id, name, ip string, port int) {
	s.serverID = id
	s.serverName = name
	s.serverIP = ip
	s.serverPort = port
}

// SetSettings 注入全局设置（默认批准开关等）
func (s *Server) SetSettings(st *store.Settings) {
	s.settings = st
}

// ServerID 返回服务端唯一标识
func (s *Server) ServerID() string { return s.serverID }

type AgentConn struct {
	AgentID string
	conn    net.Conn

	writeMu sync.Mutex
	pending sync.Map // msgID -> chan *proto.Message

	termMu sync.Mutex
	term   map[string]chan []byte // sessionID -> output channel
}

func NewServer(st *store.Store, token string) *Server {
	return &Server{st: st, token: token, sessions: make(map[string]*AgentConn)}
}

// SetTSDBWriter 注入时序库写入器（main 启动时调用；nil 即不旁路上报）。
func (s *Server) SetTSDBWriter(w *tsdb.Writer) { s.tsdbW = w }

// peerIP 取连接对端地址（server 视角的来源地址）。与 agent 自报 ip 分开
// 落库（store.Agent.SourceIP）：部署侧 NAT/docker 网关会把来源改写成一
// 个网关地址（如 172.24.0.1），两值一比即可定位这类问题。
func peerIP(conn net.Conn) string {
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return ta.IP.String()
	}
	return ""
}

func (s *Server) Handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	hello, err := proto.Decode(conn)
	if err != nil {
		return
	}

	// 批准制握手：agent 首次接触时发 handshake_req，服务端应答批准状态
	if hello.Type == proto.MsgHandshakeReq {
		s.handleHandshake(conn, hello)
		return
	}

	// 卸载审批请求
	if hello.Type == "uninstall_req" {
		s.handleUninstallReq(conn, hello)
		return
	}
	if hello.Type != proto.MsgRegister {
		return
	}

	var reg proto.RegisterPayload
	if err := proto.DecodePayload(hello, &reg); err != nil {
		return
	}
	if s.token != "" && hello.Token != s.token {
		_ = proto.Encode(conn, &proto.Message{Type: proto.MsgError, Payload: proto.MustPayload(proto.ErrorPayload{Error: "unauthorized"})})
		return
	}
	if reg.AgentID == "" {
		/* agent_id 回退：machineid（主机唯一标识）→ hostname */
		if reg.MachineID != "" {
			reg.AgentID = reg.MachineID
		} else {
			reg.AgentID = reg.Hostname
		}
	}
	if reg.AgentID == "" {
		_ = proto.Encode(conn, &proto.Message{Type: proto.MsgError, Payload: proto.MustPayload(proto.ErrorPayload{Error: "missing agent_id"})})
		return
	}
	if reg.IP == "" {
		reg.IP = peerIP(conn)
	}

	// 批准制校验：未批准的 agent 拒绝注册（等待批准后再来）。
	// machineid 为主机唯一标识：agent_id 未知但 machineid 命中已知
	// 主机 → 继承其状态（同机改名重连）；被删主机（黑名单）拒绝再接入
	approval := s.st.ResolveApproval(reg.AgentID, reg.MachineID)
	if approval == "rejected" {
		_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: proto.MsgError, Payload: proto.MustPayload(proto.ErrorPayload{Error: "rejected by administrator"})})
		return
	}
	if approval != "approved" {
		// 未批准：回一个特殊应答让 agent 保持待批准状态，不进入监控流程
		_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: "pending_approval", Payload: proto.MustPayload(map[string]any{
			"server_id":   s.serverID,
			"server_name": s.serverName,
			"message":     "pending approval from administrator",
		})})
		return
	}

	s.st.Register(&store.Agent{
		AgentID: reg.AgentID, MachineID: reg.MachineID,
		Name: reg.Name, Hostname: reg.Hostname, IP: reg.IP,
		SourceIP: peerIP(conn),
		OS:       reg.OS, Arch: reg.Arch, Version: reg.Version,
	})
	// 物化批准状态（发现预创建的 pending 记录经 Register 合并会保留
	// 旧 Approval；machineid 继承批准时须显式写回，否则后续握手回退）
	s.st.SetApproval(reg.AgentID, "approved", s.serverID)
	// 同步持久化（machineid/系统信息随注册刷新进 approvals.json）
	s.NotifyApprovalChange()

	ac := &AgentConn{AgentID: reg.AgentID, conn: conn, term: make(map[string]chan []byte)}
	s.mu.Lock()
	// 同一 agentID 重连：关闭旧连接，避免旧连接的清理逻辑误删新记录
	if old, ok := s.sessions[reg.AgentID]; ok && old != ac {
		_ = old.conn.Close()
	}
	s.sessions[reg.AgentID] = ac
	s.mu.Unlock()
	// 会话已建立：此刻点亮在线（Register 不再置在线）
	s.st.SetOnline(reg.AgentID, true)
	defer func() {
		s.mu.Lock()
		// 仅当当前记录仍是本连接时才清理，防止旧连接覆盖新连接：
		// 这不仅关乎 map 槽位——若旧连接的清理在重连后继续执行
		// SetOnline(false)/OnOffline，会与新版 SetOnline(true) 竞速，
		// 把刚重连的主机打回离线并误报离线告警（history 记一条假
		// 离线事件、OfflineCount 虚增，直到下次重连才闭合）
		owned := false
		if cur, ok := s.sessions[reg.AgentID]; ok && cur == ac {
			delete(s.sessions, reg.AgentID)
			owned = true
		}
		s.mu.Unlock()
		if !owned {
			// 已被新连接顶替：旧连接静默退场，不动在线状态、不发离线告警
			return
		}
		s.st.SetOnline(reg.AgentID, false)
		// 触发离线告警
		if s.OnOffline != nil {
			s.OnOffline(reg.AgentID)
		}
	}()

	_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: proto.MsgAck, Payload: proto.MustPayload(proto.AckPayload{OK: true, Message: "registered"})})
	if s.OnOnline != nil {
		a, _ := s.st.GetAgent(reg.AgentID)
		var lat float64
		host, ip := reg.Hostname, reg.IP
		if a != nil {
			lat = a.LatencyMs
			if a.Hostname != "" {
				host = a.Hostname
			}
		}
		s.OnOnline(reg.AgentID, host, ip, lat)
	}

	_ = conn.SetDeadline(time.Time{})
	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		msg, err := proto.Decode(conn)
		if err != nil {
			return
		}
		s.dispatch(ac, msg)
	}
}

// handleHandshake 处理 agent 的握手请求。
// 规则：
//   - 已批准（且 bound_server_id 为空或等于本服务端）→ approved=true，写入系统信息
//   - 已绑定到其他服务端 → 拒绝（approved=false，reason=bound_to_other）
//   - 默认批准开关开启 → 未知/pending 主机握手即自动准入
//   - 开关关闭 → 未知 agent 注册为 pending，approved=false，等待管理员批准
//   - 被管理员明确拒绝的主机不受默认批准影响，始终拒绝
//   - machineid 为主机唯一标识：agent_id 未知但 machineid 命中已知主机 →
//     按同一台机器处理（继承批准/拒绝状态与绑定），同机改名重连无需重新批准；
//     被删除的主机（agent_id/machineid 双维度黑名单）始终拒绝
func (s *Server) handleHandshake(conn net.Conn, hello *proto.Message) {
	var req proto.HandshakeReqPayload
	if err := proto.DecodePayload(hello, &req); err != nil {
		return
	}
	if s.token != "" && hello.Token != s.token {
		_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: proto.MsgHandshakeAck,
			Payload: proto.MustPayload(proto.HandshakeAckPayload{Approved: false, Message: "invalid token"})})
		return
	}
	if req.AgentID == "" {
		/* agent_id 回退：machineid（主机唯一标识）→ hostname */
		if req.MachineID != "" {
			req.AgentID = req.MachineID
		} else {
			req.AgentID = req.Hostname
		}
	}
	if req.AgentID == "" {
		return
	}

	// 补充来源 IP
	if req.IP == "" {
		req.IP = peerIP(conn)
	}

	ack := proto.HandshakeAckPayload{
		ServerID:   s.serverID,
		ServerName: s.serverName,
		ServerIP:   s.serverIP,
		ServerPort: s.serverPort,
	}

	// 状态解析（machineid 为主机唯一标识：命中既有主机则继承其状态）
	state := s.st.ResolveApproval(req.AgentID, req.MachineID)
	existing, found := s.st.GetAgent(req.AgentID)
	byMachine := false
	if !found && req.MachineID != "" {
		// agent_id 未知但 machineid 命中已知主机：同一台机器改名/重装
		// agent 后重连——按既有主机处理（继承状态/绑定/监控数据）
		if match, ok := s.st.AgentByMachineID(req.MachineID); ok {
			existing, found = match, true
			byMachine = true
		}
	}

	// 绑定归属以 agent 自报（declared）为准：服务端不再拒绝他端绑定
	// 的 agent——信任模型为"配置指定服务端地址 + 服务端批准门控"，
	// agent 逐个尝试配置地址，服务端批准即接管（拒绝手段是批准制
	// 本身：pending/rejected/黑名单）。自报他端时 ack 附带 rebind 标记，
	// 让仍带身份校验的旧版 agent 无感换绑到本端。
	declared := req.BoundServerID
	rebind := declared != "" && declared != s.serverID
	ack.Rebind = rebind

	// 先落库（记录系统信息），状态待定
	a := &store.Agent{
		AgentID: req.AgentID, MachineID: req.MachineID,
		Name: req.Name, Hostname: req.Hostname, IP: req.IP,
		SourceIP: peerIP(conn),
		OS:       req.OS, Arch: req.Arch, Version: req.Version,
		OSVersion: req.OSVersion, Kernel: req.Kernel,
		DiskTotalKB: req.DiskTotalKB, DiskUsedKB: req.DiskUsedKB, DiskPercent: req.DiskPercent,
	}
	if existing != nil {
		a.Online = existing.Online
		a.LastSeen = existing.LastSeen
		a.LastHB = existing.LastHB
		a.LastMetric = existing.LastMetric
		a.OfflineCount = existing.OfflineCount
		a.Alerts = existing.Alerts
	}

	switch state {
	case "approved":
		a.Approval = "approved"
		a.BoundServerID = s.serverID
		s.st.Register(a)
		// 物化批准状态：局域网发现可能已预创建 pending 记录，
		// Register 合并会保留旧 Approval，须显式写回；仅在状态
		// 实际变化时执行——重复握手不重置 ApprovedAt、不触发落盘
		if !found || existing == nil || existing.Approval != "approved" ||
			existing.BoundServerID != s.serverID || byMachine {
			s.st.SetApproval(req.AgentID, "approved", s.serverID)
			s.NotifyApprovalChange()
		}
		ack.Approved = true
		ack.Message = "approved"
		if byMachine {
			// machineid 继承：新 agent_id 记录落盘持久化
			ack.Message = "approved (inherited machine identity)"
		}
	case "rejected":
		a.Approval = "rejected"
		s.st.Register(a)
		s.st.SetApproval(req.AgentID, "rejected", "")
		ack.Approved = false
		ack.Message = "rejected by administrator"
		if byMachine {
			s.NotifyApprovalChange()
		}
	default:
		if s.settings.AutoApprove() {
			// 默认准入开启：未知/pending 主机握手即批准（已被明确
			// 拒绝的走上面的 rejected 分支不受影响）
			a.Approval = "approved"
			a.BoundServerID = s.serverID
			s.st.Register(a)
			s.st.SetApproval(req.AgentID, "approved", s.serverID)
			ack.Approved = true
			ack.Message = "auto approved by default admission"
			s.NotifyApprovalChange()
		} else {
			// 未知或 pending：注册为待批准，不采集任何数据
			a.Approval = "pending"
			a.Online = false
			s.st.Register(a)
			s.st.SetApproval(req.AgentID, "pending", "")
			ack.Approved = false
			ack.Message = "pending approval from administrator"
			// 新建/状态变化的 pending 记录必须触发持久化：批准台数据只经
			// OnApprovalChange → approvals.json 落盘，不通知则待批准主机仅
			// 存在于内存，服务重启后从批准台消失（agent 若不再重试，管理
			// 员将永久无从知晓该接入请求）。仅在状态实际变化时触发——
			// agent 周期性重试握手不会反复落盘。
			if !found || existing == nil || existing.Approval != "pending" || byMachine {
				s.NotifyApprovalChange()
			}
		}
	}

	log.Printf("[agentconn] handshake from %s (%s): %s", req.AgentID, req.IP, ack.Message)
	_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: proto.MsgHandshakeAck, Payload: proto.MustPayload(ack)})
}

// handleUninstallReq 处理客户端卸载审批请求。
// 仅当管理员已在控制台批准时返回 approved=true。
func (s *Server) handleUninstallReq(conn net.Conn, hello *proto.Message) {
	var req struct {
		AgentID  string `json:"agent_id"`
		Hostname string `json:"hostname"`
		Reason   string `json:"reason"`
	}
	if err := proto.DecodePayload(hello, &req); err != nil {
		return
	}
	if s.token != "" && hello.Token != s.token {
		_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: "uninstall_ack",
			Payload: proto.MustPayload(map[string]any{"approved": false, "message": "invalid token"})})
		return
	}

	existing, ok := s.st.GetUninstallRequest(req.AgentID)
	if !ok || existing.DecidedAt == 0 {
		// 首次请求或尚未审批：落库为待审批
		s.st.AddUninstallRequest(&store.UninstallRequest{
			AgentID: req.AgentID, Hostname: req.Hostname, Reason: req.Reason,
			At: time.Now().UnixMilli(),
		})
		s.NotifyApprovalChange()
		log.Printf("[agentconn] uninstall request from %s — pending admin approval", req.AgentID)
		_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: "uninstall_ack",
			Payload: proto.MustPayload(map[string]any{
				"approved": false,
				"message":  "waiting for administrator approval in console",
			})})
		return
	}

	if existing.Approved {
		log.Printf("[agentconn] uninstall APPROVED for %s (by %s)", req.AgentID, existing.DecidedBy)
		_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: "uninstall_ack",
			Payload: proto.MustPayload(map[string]any{"approved": true, "message": "approved, you may uninstall"})})
		// 清理主机记录
		go func(id string) {
			time.Sleep(2 * time.Second)
			if err := s.st.RemoveAgent(id); err != nil {
				log.Printf("[agentconn] tombstone persist failed for %s: %v", id, err)
			}
		}(req.AgentID)
		return
	}
	_ = proto.Encode(conn, &proto.Message{ID: hello.ID, Type: "uninstall_ack",
		Payload: proto.MustPayload(map[string]any{"approved": false, "message": "rejected by administrator"})})
}

// dispatch 处理 agent 连接上的入站消息。数据帧一律要求非空载荷：
// DecodePayload 对空载荷静默返回零值结构体，若照常下发会把已入库指标
// 整包替换成零值（Class=="" 走旧版全量替换）、把零值异常送进告警引擎、
// 落零值日志行等，因此空载荷数据帧一律整帧丢弃（路由类消息按 ID 转发，
// 不受此约束）。
func (s *Server) dispatch(ac *AgentConn, m *proto.Message) {
	switch m.Type {
	case proto.MsgHeartbeat:
		var hb proto.HeartbeatPayload
		if err := proto.DecodePayload(m, &hb); err == nil && len(m.Payload) > 0 {
			s.st.UpdateHeartbeat(ac.AgentID, &hb)
		}
	case proto.MsgMetrics:
		var mt proto.MetricsPayload
		if err := proto.DecodePayload(m, &mt); err == nil && len(m.Payload) > 0 {
			s.st.UpdateMetrics(ac.AgentID, &mt)
			if s.tsdbW != nil {
				hostname := ""
				if a, ok := s.st.GetAgent(ac.AgentID); ok {
					hostname = a.Hostname
				}
				s.tsdbW.Enqueue(tsdb.Convert(ac.AgentID, hostname, &mt))
			}
		}
	case proto.MsgLog:
		var lg proto.LogPayload
		if err := proto.DecodePayload(m, &lg); err == nil && len(m.Payload) > 0 {
			s.st.AddLog(ac.AgentID, store.LogEntry{Timestamp: lg.Timestamp, Level: lg.Level, Message: lg.Message})
		}
	case proto.MsgTerminalOutput:
		var out proto.TerminalOutputPayload
		if err := proto.DecodePayload(m, &out); err == nil && len(m.Payload) > 0 {
			// agent 侧输出是 base64，先解码再分发（Web 终端和 SSH 网关共用同一通道）
			raw, derr := base64.StdEncoding.DecodeString(out.DataBase64)
			if derr != nil {
				raw = []byte(out.DataBase64)
			}
			ac.deliverTermOutput(m.SessionID, raw, out.Closed)
		}
	case proto.MsgPong:
		var pong proto.PongPayload
		if err := proto.DecodePayload(m, &pong); err == nil && pong.Timestamp > 0 {
			rtt := float64(time.Now().UnixMilli()-pong.Timestamp) / 1.0
			s.st.RecordLatency(ac.AgentID, rtt)
		}
	case proto.MsgPortForwardData:
		var pf proto.PortForwardDataPayload
		if err := proto.DecodePayload(m, &pf); err == nil && len(m.Payload) > 0 {
			if s.OnPFData != nil {
				s.OnPFData(&pf)
			}
		}
	case proto.MsgAnomaly:
		var a proto.AnomalyPayload
		if err := proto.DecodePayload(m, &a); err == nil && len(m.Payload) > 0 {
			if s.OnAnomaly != nil {
				s.OnAnomaly(ac.AgentID, a)
			}
		}
	case proto.MsgCtfDaemon:
		// agent 注册后上报 ctforged 守护进程状态（运行中/已拉起/失败/未安装）
		var dr struct {
			State   string `json:"state"`
			Message string `json:"message"`
		}
		if err := proto.DecodePayload(m, &dr); err == nil && len(m.Payload) > 0 {
			s.st.UpdateCtforgeDaemon(ac.AgentID, dr.State, dr.Message)
		}
	case proto.MsgTaskResult:
		// agent 用 task_result 直接回报执行结果（不是 ack），
		// 需要用同一个 msg.ID 唤醒等待中的 Request。
		if m.ID != "" {
			if ch, ok := ac.pending.LoadAndDelete(m.ID); ok {
				select {
				case ch.(chan *proto.Message) <- m:
				default:
				}
			}
		}
		var tr proto.TaskResultPayload
		if err := proto.DecodePayload(m, &tr); err == nil && len(m.Payload) > 0 {
			if s.OnTaskResult != nil {
				s.OnTaskResult(tr.TaskID, ac.AgentID, tr.OK, tr.ExitCode, tr.Stdout, tr.Stderr, tr.Duration, tr.TimedOut)
			}
		}
	case proto.MsgOffline:
		// agent 优雅下线预告帧：只作停机通知，离线记账不在此做。
		// 记账入口唯一——连接关闭后 Handle 的 defer → OnOffline 回调
		// （含 owned 守卫）。此处若先记一次，EOF 后 defer 会再记一次，
		// OfflineCount 双计（offline_count 指标与 offline_total 统计
		// 随之虚增）；且本分支没有 owned 守卫，重连顶替后旧连接的
		// 预告帧会把在线主机错记离线。预告帧后 agent 立即 close
		// （agent.c 停机尾部），defer 路径毫秒级完成记账，无需提前。
	case proto.MsgAck, proto.MsgError:
		if m.ID != "" {
			if ch, ok := ac.pending.LoadAndDelete(m.ID); ok {
				select {
				case ch.(chan *proto.Message) <- m:
				default:
				}
			}
		}
	}
}

func (ac *AgentConn) deliverTermOutput(sessionID string, data []byte, closed bool) {
	ac.termMu.Lock()
	ch, ok := ac.term[sessionID]
	if closed {
		delete(ac.term, sessionID)
	}
	ac.termMu.Unlock()
	if ok {
		select {
		case ch <- data:
		default:
		}
	}
	if closed && ok {
		close(ch)
	}
}

func (ac *AgentConn) write(m *proto.Message) error {
	ac.writeMu.Lock()
	defer ac.writeMu.Unlock()
	_ = ac.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return proto.Encode(ac.conn, m)
}

// Request 发送请求并等待 ack/error 应答（用于 config/file 类操作）；
// ctx 取消（如浏览器断开）时提前中止等待，timeout 仍为兜底上限。
// 非错误应答要求非空载荷：现网 agent 的应答恒带 JSON 载荷（未匹配消息
// 也回显式 error 对象），空载荷应答只来自畸形/半成品帧——放行会让调用
// 方拿零值结构体当成功结果回传浏览器（Ok:false 假失败/空数据假成功）。
func (ac *AgentConn) Request(ctx context.Context, msgType string, sessionID string, payload any, timeout time.Duration) (*proto.Message, error) {
	id := fmt.Sprintf("req-%d", time.Now().UnixNano())
	ch := make(chan *proto.Message, 1)
	ac.pending.Store(id, ch)
	defer ac.pending.Delete(id)

	m := &proto.Message{ID: id, Type: msgType, SessionID: sessionID}
	if payload != nil {
		m.Payload = proto.MustPayload(payload)
	}
	if err := ac.write(m); err != nil {
		return nil, err
	}
	select {
	case resp := <-ch:
		if resp.Type == proto.MsgError {
			var ep proto.ErrorPayload
			_ = proto.DecodePayload(resp, &ep)
			return nil, errors.New(ep.Error)
		}
		if len(resp.Payload) == 0 {
			return nil, fmt.Errorf("agent %s reply without payload", resp.Type)
		}
		return resp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(timeout):
		return nil, errors.New("agent response timeout")
	}
}

// SendNoWait 发送无需应答的消息（terminal open/input/close）。
func (ac *AgentConn) SendNoWait(msgType, sessionID string, payload any) error {
	m := &proto.Message{Type: msgType, SessionID: sessionID}
	if payload != nil {
		m.Payload = proto.MustPayload(payload)
	}
	return ac.write(m)
}

// AttachTerm 获取已存在会话的输出通道（不重新发 terminal_open，不覆盖已有 channel）。
// 用于跨端接管（网页恢复 SSH 挂起会话 / SSH 恢复网页挂起会话），避免 OpenTerm 覆盖
// 导致原消费方变孤儿、会话断连。
func (ac *AgentConn) AttachTerm(sessionID string) (<-chan []byte, bool) {
	ac.termMu.Lock()
	defer ac.termMu.Unlock()
	ch, ok := ac.term[sessionID]
	return ch, ok
}

func (ac *AgentConn) OpenTerm(sessionID string, cols, rows int) (<-chan []byte, error) {
	ch := make(chan []byte, 64)
	ac.termMu.Lock()
	ac.term[sessionID] = ch
	ac.termMu.Unlock()
	if err := ac.SendNoWait(proto.MsgTerminalOpen, sessionID, proto.TerminalOpenPayload{Cols: cols, Rows: rows}); err != nil {
		ac.termMu.Lock()
		delete(ac.term, sessionID)
		ac.termMu.Unlock()
		return nil, err
	}
	return ch, nil
}

func (ac *AgentConn) CloseTerm(sessionID string) {
	ac.termMu.Lock()
	delete(ac.term, sessionID)
	ac.termMu.Unlock()
	_ = ac.SendNoWait(proto.MsgTerminalClose, sessionID, nil)
}

func (s *Server) Get(agentID string) (*AgentConn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, ok := s.sessions[agentID]
	return ac, ok
}

// StartPingLoop 每 interval 向所有在线 agent 发 ping 测延迟。
func (s *Server) StartPingLoop(interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			s.mu.Lock()
			conns := make([]*AgentConn, 0, len(s.sessions))
			for _, ac := range s.sessions {
				conns = append(conns, ac)
			}
			s.mu.Unlock()
			for _, ac := range conns {
				_ = ac.SendNoWait(proto.MsgPing, "", proto.PingPayload{Timestamp: time.Now().UnixMilli()})
			}
		}
	}()
}

// NotifyApprovalChange 触发批准状态持久化回调
func (s *Server) NotifyApprovalChange() {
	if s.OnApprovalChange != nil {
		s.OnApprovalChange()
	}
}
