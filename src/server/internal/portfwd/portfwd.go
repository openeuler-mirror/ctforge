// Package portfwd 服务端侧端口转发管理。
// 链路：用户浏览器/本地工具 → 服务端监听端口 → 控制通道(pf_data) → agent → 目标端口
package portfwd

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/proto"
)

// Forward 一条转发规则
type Forward struct {
	ID         string `json:"id"`
	AgentID    string `json:"agent_id"`
	TargetHost string `json:"target_host"` // 服务端监听地址（默认 127.0.0.1）
	TargetPort int    `json:"target_port"` // 服务端监听端口
	LocalHost  string `json:"local_host"`  // 客户端侧目标（默认 127.0.0.1）
	LocalPort  int    `json:"local_port"`  // 客户端侧目标端口
	Active     bool   `json:"active"`
	CreatedAt  int64  `json:"created_at"`
	CreatedBy  string `json:"created_by,omitempty"`
}

type activeForward struct {
	fwd      *Forward
	listener net.Listener
	// connID → 服务端侧与客户端映射的 TCP 连接
	conns map[string]net.Conn
	mu    sync.Mutex
	agent *agentconn.AgentConn
	// closed：Close 已收口（监听已关、存量连接已清）。
	// handleConn 在注册前检查，避免 Accept 竞态窗口里把新连接塞进已死转发
	closed bool
}

type Manager struct {
	mu       sync.Mutex
	forwards map[string]*activeForward
	// pending 创建在途的 forward id：dup 检查的原子预占
	// （检查与注册之间隔着 agent 请求与 listen，见 Create）
	pending  map[string]bool
	agentSrv *agentconn.Server
}

func NewManager(agentSrv *agentconn.Server) *Manager {
	return &Manager{
		forwards: make(map[string]*activeForward),
		pending:  make(map[string]bool),
		agentSrv: agentSrv,
	}
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// Create 创建转发：通知 agent + 服务端起监听
func (m *Manager) Create(ctx context.Context, f *Forward) error {
	ac, online := m.agentSrv.Get(f.AgentID)
	if !online {
		return fmt.Errorf("agent %s offline", f.AgentID)
	}

	if f.ID == "" {
		f.ID = newID("pf")
	}
	// 客户端可自带 id：重复 id 必须在触碰 agent 之前拒绝——放行会在
	// 注册时覆盖 map 槽位，原转发成幽灵（listener 永不关闭、acceptLoop
	// 永活，而 List/Close/CloseByAgent 全只看 map，覆盖后不可见不可达，
	// 进程重启前无法清理）。且 pf_open 已改写 agent 侧 f.ID 映射，事后
	// 回滚 pf_close 会连原转发一起关掉，无法补救。
	// 同 ID 并发创建：dup 检查与注册之间隔着 agent 请求（最长 15s）与
	// listen——检查时无、注册前才有的并发会双双通过检查，后注册者覆盖
	// 先者成幽灵。预占在途集合，创建全程原子占位，defer 兜底全部失败路径。
	m.mu.Lock()
	_, dup := m.forwards[f.ID]
	if !dup {
		dup = m.pending[f.ID]
	}
	if dup {
		m.mu.Unlock()
		return fmt.Errorf("forward id already exists: %s", f.ID)
	}
	m.pending[f.ID] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.pending, f.ID)
		m.mu.Unlock()
	}()
	if f.TargetHost == "" {
		f.TargetHost = "127.0.0.1"
	}
	if f.LocalHost == "" {
		f.LocalHost = "127.0.0.1"
	}
	f.CreatedAt = time.Now().UnixMilli()

	// 1. 通知 agent 开启转发
	resp, err := ac.Request(ctx, proto.MsgPortForwardOpen, "", proto.PortForwardOpenPayload{
		ForwardID:  f.ID,
		TargetHost: f.TargetHost,
		TargetPort: f.TargetPort,
		LocalHost:  f.LocalHost,
		LocalPort:  f.LocalPort,
	}, 15*time.Second)
	if err != nil {
		return fmt.Errorf("agent pf_open failed: %w", err)
	}
	var ack proto.AckPayload
	_ = proto.DecodePayload(resp, &ack)
	if !ack.OK {
		return fmt.Errorf("agent rejected: %s", ack.Message)
	}

	// 2. 服务端起监听
	addr := fmt.Sprintf("%s:%d", f.TargetHost, f.TargetPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		// 回滚 agent 侧
		_ = ac.SendNoWait(proto.MsgPortForwardClose, "", map[string]string{"forward_id": f.ID})
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	af := &activeForward{
		fwd:      f,
		listener: ln,
		conns:    make(map[string]net.Conn),
		agent:    ac,
	}
	m.mu.Lock()
	m.forwards[f.ID] = af
	m.mu.Unlock()
	f.Active = true

	// 3. 接受连接循环
	go m.acceptLoop(af)
	return nil
}

func (m *Manager) acceptLoop(af *activeForward) {
	for {
		conn, err := af.listener.Accept()
		if err != nil {
			return
		}
		go m.handleConn(af, conn)
	}
}

// handleConn 新连接：分配 conn_id，通知 agent 建立映射，开始双向转发
func (m *Manager) handleConn(af *activeForward, conn net.Conn) {
	connID := newID("c")
	af.mu.Lock()
	if af.closed {
		// Close 恰好插在 Accept 返回与注册之间：直接关掉，
		// 不能注册进已死转发（否则没人再关它，泄漏到读空闲超时）
		af.mu.Unlock()
		conn.Close()
		return
	}
	af.conns[connID] = conn
	af.mu.Unlock()

	// 通知 agent 建连
	if err := af.agent.SendNoWait("pf_accept", "", map[string]any{
		"forward_id": af.fwd.ID,
		"conn_id":    connID,
	}); err != nil {
		m.closeConn(af, connID)
		return
	}

	// 从本地连接读 → 发给 agent
	buf := make([]byte, 8192)
	for {
		conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if n > 0 {
			_ = af.agent.SendNoWait(proto.MsgPortForwardData, "", proto.PortForwardDataPayload{
				ForwardID: af.fwd.ID, ConnID: connID,
				DataBase64: base64.StdEncoding.EncodeToString(buf[:n]),
			})
		}
	}
	m.closeConn(af, connID)
	// 通知 agent 关闭
	_ = af.agent.SendNoWait(proto.MsgPortForwardData, "", proto.PortForwardDataPayload{
		ForwardID: af.fwd.ID, ConnID: connID, Closed: true,
	})
}

func (m *Manager) closeConn(af *activeForward, connID string) {
	af.mu.Lock()
	if c, ok := af.conns[connID]; ok {
		c.Close()
		delete(af.conns, connID)
	}
	af.mu.Unlock()
}

// OnData 收到 agent 回传的数据：写入对应本地连接
func (m *Manager) OnData(payload *proto.PortForwardDataPayload) {
	m.mu.Lock()
	af, ok := m.forwards[payload.ForwardID]
	m.mu.Unlock()
	if !ok {
		return
	}
	if payload.Closed {
		m.closeConn(af, payload.ConnID)
		return
	}
	data, err := base64Decode(payload.DataBase64)
	if err != nil || len(data) == 0 {
		return
	}
	af.mu.Lock()
	conn, ok := af.conns[payload.ConnID]
	af.mu.Unlock()
	if !ok {
		return
	}
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write(data); err != nil {
		// 本地连接已死/写超时：数据无处可去。旧实现静默吞错——死连接
		// 滞留 conns 表最长 10 分钟（读侧等空闲超时才醒），agent 侧还继续
		// 对死连接回传数据。写失败必须双向收口：关闭移除连接，向 agent
		// 发 Closed:true（与 handleConn 读循环收口同形态）。
		m.closeConn(af, payload.ConnID)
		_ = af.agent.SendNoWait(proto.MsgPortForwardData, "", proto.PortForwardDataPayload{
			ForwardID: payload.ForwardID, ConnID: payload.ConnID, Closed: true,
		})
		return
	}
}

// Close 关闭转发
func (m *Manager) Close(id string) error {
	m.mu.Lock()
	af, ok := m.forwards[id]
	if ok {
		delete(m.forwards, id)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("forward not found")
	}
	af.listener.Close()
	af.mu.Lock()
	for _, c := range af.conns {
		c.Close()
	}
	af.conns = make(map[string]net.Conn)
	af.closed = true
	af.mu.Unlock()
	// 通知 agent 关闭
	_ = af.agent.SendNoWait(proto.MsgPortForwardClose, "", map[string]string{"forward_id": id})
	return nil
}

// List 列出所有转发
func (m *Manager) List() []*Forward {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Forward, 0, len(m.forwards))
	for _, af := range m.forwards {
		cp := *af.fwd
		out = append(out, &cp)
	}
	return out
}

// CloseByAgent agent 掉线时清理其所有转发
func (m *Manager) CloseByAgent(agentID string) {
	m.mu.Lock()
	ids := make([]string, 0)
	for id, af := range m.forwards {
		if af.fwd.AgentID == agentID {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.Close(id)
	}
}

func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}
