// 交互终端：WebSocket 会话管理（注册表、挂起恢复、输出缓冲）、
// 终端建立/attach、SSH 跳板机复用的 TermSession 抽象。
// agent 掉线时由 main.go 注入的回调统一清理会话。
package httpapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// TermSession 服务端持久终端会话。
// 与 WebSocket 解耦：浏览器断开后会话仍存活（若 suspended），
// agent 侧 pty 进程继续运行，输出缓存在内存里，重新进入可回放。
type TermSession struct {
	ID        string
	AgentID   string
	CreatedAt time.Time
	UpdatedAt time.Time

	mu        sync.Mutex
	ws        *websocket.Conn
	buffer    []byte        // 输出回放缓冲（上限 256KB）
	suspended bool          // 挂起：WS 断开后保留会话
	pumping   bool          // 输出泵是否运行中
	pumpDone  chan struct{} // 输出泵停止信号（SSH resume 接管时停泵，避免双消费者瓜分输出）
	remark    string        // 用户备注名（suspend 消息传入，恢复时显示）
	closed    bool
	cols      int
	rows      int
	ac        agentTermConn
	owner     string        // 创建者用户名
	sshOut    <-chan []byte // SSH 网关的 agent 输出通道（网页恢复时接管泵送）
}

// agentTermConn 抽象需要的 agent 能力
type agentTermConn interface {
	SendNoWait(msgType, sessionID string, payload any) error
	CloseTerm(sessionID string)
	AgentID() string
}

type termRegistry struct {
	mu       sync.RWMutex
	sessions map[string]*TermSession
}

var termReg = &termRegistry{sessions: make(map[string]*TermSession)}

const maxTermBuffer = 256 * 1024

var (
	// 保活窗口（var 供测试收窄）：termPongWait 内无 pong 续期即读超时；
	// termWriteWait 为单次 ping 的写 deadline。ping 周期取 pongWait/9。
	termPongWait  = 60 * time.Second
	termWriteWait = 10 * time.Second
)

func newSessionID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (r *termRegistry) add(s *TermSession) {
	r.mu.Lock()
	r.sessions[s.ID] = s
	r.mu.Unlock()
}

func (r *termRegistry) get(id string) *TermSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sessions[id]
}

// remove 从注册表移除会话＝会话销毁：必须先停输出泵。
// CloseTerm 只把输出通道从 agent 连接的 map 里删掉而不 close 它，
// deliverTermOutput 从此再也找不到通道——若无人 StopPump，泵 goroutine
// 会永远阻塞在通道接收上，连同 256KB 回放缓冲的会话一起泄漏。
// 仍附着的 WS 一并关闭：会话销毁必须让浏览器立刻知情，否则 agent 掉线
// （closeByAgent）或 SSH 网关删除挂起会话（Remove/deleteSuspended）后，
// 已附着的网页终端静默僵死——无输出无报错，输入继续写向已死会话。
// CloseMessage 与其余写点共用会话锁（gorilla 单并发写者规则）；
// StopPump 先行，泵的实时推送不会再与关闭帧交错。ws 置 nil 后，
// attach 侧的 ts.ws==ws 守卫自然把后续写点判为已替换。
func (r *termRegistry) remove(id string) {
	s := r.get(id)
	if s == nil {
		return
	}
	s.StopPump()
	s.mu.Lock()
	if s.ws != nil {
		_ = s.ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(1000, "session ended"))
		_ = s.ws.Close()
		s.ws = nil
	}
	s.mu.Unlock()
	r.mu.Lock()
	delete(r.sessions, id)
	r.mu.Unlock()
}

// ListByOwner 按 owner 前缀返回挂起会话列表（供 SSH 网关共享）
func (r *termRegistry) ListByOwner(ownerPrefix string) []map[string]any {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []map[string]any
	for _, s := range r.sessions {
		if !strings.HasPrefix(s.owner, ownerPrefix) {
			continue
		}
		s.mu.Lock()
		out = append(out, map[string]any{
			"id":         s.ID,
			"agent_id":   s.AgentID,
			"owner":      s.owner,
			"remark":     s.remark,
			"suspended":  s.suspended,
			"created_at": s.CreatedAt.UnixMilli(),
		})
		s.mu.Unlock()
	}
	return out
}

func (r *termRegistry) list(owner string) []map[string]any {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]map[string]any, 0, len(r.sessions))
	// 查询方 username 精确匹配三种属主形态（bare / ssh:user / sess:user）。
	// 此前「剥最后冒号后缀 + EqualFold」：用户名允许含冒号且大小写敏感
	// （accounts map key）——字面用户 evil 能列出 ssh:dave:evil 的会话、
	// bob 能列出 BOB 的会话（id/备注/缓冲可见）。与 sshgateway 的
	// listSuspendedUnified / resumeSuspended / deleteSuspended 同口径。
	for _, s := range r.sessions {
		if s.owner != owner && s.owner != "ssh:"+owner && s.owner != "sess:"+owner {
			continue
		}
		s.mu.Lock()
		out = append(out, map[string]any{
			"id":         s.ID,
			"agent_id":   s.AgentID,
			"owner":      s.owner,
			"remark":     s.remark,
			"created_at": s.CreatedAt.UnixMilli(),
			"updated_at": s.UpdatedAt.UnixMilli(),
			"suspended":  s.suspended,
			"attached":   s.ws != nil,
			"buffered":   len(s.buffer),
		})
		s.mu.Unlock()
	}
	return out
}

// CloseByAgent agent 掉线时清理其会话。agent 已不在，其输出通道永远无人
// close——统一走 remove（内含停泵），否则该 agent 的每个终端会话
// 各漏一个泵 goroutine＋256KB 回放缓冲。
func (r *termRegistry) closeByAgent(agentID string) {
	r.mu.Lock()
	ids := make([]string, 0)
	for id, s := range r.sessions {
		if s.AgentID == agentID {
			ids = append(ids, id)
		}
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.remove(id)
	}
}

// NewTermSessionForSuspend 创建挂起的终端会话（SSH 网关注册用，同网页共享 termRegistry）
// ac：agent 连接（网页恢复时 attach 需要）；owner 用裸 username（与网页一致，跨端共享）
func NewTermSessionForSuspend(id, agentID, owner, remark string, ac agentTermConn, outCh <-chan []byte) *TermSession {
	return &TermSession{
		ID:        id,
		AgentID:   agentID,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
		suspended: true,
		remark:    remark,
		owner:     owner,
		cols:      120,
		rows:      32,
		ac:        ac,
		sshOut:    outCh,
	}
}

// SetSuspended 标记会话为挂起状态
func (s *TermSession) SetSuspended(v bool) {
	s.mu.Lock()
	s.suspended = v
	s.mu.Unlock()
}

// HasPump 是否已有输出泵在运行
func (s *TermSession) HasPump() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pumping
}

// StartPump 启动输出泵：消费 agent 输出通道 → 写回放缓冲（appendOutput 附带实时推送当前 ws）。
// attach 前调用；SSH 网关 resume 接管同一通道前调用 StopPump 停泵——
// agent 输出通道是单实例，两个消费者会把输出块随机瓜分。
func (s *TermSession) StartPump() {
	s.mu.Lock()
	if s.pumping || s.sshOut == nil {
		s.mu.Unlock()
		return
	}
	s.pumping = true
	ch := s.sshOut
	done := make(chan struct{})
	s.pumpDone = done
	s.mu.Unlock()
	go func() {
		for {
			select {
			case <-done:
				// 被接管停泵：会话与缓冲保留，不标记 closed
				return
			case data, ok := <-ch:
				if !ok {
					s.mu.Lock()
					s.pumping = false
					s.closed = true
					if s.ws != nil {
						// CloseMessage 并入同一临界区（单写者规则）：pumping 在写
						// 之前就已清零，SSH resume 接管或通道关闭后的快速重启会孵
						// 化新泵代际——帧写入必须与其余写点一样持锁串行化。
						_ = s.ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(1000, "session ended"))
						_ = s.ws.Close()
					}
					s.mu.Unlock()
					return
				}
				s.appendOutput(data)
			}
		}
	}()
}

// StopPump 停止输出泵（SSH resume 接管、会话销毁时调用）。幂等：泵未运行时为空操作。
func (s *TermSession) StopPump() {
	s.mu.Lock()
	if s.pumpDone != nil {
		close(s.pumpDone)
		s.pumpDone = nil
	}
	s.pumping = false
	s.mu.Unlock()
}

// AppendOutput 写入输出缓冲（SSH 网关输出转发用，恢复时可回放历史输出）
func (s *TermSession) AppendOutput(data []byte) {
	s.appendOutput(data)
}

// GetBuffer 读取输出缓冲（恢复时回放用）
func (s *TermSession) GetBuffer() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.buffer...)
}

// GetAC 返回 agent 连接（attach 用）
func (s *TermSession) GetAC() agentTermConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ac
}

// Add 注册会话到 termRegistry（SSH 网关注册挂起会话用）
func (r *termRegistry) Add(s *TermSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[s.ID] = s
}

// Remove 按 ID 移除会话（SSH deleteSuspended 用）；与 remove 同口径：移除即销毁，先停泵
func (r *termRegistry) Remove(id string) {
	r.remove(id)
}

// Session 按 ID 返回终端会话（SSH 网关 resume 接管时停泵/续写缓冲用）
func (r *termRegistry) Session(id string) *TermSession {
	return r.get(id)
}

// GetTermRegistry 供 main.go 挂 agent 掉线回调
func GetTermRegistry() *termRegistry { return termReg }

// CleanupTermByAgent 对外暴露
func CleanupTermByAgent(agentID string) { termReg.closeByAgent(agentID) }

func (s *TermSession) appendOutput(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buffer = append(s.buffer, data...)
	if len(s.buffer) > maxTermBuffer {
		s.buffer = s.buffer[len(s.buffer)-maxTermBuffer:]
	}
	s.UpdatedAt = time.Now()
	// 若有 WS 附着，实时推送（SSH 会话 ws=nil 跳过）
	if s.ws != nil {
		ws := s.ws // 持锁内取本地，防止 WriteMessage 期间被并发置 nil
		if err := ws.WriteMessage(websocket.BinaryMessage, data); err != nil {
			// WS 失效：标记断开但保留会话
			_ = ws.Close()
			if s.ws == ws {
				s.ws = nil
			}
		}
	}
}

// terminalWS 处理 /ws/terminal?agent_id=xxx[&session_id=yyy][&suspend=1]
func (s *Server) terminalWS(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		token = trimBearer(r.Header.Get("Authorization"))
	}
	sess := (*authSession)(nil)
	var verify *auth.Session
	if s.auth != nil {
		ss, valid := s.auth.Verify(token)
		if !valid {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		verify = ss
		sess = &authSession{user: ss.Username}
	}

	agentID := r.URL.Query().Get("agent_id")
	sessionID := r.URL.Query().Get("session_id")
	suspend := r.URL.Query().Get("suspend") == "1"

	// 统一权限门：终端会话须具备 agent.terminal 权限点，且目标主机对该用户可见
	// （含复用已有会话的 attach 路径——校验目标机器而非只验 token）。
	// 未开启鉴权（s.auth == nil，如本地开发）时保持原行为。
	target := agentID
	if target == "" && sessionID != "" {
		if existing := termReg.get(sessionID); existing != nil {
			target = existing.AgentID
		}
	}
	if verify != nil && target != "" {
		if !s.hasPerm(verify.Username, perms.PermTerminal, target) {
			s.auth.AddAudit(verify.Username, "perm_denied", perms.PermTerminal+":"+target, clientIP(r), false, "ws/terminal")
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}

	// 复用已有会话（挂起后重新进入，或同一个 session_id 重连）
	if sessionID != "" {
		if existing := termReg.get(sessionID); existing != nil {
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			// SSH 会话（sshOut 非空）attach 前启动输出泵：接管 agent 输出写入 buffer，
			// 网页恢复后能收到挂起期间的历史输出（回放）+ 实时输出
			existing.StartPump()
			s.attach(existing, ws, suspend)
			return
		}
	}

	if agentID == "" {
		http.Error(w, "missing agent_id", http.StatusBadRequest)
		return
	}
	ac, online := s.agent.Get(agentID)
	if !online {
		http.Error(w, "agent offline", http.StatusBadGateway)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	if sessionID == "" {
		sessionID = newSessionID()
	}
	outCh, err := ac.OpenTerm(sessionID, 120, 32)
	if err != nil {
		_ = ws.WriteMessage(websocket.TextMessage, []byte("failed to open terminal: "+err.Error()))
		ws.Close()
		return
	}

	ts := &TermSession{
		ID: sessionID, AgentID: agentID,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
		suspended: suspend, cols: 120, rows: 32,
		owner: usernameOf(sess),
	}
	ts.ac = &termAgentAdapter{ac: ac}
	termReg.add(ts)

	// 输出泵：agent 输出 → 回放缓冲（appendOutput 附带实时推送当前 ws）。
	// 统一走 StartPump：SSH resume 接管会话时可 StopPump，避免双消费者瓜分输出
	ts.sshOut = outCh
	ts.StartPump()

	// 先告知前端 session_id
	_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"session","session_id":"`+sessionID+`"}`))

	s.attach(ts, ws, suspend)
}

type authSession struct{ user string }

func usernameOf(s *authSession) string {
	if s == nil {
		return ""
	}
	return s.user
}

func trimBearer(h string) string {
	const p = "Bearer "
	if len(h) > len(p) && h[:len(p)] == p {
		return h[len(p):]
	}
	return h
}

type termAgentAdapter struct {
	ac interface {
		SendNoWait(msgType, sessionID string, payload any) error
		CloseTerm(sessionID string)
	}
}

func (a *termAgentAdapter) SendNoWait(t, sid string, p any) error { return a.ac.SendNoWait(t, sid, p) }
func (a *termAgentAdapter) CloseTerm(sid string)                  { a.ac.CloseTerm(sid) }
func (a *termAgentAdapter) AgentID() string                       { return "" }

// NewAgentTermAdapter 包装 agentconn.AgentConn 为 agentTermConn（SSH 网关注册挂起会话用）
func NewAgentTermAdapter(ac interface {
	SendNoWait(msgType, sessionID string, payload any) error
	CloseTerm(sessionID string)
}) agentTermConn {
	return &termAgentAdapter{ac: ac}
}

// attach 把 WS 附着到会话，回放缓冲，并双向转发
func (s *Server) attach(ts *TermSession, ws *websocket.Conn, suspend bool) {
	ts.mu.Lock()
	// 踢掉旧 WS
	if ts.ws != nil {
		_ = ts.ws.Close()
	}
	ts.ws = ws
	ts.suspended = suspend
	backlog := append([]byte(nil), ts.buffer...)
	cli := ts.ac
	sid := ts.ID
	ts.mu.Unlock()

	// 快照保活窗口：连接生命周期内（pong 续期、保活泵）只读局部副本，
	// 不再读包级变量——测试收窄窗口后恢复初值时，活跃连接上的读不会
	// 与恢复写构成数据竞争。
	pongWait, writeWait := termPongWait, termWriteWait

	// 保活：静默死链（NAT 超时/断网/合盖）下 ReadMessage 永久阻塞，读
	// goroutine 与会话一起滞留注册表无人回收（空闲终端无输出，写路径
	// 的失败检测永不触发）。挂上即设读 deadline，pong 到达续期——浏览
	// 器协议栈自动回 pong，前端无需配合。
	if ws != nil {
		_ = ws.SetReadDeadline(time.Now().Add(pongWait))
		ws.SetPongHandler(func(string) error {
			_ = ws.SetReadDeadline(time.Now().Add(pongWait))
			return nil
		})
	}

	// 回放历史输出（SSH 会话 ws=nil 跳过）。帧拼装必须与 appendOutput 的
	// 实时推送共用同一把锁：gorilla 仅允许单并发写者，锁外回放与泵的
	// 锁内推送并发会在共享写缓冲上交错——重挂时直接 panic。
	if ws != nil && len(backlog) > 0 {
		ts.mu.Lock()
		if ts.ws == ws {
			_ = ws.WriteMessage(websocket.BinaryMessage, backlog)
		}
		ts.mu.Unlock()
	}

	// 浏览器 → agent（SSH 会话 ws=nil，跳过 ReadMessage 防空指针）
	go func() {
		defer func() {
			ts.mu.Lock()
			// 被替换（attach 已挂上新连接）的旧连接只是让位：
			// 不得拆除会话——此前无条件走 keep=suspended 判定，
			// 第二个连接 attach 同一 session 时，旧连接的清理 defer
			// 会把新连接刚接上的会话 CloseTerm+remove（自杀式拆台），
			// 两标签页/快速重连必现 "session ended"
			replaced := ts.ws != ws
			if !replaced {
				ts.ws = nil
			}
			keep := replaced || (ts.suspended && !ts.closed)
			ts.mu.Unlock()
			if ws != nil {
				_ = ws.Close()
			}
			if !keep {
				cli.CloseTerm(sid)
				termReg.remove(sid)
			} else if !replaced {
				log.Printf("[term] session %s detached (suspended, buffer=%d)", sid, len(backlog))
			}
		}()

		if ws == nil {
			// SSH 会话：无 WebSocket，不读输入；挂起时由 SSH 网关直接管理
			return
		}
		for {
			mt, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.TextMessage {
				var ctrl struct {
					Type   string `json:"type"`
					Cols   int    `json:"cols"`
					Rows   int    `json:"rows"`
					Remark string `json:"remark,omitempty"`
				}
				if json.Unmarshal(msg, &ctrl) == nil {
					if ctrl.Type == "resize" {
						ts.mu.Lock()
						ts.cols, ts.rows = ctrl.Cols, ctrl.Rows
						ts.mu.Unlock()
					}
					if ctrl.Type == "close" {
						// 被替换的旧连接无权关闭会话：其缓冲中的 close 消息
						// 不能拆掉新连接刚接管的会话（同 replaced 守卫口径）
						ts.mu.Lock()
						mine := ts.ws == ws
						ts.mu.Unlock()
						if !mine {
							return
						}
						cli.CloseTerm(sid)
						termReg.remove(sid)
						// CloseMessage 与 appendOutput 的帧拼装共用同一把锁（单写者规则）
						ts.mu.Lock()
						if ts.ws == ws {
							_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(1000, "closed"))
						}
						ts.mu.Unlock()
						return
					}
					if ctrl.Type == "suspend" {
						ts.mu.Lock()
						ts.suspended = ctrl.Cols == 1
						if ctrl.Remark != "" {
							ts.remark = ctrl.Remark
						}
						ts.mu.Unlock()
					}
					continue
				}
			}
			p := proto.TerminalInputPayload{DataBase64: base64.StdEncoding.EncodeToString(msg)}
			if err := cli.SendNoWait(proto.MsgTerminalInput, sid, p); err != nil {
				return
			}
		}
	}()

	// 保活泵：周期 WriteControl Ping。文档明确允许与所有方法并发调用，
	// 且带独立 deadline——不改动连接的持久写 deadline，数据写路径行为
	// 不变（数据帧仍由 ts.mu 串行化）。无 pong 续期时读 deadline 到期
	// → 读循环退出 → 既有 defer 单点拆除；本泵不拆会话，只在 ping 写
	// 失败时关连接促读退出。会话被替换/拆除（ts.ws 变化）即自行退出。
	if ws != nil {
		go func() {
			t := time.NewTicker(pongWait / 9)
			defer t.Stop()
			for range t.C {
				ts.mu.Lock()
				cur := ts.ws
				ts.mu.Unlock()
				if cur != ws {
					return
				}
				if err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
					_ = ws.Close()
					return
				}
			}
		}()
	}
}

// GET /api/terminals — 列出当前用户的挂起/活跃会话
// POST /api/terminals/{id}/close — 主动关闭会话（含 agent 侧 pty）
func (s *Server) handleTerminals(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	owner := ""
	if sess != nil {
		owner = sess.Username // 传 username，list 内部同时匹配 sess: 和 ssh: 前缀
	}
	if r.Method == http.MethodGet {
		ok(w, termReg.list(owner))
		return
	}
	fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
}

func (s *Server) handleTerminalByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	id := ""
	rest := r.URL.Path
	if i := len("/api/terminals/"); len(rest) > i {
		id = rest[i:]
	}
	if j := len(id); j > 0 {
		// 去掉尾部 /close
		const suffix = "/close"
		if len(id) > len(suffix) && id[len(id)-len(suffix):] == suffix {
			id = id[:len(id)-len(suffix)]
		}
	}
	ts := termReg.get(id)
	if ts == nil {
		fail(w, http.StatusNotFound, 40401, "session not found")
		return
	}
	// 会话属主校验：仅创建人本人或 admin 可关闭他人会话。owner 精确匹配
	// 三种属主形态（bare / ssh:user / sess:user，与 list() 同口径）：
	// SSH 网关注册的挂起会话 owner 带 ssh: 前缀，裸比较会把本人误判为
	// 「其他用户」而 403。此前「剥最后冒号后缀 + EqualFold」走到另一个
	// 极端——用户名允许含冒号且大小写敏感（accounts map key），字面
	// 用户 evil 能关闭 dave:evil 的会话、bob 能关闭 BOB 的会话（关闭
	// 直达：踢 ws、关 agent 侧终端、移除注册表）。
	sess := sessionFrom(r.Context())
	if sess != nil && sess.Role != auth.RoleAdmin &&
		ts.owner != sess.Username && ts.owner != "ssh:"+sess.Username && ts.owner != "sess:"+sess.Username {
		fail(w, http.StatusForbidden, 40300, "不能关闭其他用户的终端会话")
		return
	}
	ts.mu.Lock()
	ws := ts.ws
	ts.ws = nil
	cli := ts.ac
	if ws != nil {
		// CloseMessage 并入同一临界区：持锁期间泵的 appendOutput 不可能
		// 并发写帧（单写者规则）；CloseTerm 仍留在锁外（agent RPC 不持会话锁）
		_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(1000, "closed by admin"))
		_ = ws.Close()
	}
	ts.mu.Unlock()
	cli.CloseTerm(id)
	termReg.remove(id)
	// 关闭终端会话记审计：正常退出走 WS 断开不经此路径，走到这里的
	// 都是刻意动作（清自己的挂起会话，或 admin 踢他人会话）；detail
	// 记会话属主，审计页能回答「谁关了谁的终端」。
	if sess != nil && s.auth != nil {
		s.auth.AddAudit(sess.Username, "terminal_close", id, clientIP(r), true, ts.owner)
	}
	ok(w, map[string]any{"ok": true})
}
