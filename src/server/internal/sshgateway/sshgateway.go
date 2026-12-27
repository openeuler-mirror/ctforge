// Package sshgateway 提供 SSH 跳板机服务（JumpServer）。
// 用户通过 SSH 客户端（ssh 命令/PuTTY）连接服务端 :2222 端口，
// 用 web 登录账户密码 或 专属公钥 认证，登录后显示可连接主机列表，
// 输入序号进入对应主机的终端会话，支持会话挂起与恢复。
package sshgateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/httpapi"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// preAuthDeadline 预认证握手时限：未认证连接只要连上而不完成握手，
// goroutine 与 fd 就被无限期钉死（pre-auth 资源耗尽）。测试可覆写加速。
var preAuthDeadline = 30 * time.Second

// Server SSH 跳板服务
type Server struct {
	st       *store.Store
	authMgr  *auth.Manager
	agentSrv *agentconn.Server
	permsMgr *perms.Manager
	hostKey  ssh.Signer
	sidSeq   int64
	mu       sync.Mutex
	started  bool
	listener net.Listener
}

// Session 一个 SSH 客户端会话
type Session struct {
	sid         string
	user        string
	role        auth.Role // SSH 认证时捕获的账户角色（admin 全权）
	sshConn     ssh.Conn
	termCh      ssh.Channel
	agentID     string
	termSess    string
	outCh       <-chan []byte
	suspended   bool // 标记：SSH 断开后会话挂起保留
	wantSuspend bool // g1 命令：exit 时也注册挂起（不关闭终端）
	remark      string
	registryTS  *httpapi.TermSession // 注册到 termRegistry 的会话（输出写 buffer 供跨端回放）
	inputCh     chan []byte          // 单输入泵：SSH 客户端按键统一入口（pump 独占读 termCh）
	input       *inputReader         // 共享读取视图：菜单 readLine 与终端转发交接用
}

// 挂起会话统一注册到 httpapi 的全局 termRegistry（同网页端共享，owner="ssh:"+username）
// 这样 SSH 跳板机与网页控制台看到同一份挂起会话列表。

// New 创建 SSH 网关；permsMgr 为权限管理器（nil＝未接入权限系统，维持全放行）
func New(st *store.Store, authMgr *auth.Manager, agentSrv *agentconn.Server, permsMgr *perms.Manager) *Server {
	return &Server{st: st, authMgr: authMgr, agentSrv: agentSrv, permsMgr: permsMgr}
}

// Start 启动 SSH 服务监听（hostKeyPath 不存在则自动生成）
func (s *Server) Start(listenAddr, hostKeyPath string) error {
	key, err := s.loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}
	s.hostKey = key

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	s.mu.Lock()
	s.listener = ln
	s.started = true
	s.mu.Unlock()
	go s.acceptLoop()
	log.Printf("[sshgateway] listening on %s", listenAddr)
	return nil
}

// Stop 停止 SSH 服务
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		s.listener.Close()
	}
	s.started = false
}

// Addr 返回监听地址
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *Server) loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if path == "" {
		path = "/etc/ctforge/ssh_host_rsa_key"
	}
	if data, err := os.ReadFile(path); err == nil {
		signer, err := ssh.ParsePrivateKey(data)
		if err == nil {
			return signer, nil
		}
	}
	// 生成 2048 位 RSA 主机密钥
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	// 用 x509 编码
	der := x509.MarshalPKCS1PrivateKey(key)
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}
	pemData := pem.EncodeToMemory(block)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pemData, 0o600); err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pemData)
	if err != nil {
		return nil, err
	}
	return signer, nil
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			// s.started 的读写在 s.mu 下（Start 持锁写 true，Stop 持锁
			// 写 false）：此处持锁取快照——Accept 因 listener 被关闭而报错
			// 时，Stop 可能正在写该标志。
			s.mu.Lock()
			started := s.started
			s.mu.Unlock()
			if started {
				log.Printf("[sshgateway] accept error: %v", err)
			}
			return
		}
		go s.handleConn(conn)
	}
}

// nextSid 生成会话 ID
func (s *Server) nextSid() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sidSeq++
	return fmt.Sprintf("ssh-%d-%d", time.Now().Unix(), s.sidSeq)
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	cfg := &ssh.ServerConfig{
		// 密码认证
		PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			acct, ok := s.authMgr.CheckPassword(c.User(), string(password))
			if !ok {
				log.Printf("[sshgateway] password auth failed for %s from %s", c.User(), c.RemoteAddr())
				return nil, fmt.Errorf("密码错误")
			}
			log.Printf("[sshgateway] %s password auth ok from %s", c.User(), c.RemoteAddr())
			return &ssh.Permissions{
				Extensions: map[string]string{"user": acct.Username, "display": acct.DisplayName, "role": string(acct.Role)},
			}, nil
		},
		// 公钥认证（账户专属公钥）
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			blob := base64.StdEncoding.EncodeToString(key.Marshal())
			acct, ok := s.authMgr.FindAccountByPublicKey(blob)
			if !ok {
				log.Printf("[sshgateway] pubkey auth failed for %s from %s", c.User(), c.RemoteAddr())
				return nil, fmt.Errorf("公钥未授权")
			}
			log.Printf("[sshgateway] %s pubkey auth ok from %s", c.User(), c.RemoteAddr())
			return &ssh.Permissions{
				Extensions: map[string]string{"user": acct.Username, "display": acct.DisplayName, "role": string(acct.Role)},
			}, nil
		},
		// 键盘交互（备用，同密码）
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			// echo=false：密码输入不回显（修复登录时密码明文凭空显示）
			answers, err := ch(c.User(), "", []string{"Password: "}, []bool{false})
			if err != nil || len(answers) == 0 {
				return nil, fmt.Errorf("认证失败")
			}
			acct, ok := s.authMgr.CheckPassword(c.User(), answers[0])
			if !ok {
				return nil, fmt.Errorf("密码错误")
			}
			return &ssh.Permissions{
				Extensions: map[string]string{"user": acct.Username, "display": acct.DisplayName, "role": string(acct.Role)},
			}, nil
		},
		ServerVersion: "SSH-2.0-CTForge-JumpServer",
	}
	cfg.AddHostKey(s.hostKey)

	// 预认证时限：未认证连接连上后不发/不发完握手数据，goroutine 与
	// fd 会被无限期钉死（循环拨号即可耗尽进程级资源——跳板机与 web
	// 服务同进程）。与 agentconn.Handle 在 Decode 前设 30s deadline 同纪律。
	_ = conn.SetDeadline(time.Now().Add(preAuthDeadline))
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		log.Printf("[sshgateway] handshake failed: %v", err)
		return
	}
	// 握手完成：清除时限，交互会话由 ssh 层自身的读写节奏管理
	_ = conn.SetDeadline(time.Time{})
	defer sshConn.Close()

	user := sshConn.Permissions.Extensions["user"]
	display := sshConn.Permissions.Extensions["display"]
	role := auth.Role(sshConn.Permissions.Extensions["role"])
	_ = display

	// 处理全局请求（如 keepalive）
	go ssh.DiscardRequests(reqs)

	for ch := range chans {
		if ch.ChannelType() != "session" {
			ch.Reject(ssh.UnknownChannelType, "只支持 session 通道")
			continue
		}
		go s.handleChannel(sshConn, user, role, ch)
	}
}

// handleChannel 处理一个 SSH session 通道（终端）
func (s *Server) handleChannel(sshConn ssh.Conn, user string, role auth.Role, ch ssh.NewChannel) {
	channel, requests, err := ch.Accept()
	if err != nil {
		return
	}
	defer channel.Close()

	sess := &Session{
		sid:     s.nextSid(),
		user:    user,
		role:    role,
		sshConn: sshConn,
		termCh:  channel,
	}
	sess.inputCh = make(chan []byte, 64)
	sess.input = &inputReader{ch: sess.inputCh}

	// 单输入泵：本会话唯一读 termCh 的 goroutine。
	// 此前菜单 readLine 与各次连接的转发 goroutine 先后直接 Read(termCh)，
	// 交接时仍阻塞在 Read 里的旧 reader 会吃掉用户回到菜单后的第一个按键；
	// 统一由泵读取后，滞留在 inputCh/pending 里的按键由下个消费者继续消费，不再丢失。
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := sess.termCh.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				sess.inputCh <- data
			}
			if err != nil {
				close(sess.inputCh)
				return
			}
		}
	}()

	// 处理通道请求（pty-req / shell / exec）
	for req := range requests {
		if req.Type == "pty-req" {
			req.Reply(true, nil)
			continue
		}
		if req.Type == "shell" {
			req.Reply(true, nil)
			// interactiveLoop 返回后立即关闭 SSH 连接，客户端看到连接关闭真正退出
			s.interactiveLoop(sess)
			sshConn.Close()
			channel.Close()
			continue
		}
		if req.Type == "exec" {
			// 不支持直接 exec，提示用交互模式
			req.Reply(true, nil)
			fmt.Fprintln(channel, "CTForge JumpServer: 请使用交互式 shell（不加命令），输入序号连接主机")
			channel.Close()
			continue
		}
		req.Reply(false, nil)
	}
}

// onlineAgents 返回在线已批准主机列表（按 hostname 排序）
func (s *Server) onlineAgents() []*store.Agent {
	list := s.st.ListAgents()
	var out []*store.Agent
	for _, a := range list {
		if a.Online && a.Approval == "approved" {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// canTerminal 与网页终端入口 requirePerm(PermTerminal, agentID) 完全同口径：
// perms 未接入时全放行；admin 全权；有显式授权的用户严格按机器级 scope 判定；
// 无任何授权的用户走默认策略——PermTerminal 属 L2 运维档，直接拒绝。
// 账户状态与角色逐次复核（禁用/删除/降级即时生效），判定只认 AccountStatus
// 的当前值：SSH 认证时刻的角色快照仅存活在会话对象上、不参与判定——auth
// 的踢会话只作用于 web 会话，跳板机连接没有踢线通道，不复核的话被禁用/降级
// 账户的既有连接会以旧角色存活到自然断开（网页侧 requirePerm 经 Verify 查踢
// 即时生效，此处补齐同口径）。也因此本函数不接收角色入参：一个必然被覆盖
// 的参数比没有参数更误导（staticcheck SA4009）。
func (s *Server) canTerminal(user string, agentID string) bool {
	active, cur := s.authMgr.AccountStatus(user)
	if !active {
		return false
	}
	if s.permsMgr == nil {
		return true
	}
	if cur == auth.RoleAdmin {
		return true
	}
	if s.permsMgr.HasAnyGrant(user) {
		return s.permsMgr.Check(user, perms.PermTerminal, agentID)
	}
	return false // PermTerminal=agent.terminal 为 L2：无授权用户默认拒绝
}

// onlineAgentsFor 返回该用户可开终端的在线主机（授权子集）。
// 此前跳板机对全部在线主机无差别展示与连接，完全绕过 RBAC——
// 无任何授权的账户经 :2222 也能看到并打开所有主机的 shell。
// 角色不是入参：canTerminal 逐次以 AccountStatus 复核（见其注释）。
func (s *Server) onlineAgentsFor(user string) []*store.Agent {
	out := s.onlineAgents()
	if s.permsMgr == nil {
		return out
	}
	filtered := out[:0]
	for _, a := range out {
		if s.canTerminal(user, a.AgentID) {
			filtered = append(filtered, a)
		}
	}
	return filtered
}

// showBanner 显示欢迎横幅
func showBanner(w io.Writer, user string) {
	fmt.Fprintf(w, "\r\n\x1b[1;36m╔══════════════════════════════════════════════════════════════╗\x1b[0m\r\n")
	fmt.Fprintf(w, "\x1b[1;36m║\x1b[0m  \x1b[1;33mCTForge JumpServer\x1b[0m  \x1b[2mSSH 跳板机\x1b[0m                      \x1b[1;36m║\x1b[0m\r\n")
	fmt.Fprintf(w, "\x1b[1;36m╚══════════════════════════════════════════════════════════════╝\x1b[0m\r\n")
	fmt.Fprintf(w, "  欢迎, \x1b[1;32m%s\x1b[0m\r\n\r\n", user)
}

// showHostListPaged 分页显示主机列表 + 挂起列表（同网页共享）
func (s *Server) showHostListPaged(w io.Writer, user string, pageAgents []*store.Agent, page, totalPages, total int) {
	fmt.Fprintf(w, "\x1b[1;35m  在线主机（%d 台 · 第 %d/%d 页）\x1b[0m\r\n\r\n", total, page+1, totalPages)
	fmt.Fprintf(w, "  \x1b[1m%-4s %-22s %-15s %s\x1b[0m\r\n", "序号", "名称", "IP", "备注")
	fmt.Fprintf(w, "  %s\r\n", strings.Repeat("-", 70))
	for i, a := range pageAgents {
		name := a.Hostname
		if a.Name != "" && a.Name != a.Hostname {
			name = a.Name
		}
		remark := a.Remark
		if remark == "" {
			remark = "-"
		}
		fmt.Fprintf(w, "  %-4d %-22s %-15s %s\r\n", i+1, truncate(name, 22), a.IP, truncate(remark, 24))
	}
	fmt.Fprintf(w, "  %s\r\n\r\n", strings.Repeat("-", 70))

	// 挂起列表（同网页 termRegistry 共享，owner 为 ssh:user 或裸名两种形态）
	fmt.Fprintf(w, "\x1b[1;35m  挂起的会话\x1b[0m\r\n")
	// 挂起列表（含 SSH + 网页，同用户共享），用简洁序号 resume
	sus := s.listSuspendedUnified(user)
	if len(sus) == 0 {
		fmt.Fprintf(w, "    （无）\r\n")
	} else {
		fmt.Fprintf(w, "  \x1b[1m%-4s %-30s %-12s %-6s %s\x1b[0m\r\n", "序号", "主机", "备注", "状态", "来源")
		for i, sc := range sus {
			remark, _ := sc["remark"].(string)
			if remark == "" {
				remark = "-"
			}
			// 来源：ssh: 前缀 = SSH 网关挂起；裸名（网页创建，owner=usernameOf
			// 裸用户名）及 sess: 形态都归网页。此前按 sess: 前缀判「网页」——
			// 没有任何流程会注册 sess: owner，该分支永不触发，网页挂起会话
			// 在菜单里一律错标成 SSH 来源。
			src := "SSH"
			if o, _ := sc["owner"].(string); !strings.HasPrefix(o, "ssh:") {
				src = "网页"
			}
			host, _ := sc["agent_id"].(string)
			// 存活检测：agent 在线则显示"活跃"，离线标记"离线"
			status := "\x1b[32m活跃\x1b[0m"
			if _, online := s.agentSrv.Get(host); !online {
				status = "\x1b[31m离线\x1b[0m"
			}
			fmt.Fprintf(w, "  %-4d %-30s %-12s %-6s %s\r\n", i+1, host, remark, status, src)
		}
		fmt.Fprintf(w, "  \x1b[2m恢复: resume 序号 · 删除: delete 序号\x1b[0m\r\n")
	}
	fmt.Fprintf(w, "\r\n  \x1b[2m序号 连接 · g1 备注 挂起连接 · resume 序号 恢复 · n/p 翻页 · q 退出\x1b[0m\r\n\r\n")
	fmt.Fprintf(w, "  选择主机 > ")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// inputReader 单输入泵的共享读取视图：菜单 readLine（逐字节）与终端转发（整段、
// 可被 done 打断）先后共用一个实例，交接时未消费的按键留在 pending，不丢按键。
// pending 为单条字节 FIFO：readLine 消费到一半的段、转发退出时还回的段，都按原序排队。
type inputReader struct {
	ch      <-chan []byte
	mu      sync.Mutex
	pending []byte // 未消费按键（按字节排队）
	closed  bool   // 泵已关闭（SSH 断开）
}

// Read 阻塞读（readLine 用）：先吐 pending，再等新投递；
// 收到投递后复查 pending（转发退出可能还回更早的按键），保证先后顺序不乱。
func (r *inputReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		r.mu.Unlock()
		return n, nil
	}
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	data, ok := <-r.ch
	if !ok {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		return 0, io.EOF
	}
	r.mu.Lock()
	if len(r.pending) > 0 {
		// 等待期间有还回的更早按键：新投递排到其后，先返回旧按键
		r.pending = append(r.pending, data...)
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()
	n := copy(p, data)
	if n < len(data) {
		r.mu.Lock()
		r.pending = append(r.pending, data[n:]...)
		r.mu.Unlock()
	}
	return n, nil
}

// TakeOr 终端转发用：优先响应 done（会话交回菜单），否则取一条输入。
// 拿到数据后复查 done——若已关则把数据还回队首交给菜单侧，绝不发给终端（吞按键修复点）。
func (r *inputReader) TakeOr(done <-chan struct{}) ([]byte, bool) {
	select {
	case <-done:
		return nil, false
	default:
	}
	r.mu.Lock()
	if len(r.pending) > 0 {
		data := r.pending
		r.pending = nil
		r.mu.Unlock()
		return data, true
	}
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return nil, false
	}
	select {
	case <-done:
		return nil, false
	case data, ok := <-r.ch:
		if !ok {
			r.mu.Lock()
			r.closed = true
			r.mu.Unlock()
			return nil, false
		}
		select {
		case <-done:
			// 双就绪竞态：done 已关却拿到了数据——还回队首，让 readLine 消费
			r.mu.Lock()
			r.pending = append(data, r.pending...)
			r.mu.Unlock()
			return nil, false
		default:
		}
		return data, true
	}
}

// Closed 输入泵是否已关闭（SSH 断开）
func (r *inputReader) Closed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

var _ io.Reader = (*inputReader)(nil)

// readLine 读一行；echo=true 回显字符（主机列表序号输入），echo=false 不回显（密码输入）
func readLine(r io.Reader, w io.Writer, prompt string, echo bool) (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if err != nil || n == 0 {
			return "", err
		}
		c := one[0]
		if c == '\n' || c == '\r' {
			if w != nil && echo {
				w.Write([]byte("\r\n"))
			}
			return strings.TrimSpace(string(buf)), nil
		}
		if c == 0x03 { // Ctrl+C
			if w != nil && echo {
				w.Write([]byte("^C\r\n"))
			}
			return "", fmt.Errorf("cancelled")
		}
		if c == 0x7f || c == 0x08 { // Backspace
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
				if w != nil && echo {
					w.Write([]byte("\b \b")) // 回显退格
				}
			}
			continue
		}
		if c == 0x04 { // Ctrl+D EOF
			if len(buf) == 0 {
				return "", io.EOF
			}
			continue
		}
		buf = append(buf, c)
		// 回显可打印字符（echo=true 时）
		if w != nil && echo && c >= 0x20 && c < 0x7f {
			w.Write([]byte{c})
		}
	}
}

// paginateAgents 切出第 page 页（0 基），返回 (页切片, 回退后的页码, 总页数)。
// 页起点越界时回退第 0 页——此前判 `start > len`，恰好 start==len（如 21 台
// 翻到第 2 页后缩到 20 台）不重置，菜单会卡在"第 N+1/N 页"的空白页，
// 按 l 刷新也不恢复（页码悬空），必须用 >= 把空页也判为越界。
func paginateAgents(agents []*store.Agent, page, pageSize int) ([]*store.Agent, int, int) {
	totalPages := (len(agents) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	start := page * pageSize
	if start >= len(agents) {
		page = 0
		start = 0
	}
	end := start + pageSize
	if end > len(agents) {
		end = len(agents)
	}
	return agents[start:end], page, totalPages
}

// interactiveLoop SSH 登录后的交互主循环
func (s *Server) interactiveLoop(sess *Session) {
	ch := sess.termCh
	showBanner(ch, sess.user)

	// 菜单期间从共享输入视图读取（pump 独占 termCh，readLine 不再直接读通道）
	menuInput := sess.input

	page := 0
	const pageSize = 20
	for {
		agents := s.onlineAgentsFor(sess.user)
		// 注意不能用 := ——会遮蔽外层 page，n/p 翻页改到影子变量上失效
		var pageAgents []*store.Agent
		var totalPages int
		pageAgents, page, totalPages = paginateAgents(agents, page, pageSize)

		s.showHostListPaged(ch, sess.user, pageAgents, page, totalPages, len(agents))
		input, err := readLine(menuInput, ch, "", true)
		if err != nil {
			// Ctrl+C / Ctrl+D / 连接断开：退出跳板机
			fmt.Fprintf(ch, "\r\n  再见！\r\n")
			return
		}
		if input == "" {
			continue
		}
		lower := strings.ToLower(input)
		// 刷新列表
		if lower == "l" || lower == "r" {
			continue
		}
		// 退出：q / exit / quit / logout
		if lower == "q" || lower == "exit" || lower == "quit" || lower == "logout" {
			fmt.Fprintf(ch, "\r\n  再见！\r\n")
			return
		}
		// 翻页：n 下一页 / p 上一页
		if lower == "n" || lower == "next" {
			if page < totalPages-1 {
				page++
			} else {
				fmt.Fprintf(ch, "\r\n  已是最后一页\r\n")
			}
			continue
		}
		if lower == "p" || lower == "prev" {
			if page > 0 {
				page--
			} else {
				fmt.Fprintf(ch, "\r\n  已是第一页\r\n")
			}
			continue
		}
		// delete 删除挂起会话（delete 1 = 删除序号 1 的会话，同时关闭 agent 终端）
		if strings.HasPrefix(lower, "delete") {
			parts := strings.Fields(lower)
			if len(parts) >= 2 {
				target := parts[1]
				if idx, err := strconv.Atoi(target); err == nil {
					sus := s.listSuspendedUnified(sess.user)
					if idx >= 1 && idx <= len(sus) {
						target, _ = sus[idx-1]["id"].(string)
					} else {
						fmt.Fprintf(ch, "\r\n  \x1b[31m无效序号，共 %d 个挂起会话\x1b[0m\r\n\r\n", len(sus))
						continue
					}
				}
				if s.deleteSuspended(sess.user, target) {
					fmt.Fprintf(ch, "\r\n  已删除挂起会话 %s\r\n\r\n", target)
				} else {
					fmt.Fprintf(ch, "\r\n  \x1b[31m无该挂起会话\x1b[0m\r\n\r\n")
				}
			} else {
				fmt.Fprintf(ch, "\r\n  用法: delete <序号或session_id>\r\n\r\n")
			}
			continue
		}
		// resume 恢复挂起会话（网页+SSH 共享同一份）
		if strings.HasPrefix(lower, "resume") {
			parts := strings.Fields(lower)
			if len(parts) >= 2 {
				target := parts[1]
				// 支持序号：resume 1 = 恢复第 1 个挂起会话
				if idx, err := strconv.Atoi(target); err == nil {
					sus := s.listSuspendedUnified(sess.user)
					if idx >= 1 && idx <= len(sus) {
						target, _ = sus[idx-1]["id"].(string)
					} else {
						fmt.Fprintf(ch, "\r\n  \x1b[31m无效序号，共 %d 个挂起会话\x1b[0m\r\n\r\n", len(sus))
						continue
					}
				}
				remark := ""
				if len(parts) >= 3 {
					remark = strings.Join(parts[2:], " ")
				}
				if s.resumeToAgent(sess, target, remark) {
					fmt.Fprintf(ch, "\r\n  已恢复挂起会话\r\n\r\n")
				} else {
					fmt.Fprintf(ch, "\r\n  \x1b[31m无该挂起会话或已过期\x1b[0m\r\n\r\n")
				}
			} else {
				fmt.Fprintf(ch, "\r\n  用法: resume <序号或agent_id> [备注]\r\n\r\n")
			}
			continue
		}
		// g1 xxxx：连接 1 号机并挂起（xxxx=备注）
		if strings.HasPrefix(lower, "g") && len(lower) > 1 {
			rest := lower[1:]
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				if idx, err := strconv.Atoi(fields[0]); err == nil && idx >= 1 && idx <= len(pageAgents) {
					target := pageAgents[idx-1]
					remark := ""
					if len(fields) >= 2 {
						remark = strings.Join(fields[1:], " ")
					}
					sess.remark = remark
					sess.wantSuspend = true // exit 时也挂起
					fmt.Fprintf(ch, "\r\n  正在挂起连接 \x1b[1;32m%s (%s)\x1b[0m [备注:%s]...\r\n\r\n", target.Hostname, target.IP, remark)
					err = s.connectAgent(sess, target)
					sess.wantSuspend = false
					if err != nil {
						fmt.Fprintf(ch, "\r\n  \x1b[31m连接失败: %v\x1b[0m\r\n\r\n", err)
					}
					fmt.Fprintf(ch, "\r\n  \x1b[33m会话已挂起（备注:%s），返回主机列表\x1b[0m\r\n\r\n", sess.remark)
					continue
				}
			}
		}
		// 数字：直接连接（不挂起）
		idx, err := strconv.Atoi(lower)
		if err != nil || idx < 1 || idx > len(pageAgents) {
			fmt.Fprintf(ch, "\r\n  \x1b[31m无效序号/命令，输入 n/p 翻页 q 退出 g1 备注 挂起连接 resume 恢复\x1b[0m\r\n\r\n")
			continue
		}
		target := pageAgents[idx-1]
		sess.remark = ""
		fmt.Fprintf(ch, "\r\n  正在连接 \x1b[1;32m%s (%s)\x1b[0m ...\r\n\r\n", target.Hostname, target.IP)
		err = s.connectAgent(sess, target)
		if err != nil {
			fmt.Fprintf(ch, "\r\n  \x1b[31m连接失败: %v\x1b[0m\r\n\r\n", err)
			continue
		}
		fmt.Fprintf(ch, "\r\n  \x1b[33m会话已结束，返回主机列表\x1b[0m\r\n\r\n")
	}
}

// resumeToAgent 从 termRegistry 恢复挂起会话并进入交互
func (s *Server) resumeToAgent(sess *Session, agentIDOrSessID, remark string) bool {
	sessID := s.resumeSuspended(sess, agentIDOrSessID, remark)
	if sessID == "" {
		return false
	}
	// 目标主机终端权限已被回收则拒绝恢复（与网页 attach 入口同口径）；
	// 拒绝时不动注册会话（不停泵），网页端回放不受影响
	if !s.canTerminal(sess.user, sess.agentID) {
		return false
	}
	// 接管前停掉注册会话的输出泵（网页 attach 启动的）：
	// agent 输出通道是单实例，SSH 泵与注册泵并存会把输出块随机瓜分
	if ts := httpapi.GetTermRegistry().Session(sessID); ts != nil {
		ts.StopPump()
		sess.registryTS = ts // resume 期间输出续写回放缓冲，之后网页回放完整
	}
	// 从 termRegistry 拿会话，重新 OpenTerm 复用同一 session id（agent 侧 pty 还在）
	conn, online := s.agentSrv.Get(sess.agentID)
	if !online {
		return false
	}
	// 优先复用已存在的输出通道（跨端接管），避免 OpenTerm 覆盖导致原消费方断连
	var outCh <-chan []byte
	if ch, ok := conn.AttachTerm(sess.termSess); ok && ch != nil {
		outCh = ch
	} else {
		// 通道不存在（agent 侧已重建/首个消费者），才真正 OpenTerm
		type openResult struct {
			ch  <-chan []byte
			err error
		}
		resCh := make(chan openResult, 1)
		go func() {
			ch, err := conn.OpenTerm(sess.termSess, 120, 32)
			resCh <- openResult{ch, err}
		}()
		select {
		case r := <-resCh:
			if r.err != nil {
				return false
			}
			outCh = r.ch
		case <-time.After(5 * time.Second):
			return false // OpenTerm 超时，会话可能已死
		}
	}
	sess.outCh = outCh
	sess.termCh.Write([]byte("\x1b[?1049h"))
	done := make(chan struct{})
	inputDone := make(chan struct{})
	defer close(inputDone)
	// 输出泵随 inputDone 退出：挂起语义下 outCh 不会关（agent 侧 pty 还活着），
	// 若只 range outCh，本函数返回后泵会一直向已断开的 SSH 通道空写
	go func() {
		for {
			select {
			case <-inputDone:
				return
			case data, ok := <-outCh:
				if !ok {
					close(done)
					return
				}
				sess.termCh.Write(data)
				// 续写注册会话的回放缓冲：resume 期间的输出之后网页回放可见
				// （appendOutput 附带推送给仍附着着的网页 ws）
				if sess.registryTS != nil {
					sess.registryTS.AppendOutput(data)
				}
			}
		}
	}()
	go func() {
		for {
			data, ok := sess.input.TakeOr(inputDone)
			if !ok {
				return
			}
			conn.SendNoWait("terminal_input", sess.termSess,
				map[string]any{"data_base64": base64.StdEncoding.EncodeToString(data)})
		}
	}()
	// 三臂等待（同 connectAgent）：终端退出 / SSH 连接断开。
	// 挂起语义下 outCh 永不关，只等 done 的话 SSH 断线会让本函数永久阻塞，
	// handleChannel 连带卡死整个 SSH 会话
	sshDone := make(chan struct{})
	go func() {
		sess.sshConn.Wait()
		close(sshDone)
	}()
	select {
	case <-done: // agent 终端退出（exit）
	case <-sshDone: // SSH 断开：挂起条目本就保持 suspended=true，用户可再次 resume
	}
	sess.termCh.Write([]byte("\x1b[?1049l"))
	// 恢复后不删除 termRegistry 记录，让用户可再次 resume（同网页行为）
	return true
}

// connectAgent 建立到目标 agent 的终端会话
func (s *Server) connectAgent(sess *Session, agent *store.Agent) error {
	// 列表已过滤，这里再校验一次（纵深防御：防越权直连/授权回收后的残留入口）
	if !s.canTerminal(sess.user, agent.AgentID) {
		return fmt.Errorf("无权访问主机 %s", agent.Hostname)
	}
	conn, online := s.agentSrv.Get(agent.AgentID)
	if !online {
		return fmt.Errorf("主机 %s 已离线", agent.Hostname)
	}

	// 生成终端会话 ID
	sess.termSess = fmt.Sprintf("ssh-%s-%s", sess.sid, agent.AgentID)
	sess.agentID = agent.AgentID
	// 每次连接都是全新会话：清掉上次 resume 残留的注册指针，
	// 防止断线/exit 挂起臂误复用旧会话（旧会话被 SetSuspended 而新会话不注册）
	sess.registryTS = nil

	// 打开终端（80x24）
	outCh, err := conn.OpenTerm(sess.termSess, 120, 32)
	if err != nil {
		return fmt.Errorf("打开终端失败: %w", err)
	}
	sess.outCh = outCh

	// g1 挂起模式：进入交互前注册 termRegistry，输出持续写 buffer，网页/resume 可看到
	if sess.wantSuspend {
		ts := httpapi.NewTermSessionForSuspend(sess.termSess, sess.agentID, "ssh:"+sess.user, sess.remark, httpapi.NewAgentTermAdapter(conn), sess.outCh)
		httpapi.GetTermRegistry().Add(ts)
		sess.registryTS = ts
	}

	// 设置终端窗口大小
	sess.termCh.Write([]byte("\x1b[?1049h")) // 备用屏幕

	// inputDone/outputDone 在 connectAgent 返回时通知所有转发 goroutine 停止，防止泄漏到主机列表界面
	inputDone := make(chan struct{})
	defer close(inputDone)
	// 输出转发：agent 终端输出 → SSH 客户端
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-inputDone:
				return
			case data, ok := <-outCh:
				if !ok {
					close(done)
					return
				}
				sess.termCh.Write(data)
				// 写 termRegistry buffer，网页/resume 恢复时可回放历史输出
				if sess.registryTS != nil {
					sess.registryTS.AppendOutput(data)
				}
			}
		}
	}()

	// 输入转发：SSH 客户端 → agent 终端
	// 经共享输入视图读取；connectAgent 返回时 done 已关，TakeOr 不会再把
	// 菜单按键发给已退出的终端（此前阻塞在 Read 里的旧 reader 会吃掉第一个按键）
	errCh := make(chan error, 1)
	go func() {
		for {
			data, ok := sess.input.TakeOr(inputDone)
			if !ok {
				// 输入泵关闭（SSH 断开/会话通道关闭）：保留原 disconnect 检测臂
				if sess.input.Closed() {
					errCh <- io.EOF
				}
				return
			}
			payload := map[string]any{"data_base64": base64.StdEncoding.EncodeToString(data)}
			conn.SendNoWait("terminal_input", sess.termSess, payload)
		}
	}()

	// 等待会话结束：输出关闭(exit) / 输入断开 / SSH连接断开（修复网页跳板机无法退出）
	var endReason string
	sshDone := make(chan struct{})
	go func() {
		sess.sshConn.Wait()
		close(sshDone)
	}()
	select {
	case <-done:
		endReason = "exit"
	case <-errCh:
		endReason = "disconnect"
	case <-sshDone:
		// SSH 连接断开（用户关窗口/网络断），等价 disconnect 挂起
		if sess.wantSuspend {
			endReason = "exit"
		} else {
			endReason = "disconnect"
		}
	}

	if endReason == "disconnect" {
		// SSH 客户端断开：挂起会话保留（g1 已注册则复用，避免覆盖带 buffer 的会话）
		if sess.registryTS == nil {
			ts := httpapi.NewTermSessionForSuspend(sess.termSess, sess.agentID, "ssh:"+sess.user, sess.remark, httpapi.NewAgentTermAdapter(conn), sess.outCh)
			httpapi.GetTermRegistry().Add(ts)
			sess.registryTS = ts
		}
		sess.registryTS.SetSuspended(true)
		sess.suspended = true
		// 不关闭 agent 终端，让会话在 agent 侧继续运行
		sess.termCh.Write([]byte("\x1b[?1049l"))
		return nil
	}

	// 用户 exit
	if sess.wantSuspend {
		// g1 挂起模式：exit 保留挂起（复用已注册的会话，避免覆盖 buffer）
		if sess.registryTS == nil {
			ts := httpapi.NewTermSessionForSuspend(sess.termSess, sess.agentID, "ssh:"+sess.user, sess.remark, httpapi.NewAgentTermAdapter(conn), sess.outCh)
			httpapi.GetTermRegistry().Add(ts)
			sess.registryTS = ts
		}
		sess.registryTS.SetSuspended(true)
		sess.suspended = true
		sess.termCh.Write([]byte("\x1b[?1049l"))
		return nil
	}
	// 普通模式：关闭终端
	conn.SendNoWait("terminal_close", sess.termSess, map[string]any{})
	sess.termCh.Write([]byte("\x1b[?1049l"))
	return nil
}

// deleteSuspended 删除挂起会话（关闭 agent 终端 + 从注册表移除）
// deleteSuspended 删除挂起会话：owner 精确匹配三形态（裸 user / ssh:user /
// sess:user），与 listSuspendedUnified / resumeSuspended 同口径。此前用
// ListByOwner("ssh:"+user)/("sess:"+user) 前缀匹配：用户名允许含冒号，
// "ssh:dave" 前缀同样命中 "ssh:dave:evil" 的会话——dave 凭 session_id
// 即可删除他人挂起会话；且裸 user 形态的会话两轮循环都漏删（菜单列出、
// 序号删除却报「无该挂起会话」）。
func (s *Server) deleteSuspended(user, sessID string) bool {
	reg := httpapi.GetTermRegistry()
	for _, sc := range reg.ListByOwner("") {
		id, _ := sc["id"].(string)
		if id != sessID {
			continue
		}
		o, _ := sc["owner"].(string)
		if o != user && o != "ssh:"+user && o != "sess:"+user {
			continue
		}
		// 关闭 agent 侧终端
		if aid, _ := sc["agent_id"].(string); aid != "" {
			if conn, online := s.agentSrv.Get(aid); online {
				conn.SendNoWait("terminal_close", sessID, map[string]any{})
			}
		}
		reg.Remove(sessID)
		return true
	}
	return false
}

// listSuspendedUnified 列出同用户所有挂起会话（SSH + 网页共享），按创建时间倒序
func (s *Server) listSuspendedUnified(user string) []map[string]any {
	reg := httpapi.GetTermRegistry()
	// ListByOwner 前缀匹配查不到 ssh:admin（不以 admin 开头），查全部按 username 过滤
	all := reg.ListByOwner("")
	// 过滤：owner 为裸 username 或 ssh:username 都属该用户
	var owned []map[string]any
	for _, sc := range all {
		o, _ := sc["owner"].(string)
		if o == user || o == "ssh:"+user {
			owned = append(owned, sc)
		}
	}
	all = owned
	// 只保留挂起的
	var out []map[string]any
	for _, sc := range all {
		if sus, _ := sc["suspended"].(bool); sus {
			out = append(out, sc)
		}
	}
	// 按创建时间倒序（最新在前）
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			ti, _ := out[i]["created_at"].(int64)
			tj, _ := out[j]["created_at"].(int64)
			if tj > ti {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// resumeSuspended 从 termRegistry 恢复挂起会话（同网页共享），返回会话 ID
func (s *Server) resumeSuspended(sess *Session, agentID, remark string) string {
	reg := httpapi.GetTermRegistry()
	// 查全部会话按 owner 精确匹配（含网页 sess:user 和 SSH ssh:user、裸 user），
	// 只在挂起会话中挑选，取创建时间最新的一条（与 listSuspendedUnified 的
	// 倒序一致：resume <agent_id> 与菜单 resume <序号> 指向同一会话）。
	// 此前首个命中即返回：同 agent 多条挂起时命中的是遍历次序里靠前的
	// 一条（并非用户在菜单里看到的最新一条），且未滤 suspended，可能
	// 接管同 owner 的活动终端。
	var bestID, bestAid, bestRmk string
	var bestAt int64
	found := false
	for _, sc := range reg.ListByOwner("") {
		id, _ := sc["id"].(string)
		aid, _ := sc["agent_id"].(string)
		rmk, _ := sc["remark"].(string)
		o, _ := sc["owner"].(string)
		at, _ := sc["created_at"].(int64)
		// owner 必须精确等于三种形态之一（与同文件 listSuspendedUnified/
		// deleteSuspended 同口径）。此前的"后缀==用户名"+EqualFold 匹配：
		// 用户名允许含冒号且大小写敏感（map key），用户 bob 能匹配
		// ssh:alice:bob / sess:BOB 的会话——直接接管他人存活终端。
		if o != sess.user && o != "ssh:"+sess.user && o != "sess:"+sess.user {
			continue
		}
		// 只恢复挂起会话：活动终端不是 resume 的对象，接管活动终端既越出
		// 「恢复挂起」语义，也会与正在使用的网页端抢同一个终端会话。
		if sus, _ := sc["suspended"].(bool); !sus {
			continue
		}
		if aid != agentID && id != agentID {
			continue
		}
		// 最新优先；created_at 并列时按 id 定序，保证结果确定。
		if !found || at > bestAt || (at == bestAt && id > bestID) {
			bestID, bestAid, bestRmk, bestAt = id, aid, rmk, at
			found = true
		}
	}
	if !found {
		return ""
	}
	sess.termSess = bestID
	sess.agentID = bestAid
	if remark != "" {
		sess.remark = remark
	} else {
		sess.remark = bestRmk
	}
	return bestID
}
