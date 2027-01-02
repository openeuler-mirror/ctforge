// Package auth 提供账户管理与会话认证。
// 账户存于 JSON 文件（bcrypt 哈希），会话用服务端随机 token（内存）。
// 首次启动若不存在账户文件，自动创建 admin / admin123 并要求改密。
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Role string

const (
	RoleAdmin    Role = "admin"    // 全部权限
	RoleOperator Role = "operator" // 运维操作，不能管账户
	RoleViewer   Role = "viewer"   // 只读
)

type Account struct {
	Username    string    `json:"username"`
	Password    string    `json:"password"` // bcrypt hash
	Role        Role      `json:"role"`
	DisplayName string    `json:"display_name,omitempty"`
	MustChange  bool      `json:"must_change,omitempty"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
	LastLogin   time.Time `json:"last_login,omitempty"`

	// SSH 跳板登录专属公钥列表（OpenSSH authorized_keys 格式，一行一个）
	SSHPublicKeys []string `json:"ssh_public_keys,omitempty"`
}

type Session struct {
	Token     string
	Username  string
	Role      Role
	CreatedAt time.Time
	ExpiresAt time.Time
}

type AuditEntry struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	IP     string    `json:"ip"`
	OK     bool      `json:"ok"`
	Detail string    `json:"detail,omitempty"`
}

// LoginEntry 登录审计条目：审计平台登录/登出情况
type LoginEntry struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Event  string    `json:"event"` // login / logout
	OK     bool      `json:"ok"`
	Reason string    `json:"reason,omitempty"` // 失败原因（用户名或密码错误/账户已被禁用…）
	IP     string    `json:"ip"`
	UA     string    `json:"ua,omitempty"` // User-Agent（浏览器标识）
}

type Manager struct {
	mu       sync.RWMutex
	path     string
	accounts map[string]*Account
	sessions map[string]*Session
	audit    []AuditEntry
	auditMax int

	auditPath    string       // 操作审计 JSONL 落盘路径（accounts.json 同目录）
	loginLogPath string       // 登录审计 JSONL 落盘路径（accounts.json 同目录）
	loginLog     []LoginEntry // 登录审计环形缓冲（最新在后）
	loginLogMax  int
}

// errCorrupt 账户文件内容确定不可用（已挪 .corrupt 备份，可安全降级回
// 首次启动语义）。
var errCorrupt = errors.New("accounts file corrupt")

func NewManager(path string) (*Manager, error) {
	m := &Manager{
		path:         path,
		accounts:     make(map[string]*Account),
		sessions:     make(map[string]*Session),
		auditMax:     2000,
		auditPath:    filepath.Join(filepath.Dir(path), "ops_audit.jsonl"),
		loginLogPath: filepath.Join(filepath.Dir(path), "login_audit.jsonl"),
		loginLogMax:  2000,
	}
	if err := m.load(); err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errCorrupt) {
			return nil, err
		}
		// 首次启动或损坏降级：重建默认管理员（MustChange 强制首登
		// 改密）——空账户表没有恢复入口，无人能登录等于服务仍不可用
		if err := m.createDefaultAdmin(); err != nil {
			return nil, err
		}
	}
	m.loadLoginLog()
	m.loadAuditLog()
	go m.gcSessions()
	return m, nil
}

func (m *Manager) createDefaultAdmin() error {
	hash, err := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	m.accounts["admin"] = &Account{
		Username:    "admin",
		Password:    string(hash),
		Role:        RoleAdmin,
		DisplayName: "Administrator",
		MustChange:  true,
		CreatedAt:   time.Now(),
	}
	return m.save()
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var list []*Account
	if err := json.Unmarshal(data, &list); err != nil {
		// 账户文件坏一个字节不该拦住服务启动——main 对 NewManager
		// 失败是 log.Fatalf。内容确定不可用：先挪 .corrupt 留最近一代
		// 供人工找回旧账户（重命名覆盖式），交 NewManager 降级回首次
		// 启动语义。备份失败原样上抛根因、不动原文件。
		if rerr := os.Rename(m.path, m.path+".corrupt"); rerr == nil {
			log.Printf("[auth] 账户文件损坏，已备份为 %s.corrupt，将重建默认管理员: %v", m.path, err)
			return errCorrupt
		}
		return err
	}
	for _, a := range list {
		m.accounts[a.Username] = a
	}
	return nil
}

func (m *Manager) save() error {
	list := make([]*Account, 0, len(m.accounts))
	for _, a := range m.accounts {
		list = append(list, a)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0755); err != nil && filepath.Dir(m.path) != "." {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Login 校验密码并创建会话。
// CheckPassword 仅校验用户名密码（不签发 web session，用于 SSH 登录）
func (m *Manager) CheckPassword(username, password string) (*Account, bool) {
	// bcrypt 在锁外算（三段式，同 Login）。CheckPassword 由 SSH 网关的
	// 密码/键盘交互认证回调驱动：:2222 没有验证码门，匿名客户端可以
	// 随意并发爆破——旧实现把 ~35ms 的 bcrypt 比较全程握在读锁里，
	// RWMutex 写者优先防饿死，等锁的写操作（登录会话写入/建账/改密）
	// 会拖住其后排队的全部读请求（每个已认证 API 的 Verify 都要拿读锁）。
	m.mu.RLock()
	a, ok := m.accounts[username]
	hash, disabled := "", false
	if ok {
		hash = a.Password
		disabled = a.Disabled
	}
	m.mu.RUnlock()
	if !ok || disabled {
		return nil, false
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return nil, false
	}
	// 返回账户快照而非锁内对象：整结构体在锁内原子拷贝，调用方
	// （SSH 网关）只读 Username/DisplayName/Role，比较完成后账户
	// 被改也只影响下次认证。
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok = m.accounts[username]
	if !ok || a.Disabled || a.Password != hash {
		return nil, false
	}
	cp := *a
	return &cp, true
}

// FindAccountByPublicKey 按 SSH 公钥内容匹配账户（用于 SSH 公钥登录）
func (m *Manager) FindAccountByPublicKey(pubKeyBlob string) (*Account, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.accounts {
		if a.Disabled {
			continue
		}
		for _, k := range a.SSHPublicKeys {
			fields := strings.Fields(k)
			if len(fields) >= 2 && fields[1] == pubKeyBlob {
				// 返回快照而非锁内对象：调用方（SSH 网关的公钥认证
				// 回调，:2222 匿名可并发驱动）在锁外读
				// Username/DisplayName/Role 构造 Permissions，而
				// UpdateAccount/SetSSHPublicKeys 在写锁内原地改这些
				// 字段——共享指针即数据竞争。与 CheckPassword 的
				// 快照纪律同口径。
				cp := *a
				return &cp, true
			}
		}
	}
	return nil, false
}

// AccountStatus 返回账户当前是否可用（存在且未禁用）与其当前角色，
// 供 SSH 网关等长生命周期会话在每次授权判定时复核：web 会话有踢线
// 通道（禁用/删除/降级/重置密码时 kickSessionsLocked 即时生效），
// SSH 跳板连接没有——不逐次复核的话，状态变更要等连接自然断开才
// 生效。读锁内取值快照，无共享指针。
func (m *Manager) AccountStatus(username string) (bool, Role) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.accounts[username]
	if !ok || a.Disabled {
		return false, ""
	}
	return true, a.Role
}

// SetSSHPublicKeys 设置账户的 SSH 公钥列表（整体替换）
func (m *Manager) SetSSHPublicKeys(username string, keys []string, ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[username]
	if !ok {
		return fmt.Errorf("账户不存在")
	}
	a.SSHPublicKeys = keys
	m.auditLocked(username, "ssh_keys_update", "", ip, true, fmt.Sprintf("%d keys", len(keys)))
	return m.saveLocked()
}

// GetSSHPublicKeys 读取账户的 SSH 公钥列表
func (m *Manager) GetSSHPublicKeys(username string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if a, ok := m.accounts[username]; ok {
		out := make([]string, len(a.SSHPublicKeys))
		copy(out, a.SSHPublicKeys)
		return out
	}
	return nil
}

// loginFailLocked 记录一次失败登录的审计与登录日志（调用方须已持有写锁）。
func (m *Manager) loginFailLocked(username, ip, ua, auditDetail, reason string) error {
	m.auditLocked(username, "login", "", ip, false, auditDetail)
	m.loginLogLocked(username, "login", false, reason, ip, ua)
	return errors.New(reason)
}

// loginFailUnlocked 记录一次失败登录（未持锁路径：短暂取写锁后调用
// loginFailLocked）。用户可见错误串与旧实现逐字相同。
func (m *Manager) loginFailUnlocked(username, ip, ua, auditDetail, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loginFailLocked(username, ip, ua, auditDetail, reason)
}

func (m *Manager) Login(username, password, ip, ua string) (*Session, error) {
	// bcrypt 在锁外算。m.mu 同时守着会话表，每个已认证请求都要拿
	// 读锁过 Verify——旧实现把整个登录（含 ~60-100ms 的 bcrypt 比
	// 较）全程握在写锁里，一次登录无论对错都把全部 API 流量冻住，
	// 而登录入口恰是未认证攻击者可以随意并发驱动的接口。
	// 三段式：读锁快照 → 锁外比较 → 写锁复验＋签发。
	m.mu.RLock()
	a, ok := m.accounts[username]
	var hash string
	disabled := false
	if ok {
		hash = a.Password
		disabled = a.Disabled
	}
	m.mu.RUnlock()

	if !ok {
		return nil, m.loginFailUnlocked(username, ip, ua, "user not found", "用户名或密码错误")
	}
	if disabled {
		return nil, m.loginFailUnlocked(username, ip, ua, "account disabled", "账户已被禁用")
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return nil, m.loginFailUnlocked(username, ip, ua, "bad password", "用户名或密码错误")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok = m.accounts[username]
	// 复验：比较在锁外运行的这段时间里，账户可能被禁用/删除/改密。
	// 只有针对同一份哈希验证通过的登录才准签发——管理员改密、禁用
	// 与删除必须即时生效，不能被在途的旧凭据登录绕过。
	if !ok {
		return nil, m.loginFailLocked(username, ip, ua, "user not found", "用户名或密码错误")
	}
	if a.Disabled {
		return nil, m.loginFailLocked(username, ip, ua, "account disabled", "账户已被禁用")
	}
	if a.Password != hash {
		return nil, m.loginFailLocked(username, ip, ua, "password changed during login", "用户名或密码错误")
	}
	a.LastLogin = time.Now()
	s := &Session{
		Token:     newToken(),
		Username:  username,
		Role:      a.Role,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(12 * time.Hour),
	}
	m.sessions[s.Token] = s
	m.auditLocked(username, "login", "", ip, true, "")
	m.loginLogLocked(username, "login", true, "", ip, ua)
	// 落盘失败不阻断登录（会话本就只在内存），但必须留痕：磁盘持续
	// 写坏在重启丢状态之前，这里是唯一的可见信号。
	if err := m.saveLocked(); err != nil {
		log.Printf("[auth] 登录后账户状态落盘失败: %v", err)
	}
	return s, nil
}

func (m *Manager) auditLocked(user, action, target, ip string, ok bool, detail string) {
	e := AuditEntry{Time: time.Now(), User: user, Action: action, Target: target, IP: ip, OK: ok, Detail: detail}
	m.audit = append(m.audit, e)
	if len(m.audit) > m.auditMax {
		m.audit = m.audit[len(m.audit)-m.auditMax:]
	}
	m.appendAuditLine(e)
}

// appendAuditLine 单行 JSON 追加落盘（操作审计与登录审计同款双轨：
// 内存环形缓冲供面板查询，JSONL 追加供重启回放；写失败只影响持久性，
// 不影响本次操作已生效的事实，静默返回）。
func (m *Manager) appendAuditLine(e AuditEntry) {
	if m.auditPath == "" {
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(m.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// loadAuditLog 启动时回放操作审计（取尾部 auditMax 条）；
// 文件超过 2×上限时就地重写裁剪（与登录审计同一自然轮转语义）。
func (m *Manager) loadAuditLog() {
	if m.auditPath == "" {
		return
	}
	data, err := os.ReadFile(m.auditPath)
	if err != nil {
		return // 无历史文件属正常（旧版本只留内存）
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	total := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e AuditEntry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue // 跳过坏行（可能写入中断）
		}
		m.audit = append(m.audit, e)
		total++
	}
	if n := len(m.audit); n > m.auditMax {
		m.audit = m.audit[n-m.auditMax:]
	}
	// 超量裁剪：重写文件只留尾部
	if total > m.auditMax*2 {
		m.rewriteAuditLog()
	}
}

// rewriteAuditLog 用内存缓冲重写操作审计文件（须已持锁或初始化阶段调用）。
// 任一落盘步骤失败都不得改名就位：半成品一旦顶替旧文件，全部操作审计
// 历史被静默截断——保留旧文件并留日志，等下次裁剪再试。
func (m *Manager) rewriteAuditLog() {
	tmp := m.auditPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("操作审计重写失败（创建临时文件）: %v", err)
		return
	}
	for _, e := range m.audit {
		data, err := json.Marshal(e)
		if err != nil {
			continue
		}
		if _, err := f.Write(append(data, '\n')); err != nil {
			f.Close()
			_ = os.Remove(tmp)
			log.Printf("操作审计重写失败（写临时文件）: %v", err)
			return
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		log.Printf("操作审计重写失败（关闭临时文件）: %v", err)
		return
	}
	if err := os.Rename(tmp, m.auditPath); err != nil {
		_ = os.Remove(tmp)
		log.Printf("操作审计重写失败（改名就位）: %v", err)
	}
}

// loginLogLocked 记录登录/登出事件：进内存环形缓冲 + 追加落盘 JSONL。
// 调用方须已持有写锁。
func (m *Manager) loginLogLocked(user, event string, ok bool, reason, ip, ua string) {
	e := LoginEntry{Time: time.Now(), User: user, Event: event, OK: ok, Reason: reason, IP: ip, UA: ua}
	m.loginLog = append(m.loginLog, e)
	if n := len(m.loginLog); n > m.loginLogMax {
		m.loginLog = m.loginLog[n-m.loginLogMax:]
	}
	m.appendLoginLogLine(e)
}

// appendLoginLogLine 单行 JSON 追加落盘（登录/登出低频，逐条写可接受）
func (m *Manager) appendLoginLogLine(e LoginEntry) {
	if m.loginLogPath == "" {
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(m.loginLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// loadLoginLog 启动时加载登录审计（取尾部 loginLogMax 条）；
// 文件超过 2×上限时就地重写裁剪（自然轮转，防无限增长）。
func (m *Manager) loadLoginLog() {
	if m.loginLogPath == "" {
		return
	}
	data, err := os.ReadFile(m.loginLogPath)
	if err != nil {
		return // 无历史文件属正常
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	total := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e LoginEntry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue // 跳过坏行（可能写入中断）
		}
		m.loginLog = append(m.loginLog, e)
		total++
	}
	if n := len(m.loginLog); n > m.loginLogMax {
		m.loginLog = m.loginLog[n-m.loginLogMax:]
	}
	// 超量裁剪：重写文件只留尾部
	if total > m.loginLogMax*2 {
		m.rewriteLoginLog()
	}
}

// rewriteLoginLog 用内存缓冲重写登录审计文件（须已持有锁或初始化阶段调用）。
// 任一落盘步骤失败都不得改名就位：半成品一旦顶替旧文件，全部登录审计
// 历史被静默截断——保留旧文件并留日志，等下次裁剪再试。
func (m *Manager) rewriteLoginLog() {
	tmp := m.loginLogPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("登录审计重写失败（创建临时文件）: %v", err)
		return
	}
	for _, e := range m.loginLog {
		data, err := json.Marshal(e)
		if err != nil {
			continue
		}
		if _, err := f.Write(append(data, '\n')); err != nil {
			f.Close()
			_ = os.Remove(tmp)
			log.Printf("登录审计重写失败（写临时文件）: %v", err)
			return
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		log.Printf("登录审计重写失败（关闭临时文件）: %v", err)
		return
	}
	if err := os.Rename(tmp, m.loginLogPath); err != nil {
		_ = os.Remove(tmp)
		log.Printf("登录审计重写失败（改名就位）: %v", err)
		return
	}
}

// LoginAudit 查询登录审计，最新在前。user 非空时仅返回该用户的记录
// （服务端按角色强制过滤：非管理员只能查自己）。
func (m *Manager) LoginAudit(limit int, user string) []LoginEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.loginLog)
	start := 0
	if limit > 0 && n > limit {
		start = n - limit
	}
	out := make([]LoginEntry, 0, n-start)
	for i := n - 1; i >= start; i-- { // 倒序：最新在前
		e := m.loginLog[i]
		if user != "" && e.User != user {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (m *Manager) saveLocked() error {
	list := make([]*Account, 0, len(m.accounts))
	for _, a := range m.accounts {
		list = append(list, a)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

func (m *Manager) Verify(token string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[token]
	if !ok || time.Now().After(s.ExpiresAt) {
		return nil, false
	}
	return s, true
}

func (m *Manager) Logout(token, ip, ua string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[token]; ok {
		m.loginLogLocked(s.Username, "logout", true, "", ip, ua)
	}
	delete(m.sessions, token)
}

func (m *Manager) gcSessions() {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for range t.C {
		m.mu.Lock()
		now := time.Now()
		for k, v := range m.sessions {
			if now.After(v.ExpiresAt) {
				delete(m.sessions, k)
			}
		}
		m.mu.Unlock()
	}
}

// AccountView 是对外输出的账户视图（不含密码哈希）。
type AccountView struct {
	Username    string    `json:"username"`
	Role        Role      `json:"role"`
	DisplayName string    `json:"display_name,omitempty"`
	MustChange  bool      `json:"must_change"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
	LastLogin   time.Time `json:"last_login,omitempty"`
}

func (m *Manager) ListAccounts() []*AccountView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*AccountView, 0, len(m.accounts))
	for _, a := range m.accounts {
		out = append(out, &AccountView{
			Username:    a.Username,
			Role:        a.Role,
			DisplayName: a.DisplayName,
			MustChange:  a.MustChange,
			Disabled:    a.Disabled,
			CreatedAt:   a.CreatedAt,
			LastLogin:   a.LastLogin,
		})
	}
	return out
}

func (m *Manager) CreateAccount(username, password string, role Role, display, ip string) error {
	if len(username) < 3 {
		return errors.New("用户名至少 3 个字符")
	}
	if len(password) < 6 {
		return errors.New("密码至少 6 个字符")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.accounts[username]; exists {
		return errors.New("用户名已存在")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	m.accounts[username] = &Account{
		Username: username, Password: string(hash), Role: role,
		DisplayName: display, CreatedAt: time.Now(), MustChange: true,
	}
	m.auditLocked(username, "account_create", username, ip, true, "")
	return m.saveLocked()
}

func (m *Manager) UpdateAccount(username string, role *Role, disabled *bool, password string, ip string) error {
	// 校验先行：密码长度不达标必须在任何内存变异/踢会话之前拒绝。
	// 此前长度检查写在变异之后——携带短密码的组合请求（改角色+禁用+
	// 重置密码）会先把角色降级、把账户禁用、把既有会话踢光，然后才
	// 因密码过短返回 400：调用方以为整单失败，实际半套变更已生效
	// （无审计、未落盘，且会被后续任一 saveLocked 顺手持久化）。
	// 与 CreateAccount/ChangePassword 的先校验后变异同口径。
	if password != "" && len(password) < 6 {
		return errors.New("密码至少 6 个字符")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[username]
	if !ok {
		return errors.New("账户不存在")
	}
	if role != nil && *role != a.Role {
		a.Role = *role
		// 角色变更：旧会话在登录时快照了 Role，不踢则降级后的
		// 会话仍以旧角色存活到过期（最长 12 小时）
		kickSessionsLocked(m, username)
	}
	if disabled != nil {
		a.Disabled = *disabled
		// 禁用时踢掉所有会话
		if *disabled {
			kickSessionsLocked(m, username)
		}
	}
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		a.Password = string(hash)
		a.MustChange = true
		// 管理员重置密码＝失陷处置：既有会话（可能是攻击者的）
		// 必须全部下线，与禁用/删除同口径
		kickSessionsLocked(m, username)
	}
	m.auditLocked(username, "account_update", username, ip, true, "")
	return m.saveLocked()
}

func (m *Manager) DeleteAccount(username, ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if username == "admin" {
		return errors.New("不能删除内置管理员")
	}
	if _, ok := m.accounts[username]; !ok {
		return errors.New("账户不存在")
	}
	delete(m.accounts, username)
	kickSessionsLocked(m, username)
	m.auditLocked(username, "account_delete", username, ip, true, "")
	return m.saveLocked()
}

// kickSessionsLocked 踢掉该用户的全部会话（须已持有写锁）。
// 角色变更／密码重置／禁用／删除共用：会话里的角色与身份事实一旦
// 过期，就不能再放行到自然过期。
func kickSessionsLocked(m *Manager, username string) {
	for k, v := range m.sessions {
		if v.Username == username {
			delete(m.sessions, k)
		}
	}
}

// ChangePassword 用户自助改密。
// 三段式（同 Login/CheckPassword 的锁外 bcrypt 纪律）：/api/auth/password
// 仅 requireAuth（无角色门、无限流），任意已认证账户（含 viewer）都能
// 并发驱动——旧实现把两次 bcrypt 全程握在写锁里，一个错误旧密码的请求
// 就把全局写锁占住 ~35ms；RWMutex 写者优先，每个已认证 API 的 Verify
// 读锁全部排队。
func (m *Manager) ChangePassword(username, oldPwd, newPwd string) error {
	// 阶段一（读锁）：取哈希快照，不在锁内做任何 bcrypt。
	m.mu.RLock()
	a, ok := m.accounts[username]
	if !ok {
		m.mu.RUnlock()
		return errors.New("账户不存在")
	}
	hash := a.Password
	m.mu.RUnlock()

	// 阶段二（锁外）：两次 bcrypt 都在这里——旧密码比较与新哈希生成。
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPwd)) != nil {
		return errors.New("原密码错误")
	}
	if len(newPwd) < 6 {
		return errors.New("新密码至少 6 个字符")
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPwd), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	// 阶段三（写锁）：复验账户仍在且哈希未变——窗口内账户被删或被
	// 管理员重置密码（重置已踢掉全部会话并写入新哈希）时拒绝本次
	// 自改，以免改密覆盖管理员的重置。与 CheckPassword 的复验同款。
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok = m.accounts[username]
	if !ok {
		return errors.New("账户不存在")
	}
	if a.Password != hash {
		return errors.New("账户密码已变更，请重新登录")
	}
	a.Password = string(newHash)
	a.MustChange = false
	return m.saveLocked()
}

func (m *Manager) Audit(limit int) []AuditEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.audit)
	start := 0
	if limit > 0 && n > limit {
		start = n - limit
	}
	out := make([]AuditEntry, n-start)
	copy(out, m.audit[start:])
	// 倒序（最新在前）
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (m *Manager) AddAudit(user, action, target, ip string, ok bool, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditLocked(user, action, target, ip, ok, detail)
}

// ConstantTimeEqual 供签名比较使用。
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
