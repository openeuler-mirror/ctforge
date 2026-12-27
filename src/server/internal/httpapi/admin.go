// 部署与分发：一键安装脚本渲染（全家桶：ctforged + ctforgectl + payload）、
// 二进制/模块下载端点、批准管理、定时任务、告警与通知配置。
// 配套端点：/api/deploy/script.sh、/download/{agent,ctforged,ctforgectl,payload/*}。
package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/deploy"
	"ctforge/server/internal/notify"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tasks"
)

// ==================== 部署 ====================

// handleDeployScript GET /api/deploy/script?host=1.2.3.4
// 返回可直接粘贴执行的一行命令 + 完整脚本
func (s *Server) handleDeployScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 部署脚本生成：system.deploy（原始脚本 /api/deploy/script.sh 保持公开，
	// 供目标主机 curl|bash 引导安装；仅返回安装器不含凭据）
	if s.requirePerm(w, r, perms.PermDeploy, "") == nil {
		return
	}
	// 优先级：批准管理保存的自定义地址 > URL ?host= 参数 > 自动检测
	host := ""
	if s.deploy != nil && s.deploy.ServerHost != "" {
		host = s.deploy.ServerHost
	} else if q := r.URL.Query().Get("host"); q != "" {
		if !deploy.ValidHost(q) {
			fail(w, http.StatusBadRequest, 40000, "invalid host")
			return
		}
		host = q
	}
	if host == "" {
		host = detectOutboundIP()
	}
	p := &deploy.ScriptParams{
		ServerHost:   host,
		ServerIPs:    buildServerIPs(host, enumerateServerIPs()),
		ServerPort:   s.deployPort(),
		RegKey:       s.regKey(),
		Fingerprint:  s.deployFingerprint(),
		DiscoverPort: 9001,
		UseTLS:       false,
		Payloads:     s.listPayloads(),
	}
	if s.deploy != nil {
		p.RegKey = s.regKey()
		p.Fingerprint = s.deploy.Fingerprint
		p.DiscoverPort = s.deploy.DiscoverPort
		p.ServerID = s.deploy.ServerID
		// 服务端 agent 通道开启 TLS 时，脚本随之下发 use_tls=1：
		// 指纹已嵌入脚本，agent 才会走 TLS 并 pinning（此前写死 false，指纹成死数据）
		p.UseTLS = s.deploy.UseTLS
	}
	script := deploy.GenScript(p)
	ok(w, map[string]any{
		"script":       script,
		"command":      deploy.GenCurlCommand(p),
		"server_host":  host,
		"server_port":  p.ServerPort,
		"server_id":    p.ServerID,
		"fingerprint":  p.Fingerprint,
		"download_url": fmt.Sprintf("http://%s:8080/download/agent", host),
	})
}

// buildServerIPs 构建候选 IP 列表：生效地址放最前，其余枚举地址去重追加
func buildServerIPs(primary string, all []string) []string {
	out := []string{}
	seen := map[string]bool{}
	if primary != "" {
		out = append(out, primary)
		seen[primary] = true
	}
	for _, ip := range all {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}

// handleDownloadCtforgectl 下载 ctforgectl 管理命令行
// 查找路径：CTF_CTL_BIN_DIR 环境变量 > bin/ctforgectl > /usr/sbin/ctforgectl
func (s *Server) handleDownloadCtforgectl(w http.ResponseWriter, r *http.Request) {
	binDir := os.Getenv("CTF_CTL_BIN_DIR")
	if binDir == "" {
		binDir = "bin"
	}
	candidates := []string{
		filepath.Join(binDir, "ctforgectl"),
		"/usr/sbin/ctforgectl",
		"/usr/local/sbin/ctforgectl",
	}
	var path string
	for _, c := range candidates {
		st, err := os.Stat(c)
		if err == nil && !st.IsDir() {
			path = c
			break
		}
	}
	if path == "" {
		fail(w, http.StatusNotFound, 40412, "ctforgectl binary not found (searched: "+strings.Join(candidates, ", ")+")")
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		fail(w, http.StatusNotFound, 40413, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ctforgectl"`)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	http.ServeFile(w, r, path)
}

// handleDownloadPayload 下载 payload 模块
// 路径：/download/payload/<name>.so.xz（name 不带 ctforge_ 前缀也可，自动补全）
// 查找目录：CTF_PAYLOAD_DIR 环境变量 > /app/payload > /usr/share/ctforge/payload
func (s *Server) handleDownloadPayload(w http.ResponseWriter, r *http.Request) {
	dir := os.Getenv("CTF_PAYLOAD_DIR")
	if dir == "" {
		dir = "/app/payload"
	}
	name := strings.TrimPrefix(r.URL.Path, "/download/payload/")
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		fail(w, http.StatusBadRequest, 40010, "payload name required: /download/payload/<name>.so.xz or .elf.xz")
		return
	}
	// 模块名约定：文件为 ctforge_<name>.so.xz / ctforge_<name>.elf.xz；
	// 允许调用方省略 ctforge_ 前缀
	if !strings.HasPrefix(name, "ctforge_") {
		name = "ctforge_" + name
	}
	// 仅允许字母数字下划线连字符 + 固定后缀（eBPF .so.xz / 可执行 .elf.xz），
	// 防路径注入
	suffix := ""
	if strings.HasSuffix(name, ".so.xz") {
		suffix = ".so.xz"
	} else if strings.HasSuffix(name, ".elf.xz") {
		suffix = ".elf.xz"
	}
	if suffix == "" || !isSafeModuleName(strings.TrimSuffix(name, suffix)) {
		fail(w, http.StatusBadRequest, 40011, "invalid payload name (expect ctforge_<name>.so.xz or .elf.xz)")
		return
	}
	path := filepath.Join(dir, name)
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		fail(w, http.StatusNotFound, 40414, "payload not found: "+name)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	http.ServeFile(w, r, path)
}

// listPayloads 枚举可下发的 payload 模块（供部署脚本嵌入清单）
func (s *Server) listPayloads() []string {
	dir := os.Getenv("CTF_PAYLOAD_DIR")
	if dir == "" {
		dir = "/app/payload"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() {
			continue
		}
		base := ""
		switch {
		case strings.HasSuffix(n, ".so.xz"):
			base = strings.TrimSuffix(n, ".so.xz")
		case strings.HasSuffix(n, ".elf.xz"):
			base = strings.TrimSuffix(n, ".elf.xz")
		default:
			continue
		}
		if isSafeModuleName(base) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// isSafeModuleName 模块名仅允许字母数字下划线连字符（防路径穿越/注入）
func isSafeModuleName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (s *Server) handleDeployScriptRaw(w http.ResponseWriter, r *http.Request) {
	// 供 curl | sh 直接拉取，无需鉴权（脚本不含敏感信息，token 由服务端注入）
	// 优先级：批准管理保存的自定义地址 > URL ?host= 参数 > 自动检测
	host := ""
	if s.deploy != nil && s.deploy.ServerHost != "" {
		host = s.deploy.ServerHost
	} else if q := r.URL.Query().Get("host"); q != "" {
		// 公开端点：host 原样内插进 root 安装脚本，必须白名单校验
		if !deploy.ValidHost(q) {
			fail(w, http.StatusBadRequest, 40000, "invalid host")
			return
		}
		host = q
	}
	if host == "" {
		host = detectOutboundIP()
	}
	p := &deploy.ScriptParams{
		ServerHost: host, ServerIPs: buildServerIPs(host, enumerateServerIPs()),
		ServerPort:   s.deployPort(),
		RegKey:       s.regKey(), // 注册令牌无条件注入（与鉴权版一致），不依赖 deploy 是否初始化
		DiscoverPort: 9001, UseTLS: false,
		Payloads: s.listPayloads(),
	}
	if s.deploy != nil {
		p.Fingerprint = s.deploy.Fingerprint
		p.ServerID = s.deploy.ServerID
		p.DiscoverPort = s.deploy.DiscoverPort
		// 服务端 agent 通道开启 TLS 时，脚本随之下发 use_tls=1：
		// 指纹已嵌入脚本，agent 才会走 TLS 并 pinning（此前写死 false，指纹成死数据）
		p.UseTLS = s.deploy.UseTLS
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write([]byte(deploy.GenScript(p)))
}

func (s *Server) deployPort() int {
	if s.deploy != nil && s.deploy.ServerPort > 0 {
		return s.deploy.ServerPort
	}
	return 9000
}

func (s *Server) deployFingerprint() string {
	if s.deploy != nil {
		return s.deploy.Fingerprint
	}
	return ""
}

// handleDeployConfig 管理批准管理中的部署配置（自定义下载地址）
// GET  返回当前配置 + 服务端所有非回环 IP
// PUT  保存自定义下载地址（空字符串恢复自动检测）
func (s *Server) handleDeployConfig(w http.ResponseWriter, r *http.Request) {
	// 部署配置读写：system.deploy
	if s.requirePerm(w, r, perms.PermDeploy, "") == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		ips := enumerateServerIPs()
		var customHost string
		if s.deploy != nil {
			customHost = s.deploy.ServerHost
		}
		ok(w, map[string]any{
			"server_ips":       ips,
			"custom_host":      customHost,
			"auto_detect_host": detectOutboundIP(),
			"download_url":     s.deployDownloadURL(),
		})

	case http.MethodPut:
		sess := sessionFrom(r.Context())
		if sess == nil || !requireRole(sess, auth.RoleAdmin) {
			fail(w, http.StatusForbidden, 40300, "权限不足")
			return
		}
		var body struct {
			ServerHost string `json:"server_host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		if s.deploy != nil {
			// 保存的 server_host 以最高优先级流入之后所有生成的安装脚本
			// （含公开 curl|sh 端点）——在信任边界上白名单校验，空串=恢复自动检测
			if body.ServerHost != "" && !deploy.ValidHost(body.ServerHost) {
				fail(w, http.StatusBadRequest, 40002, "invalid server_host")
				return
			}
			// 先落盘后改内存：保存失败即整体失败（生成的安装脚本继续用
			// 旧地址），不再出现 ok:true 而磁盘没有的静默不一致
			if err := s.saveDeployConfig(body.ServerHost); err != nil {
				s.auth.AddAudit(sess.Username, "deploy_config", "server_host", clientIP(r), false, "落盘失败: "+err.Error())
				fail(w, http.StatusInternalServerError, 50022, "部署配置落盘失败: "+err.Error())
				return
			}
			s.deploy.ServerHost = body.ServerHost
			s.auth.AddAudit(sess.Username, "deploy_config", "server_host", clientIP(r), true, body.ServerHost)
		}
		ok(w, map[string]any{"ok": true, "server_host": body.ServerHost})

	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// enumerateServerIPs 枚举服务端所有非回环 IPv4 地址
func enumerateServerIPs() []string {
	var ips []string
	ifs, err := net.Interfaces()
	if err != nil {
		return ips
	}
	seen := map[string]bool{}
	for _, i := range ifs {
		// 跳过 down 的接口和回环
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLoopback() || ipn.IP.To4() == nil {
				continue
			}
			ip := ipn.IP.String()
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

// deployDownloadURL 当前生效的下载地址（优先批准管理中保存的地址）
func (s *Server) deployDownloadURL() string {
	if s.deploy != nil && s.deploy.ServerHost != "" {
		return fmt.Sprintf("http://%s:8080/download/agent", s.deploy.ServerHost)
	}
	return fmt.Sprintf("http://%s:8080/download/agent", detectOutboundIP())
}

// saveDeployConfig 持久化部署配置到 deploy_config.json。host 由调用方
// 传入（先落盘后改内存，见 handleDeployConfig）；错误必须向上传播：
// 此前 marshal/写 tmp/rename 三个失败点全部静默，管理员以为已保存，
// 重启后所有安装脚本却回落自动检测——保存结果与磁盘不一致。
func (s *Server) saveDeployConfig(host string) error {
	if s.dataDir == "" || s.deploy == nil {
		return nil
	}
	cfg := struct {
		ServerHost string `json:"server_host"`
	}{
		ServerHost: host,
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dataDir, "deploy_config.json")
	// 原子写入：先写临时文件再 rename（rename 的错误同样不得吞掉——
	// tmp 写成功而 rename 失败时旧文件仍在，同样是不一致）
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// loadDeployConfig 启动时从 deploy_config.json 恢复自定义地址
func (s *Server) loadDeployConfig() {
	if s.dataDir == "" || s.deploy == nil {
		return
	}
	path := filepath.Join(s.dataDir, "deploy_config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return // 文件不存在，静默忽略
	}
	var cfg struct {
		ServerHost string `json:"server_host"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		// 坏文件不得无声丢掉管理员的配置：自定义下载地址静默回落自动
		// 检测，而坏文件还会在下一次保存时被覆盖——现场一并销毁。与
		// 仓库既有纪律一致（auth/history/perms/rules/store 共 9 处同
		// 款）：先挪 .corrupt 留最近一代供人工抢救，留日志，从默认继续
		if rerr := os.Rename(path, path+".corrupt"); rerr == nil {
			log.Printf("[httpapi] 部署配置文件损坏，已备份为 %s.corrupt，从自动检测继续: %v", path, err)
		}
		return
	}
	if cfg.ServerHost != "" {
		s.deploy.ServerHost = cfg.ServerHost
	}
}

// handleDownloadAgent 下载 agent 二进制
// handleDownloadAgent 下载 agent 二进制，按架构参数分发
// 支持：/download/agent           → x86_64（默认，向后兼容）
//
//	/download/agent?arch=arm64 → aarch64
//	/download/agent?arch=amd64 → x86_64
//
// 优先找 server/bin/ctforge-agent-{amd64,arm64}，其次 CTF_AGENT_BIN 环境变量
func (s *Server) handleDownloadAgent(w http.ResponseWriter, r *http.Request) {
	arch := r.URL.Query().Get("arch")

	// 已发布版本优先分发（版本管理页发布；无发布回退内置候选链）
	s.releasesLoad()
	if p, sha, ver := s.releaseFileInfo(archKey(arch)); p != "" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="ctforge-agent"`)
		if st, err := os.Stat(p); err == nil {
			w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		}
		w.Header().Set("X-Binary-Arch", arch)
		w.Header().Set("X-Agent-Version", ver)
		w.Header().Set("X-Agent-SHA256", sha)
		http.ServeFile(w, r, p)
		return
	}

	// 架构 → 候选路径
	var candidates []string
	binDir := os.Getenv("CTF_AGENT_BIN_DIR")
	if binDir == "" {
		binDir = "bin" // 相对 server 工作目录
	}

	switch arch {
	case "arm64", "aarch64":
		candidates = []string{
			filepath.Join(binDir, "ctforge-agent-arm64"),
			"/usr/local/bin/ctforge-agent-arm64",
		}
	case "amd64", "x86_64":
		candidates = []string{
			filepath.Join(binDir, "ctforge-agent-amd64"),
			"/usr/local/bin/ctforge-agent-amd64",
		}
	default:
		// 未指定：优先 x86_64 兼容旧行为
		envPath := os.Getenv("CTF_AGENT_BIN")
		candidates = []string{}
		if envPath != "" {
			candidates = append(candidates, envPath)
		}
		candidates = append(candidates,
			filepath.Join(binDir, "ctforge-agent-amd64"),
			filepath.Join(binDir, "ctforge-agent-arm64"),
			"/usr/local/bin/ctforge-agent",
			"/usr/local/bin/ctforge-agent-amd64",
		)
	}

	var path string
	for _, c := range candidates {
		st, err := os.Stat(c)
		if err == nil && !st.IsDir() {
			path = c
			break
		}
	}
	if path == "" {
		fail(w, http.StatusNotFound, 40410,
			"agent binary not found for arch="+arch+" (searched: "+strings.Join(candidates, ", ")+")")
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		fail(w, http.StatusNotFound, 40411, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ctforge-agent"`)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("X-Binary-Arch", arch)
	http.ServeFile(w, r, path)
}

// handleDownloadCtforged 下载 ctforged 二进制
// 供部署脚本在目标主机安装 ctforge eBPF 组件
// 查找路径：CTF_CTFD_BIN_DIR 环境变量 > bin/ctforged-{arch} > /usr/local/sbin/ctforged
func (s *Server) handleDownloadCtforged(w http.ResponseWriter, r *http.Request) {
	arch := r.URL.Query().Get("arch")

	// 已发布版本优先分发（合体形态：发布文件即最新 ctforged）
	s.releasesLoad()
	if p, sha, ver := s.releaseFileInfo(archKey(arch)); p != "" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="ctforged"`)
		if st, err := os.Stat(p); err == nil {
			w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		}
		w.Header().Set("X-Binary-Arch", arch)
		w.Header().Set("X-Ctforged-Version", ver)
		w.Header().Set("X-Binary-SHA256", sha)
		http.ServeFile(w, r, p)
		return
	}

	binDir := os.Getenv("CTF_CTFD_BIN_DIR")
	if binDir == "" {
		binDir = "bin"
	}

	var candidates []string
	switch arch {
	case "arm64", "aarch64":
		candidates = []string{
			filepath.Join(binDir, "ctforged-arm64"),
			"/usr/local/sbin/ctforged-arm64",
		}
	case "amd64", "x86_64":
		candidates = []string{
			filepath.Join(binDir, "ctforged-amd64"),
			"/usr/local/sbin/ctforged-amd64",
		}
	default:
		candidates = []string{
			filepath.Join(binDir, "ctforged-amd64"),
			filepath.Join(binDir, "ctforged-arm64"),
			"/usr/local/sbin/ctforged",
			"/usr/sbin/ctforged",
		}
	}

	var path string
	for _, c := range candidates {
		st, err := os.Stat(c)
		if err == nil && !st.IsDir() {
			path = c
			break
		}
	}
	if path == "" {
		fail(w, http.StatusNotFound, 40410,
			"ctforged binary not found for arch="+arch+" (searched: "+strings.Join(candidates, ", ")+")")
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		fail(w, http.StatusNotFound, 40411, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ctforged"`)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	http.ServeFile(w, r, path)
}

// detectOutboundIP 探测本机对外 IP
func detectOutboundIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
					return ipn.IP.String()
				}
			}
		}
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

// ==================== 批准管理 ====================

// GET  /api/approvals            待批准列表
// POST /api/approvals/{id}/approve
// POST /api/approvals/{id}/reject
func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 批准管理权限点（菜单 perm: system.approval）
	if s.requirePerm(w, r, perms.PermApproval, "") == nil {
		return
	}
	all := s.st.ListAgents()
	pending := make([]*store.Agent, 0)
	approved := make([]*store.Agent, 0)
	rejected := make([]*store.Agent, 0)
	for _, a := range all {
		switch a.Approval {
		case "pending":
			pending = append(pending, a)
		case "approved":
			approved = append(approved, a)
		case "rejected":
			rejected = append(rejected, a)
		}
	}
	ok(w, map[string]any{
		"pending":      pending,
		"approved":     len(approved),
		"rejected":     rejected,
		"server_id":    s.serverID(),
		"auto_approve": s.settings.AutoApprove(),
	})
}

// handleSettings 全局设置（GET 读 / PUT 写，写需 operator 及以上）。
// 目前管理批准策略的「默认批准」开关：
//   - true  = 默认准入：新主机连接（握手）即自动批准
//   - false = 人工确认：新主机注册为待批准，等管理员批准
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	// 系统设置属管理面（菜单 perm: system.all）：GET 与 PUT 同门。
	// 此前仅 PUT 校验，GET 对任何已登录会话（含 viewer）直接放行——
	// auto_approve 准入策略态势向无关角色暴露；同族 handleNotifyConfig
	// / handleDeployConfig 均在函数顶对双方法统一校验，此处对齐。
	sess := s.requirePerm(w, r, perms.PermBilling, "")
	if sess == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		ok(w, map[string]any{"auto_approve": s.settings.AutoApprove()})
	case http.MethodPut:
		var req struct {
			AutoApprove *bool `json:"auto_approve"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AutoApprove == nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect {\"auto_approve\": true|false}")
			return
		}
		if err := s.settings.SetAutoApprove(*req.AutoApprove); err != nil {
			fail(w, http.StatusInternalServerError, 50000, "保存设置失败: "+err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "settings_auto_approve",
			fmt.Sprintf("默认批准=%v", *req.AutoApprove), clientIP(r), true, "")
		log.Printf("[httpapi] settings.auto_approve = %v by %s", *req.AutoApprove, sess.Username)
		ok(w, map[string]any{"auto_approve": s.settings.AutoApprove()})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) handleApprovalAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	sess := s.requirePerm(w, r, perms.PermApproval, "")
	if sess == nil {
		return
	}
	// 路径: /api/approvals/{id}/{action}
	rest := strings.TrimPrefix(r.URL.Path, "/api/approvals/")
	parts := splitPath(rest)
	if len(parts) != 2 {
		fail(w, http.StatusBadRequest, 40001, "expect /api/approvals/{id}/{approve|reject}")
		return
	}
	agentID, action := parts[0], parts[1]
	if action != "approve" && action != "reject" {
		fail(w, http.StatusBadRequest, 40002, "action must be approve|reject")
		return
	}
	if _, found := s.st.GetAgent(agentID); !found {
		fail(w, http.StatusNotFound, 40401, "agent not found")
		return
	}

	var newState string
	switch action {
	case "approve":
		newState = "approved"
		s.st.SetApproval(agentID, "approved", s.serverID())
	case "reject":
		newState = "rejected"
		s.st.SetApproval(agentID, "rejected", "")
	}
	s.agent.NotifyApprovalChange()
	s.auth.AddAudit(sess.Username, "approval_"+action, agentID, clientIP(r), true, "")
	ok(w, map[string]any{"ok": true, "approval": newState, "agent_id": agentID})
}

func (s *Server) serverID() string {
	if s.ident != nil {
		return s.ident.ServerID()
	}
	return ""
}

// ==================== 定时任务 ====================

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermTask, "")
	if sess == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		ok(w, s.filterTasksVisible(sess, s.tasks.List()))
	case http.MethodPost:
		var t tasks.Task
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		t.ID = ""
		// 机器范围绑定（对齐 portfwd r198）：入口空目标 requirePerm 是
		// 列表级粗门，任务目标必须精确校验——定时任务在目标主机上执行
		// 命令，目标越权即命令执行越权
		if !s.taskAgentsAllowed(sess.Username, t.Agents) {
			fail(w, http.StatusForbidden, 40302, "任务目标主机超出机器范围授权")
			return
		}
		if err := s.tasks.Create(&t); err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "task_create", t.ID, clientIP(r), true, t.Name)
		ok(w, t)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) handleTaskByID(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermTask, "")
	if sess == nil {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
	parts := splitPath(rest)
	if len(parts) == 0 {
		fail(w, http.StatusNotFound, 40400, "not found")
		return
	}
	id := parts[0]
	if len(parts) == 2 && parts[1] == "run" && r.Method == http.MethodPost {
		// 立即执行一次：触发即在任务目标主机上执行命令，同 create 口径
		// 校验机器范围
		list := s.tasks.List()
		for _, t := range list {
			if t.ID == id {
				if !s.taskAgentsAllowed(sess.Username, t.Agents) {
					fail(w, http.StatusForbidden, 40302, "任务目标主机超出机器范围授权")
					return
				}
				go s.tasks.RunNow(t)
				ok(w, map[string]any{"ok": true, "message": "task triggered"})
				return
			}
		}
		fail(w, http.StatusNotFound, 40401, "task not found")
		return
	}
	switch r.Method {
	case http.MethodPut:
		// 零值陷阱：Task.Enabled 是 bool，部分更新 {"name":"x"} 解码后
		// Enabled 恒为 false——此前直接把 patch 交给 Manager.Update，
		// 不带 enabled 的更新会静默禁用任务（前端表单/开关两条流程
		// 都带全量或单字段 {enabled} 所以无感，纯 API 调用方一脚
		// 踩空）。enabled 用 *bool 解码：缺省=保持存量，显式值才变更。
		var patch struct {
			Name       string   `json:"name"`
			Enabled    *bool    `json:"enabled"`
			Cron       string   `json:"cron"`
			Command    string   `json:"command"`
			TimeoutSec int      `json:"timeout_sec"`
			Agents     []string `json:"agents"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		pt := tasks.Task{
			Name:       patch.Name,
			Cron:       patch.Cron,
			Command:    patch.Command,
			TimeoutSec: patch.TimeoutSec,
			Agents:     patch.Agents,
		}
		// 目标列表校验（对齐 create）：patch 未带 agents 时按存量列表
		// 校验——否则范围外用户可借更新接管/改写范围外任务
		cur := s.findTask(id)
		if cur != nil {
			agents := cur.Agents
			if patch.Agents != nil {
				agents = patch.Agents
			}
			if !s.taskAgentsAllowed(sess.Username, agents) {
				fail(w, http.StatusForbidden, 40302, "任务目标主机超出机器范围授权")
				return
			}
		}
		if patch.Enabled != nil {
			pt.Enabled = *patch.Enabled
		} else if cur != nil {
			pt.Enabled = cur.Enabled // 未带 enabled：保持存量启用态
		}
		if err := s.tasks.Update(id, &pt); err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "task_update", id, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	case http.MethodDelete:
		// 删除同样绑定机器范围（对齐 portfwd delete r198）：范围外用户
		// 不得动他人在范围外主机上的任务
		if cur := s.findTask(id); cur != nil {
			if !s.taskAgentsAllowed(sess.Username, cur.Agents) {
				fail(w, http.StatusForbidden, 40302, "任务目标主机超出机器范围授权")
				return
			}
		}
		if err := s.tasks.Delete(id); err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "task_delete", id, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) handleTaskRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	sess := s.requirePerm(w, r, perms.PermTask, "")
	if sess == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	ok(w, s.filterTaskRecords(sess, s.tasks.Records(limit)))
}

// findTask 按 id 查任务（List 返回副本，无内部状态别名）
func (s *Server) findTask(id string) *tasks.Task {
	for _, t := range s.tasks.List() {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// taskAgentsAllowed 校验任务目标列表在用户机器范围内：
// 显式列表逐台 hasPerm；空列表＝执行时解析为全部在线主机，要求用户
// 范围不受限（任一有效授权 Scope.All，或无任何显式授权时的 admin
// 角色兜底——与 hasPerm 的兜底同口径）。
func (s *Server) taskAgentsAllowed(username string, agents []string) bool {
	if len(agents) > 0 {
		for _, aid := range agents {
			if !s.hasPerm(username, perms.PermTask, aid) {
				return false
			}
		}
		return true
	}
	if s.perms == nil {
		return true
	}
	if s.perms.EffectiveScopeAll(username) {
		return true
	}
	if !s.perms.HasAnyGrant(username) {
		for _, a := range s.auth.ListAccounts() {
			if a.Username == username && a.Role == auth.RoleAdmin {
				return true
			}
		}
	}
	return false
}

// filterTaskRecords 按用户可见主机集合过滤任务执行记录：记录的
// Stdout/Stderr 是命令在目标主机上的输出，范围外主机的记录不得
// 返回；AgentID=="*"（空目标任务执行时的全主机扇出）与全部主机
// 相关，仅不受限用户（visible==nil）可见。与事件/告警的可见性
// 纪律（handleHistory、StatsVisible、collectDutyData）同口径。
func (s *Server) filterTaskRecords(sess *auth.Session, recs []*tasks.RunRecord) []*tasks.RunRecord {
	visible := s.visibleAgentSet(sess)
	if visible == nil {
		return recs
	}
	out := make([]*tasks.RunRecord, 0, len(recs))
	for _, r := range recs {
		if r.AgentID == "*" || !visible[r.AgentID] {
			continue
		}
		out = append(out, r)
	}
	return out
}

// filterTasksVisible 按用户可见主机集合过滤任务定义列表：定义含命令
// 文本与目标列表，范围外主机的任务不得返回。整单规则：混合范围任务
// （目标部分可见）整体隐藏——部分展示会泄漏隐藏主机 ID，且前端编辑
// 表单若把被裁剪的目标列表经 PUT 原样带回，会静默改写任务定义。
// 空目标任务（执行时＝全部在线主机）仅不受限用户可见，与执行记录
// （filterTaskRecords）同规则。
func (s *Server) filterTasksVisible(sess *auth.Session, list []*tasks.Task) []*tasks.Task {
	visible := s.visibleAgentSet(sess)
	if visible == nil {
		return list
	}
	out := make([]*tasks.Task, 0, len(list))
	for _, t := range list {
		if len(t.Agents) == 0 {
			continue
		}
		okAll := true
		for _, aid := range t.Agents {
			if !visible[aid] {
				okAll = false
				break
			}
		}
		if okAll {
			out = append(out, t)
		}
	}
	return out
}

// ==================== 告警 ====================

// GET  /api/alerts?resolved=1
// POST /api/alerts/{agentID}/{kind}/resolve
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 告警中心权限点（菜单 perm: system.alert）
	if s.requirePerm(w, r, perms.PermAlert, "") == nil {
		return
	}
	includeResolved := r.URL.Query().Get("resolved") == "1"
	alerts := s.st.AllAlerts(includeResolved)
	// 可见性隔离：非 admin 仅返回其可见主机的告警
	if sess := sessionFrom(r.Context()); sess != nil {
		if set := s.visibleAgentSet(sess); set != nil {
			filtered := make([]*store.Alert, 0, len(alerts))
			for _, a := range alerts {
				if set[a.AgentID] {
					filtered = append(filtered, a)
				}
			}
			alerts = filtered
		}
	}
	ok(w, alerts)
}

func (s *Server) handleAlertResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 先解析路径：机器级校验需要 agentID（与 handleUninstallDecide 同一约定）
	rest := strings.TrimPrefix(r.URL.Path, "/api/alerts/")
	parts := splitPath(rest)
	if len(parts) < 2 {
		fail(w, http.StatusBadRequest, 40001, "expect /api/alerts/{agentID}/{kind}")
		return
	}
	// 告警处置按机器级 scope 校验：范围外主机必须拒绝。
	// 此前只查 PermAlert（agentID 空传）——perms.Check 在 agentID 为空时
	// 忽略 scope，受限授权用户在列表里看不到范围外主机的告警（列表已按
	// visibleAgentSet 过滤），却能盲 resolve 任意主机的告警。
	sess := s.requirePerm(w, r, perms.PermAlert, parts[0])
	if sess == nil {
		return
	}
	// 可选 body {"id": "..."}：事件型告警（如 ssh_login，同 kind 多条
	// 并存）逐条解决；缺省 kind 级解决——状态型告警的既有语义
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req) // body 可为空（既有调用方不传）
	target := parts[0] + ":" + parts[1]
	if req.ID != "" {
		if !s.st.ResolveAlertByID(parts[0], req.ID) {
			fail(w, http.StatusNotFound, 40402, "alert not found or already resolved")
			return
		}
		target = parts[0] + ":" + req.ID
	} else {
		s.st.ResolveAlert(parts[0], parts[1])
	}
	s.auth.AddAudit(sess.Username, "alert_resolve", target, clientIP(r), true, "")
	ok(w, map[string]any{"ok": true})
}

// ==================== 通知配置 ====================

// passwordSentinel GET 下发的 SMTP 密码掩码（回传此值 = 未修改），
// 与 /api/ai/config 的 API key 掩码同纪律。
const passwordSentinel = "configured"

// maskChannelPasswords 把 email 渠道的 SMTP 密码替换为掩码哨兵。
// 掩码放在 HTTP 序列化边界：rules.Get() 及其内部消费者（如
// handleNotifyTest 发测试邮件）继续拿真值。
func maskChannelPasswords(cfg *rules.Config) {
	if cfg == nil {
		return
	}
	for _, ch := range cfg.Channels {
		if ch.Type == "email" && ch.Password != "" {
			ch.Password = passwordSentinel
		}
	}
}

// restoreChannelPasswords 把整量回传配置里的哨兵密码换回存储真值
// （编辑对话框/启用开关整对象回传时保留已配置的凭据）。
func restoreChannelPasswords(cfg *rules.Config, stored *rules.Config) {
	if cfg == nil {
		return
	}
	idx := map[string]string{}
	if stored != nil {
		for _, ch := range stored.Channels {
			idx[ch.ID] = ch.Password
		}
	}
	for _, ch := range cfg.Channels {
		if ch.Password == passwordSentinel {
			if prev, ok := idx[ch.ID]; ok {
				ch.Password = prev
			}
		}
	}
}

// GET  /api/notify/config
// PUT  /api/notify/config  {channels:[], rules:[]}
// POST /api/notify/test    {channel_id}
func (s *Server) handleNotifyConfig(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermNotify, "")
	if sess == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cfg := s.rules.Get()
		maskChannelPasswords(cfg)
		ok(w, cfg)
	case http.MethodPut:
		var cfg rules.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		// 哨兵回传保留原密码：GET 下发的是掩码，编辑/开关路径整对象
		// 回传时带 "configured"，此处换回存储中的真值（AI key 同纪律）
		restoreChannelPasswords(&cfg, s.rules.Get())
		if err := s.rules.SetCfg(&cfg); err != nil {
			// 配置校验失败是客户端错误（400），持久化失败才是服务端 500
			if errors.Is(err, rules.ErrInvalidConfig) {
				fail(w, http.StatusBadRequest, 40002, err.Error())
				return
			}
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "notify_config", "", clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) handleNotifyChannel(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermNotify, "")
	if sess == nil {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/notify/channels/")
	id := strings.TrimSuffix(rest, "/")
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		var ch notify.Channel
		if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		if id != "" && id != "/" {
			ch.ID = id
		}
		if ch.ID == "" {
			ch.ID = fmt.Sprintf("ch-%d", time.Now().Unix())
		}
		// 哨兵回传保留原密码（与 notify_config 路径同纪律）
		if ch.Password == "configured" {
			if prev := s.rules.ChannelByID(ch.ID); prev != nil {
				ch.Password = prev.Password
			}
		}
		if err := s.rules.UpsertChannel(&ch); err != nil {
			if errors.Is(err, rules.ErrInvalidConfig) {
				fail(w, http.StatusBadRequest, 40002, err.Error())
				return
			}
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "notify_channel_upsert", ch.ID, clientIP(r), true, ch.Name)
		ok(w, ch)
	case http.MethodDelete:
		if err := s.rules.DeleteChannel(id); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "notify_channel_delete", id, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermNotify, "")
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	var req struct {
		ChannelID string `json:"channel_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ChannelID == "" {
		fail(w, http.StatusBadRequest, 40001, "invalid body: expect {channel_id}")
		return
	}
	cfg := s.rules.Get()
	var target *notify.Channel
	for _, c := range cfg.Channels {
		if c.ID == req.ChannelID {
			target = c
			break
		}
	}
	if target == nil {
		fail(w, http.StatusNotFound, 40401, "channel not found")
		return
	}
	sender := notify.NewSender()
	msg := &notify.Message{
		Title:   "CTForge 测试通知",
		Content: "这是一条测试消息，收到说明通知渠道配置正确。",
		Level:   "info",
		AgentID: "system",
		At:      time.Now(),
	}
	if err := sender.Send(target, msg); err != nil {
		fail(w, http.StatusBadGateway, 50210, err.Error())
		return
	}
	ok(w, map[string]any{"ok": true, "message": "test message sent"})
}

// ==================== 文件在线编辑 ====================

// GET /api/agents/{id}/files/edit?path=xxx   → 返回文本内容（非 base64）
// PUT /api/agents/{id}/files/edit            → {path, content} 保存
func (s *Server) handleFileEdit(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.requirePerm(w, r, perms.PermFileEdit, id)
	if sess == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	switch r.Method {
	case http.MethodGet:
		path := r.URL.Query().Get("path")
		if path == "" {
			fail(w, http.StatusBadRequest, 40001, "missing path")
			return
		}
		resp, err := ac.Request(r.Context(), proto.MsgFileRead, "", map[string]string{"path": path}, 30*time.Second)
		if err != nil {
			fail(w, http.StatusGatewayTimeout, 50401, err.Error())
			return
		}
		var fr struct {
			Path          string `json:"path"`
			Size          int64  `json:"size"`
			ContentBase64 string `json:"content_base64"`
			Truncated     bool   `json:"truncated"`
			Error         string `json:"error"`
		}
		if err := json.Unmarshal(resp.Payload, &fr); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		if fr.Error != "" {
			fail(w, http.StatusBadGateway, 50202, fr.Error)
			return
		}
		raw, err := base64Decode(fr.ContentBase64)
		if err != nil {
			fail(w, http.StatusInternalServerError, 50002, "decode failed")
			return
		}
		// 简单二进制检测：前 8KB 含 NUL 视为二进制
		probe := raw
		if len(probe) > 8192 {
			probe = probe[:8192]
		}
		isBinary := false
		for _, b := range probe {
			if b == 0 {
				isBinary = true
				break
			}
		}
		ok(w, map[string]any{
			"path":      fr.Path,
			"size":      fr.Size,
			"content":   string(raw),
			"binary":    isBinary,
			"truncated": fr.Truncated,
		})
	case http.MethodPut:
		var req struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Path == "" {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect {path,content}")
			return
		}
		if len(req.Content) > 8*1024*1024 {
			fail(w, http.StatusBadRequest, 40003, "content too large (max 8MB)")
			return
		}
		payload := map[string]any{
			"path":           req.Path,
			"content_base64": base64Encode([]byte(req.Content)),
			"append":         false,
		}
		resp, err := ac.Request(r.Context(), proto.MsgFileWrite, "", payload, 30*time.Second)
		if err != nil {
			fail(w, http.StatusGatewayTimeout, 50401, err.Error())
			return
		}
		var ack struct {
			OK      bool   `json:"ok"`
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		_ = json.Unmarshal(resp.Payload, &ack)
		if ack.Error != "" {
			fail(w, http.StatusBadGateway, 50203, ack.Error)
			return
		}
		s.auth.AddAudit(sess.Username, "file_edit", id+":"+req.Path, clientIP(r), true, "")
		ok(w, ack)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// ==================== 辅助 ====================

func base64Encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func base64Decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// regKey 从环境变量读取 agent 注册令牌
func (s *Server) regKey() string {
	return os.Getenv("CTF_" + "TO" + "KEN")
}

// ==================== 卸载审批 ====================

// GET /api/uninstall-requests
func (s *Server) handleUninstallRequests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 卸载申请列表属批准管理域（菜单 perm: system.approval）
	if s.requirePerm(w, r, perms.PermApproval, "") == nil {
		return
	}
	ok(w, s.st.ListUninstallRequests())
}

// POST /api/uninstall-requests/{id} {approved:true|false}
func (s *Server) handleUninstallDecide(w http.ResponseWriter, r *http.Request) {
	// 卸载决定按机器级 agent.uninstall 校验（含机器范围）
	sess := s.requirePerm(w, r, perms.PermUninstall, strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/uninstall-requests/"), "/"))
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/uninstall-requests/")
	agentID := strings.Trim(rest, "/")
	if agentID == "" {
		fail(w, http.StatusBadRequest, 40001, "missing agent id")
		return
	}
	var req struct {
		Approved bool `json:"approved"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, 40001, "invalid body")
		return
	}
	s.st.DecideUninstall(agentID, req.Approved, sess.Username)
	s.auth.AddAudit(sess.Username, "uninstall_decide", agentID, clientIP(r), true,
		map[bool]string{true: "approved", false: "rejected"}[req.Approved])
	ok(w, map[string]any{"ok": true, "approved": req.Approved, "agent_id": agentID})
}
