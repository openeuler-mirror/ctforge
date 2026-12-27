package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/ai"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/crash"
	"ctforge/server/internal/deploy"
	"ctforge/server/internal/discover"
	"ctforge/server/internal/history"
	"ctforge/server/internal/httpapi"
	"ctforge/server/internal/identity"
	"ctforge/server/internal/monitor"
	"ctforge/server/internal/notify"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/portfwd"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/sshgateway"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tasks"
	"ctforge/server/internal/tlscfg"
	"ctforge/server/internal/tsdb"
)

func main() {
	var (
		httpAddr  = flag.String("http", envOr("CTF_HTTP", ":8080"), "HTTP/WebSocket listen address")
		httpsAddr = flag.String("https", envOr("CTF_HTTPS", ":9443"), "HTTPS listen address (empty=disable)")
		sockAddr  = flag.String("sock", envOr("CTF_SOCK", ":9000"), "agent socket listen address")
		token     = flag.String("token", envOr("CTF_TOKEN", ""), "shared token for agent register (empty = no auth)")
		staticDir = flag.String("static", envOr("CTF_STATIC", ""), "optional: dir of built frontend (dist) to serve")
		tlsCert   = flag.String("tls-cert", envOr("CTF_TLS_CERT", "server.crt"), "TLS cert file for agent channel (auto-generated if missing)")
		tlsKey    = flag.String("tls-key", envOr("CTF_TLS_KEY", "server.key"), "TLS key file for agent channel (auto-generated if missing)")
		tlsSAN    = flag.String("tls-san", envOr("CTF_TLS_SAN", ""), "extra SANs (comma separated host/IP) for auto-generated cert")
		noTLS     = flag.Bool("no-tls", envOr("CTF_NO_TLS", "") == "1", "disable TLS on agent channel (plaintext, dev only)")
		discPort  = flag.Int("discover", intEnvOr("CTF_DISCOVER", discover.DefaultPort), "UDP port for LAN agent discovery (0=disable)")
		sshPort   = flag.String("ssh", envOrAllowEmpty("CTF_SSH", ":2222"), "SSH jump server listen address (empty=disable)")
	)
	stdAuthFile := flag.String("accounts", envOr("CTF_ACCOUNTS", "accounts.json"), "accounts file for web console users")
	dataDir := flag.String("data", envOr("CTF_DATA", "."), "data dir for server_id / tasks / rules")
	serverName := flag.String("name", envOr("CTF_NAME", ""), "server display name (default hostname)")
	agentBin := flag.String("agent-bin", envOr("CTF_AGENT_BIN", ""), "path to agent binary served at /download/agent")
	vmURL := flag.String("tsdb-url", envOr("CTF_TSD_URL", ""), "VictoriaMetrics base url for time series storage (empty = disabled)")
	grafanaURL := flag.String("grafana-url", envOr("CTF_GRAFANA_URL", ""), "Grafana upstream url to reverse-proxy at /grafana (empty = disabled)")
	flag.Parse()

	st := store.New(*dataDir)
	agentSrv := agentconn.NewServer(st, *token)

	// 时序库旁路（VictoriaMetrics）：非致命组件——不可达只告警不退出，
	// 队列丢弃的样本 30s 后由下一轮上报自愈。
	var tsdbW *tsdb.Writer
	if *vmURL != "" {
		tsdbW = tsdb.NewWriter(*vmURL)
		tsdbW.Start()
		defer tsdbW.Stop()
		if err := tsdbW.Ping(); err != nil {
			log.Printf("[ctforge-server] warning: tsdb not reachable yet (%v); will keep retrying via flush", err)
		}
		agentSrv.SetTSDBWriter(tsdbW)
		log.Printf("[ctforge-server] tsdb writer enabled: %s", *vmURL)
	}

	authMgr, err := auth.NewManager(*stdAuthFile)
	if err != nil {
		log.Fatalf("auth manager: %v", err)
	}
	log.Printf("[ctforge-server] accounts file: %s", *stdAuthFile)

	// 服务端身份
	ident, err := identity.NewManager(*dataDir+"/server_id", *serverName)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	log.Printf("[ctforge-server] server_id: %s", ident.ServerID())

	// 定时任务
	tasksMgr, err := tasks.NewManager(*dataDir + "/tasks.json")
	if err != nil {
		log.Fatalf("tasks: %v", err)
	}
	tasksMgr.SetRunner(func(agentID, command string, timeoutSec int) (bool, int, string, string, int64, bool, error) {
		// "*" 表示全部已批准且在线的主机
		if agentID == "*" {
			return runAdhocOnAll(st, agentSrv, command, timeoutSec)
		}
		ac, online := agentSrv.Get(agentID)
		if !online {
			return false, -1, "", "", 0, false, fmt.Errorf("agent offline: %s", agentID)
		}
		resp, err := ac.Request(context.Background(), "task_run", "", map[string]any{
			"task_id": "adhoc", "command": command, "timeout_sec": timeoutSec,
		}, time.Duration(timeoutSec+5)*time.Second)
		if err != nil {
			return false, -1, "", "", 0, false, err
		}
		var r struct {
			OK       bool   `json:"ok"`
			ExitCode int    `json:"exit_code"`
			Stdout   string `json:"stdout"`
			Stderr   string `json:"stderr"`
			Duration int64  `json:"duration_ms"`
			TimedOut bool   `json:"timed_out"`
		}
		_ = json.Unmarshal(resp.Payload, &r)
		return r.OK, r.ExitCode, r.Stdout, r.Stderr, r.Duration, r.TimedOut, nil
	})
	tasksMgr.Start()

	// 批准状态持久化（重启后恢复）
	persister := store.NewPersister(*dataDir+"/approvals.json", st)
	if err := persister.Load(); err != nil {
		log.Printf("load approvals: %v", err)
	} else {
		log.Printf("[ctforge-server] approvals loaded from %s", *dataDir+"/approvals.json")
	}
	if err := persister.LoadUninstall(); err != nil {
		log.Printf("load uninstall requests: %v", err)
	}
	// 宕机采集缓存持久化：服务端重启后离线主机的崩溃现场仍可回看（失败降级继续）
	if err := st.EnableCrashPersist(*dataDir + "/crash_cache.json"); err != nil {
		log.Printf("load crash cache: %v", err)
	}
	// SaveAsync 内部落盘失败的唯一出口：store 包保持纯库不引日志，
	// 由 main 接日志（同步站点 r348 已直接记录）。
	persister.OnSaveError = func(err error) {
		log.Printf("persist approvals: %v", err)
	}
	agentSrv.OnApprovalChange = func() {
		persister.SaveAsync()
		if err := persister.SaveUninstall(); err != nil {
			log.Printf("persist uninstall requests: %v", err)
		}
	}
	// CMDB 资产等用户维护数据变更后的持久化（SetAsset 触发）
	st.OnPersist = func() { persister.SaveAsync() }

	// 全局设置（默认批准开关等，持久化到 settings.json）
	settings := store.NewSettings(*dataDir + "/settings.json")
	if err := settings.Load(); err != nil {
		log.Printf("[ctforge-server] load settings: %v (use defaults)", err)
	}
	agentSrv.SetSettings(settings)
	log.Printf("[ctforge-server] settings loaded: auto_approve=%v", settings.AutoApprove())

	// 告警规则 + 通知
	rulesMgr, err := rules.NewManager(*dataDir + "/rules.json")
	if err != nil {
		log.Fatalf("rules: %v", err)
	}
	// 宕机知识库（内置模式 + 自定义模式持久化）
	crashKB, err := crash.NewManager(*dataDir + "/crash_patterns.json")
	if err != nil {
		log.Fatalf("crash: %v", err)
	}
	sender := notify.NewSender()
	engine := monitor.NewEngine(st, rulesMgr, sender)
	engine.Start()

	// 权限体系（分组/授权/有效期）
	permsMgr, err := perms.NewManager(*dataDir + "/perms.json")
	if err != nil {
		log.Fatalf("perms: %v", err)
	}

	// 上下线历史
	histMgr, err := history.NewManager(*dataDir + "/history.json")
	if err != nil {
		log.Fatalf("history: %v", err)
	}

	// 端口转发管理
	pfMgr := portfwd.NewManager(agentSrv)

	// AI 分析配置
	aiCfgPath := *dataDir + "/ai.json"
	aiCfg, err := loadAICfg(aiCfgPath)
	if err != nil {
		log.Fatalf("ai config: %v", err)
	}
	aiAnalyzer := ai.NewAnalyzer(&aiCfg)

	// agentconn 回调：掉线告警 + 异常上报
	agentSrv.OnOffline = func(agentID string) {
		if ev := st.AddOfflineEvent(agentID); ev != nil {
			log.Printf("[ctforge-server] agent offline: %s (count=%d)", agentID, st.OfflineCountOf(agentID))
			histMgr.Record(&history.Event{
				AgentID: ev.AgentID, Hostname: ev.Hostname, Kind: "offline",
			})
		}
		pfMgr.CloseByAgent(agentID)
		httpapi.CleanupTermByAgent(agentID)
	}
	agentSrv.OnPFData = func(p *proto.PortForwardDataPayload) {
		pfMgr.OnData(p)
	}
	agentSrv.OnOnline = func(agentID, hostname, ip string, latency float64) {
		histMgr.Record(&history.Event{
			AgentID: agentID, Hostname: hostname, IP: ip, Kind: "online", LatencyMs: latency,
		})
		histMgr.CloseOfflineEvent(agentID)
	}
	agentSrv.OnAnomaly = func(agentID string, a proto.AnomalyPayload) {
		ag, _ := st.GetAgent(agentID)
		host := agentID
		if ag != nil {
			host = ag.Hostname
		}
		engine.ReportAnomaly(agentID, host, a)
	}

	// 端口 9000 协议嗅探：同端口同时支持 TLS 与明文（首字节 0x16 = TLS handshake）
	var agentListener net.Listener
	tlsFingerprint := ""
	var tlsCfg *tls.Config
	if !*noTLS {
		hosts := []string{}
		if *tlsSAN != "" {
			hosts = strings.Split(*tlsSAN, ",")
		}
		tlsCfg, tlsFingerprint, err = tlscfg.EnsureCert(*tlsCert, *tlsKey, hosts)
		if err != nil {
			log.Fatalf("tls setup: %v", err)
		}
		log.Printf("[ctforge-server] agent channel TLS cert: %s", *tlsCert)
		log.Printf("[ctforge-server] agent channel TLS fingerprint (sha256): %s", tlsFingerprint)
	}
	ln, lerr := net.Listen("tcp", *sockAddr)
	if lerr != nil {
		log.Fatalf("listen %s: %v", *sockAddr, lerr)
	}
	agentListener = &sniffListener{ln, tlsCfg}
	log.Printf("[ctforge-server] agent socket (TLS+PLAINTEXT sniff) listening on %s", *sockAddr)

	// 部署参数
	dep := &deploy.ScriptParams{
		ServerPort:   sockPort(*sockAddr),
		RegKey:       *token,
		DiscoverPort: *discPort,
		UseTLS:       !*noTLS,
		ServerID:     ident.ServerID(),
		Fingerprint:  tlsFingerprint, // 让安装脚本携带证书指纹，agent 才能 pinning
	}
	if *agentBin != "" {
		os.Setenv("CTF_AGENT_BIN", *agentBin)
	}

	api := httpapi.New(httpapi.Deps{
		Store: st, Agent: agentSrv, Auth: authMgr,
		Ident: ident, Tasks: tasksMgr, Rules: rulesMgr,
		Engine: engine, Deploy: dep,
		Perms: permsMgr, Hist: histMgr, PF: pfMgr,
		AI: aiAnalyzer, AICfgPath: aiCfgPath,
		CrashKB:  crashKB,
		DataDir:  *dataDir,
		Settings: settings,
		TSDb:     tsdbW,
	})

	go func() {
		for {
			conn, err := agentListener.Accept()
			if err != nil {
				log.Printf("accept: %v", err)
				time.Sleep(time.Second)
				continue
			}
			go agentSrv.Handle(conn)
		}
	}()

	// 探测本机对外 IP（用于 scan 应答与握手返回）
	outboundIP := "127.0.0.1"
	if conn, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		outboundIP = conn.LocalAddr().(*net.UDPAddr).IP.String()
		conn.Close()
	}

	// agentconn 注入服务端身份（批准制必需）
	agentSrv.SetIdentity(ident.ServerID(), ident.ServerName(), outboundIP, sockPort(*sockAddr))

	// SSH 跳板机（JumpServer）：复用 web 账户 + agentconn 终端通道
	var sshGW *sshgateway.Server
	if *sshPort != "" {
		sshGW = sshgateway.New(st, authMgr, agentSrv, permsMgr)
		if err := sshGW.Start(*sshPort, *dataDir+"/ssh_host_rsa_key"); err != nil {
			log.Printf("[main] ssh gateway disabled: %v", err)
			sshGW = nil
		}
	}
	_ = sshGW

	// 局域网发现 + 扫描应答
	if *discPort > 0 {
		go func() {
			info := discover.Info{
				ServerID:   ident.ServerID(),
				ServerName: ident.ServerName(),
				Port:       sockPort(*sockAddr),
			}
			if err := discover.Listen(context.Background(), st, *discPort, info); err != nil {
				log.Printf("discover listen: %v", err)
			}
		}()
	}

	// 心跳延迟测量
	agentSrv.StartPingLoop(10 * time.Second)

	// http handler: /api + /ws + 可选静态站点
	root := http.NewServeMux()
	root.Handle("/api/", api.Handler())
	root.Handle("/ws/", api.Handler())
	root.Handle("/download/", api.Handler())
	// Grafana 反代（子路径不剥前缀；会话经 ctf_grafana cookie 桥接）
	if gh := httpapi.NewGrafanaHandler(*grafanaURL, authMgr); gh != nil {
		root.Handle("/grafana", gh)
		root.Handle("/grafana/", gh)
		log.Printf("[ctforge-server] grafana proxy enabled: %s -> /grafana", *grafanaURL)
	}
	if *staticDir != "" {
		fs := http.FileServer(http.Dir(*staticDir))
		root.Handle("/", spaHandler(*staticDir, fs))
		log.Printf("[ctforge-server] serving static from %s", *staticDir)
	} else {
		root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ctforge server is running. build frontend and pass -static to host UI."))
		})
	}

	httpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	log.Printf("[ctforge-server] http listening on %s", *httpAddr)
	var httpsSrv *http.Server
	if *httpsAddr != "" && tlsCfg != nil {
		httpsSrv = &http.Server{
			Addr:              *httpsAddr,
			Handler:           root,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       90 * time.Second,
			TLSConfig:         tlsCfg,
		}
		go func() {
			log.Printf("[ctforge-server] https listening on %s", *httpsAddr)
			if err := httpsSrv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && err != http.ErrServerClosed {
				log.Printf("[ctforge-server] https error: %v", err)
			}
		}()
	} else if *httpsAddr != "" {
		log.Printf("[ctforge-server] https disabled (TLS cert unavailable)")
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	drainDone := make(chan struct{})
	go func() {
		drainOnSignal(sigCh, httpSrv, httpsSrv)
		close(drainDone)
	}()
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	finishShutdown(drainDone, histMgr)
}

// runAdhocOnAll 在全部已批准且在线的主机上执行 adhoc 命令（"*" 通配）。
// 部分失败必须把失败原因带回：ran==0 路径保留 lastErr，部分失败路径
// 若丢弃它，管理员只见裸「exit 1」，无从知道哪台失败、为何失败。
func runAdhocOnAll(st *store.Store, agentSrv *agentconn.Server, command string, timeoutSec int) (bool, int, string, string, int64, bool, error) {
	agents := st.ListAgents()
	if len(agents) == 0 {
		return false, -1, "", "", 0, false, fmt.Errorf("no agents available")
	}
	var lastErr error
	ran := 0
	for _, a := range agents {
		if !a.Online || a.Approval != "approved" {
			continue
		}
		ac, ok := agentSrv.Get(a.AgentID)
		if !ok {
			continue
		}
		resp, err := ac.Request(context.Background(), "task_run", "", map[string]any{
			"task_id": "adhoc", "command": command, "timeout_sec": timeoutSec,
		}, time.Duration(timeoutSec+5)*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		var r struct {
			OK       bool   `json:"ok"`
			ExitCode int    `json:"exit_code"`
			Stdout   string `json:"stdout"`
			Stderr   string `json:"stderr"`
			Duration int64  `json:"duration_ms"`
			TimedOut bool   `json:"timed_out"`
		}
		_ = json.Unmarshal(resp.Payload, &r)
		ran++
		if !r.OK {
			lastErr = fmt.Errorf("exit %d", r.ExitCode)
		}
	}
	if ran == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("no online agents")
		}
		return false, -1, "", "", 0, false, lastErr
	}
	if lastErr != nil {
		// 部分失败：如实带回最后失败主机的错误——丢弃它会让管理员只
		// 见裸「exit 1」，无从知道哪台失败、为何失败（ran==0 路径与
		// 此处同纪律；stdout/stderr 留空，多主机结果本就不逐台展示）。
		return false, 1, "", "", 0, false, lastErr
	}
	return true, 0, fmt.Sprintf("executed on %d agent(s)", ran), "", 0, false, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// envOrAllowEmpty 与 envOr 的差异仅在「设了但为空」：LookupEnv 视其为已设并
// 返回空串本身——供显式空值有语义的开关使用（如 CTF_SSH="" 关闭跳板机）。
func envOrAllowEmpty(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

// loadAICfg 加载 AI 分析配置（ai.json，用户维护的 provider/api key/model）。
// 首次启动无文件＝零值默认。内容损坏不可静默按默认继续——下一次保存会把
// 用户唯一副本覆盖成默认：先挪 .corrupt 留最近一代供人工抢救（重命名覆盖
// 式，与 auth/rules/history 等加载点同一 corrupt-recovery 形态），降级零值
// 继续跑；备份自身失败则原样上抛根因、不动原文件（main 对加载失败是
// log.Fatalf）。
func loadAICfg(path string) (ai.Config, error) {
	var cfg ai.Config
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil // 首次启动：尚无配置文件
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		if rerr := os.Rename(path, path+".corrupt"); rerr == nil {
			log.Printf("[ctforge-server] ai 配置损坏，已备份为 %s.corrupt，用默认零值继续: %v", path, err)
			return ai.Config{}, nil
		}
		return ai.Config{}, err
	}
	return cfg, nil
}

// sockPort 从 ":9000" 形式的监听地址取端口号
func sockPort(addr string) int {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		if p, err := strconv.Atoi(addr[i+1:]); err == nil {
			return p
		}
	}
	return 9000
}

func intEnvOr(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
			return n
		}
	}
	return def
}

// spaHandler: 找不到的路径回落到 index.html，适配前端 history 路由。
// 缓存策略：assets 带内容 hash 用长缓存，index.html 用 no-cache 保证发版即生效。
func spaHandler(dir string, fs http.Handler) http.Handler {
	index := dir + "/index.html"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := dir + r.URL.Path
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fs.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, index)
	})
}

// sniffListener 同端口协议嗅探：首字节 0x16（TLS handshake）走 TLS，否则明文。
// 判定延迟到该连接的首次读写（懒嗅探）：Accept 不等待客户端首字节——
// 此前在 Accept 内 Peek，静默连接（banner 探测/半开扫描）会卡死整个
// accept 循环，探测型连接（连上即断）还会借 Accept 报错让循环每条 sleep 1s。
type sniffListener struct {
	net.Listener
	tlsCfg *tls.Config
}

func (l *sniffListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.tlsCfg == nil {
		return conn, nil // -noTLS：纯明文
	}
	return &sniffConn{Conn: conn, br: bufio.NewReader(conn), cfg: l.tlsCfg}, nil
}

// sniffConn 懒嗅探连接：首次 Read/Write 时才 Peek 首字节决定 TLS/明文。
// 此时已位于 agentSrv.Handle 的 per-conn goroutine 中：静默连接只阻塞自身
// （Handle 设有 30s 握手 deadline 兜底），不再拖住 accept 循环。
// 嗅探假定客户端先说话（TLS ClientHello 与明文 hello 均如此）。
type sniffConn struct {
	net.Conn
	br   *bufio.Reader
	cfg  *tls.Config
	once sync.Once
	mu   sync.Mutex
	res  net.Conn
}

func (c *sniffConn) resolve() {
	c.once.Do(func() {
		b, err := c.br.Peek(1)
		r := net.Conn(&peekConn{c.Conn, c.br})
		if err == nil && b[0] == 0x16 { // TLS handshake record
			r = tls.Server(&peekConn{c.Conn, c.br}, c.cfg)
		}
		c.mu.Lock()
		c.res = r
		c.mu.Unlock()
	})
}

func (c *sniffConn) resolved() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.res
}

func (c *sniffConn) Read(p []byte) (int, error) {
	c.resolve()
	return c.resolved().Read(p)
}

func (c *sniffConn) Write(p []byte) (int, error) {
	c.resolve()
	return c.resolved().Write(p)
}

// Close 不触发嗅探判定：静默连接可能在从未读写时就被关闭，若在 Close 里
// Peek 会无限阻塞（清理路径没有 deadline 兜底）。未判定时直接关闭底层
// 连接；已判定为 TLS 时经由 tls.Conn 关闭以保留 close_notify。
func (c *sniffConn) Close() error {
	if r := c.resolved(); r != nil {
		return r.Close()
	}
	return c.Conn.Close()
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *peekConn) Close() error { return c.Conn.Close() }
