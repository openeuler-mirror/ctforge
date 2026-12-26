package store

import (
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"

	"ctforge/server/internal/proto"
)

type Agent struct {
	AgentID    string                  `json:"agent_id"`
	MachineID  string                  `json:"machineid,omitempty"` // 主机唯一标识（机器级：OS machine-id 或首启生成，重装 agent/改名不变）
	Name       string                  `json:"name"`
	Hostname   string                  `json:"hostname"`
	Remark     string                  `json:"remark,omitempty"` // 用户自定义备注名
	IP         string                  `json:"ip"`
	SourceIP   string                  `json:"source_ip,omitempty"` // 连接来源地址（对端视角）：与自报 ip 分开记录，诊断 NAT/docker 网关改写用
	OS         string                  `json:"os"`
	Arch       string                  `json:"arch"`
	Version    string                  `json:"version"`
	Online     bool                    `json:"online"`
	LastSeen   time.Time               `json:"last_seen"`
	LastHB     *proto.HeartbeatPayload `json:"last_heartbeat,omitempty"`
	LastMetric *proto.MetricsPayload   `json:"last_metrics,omitempty"`
	Discovered bool                    `json:"discovered,omitempty"` // 是否通过局域网发现（未注册）

	// 批准状态：pending=待批准（未采集数据） approved=已批准 rejected=已拒绝
	Approval    string  `json:"approval"`
	OSVersion   string  `json:"os_version,omitempty"`
	Kernel      string  `json:"kernel,omitempty"`
	DiskTotalKB uint64  `json:"disk_total_kb,omitempty"`
	DiskUsedKB  uint64  `json:"disk_used_kb,omitempty"`
	DiskPercent float64 `json:"disk_percent,omitempty"`
	// CMDB 资产信息（管理员维护：责任人/环境/部门/位置/描述；
	// 未维护时读取侧按 owner=admin 呈现——默认主机属于管理员）
	Asset *AssetInfo `json:"asset,omitempty"`
	// 服务端绑定：一旦批准即绑定 server_id
	BoundServerID string `json:"bound_server_id,omitempty"`
	ApprovedAt    int64  `json:"approved_at,omitempty"`
	// 上下线记录
	OnlineAt     int64 `json:"online_at,omitempty"`
	OfflineAt    int64 `json:"offline_at,omitempty"`
	OfflineCount int   `json:"offline_count"`
	// 未解决告警
	Alerts []*Alert `json:"alerts,omitempty"`
	// 主机级告警规则（主机详情「告警」功能；nil = 默认规则）
	AlertRule *AlertRule `json:"alert_rule,omitempty"`

	// 心跳图形状态：最近 N 次心跳的到达时间与间隔，用于前端画状态条
	HBHistory []int64 `json:"hb_history,omitempty"` // 每次心跳的时间戳（毫秒），最近 60 个
	HBSeq     int     `json:"-"`                    // 内部序号

	LatencyMs   float64   `json:"latency_ms"`                // 最近一次 ping 往返延迟
	LatencyHist []float64 `json:"latency_history,omitempty"` // 最近 60 次延迟
	LastPingAt  int64     `json:"last_ping_at,omitempty"`

	// 缓存最近一次系统管理结果（避免每次前端刷新都触发昂贵命令）
	Services   json.RawMessage `json:"services,omitempty"`
	PkgUpdates json.RawMessage `json:"pkg_updates,omitempty"`
	Security   json.RawMessage `json:"security,omitempty"`
	// 宕机采集缓存不进 API 序列化（整包可达几十 KB，列表/详情每刷必带）；
	// 只经 handleCrashLog / crash-log/match 定向回放，时间戳暴露采集新近度。
	CrashLog json.RawMessage `json:"-"`

	// ctforged 守护进程状态（agent 注册后自动拉起并上报）
	// running=运行中 started=刚拉起 failed=拉起失败 not_installed=未安装
	CtforgeState   string `json:"ctforge_state,omitempty"`
	CtforgeMessage string `json:"ctforge_message,omitempty"`
	CtforgeAt      int64  `json:"ctforge_at,omitempty"`
	ServicesAt     int64  `json:"services_at,omitempty"`
	PkgAt          int64  `json:"pkg_at,omitempty"`
	SecurityAt     int64  `json:"security_at,omitempty"`
	CrashLogAt     int64  `json:"crash_log_at,omitempty"`

	// 网络指标（心跳时采集，用于列表展示与趋势）
	NetRxRate float64         `json:"net_rx_rate"` // 接收速率 B/s
	NetTxRate float64         `json:"net_tx_rate"` // 发送速率 B/s
	NetConns  int             `json:"net_conns"`   // TCP 连接总数
	NetRxHist []float64       `json:"net_rx_history,omitempty"`
	NetTxHist []float64       `json:"net_tx_history,omitempty"`
	NetAt     int64           `json:"net_at,omitempty"`
	NetIfaces json.RawMessage `json:"net_ifaces,omitempty"`
}

// AssetInfo CMDB 资产信息（管理员维护）。
// Owner 为空时读取侧默认 admin（默认主机属于管理员），管理员可分配给其他用户。
// OrgID 归属组织部门：该部门（含下级部门）成员默认可见该主机。
type AssetInfo struct {
	Owner       string `json:"owner"`                 // 责任人（账户用户名）
	OrgID       string `json:"org_id,omitempty"`      // 归属部门（组织架构 OrgUnit.ID）
	Env         string `json:"env,omitempty"`         // 环境（生产/预发/测试/开发…）
	Department  string `json:"department,omitempty"`  // 部门/业务线（自由文本）
	Location    string `json:"location,omitempty"`    // 位置/机房
	Project     string `json:"project,omitempty"`     // 所属项目（自由文本）
	ArchTier    string `json:"arch_tier,omitempty"`   // 业务架构层级（接入层/逻辑层/数据层等，自由文本；区别于 agent 上报的 CPU arch）
	Description string `json:"description,omitempty"` // 描述
	UpdatedAt   int64  `json:"updated_at,omitempty"`
	UpdatedBy   string `json:"updated_by,omitempty"`
}

type MetricPoint struct {
	Timestamp int64   `json:"timestamp"`
	CPU       float64 `json:"cpu"`
	Mem       float64 `json:"mem"`
	Disk      float64 `json:"disk"`
	Load1     float64 `json:"load1"`
}

type LogEntry struct {
	Timestamp int64  `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

const (
	maxMetricPoints = 240
	maxLogEntries   = 500
)

// Store 分锁存储：
//
//	agentsMu  保护 agents（高频：心跳/指标/列表查询）
//	seriesMu  保护 series（高频：指标追加/图表查询）
//	logsMu    保护 logs（高频：日志写入/搜索）
//
// 三把锁独立，指标写入不再阻塞主机列表查询，反之亦然。
type Store struct {
	agentsMu sync.RWMutex
	agents   map[string]*Agent

	seriesMu sync.RWMutex
	// series 秒级全量快照环（fast/全量上报各追加一份合并态拷贝）：
	// 240 点 ≈ 4 分钟滑动窗。存全量而非 5 字段摘要，实时视图
	// （tsdb live 档）直接从环构建全家族序列，不经 VictoriaMetrics。
	series map[string][]*proto.MetricsPayload

	logsMu sync.RWMutex
	logs   map[string][]LogEntry

	// 低频操作（卸载请求）保留独立锁
	reqMu        sync.RWMutex
	uninstallReq map[string]*UninstallRequest

	// tombstone：被管理员删除的主机黑名单，拒绝重新注册/上线
	tombMu     sync.RWMutex
	tombstones map[string]bool
	tombFile   string // 黑名单持久化路径（重启后不丢失）

	// 宕机采集缓存持久化路径（空=不持久化）。独立文件而非并入
	// approvals.json：崩溃现场整包可达几十 KB，混进主状态文件会放大
	// 每次落盘的写入量；本文件只在采集成功时写一次。
	crashPath string

	// saveMu 串行化 store 侧 tmp+rename 落盘写（tombstones/crash 缓存）：
	// 同名写手并发触发时在共享 .tmp 上互踩——后来者的 O_TRUNC 截断先到
	// 者写到一半的数据，rename 把撕裂 JSON 落盘。快照锁（tombMu/
	// agentsMu）只管内存读取，写盘段必须另有串行化锁（Persister.Save
	// 持 p.mu 即同款纪律）。锁序：saveMu → tombMu/agentsMu——两个写手
	// 的调用方（RemoveAgent/CacheCrashLog）都在释放快照锁后才进落盘段，
	// 无反向持锁路径。
	saveMu sync.Mutex

	// OnPersist 持久化回调：资产/备注等用户维护数据变更后触发落盘
	// （main.go 里绑到 Persister.SaveAsync；nil 时无操作）
	OnPersist func()
}

func New(dataDir ...string) *Store {
	st := &Store{
		agents:       make(map[string]*Agent),
		series:       make(map[string][]*proto.MetricsPayload),
		logs:         make(map[string][]LogEntry),
		uninstallReq: make(map[string]*UninstallRequest),
		tombstones:   make(map[string]bool),
	}
	if len(dataDir) > 0 && dataDir[0] != "" {
		st.tombFile = dataDir[0] + "/tombstones.json"
		st.loadTombstones()
	}
	return st
}

// loadTombstones 从磁盘恢复黑名单（重启后不丢失）
func (s *Store) loadTombstones() {
	data, err := os.ReadFile(s.tombFile)
	if err != nil {
		return
	}
	var ids []string
	if err := json.Unmarshal(data, &ids); err != nil {
		// 坏文件不得无声清空黑名单：整张删除黑名单丢失后，被删主机重新
		// 注册即可复活，而坏文件还会在下一次保存时被覆盖——损坏现场
		// 一并销毁，无从追查。与仓库既有纪律一致（backupCorrupt 同款）：
		// 先挪 .corrupt 留最近一代供人工抢救，留日志，从空黑名单继续
		log.Printf("[store] 黑名单文件损坏，从空黑名单继续: %v", backupCorrupt(s.tombFile, err))
		return
	}
	for _, id := range ids {
		s.tombstones[id] = true
	}
}

// saveTombstones 持久化黑名单到磁盘（tmp+rename 原子写，与 saveCrashCache
// 同纪律——原地 WriteFile 崩溃会留下截断 JSON，loadTombstones 解析失败
// 会静默丢弃全部墓碑，被删主机重启后整体复活）。
func (s *Store) saveTombstones() error {
	if s.tombFile == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.tombMu.RLock()
	ids := make([]string, 0, len(s.tombstones))
	for id := range s.tombstones {
		ids = append(ids, id)
	}
	s.tombMu.RUnlock()
	data, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	tmp := s.tombFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.tombFile)
}

// machineTombKey 机器维度墓碑键（与 agent_id 命名空间隔离）
func machineTombKey(machineID string) string { return "mid:" + machineID }

// IsMachineTombstoned 按主机唯一标识查删除黑名单
func (s *Store) IsMachineTombstoned(machineID string) bool {
	if machineID == "" {
		return false
	}
	s.tombMu.RLock()
	defer s.tombMu.RUnlock()
	return s.tombstones[machineTombKey(machineID)]
}

func (s *Store) Register(a *Agent) {
	// 黑名单检查：被管理员删除的主机拒绝重新注册
	// （agent_id 与 machineid 双维度——同机改名重连同样拒绝）
	if s.IsTombstoned(a.AgentID) || s.IsMachineTombstoned(a.MachineID) {
		return
	}
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	if old, ok := s.agents[a.AgentID]; ok {
		// 保留持久化的稳定字段（批准状态、绑定、系统信息、离线计数、告警）
		a.LastMetric = old.LastMetric
		a.LastHB = old.LastHB
		a.Approval = old.Approval
		a.BoundServerID = old.BoundServerID
		a.ApprovedAt = old.ApprovedAt
		a.OfflineCount = old.OfflineCount
		a.Alerts = old.Alerts
		// 备注名/在线时间/心跳与延迟历史：用户数据与会话统计，随重连保留
		a.Remark = old.Remark
		a.OnlineAt = old.OnlineAt
		a.OfflineAt = old.OfflineAt
		// CMDB 资产信息：管理员维护数据，随重连保留
		a.Asset = old.Asset
		a.HBHistory = old.HBHistory
		a.LatencyMs = old.LatencyMs
		a.LatencyHist = old.LatencyHist
		a.LastPingAt = old.LastPingAt
		// 主机唯一标识：新上报为空时保留旧值
		if a.MachineID == "" {
			a.MachineID = old.MachineID
		}
		if old.OSVersion != "" && a.OSVersion == "" {
			a.OSVersion = old.OSVersion
			a.Kernel = old.Kernel
			a.DiskTotalKB = old.DiskTotalKB
			a.DiskUsedKB = old.DiskUsedKB
			a.DiskPercent = old.DiskPercent
		}
		// 在线状态归属会话，不随注册点亮：无会话的握手重试一旦置
		// 在线，控制台会永远显示"在线却无数据"。重连保留旧值；新
		// 记录默认离线，由 register 会话建立与心跳点亮。
		a.Online = old.Online
	}
	a.Discovered = false
	a.LastSeen = time.Now()
	s.agents[a.AgentID] = a
}

// Discover 记录局域网发现的 agent（未注册状态）
func (s *Store) Discover(a *Agent) {
	// 黑名单检查：被管理员删除的主机不再重新发现
	if s.IsTombstoned(a.AgentID) {
		return
	}
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()

	// 已存在：只更新发现相关的元信息，绝不覆盖批准状态/绑定/系统信息
	if old, ok := s.agents[a.AgentID]; ok {
		if old.Online {
			return // 已在线，无需更新
		}
		if a.IP != "" {
			old.IP = a.IP
		}
		if a.OS != "" {
			old.OS = a.OS
		}
		if a.OSVersion != "" && old.OSVersion == "" {
			old.OSVersion = a.OSVersion
		}
		if a.Kernel != "" && old.Kernel == "" {
			old.Kernel = a.Kernel
		}
		if a.Arch != "" {
			old.Arch = a.Arch
		}
		if a.Version != "" {
			old.Version = a.Version
		}
		if a.DiskPercent > 0 {
			old.DiskPercent = a.DiskPercent
		}
		// 关键：无论 Approval 是否为空，只要再次被发现且未批准，就标记为待接入
		if old.Approval != "approved" {
			old.Discovered = true
			if old.Approval == "" {
				old.Approval = "pending"
			}
		}
		old.LastSeen = time.Now()
		return
	}

	a.Online = false
	a.Discovered = true
	a.LastSeen = time.Now()
	// 新发现的主机默认进入待批准状态，才能在「批准管理」中被看到
	if a.Approval == "" {
		a.Approval = "pending"
	}
	s.agents[a.AgentID] = a
}

// PruneDiscovered 清理超过 timeout 未再次广播的发现记录。
// 只清「未决策」的待接入预记录（pending）：已批准（含从未上线）与已拒绝
// 的主机保留，否则批准状态/绑定/告警史会随 3 分钟的广播静默一起凭空消失。
func (s *Store) PruneDiscovered(timeout time.Duration) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	cutoff := time.Now().Add(-timeout)
	for id, a := range s.agents {
		if a.Discovered && a.Approval == "pending" && a.LastSeen.Before(cutoff) {
			delete(s.agents, id)
		}
	}
}

func (s *Store) SetOnline(agentID string, online bool) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	if a, ok := s.agents[agentID]; ok {
		// 上线时刻随 false→true 转变记录（此前由 Register 盲写，
		// 无会话的注册也会刷新上线时间）
		if online && !a.Online {
			a.OnlineAt = time.Now().UnixMilli()
			// 上线时刻即落盘：不触发的话时间戳只能等一次无关的
			// 状态变更顺带保存——静默期（无审批/告警/资产变更）的
			// 一次重启会把最近一次上线时刻留在盘外。SaveAsync 非阻塞；
			// 非转变分支（重复 SetOnline 刷 LastSeen）不触发。
			if s.OnPersist != nil {
				s.OnPersist()
			}
		}
		a.Online = online
		a.LastSeen = time.Now()
	}
}

func (s *Store) UpdateHeartbeat(agentID string, hb *proto.HeartbeatPayload) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	now := time.Now()
	a.LastHB = hb
	a.LastSeen = now
	a.Online = true
	// agent 自报地址（握手与心跳都带）：DHCP 换址/换网口后随心跳自动更正；
	// 老 agent 心跳不带 ip 则维持原值（握手时的记录）
	if hb.IP != "" && hb.IP != a.IP {
		a.IP = hb.IP
	}
	// 记录心跳时间点，保留最近 60 个（约 10 分钟 @10s 间隔）
	a.HBHistory = append(a.HBHistory, now.UnixMilli())
	const maxHB = 60
	if len(a.HBHistory) > maxHB {
		a.HBHistory = a.HBHistory[len(a.HBHistory)-maxHB:]
	}
}

// UpdateMetrics 合并一条指标报文（分级部分报文按 Class 字段选择性覆盖）：
//
//	fast(1s)：cpu/mem/swap + net/disk_io/tcp 扩展——唯一驱动时序环追加的级别
//	temp(5s)/disk(30s)/host(60s)：各自覆盖所属字段，不动其他级
//	""（旧版全量）：整包替换（兼容未升级 agent）
//
// Agent 字段在 agentsMu 下更新（与 UpdateHeartbeat/RecordNet 等同锁互斥）；
// 时序点在 seriesMu 下追加：两把锁各管各的，不能交叉持有
func (s *Store) UpdateMetrics(agentID string, m *proto.MetricsPayload) {
	var snap *proto.MetricsPayload
	s.agentsMu.Lock()
	if a, ok := s.agents[agentID]; ok {
		mergeMetric(a, m)
		a.LastSeen = time.Now()
		a.Online = true
		// fast/全量报文携带网卡速率与 TCP 状态：就地喂活
		// NetRxRate/NetTxRate/NetConns（agent 侧已排除 lo/容器
		// 虚拟网卡）。此前这三者只在打开「网络监控」面板时按需
		// 刷新——没人看面板就冻结在旧值，服务端流量告警规则
		// （net_spike 快循环）读到的是死数据，开了也永不触发
		if len(m.Net) > 0 {
			var rx, tx float64
			for _, it := range m.Net {
				rx += it.RxBps
				tx += it.TxBps
			}
			applyNetRatesLocked(a, rx, tx, netTCPConns(m))
		}
		// 环只在 fast/全量上追加：1s 节奏下 240 点 ≈ 4 分钟滑动窗，
		// 供主机卡片 sparkline、tsdb 降级视图与实时视图（live 档）。
		// 追加的是合并态全量快照（非本级部分报文）：disk/load/temps 取
		// 最近一次 disk/host/temp 报文的值（最长 30s/60s 旧，可接受）。
		// 浅拷贝安全：mergeMetric 对切片只整体替换引用，从不原地改写
		if m.Class == "" || m.Class == proto.MetricsClassFast {
			cp := *a.LastMetric
			snap = &cp
		}
	}
	s.agentsMu.Unlock()

	if snap != nil {
		s.seriesMu.Lock()
		arr := append(s.series[agentID], snap)
		if len(arr) > maxMetricPoints {
			arr = arr[len(arr)-maxMetricPoints:]
		}
		s.series[agentID] = arr
		s.seriesMu.Unlock()
	}
}

// mergeMetric 把一条（可能部分的）指标报文合并进主机当前指标态。
// 分级上报后 fast 报文不含磁盘/host 字段，直接整包替换会把这些字段
// 归零闪断（前端瓦片闪 0、告警误触发），故按 class 选择性覆盖。
func mergeMetric(a *Agent, m *proto.MetricsPayload) {
	if a.LastMetric == nil {
		a.LastMetric = &proto.MetricsPayload{}
	}
	lm := a.LastMetric
	switch m.Class {
	case proto.MetricsClassFast:
		lm.Timestamp = m.Timestamp
		lm.CPUPercent = m.CPUPercent
		lm.CPUStealPct = m.CPUStealPct
		lm.MemTotalKB = m.MemTotalKB
		lm.MemUsedKB = m.MemUsedKB
		lm.MemPercent = m.MemPercent
		lm.MemAvailableKB = m.MemAvailableKB
		lm.MemCachedKB = m.MemCachedKB
		lm.MemBuffersKB = m.MemBuffersKB
		lm.SwapTotalKB = m.SwapTotalKB
		lm.SwapUsedKB = m.SwapUsedKB
		lm.SwapPercent = m.SwapPercent
		if len(m.Net) > 0 {
			lm.Net = m.Net
		}
		if len(m.DiskIO) > 0 {
			lm.DiskIO = m.DiskIO
		}
		if m.TCP != nil {
			lm.TCP = m.TCP
		}
	case proto.MetricsClassTemp:
		lm.Timestamp = m.Timestamp
		if len(m.Temps) > 0 {
			lm.Temps = m.Temps
		}
	case proto.MetricsClassDisk:
		lm.Timestamp = m.Timestamp
		lm.DiskTotalKB = m.DiskTotalKB
		lm.DiskUsedKB = m.DiskUsedKB
		lm.DiskPercent = m.DiskPercent
	case proto.MetricsClassHost:
		lm.Timestamp = m.Timestamp
		lm.UptimeSec = m.UptimeSec
		lm.Load1 = m.Load1
		lm.Load5 = m.Load5
		lm.Load15 = m.Load15
		lm.Procs = m.Procs
	default: // 旧版全量报文：整包替换
		cp := *m
		a.LastMetric = &cp
	}
}

// UpdateCtforgeDaemon 更新 agent 上报的 ctforged 守护进程状态
func (s *Store) UpdateCtforgeDaemon(agentID, state, message string) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	if a, ok := s.agents[agentID]; ok {
		a.CtforgeState = state
		a.CtforgeMessage = message
		a.CtforgeAt = time.Now().Unix()
	}
}

func (s *Store) AddLog(agentID string, e LogEntry) {
	s.logsMu.Lock()
	defer s.logsMu.Unlock()
	arr := append(s.logs[agentID], e)
	if len(arr) > maxLogEntries {
		arr = arr[len(arr)-maxLogEntries:]
	}
	s.logs[agentID] = arr
}

// cloneAgent 返回与活 agent 不共享可变内存的快照副本。
// 标量字段随 *a 值拷贝；以下仍指向活对象的字段必须处理：
//   - Alerts：AddAlert/ResolveAlert 会原地改既有元素（Detail/Level/CreatedAt/Resolved…）
//   - Asset：ClearOrgRefs 会原地改 OrgID
//   - HBHistory/LatencyHist/NetRxHist/NetTxHist：append 会写共享底层数组
//   - LastMetric：mergeMetric 分级合并会逐字段原地改写
//
// 其余指针/切片字段（LastHB/Services/PkgUpdates/Security/CrashLog/NetIfaces）
// 只被整体替换、安装后不再改写，共享不可变对象是安全的。
// CrashLog 不参与 API 序列化（json:"-"），仅 store 内部缓存持有。
func cloneAgent(a *Agent) *Agent {
	cp := *a
	// LastMetric 的切片头（ptr/len/cap）与标量在合并时被原地改写：
	// 克隆读者（monitor 循环/HTTP 序列化）不持 agentsMu，共享对象即
	// 无锁读写同一内存——切片头撕裂可致越界读。此处深拷贝一层即可：
	// 内部切片（Net/DiskIO/Temps/TCP）只整体换引用，不再被元素级改写。
	if a.LastMetric != nil {
		mc := *a.LastMetric
		cp.LastMetric = &mc
	}
	if a.Alerts != nil {
		cp.Alerts = make([]*Alert, len(a.Alerts))
		for i, e := range a.Alerts {
			if e == nil {
				continue
			}
			ec := *e
			cp.Alerts[i] = &ec
		}
	}
	if a.Asset != nil {
		ac := *a.Asset
		cp.Asset = &ac
	}
	if a.AlertRule != nil {
		rc := *a.AlertRule
		cp.AlertRule = &rc
	}
	if a.HBHistory != nil {
		cp.HBHistory = append([]int64(nil), a.HBHistory...)
	}
	if a.LatencyHist != nil {
		cp.LatencyHist = append([]float64(nil), a.LatencyHist...)
	}
	if a.NetRxHist != nil {
		cp.NetRxHist = append([]float64(nil), a.NetRxHist...)
	}
	if a.NetTxHist != nil {
		cp.NetTxHist = append([]float64(nil), a.NetTxHist...)
	}
	return &cp
}

func (s *Store) ListAgents() []*Agent {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	out := make([]*Agent, 0, len(s.agents))
	for _, a := range s.agents {
		out = append(out, cloneAgent(a))
	}
	return out
}

func (s *Store) GetAgent(id string) (*Agent, bool) {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	a, ok := s.agents[id]
	if !ok {
		return nil, false
	}
	return cloneAgent(a), true
}

// Series 返回主机秒级时序环的 5 字段摘要视图（/metrics 兼容形状：
// sparkline 与降级面板消费）。环内存的是全量快照，这里做旧视图投影，
// JSON 形状不变（timestamp 毫秒 + cpu/mem/disk/load1）。
func (s *Store) Series(agentID string) []MetricPoint {
	s.seriesMu.RLock()
	defer s.seriesMu.RUnlock()
	arr := s.series[agentID]
	out := make([]MetricPoint, 0, len(arr))
	for _, p := range arr {
		out = append(out, MetricPoint{
			Timestamp: p.Timestamp, CPU: p.CPUPercent, Mem: p.MemPercent,
			Disk: p.DiskPercent, Load1: p.Load1,
		})
	}
	return out
}

// SeriesSince 返回时序环里 Timestamp >= from 的全量快照（实时视图
// 数据源）。agent 上报即写入，零落库延迟——VictoriaMetrics 摄入缓冲
// 对查询有几秒不可见（官方行为），实时曲线等不起，故 live 档由此
// 直出。快照是 append 时的拷贝，之后只读不改，可安全跨锁返回。
func (s *Store) SeriesSince(agentID string, from time.Time) []*proto.MetricsPayload {
	s.seriesMu.RLock()
	defer s.seriesMu.RUnlock()
	arr := s.series[agentID]
	floor := from.UnixMilli() // agent 上报毫秒墙钟（与 /metrics 一致）
	start := 0
	for start < len(arr) && arr[start].Timestamp < floor {
		start++
	}
	out := make([]*proto.MetricsPayload, len(arr)-start)
	copy(out, arr[start:])
	return out
}

func (s *Store) Logs(agentID string, limit int) []LogEntry {
	s.logsMu.RLock()
	defer s.logsMu.RUnlock()
	arr := s.logs[agentID]
	if limit > 0 && len(arr) > limit {
		arr = arr[len(arr)-limit:]
	}
	out := make([]LogEntry, len(arr))
	copy(out, arr)
	return out
}

// RecordLatency 记录一次 ping 往返延迟。
func (s *Store) RecordLatency(agentID string, ms float64) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	a.LatencyMs = ms
	a.LastPingAt = time.Now().UnixMilli()
	a.LatencyHist = append(a.LatencyHist, ms)
	if len(a.LatencyHist) > 60 {
		a.LatencyHist = a.LatencyHist[len(a.LatencyHist)-60:]
	}
}

// CacheResult 缓存系统管理查询结果。
func (s *Store) CacheResult(agentID, kind string, data json.RawMessage) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	now := time.Now().UnixMilli()
	switch kind {
	case "services":
		a.Services, a.ServicesAt = data, now
	case "pkg":
		a.PkgUpdates, a.PkgAt = data, now
	case "security":
		a.Security, a.SecurityAt = data, now
	}
}

// CacheCrashLog 缓存最近一次宕机采集结果（匹配与 AI 分析复用；agent 离线回看）。
// 开启持久化后同步落盘：采集本身是分钟级低频操作，写一个小文件的代价可忽略。
func (s *Store) CacheCrashLog(agentID string, data json.RawMessage) {
	s.agentsMu.Lock()
	a, ok := s.agents[agentID]
	if ok {
		a.CrashLog = data
		a.CrashLogAt = time.Now().UnixMilli()
	}
	s.agentsMu.Unlock()
	if ok {
		s.saveCrashCache()
	}
}

// crashCacheEntry crash_cache.json 的落盘形态（compact JSON，大包不用缩进）。
type crashCacheEntry struct {
	AgentID string          `json:"agent_id"`
	Data    json.RawMessage `json:"data"`
	At      int64           `json:"at"` // UnixMilli
}

// EnableCrashPersist 开启宕机采集缓存持久化并恢复历史缓存。
// 需在 Persister.Load 之后调用：恢复只回填已在内存中的主机记录
// （持久化记录此时已建好），采集是批准后行为，不存在"缓存先于记录"。
func (s *Store) EnableCrashPersist(path string) error {
	s.crashPath = path
	return s.loadCrashCache()
}

func (s *Store) loadCrashCache() error {
	data, err := os.ReadFile(s.crashPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var list []crashCacheEntry
	if err := json.Unmarshal(data, &list); err != nil {
		// 损坏降级：挪走留证，空缓存继续（下次采集成功即重建）
		_ = os.Rename(s.crashPath, s.crashPath+".corrupt")
		return nil
	}
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	for _, e := range list {
		if a, ok := s.agents[e.AgentID]; ok && len(e.Data) > 0 && e.At > 0 {
			a.CrashLog, a.CrashLogAt = e.Data, e.At
		}
	}
	return nil
}

func (s *Store) saveCrashCache() {
	if s.crashPath == "" {
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.agentsMu.RLock()
	list := make([]crashCacheEntry, 0, 8)
	for id, a := range s.agents {
		if len(a.CrashLog) > 0 {
			list = append(list, crashCacheEntry{AgentID: id, Data: a.CrashLog, At: a.CrashLogAt})
		}
	}
	s.agentsMu.RUnlock()
	if len(list) == 0 {
		return
	}
	data, err := json.Marshal(list)
	if err != nil {
		return
	}
	tmp := s.crashPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.crashPath)
}

// CachedCrashLog 取缓存的宕机采集结果（无缓存返回 nil,0）。
func (s *Store) CachedCrashLog(agentID string) (json.RawMessage, int64) {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	a, ok := s.agents[agentID]
	if !ok || len(a.CrashLog) == 0 {
		return nil, 0
	}
	return a.CrashLog, a.CrashLogAt
}

func (s *Store) LogStats(agentID string) map[string]int {
	s.logsMu.RLock()
	defer s.logsMu.RUnlock()
	out := map[string]int{"debug": 0, "info": 0, "warn": 0, "error": 0, "total": 0}
	for _, e := range s.logs[agentID] {
		out["total"]++
		if _, ok := out[e.Level]; ok {
			out[e.Level]++
		}
	}
	return out
}

// SearchLogs 按关键字与级别过滤。
func (s *Store) SearchLogs(agentID, keyword, level string, limit int) []LogEntry {
	s.logsMu.RLock()
	defer s.logsMu.RUnlock()
	arr := s.logs[agentID]
	out := make([]LogEntry, 0, limit)
	for i := len(arr) - 1; i >= 0 && len(out) < limit; i-- {
		e := arr[i]
		if level != "" && e.Level != level {
			continue
		}
		if keyword != "" && !containsFold(e.Message, keyword) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func containsFold(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	ls, lsub := []rune(s), []rune(sub)
	for i := 0; i+len(lsub) <= len(ls); i++ {
		match := true
		for j := range lsub {
			if unicodeLower(ls[i+j]) != unicodeLower(lsub[j]) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func unicodeLower(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + 32
	}
	return r
}

// RecordNet 记录一次网络指标采样（速率由调用方计算）。
func (s *Store) RecordNet(agentID string, rxRate, txRate float64, conns int, ifaces json.RawMessage) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	applyNetRatesLocked(a, rxRate, txRate, conns)
	a.NetIfaces = ifaces
}

// netTCPConns 报文里的 TCP 状态缺省时返回 -1（保留存量连接数——
// 仅流量不带 TCP 的报文不应当把连接数清零）。
func netTCPConns(m *proto.MetricsPayload) int {
	if m.TCP != nil {
		return m.TCP.Total
	}
	return -1
}

// applyNetRatesLocked 喂活速率/连接数（调用方须持 agentsMu）。
// conns<0 = 未携带，保留存量。速率历史环形 120 点：fast 1s 节奏下
// 约 2 分钟窗口，列表卡片流量曲线随之变成秒级活数据。
func applyNetRatesLocked(a *Agent, rxRate, txRate float64, conns int) {
	a.NetRxRate = rxRate
	a.NetTxRate = txRate
	if conns >= 0 {
		a.NetConns = conns
	}
	a.NetAt = time.Now().UnixMilli()
	a.NetRxHist = append(a.NetRxHist, rxRate)
	a.NetTxHist = append(a.NetTxHist, txRate)
	if len(a.NetRxHist) > 120 {
		a.NetRxHist = a.NetRxHist[len(a.NetRxHist)-120:]
		a.NetTxHist = a.NetTxHist[len(a.NetTxHist)-120:]
	}
}

// Alert 客户端告警
type Alert struct {
	ID         string `json:"id"`
	AgentID    string `json:"agent_id"`
	Kind       string `json:"kind"`
	Level      string `json:"level"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	CreatedAt  int64  `json:"created_at"`
	Resolved   bool   `json:"resolved"`
	ResolvedAt int64  `json:"resolved_at,omitempty"`
}

// OfflineEvent 离线事件记录
type OfflineEvent struct {
	AgentID   string `json:"agent_id"`
	Hostname  string `json:"hostname"`
	At        int64  `json:"at"`
	LastSeen  int64  `json:"last_seen"`
	DurationS int64  `json:"duration_s,omitempty"`
}

func (s *Store) SetApproval(agentID, state, serverID string) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	a.Approval = state
	if state == "approved" {
		a.BoundServerID = serverID
		a.ApprovedAt = time.Now().UnixMilli()
	}
}

func (s *Store) ApprovalOf(agentID string) string {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	if a, ok := s.agents[agentID]; ok {
		return a.Approval
	}
	return ""
}

// AgentByMachineID 按主机唯一标识查已知主机记录（同一台机器改名/重装
// agent 后重连时据此继承既有状态）。未找到返回 ok=false。
func (s *Store) AgentByMachineID(machineID string) (*Agent, bool) {
	if machineID == "" {
		return nil, false
	}
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	for _, a := range s.agents {
		if a.MachineID == machineID {
			return cloneAgent(a), true
		}
	}
	return nil, false
}

// ResolveApproval 解析主机接入状态（machineid 为主机唯一标识）：
//  1. agent_id 或 machineid 命中删除黑名单 → rejected（删除的主机
//     不因改名/重装复活）
//  2. agent_id 已有明确决策（approved/rejected）→ 沿用。仅 pending
//     不是决策——局域网发现广播会预创建 pending 记录，若据此短路，
//     同一台机器改名重连会被发现记录卡在待批准，无法按 machineid
//     继承
//  3. agent_id 未知/未决策但 machineid 命中已决策主机 → 继承该主机
//     状态（同一台机器改名重连身份不变）
//  4. 均未决策 → ""（待批准）
func (s *Store) ResolveApproval(agentID, machineID string) string {
	if s.IsTombstoned(agentID) || s.IsMachineTombstoned(machineID) {
		return "rejected"
	}
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	if a, ok := s.agents[agentID]; ok &&
		(a.Approval == "approved" || a.Approval == "rejected") {
		return a.Approval
	}
	if machineID != "" {
		// 只继承已决策状态：pending 记录（发现预创建/待审）不参与，
		// 避免扫描顺序导致结果不稳定
		for _, a := range s.agents {
			if a.MachineID == machineID &&
				(a.Approval == "approved" || a.Approval == "rejected") {
				return a.Approval
			}
		}
	}
	return ""
}

func (s *Store) AddOfflineEvent(agentID string) *OfflineEvent {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return nil
	}
	a.OfflineAt = time.Now().UnixMilli()
	a.OfflineCount++
	a.Online = false
	// 掉线时刻/计数即落盘（与 SetOnline 转变触发同一原因）：掉线后的
	// 静默期重启不得丢掉「几点掉的线」——那是离线主机重启后仅存的
	// 时间锚点。
	if s.OnPersist != nil {
		s.OnPersist()
	}
	return &OfflineEvent{
		AgentID:  agentID,
		Hostname: a.Hostname,
		At:       a.OfflineAt,
		LastSeen: a.LastSeen.UnixMilli(),
	}
}

// AlertRule 主机级告警规则（主机详情「告警」功能配置；持久化随 PersistRecord）。
// 零值字段在消费侧回退默认（DefaultAlertRule），允许只改个别项。
//   - 流量告警：接收/发送任一方向速率超阈值并持续 TrafficSec 秒 → net_spike
//   - SSH 登录告警：SSHWindowSec 窗口内失败累计达 SSHFailLimit → ssh_brute；
//     SSHNotifyLogin 开启时每次成功登录额外产生一条事件型告警（ssh_login）
type AlertRule struct {
	TrafficEnabled bool    `json:"traffic_enabled"`
	TrafficRxBps   float64 `json:"traffic_rx_bps"` // 接收阈值 B/s
	TrafficTxBps   float64 `json:"traffic_tx_bps"` // 发送阈值 B/s
	TrafficSec     int     `json:"traffic_sec"`    // 持续秒数（防毛刺）
	SSHEnabled     bool    `json:"ssh_enabled"`
	SSHFailLimit   int     `json:"ssh_fail_limit"` // 窗口内失败次数阈值
	SSHWindowSec   int     `json:"ssh_window_sec"` // 失败统计窗口
	SSHNotifyLogin bool    `json:"ssh_notify_login"`
}

// DefaultAlertRule 未配置主机的默认规则：SSH 失败告警默认开启（延续
// 内置阈值 20 次/60 秒的既有行为），流量规则默认关（引擎的全局兜底
// 检查仍覆盖），成功登录通知默认关（按需开启）。
func DefaultAlertRule() *AlertRule {
	return &AlertRule{
		TrafficRxBps: 50 * 1024 * 1024,
		TrafficTxBps: 50 * 1024 * 1024,
		TrafficSec:   30,
		SSHEnabled:   true,
		SSHFailLimit: 20,
		SSHWindowSec: 60,
	}
}

// EffectiveAlertRule 取主机生效规则：未配置时用默认值副本。
func EffectiveAlertRule(a *Agent) *AlertRule {
	if a.AlertRule != nil {
		return a.AlertRule
	}
	return DefaultAlertRule()
}

// SetAlertRule 设置主机告警规则（整体替换），变更后触发持久化。
func (s *Store) SetAlertRule(agentID string, rule *AlertRule) bool {
	if rule == nil {
		return false
	}
	s.agentsMu.Lock()
	a, ok := s.agents[agentID]
	if ok {
		a.AlertRule = rule
	}
	if ok && s.OnPersist != nil {
		s.OnPersist()
	}
	s.agentsMu.Unlock()
	return ok
}

// alertEventKinds 事件型告警：不按 kind 合并（每次触发都是独立条目，
// 各自单独解决/确认），与状态型告警（同 kind 原地更新直至恢复）相对。
var alertEventKinds = map[string]bool{"ssh_login": true}

func (s *Store) AddAlert(al *Alert) bool {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[al.AgentID]
	if !ok {
		return false
	}
	if !alertEventKinds[al.Kind] {
		for _, e := range a.Alerts {
			if e.Kind == al.Kind && !e.Resolved {
				e.Detail = al.Detail
				e.Level = al.Level
				e.CreatedAt = al.CreatedAt
				return false
			}
		}
	}
	a.Alerts = append(a.Alerts, al)
	trimAlertsLocked(a)
	// 新增告警触发落盘（OnPersist→SaveAsync 非阻塞）：未解决告警随后
	// 随状态快照持久化，重启不再无声消警。合并分支不触发——状态型告警
	// 按心跳重复触发，逐次落盘只有写放大；重启最多回看一条旧 Detail，
	// 解决态由 Resolve 路径持久化兜底。
	if s.OnPersist != nil {
		s.OnPersist()
	}
	return true
}

// maxAgentAlerts 每台主机的告警环上限（展示窗口，含已解决历史）。
const maxAgentAlerts = 50

// trimAlertsLocked 告警环裁剪（调用方须持 agentsMu）。事件型告警逐次
// 生成（ssh_login 每次登录一条），若按「盲切尾部」裁剪，单 kind 洪泛
// （脚本化登录的主机开启逐次通知）会逐出其他 kind 的全部条目：面板按
// kind 前缀过滤（net_* / ssh_*），受挤 kind 的历史假性清空，活动告警
// 的可见性一并丢失。改为逐出「持有条目最多的 kind」的最旧一条：洪泛
// kind 只让位自己的槽位，任何 kind 的最新条目都不会被别的 kind 洪泛
// 挤出；单 kind 时退化为旧的逐条淘汰语义。恢复态可能带出超上限的旧
// 环（旧版本数据），循环一次收敛到位。
func trimAlertsLocked(a *Agent) {
	for len(a.Alerts) > maxAgentAlerts {
		count := map[string]int{}
		for _, e := range a.Alerts {
			count[e.Kind]++
		}
		maxKind, maxN := "", -1
		for k, n := range count {
			if n > maxN {
				maxKind, maxN = k, n
			}
		}
		for i, e := range a.Alerts {
			if e.Kind == maxKind {
				a.Alerts = append(a.Alerts[:i], a.Alerts[i+1:]...)
				break
			}
		}
	}
}

// IsEventAlert 事件型告警：不按 kind 合并（每次触发都是独立条目），
// 服务逐条确认。Exported：monitor/httpapi 与前端约定共用。
func IsEventAlert(kind string) bool { return alertEventKinds[kind] }

// ResolveAlertByID 按告警 ID 解决（事件型告警逐条确认用）；// kind 级解决见 ResolveAlert（状态型告警恢复用）。
func (s *Store) ResolveAlertByID(agentID, alertID string) bool {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return false
	}
	for _, al := range a.Alerts {
		if al.ID == alertID && !al.Resolved {
			al.Resolved = true
			al.ResolvedAt = time.Now().UnixMilli()
			// 解决即落盘（防重启幽灵复活，见 ResolveAlert 同注释）
			if s.OnPersist != nil {
				s.OnPersist()
			}
			return true
		}
	}
	return false
}

func (s *Store) ResolveAlert(agentID, kind string) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	now := time.Now().UnixMilli()
	resolved := false
	for _, al := range a.Alerts {
		if al.Kind == kind && !al.Resolved {
			al.Resolved = true
			al.ResolvedAt = now
			resolved = true
		}
	}
	// 解决即落盘：否则重启后已解决告警按上次快照「复活」为未解决
	// （幽灵告警）。空转（无匹配未解决项）不触发。
	if resolved && s.OnPersist != nil {
		s.OnPersist()
	}
}

func (s *Store) AllAlerts(includeResolved bool) []*Alert {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	out := []*Alert{}
	for _, a := range s.agents {
		for _, al := range a.Alerts {
			if !includeResolved && al.Resolved {
				continue
			}
			cp := *al
			out = append(out, &cp)
		}
	}
	return out
}

func (s *Store) ResolveAllAlerts(agentID string) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	now := time.Now().UnixMilli()
	resolved := false
	for _, al := range a.Alerts {
		if !al.Resolved {
			al.Resolved = true
			al.ResolvedAt = now
			resolved = true
		}
	}
	// 解决即落盘（与 ResolveAlert/ResolveAlertByID 同纪律）：否则重启后
	// 已解决告警按上次快照「复活」为未解决（幽灵告警）。空转（无未解决
	// 项）不触发。
	if resolved && s.OnPersist != nil {
		s.OnPersist()
	}
}

// OfflineCountOf 查询某 agent 的离线次数
func (s *Store) OfflineCountOf(agentID string) int {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	if a, ok := s.agents[agentID]; ok {
		return a.OfflineCount
	}
	return 0
}

// SetSystemInfo 握手时写入系统信息
func (s *Store) SetSystemInfo(agentID, osVersion, kernel string, diskTotal, diskUsed uint64, diskPct float64) {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return
	}
	a.OSVersion = osVersion
	a.Kernel = kernel
	a.DiskTotalKB = diskTotal
	a.DiskUsedKB = diskUsed
	a.DiskPercent = diskPct
}

// UninstallRequest 卸载审批请求
type UninstallRequest struct {
	AgentID   string `json:"agent_id"`
	Hostname  string `json:"hostname"`
	Reason    string `json:"reason"`
	At        int64  `json:"at"`
	Approved  bool   `json:"approved"`
	DecidedAt int64  `json:"decided_at,omitempty"`
	DecidedBy string `json:"decided_by,omitempty"`
}

// AddUninstallRequest 记录/覆盖一条卸载请求
func (s *Store) AddUninstallRequest(r *UninstallRequest) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	s.uninstallReq[r.AgentID] = r
}

// DecideUninstall 审批卸载
func (s *Store) DecideUninstall(agentID string, approved bool, by string) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if r, ok := s.uninstallReq[agentID]; ok {
		r.Approved = approved
		r.DecidedAt = time.Now().UnixMilli()
		r.DecidedBy = by
	}
}

// GetUninstallRequest 查询
func (s *Store) GetUninstallRequest(agentID string) (*UninstallRequest, bool) {
	s.reqMu.RLock()
	defer s.reqMu.RUnlock()
	r, ok := s.uninstallReq[agentID]
	if !ok {
		return nil, false
	}
	cp := *r
	return &cp, true
}

// ListUninstallRequests 列表
func (s *Store) ListUninstallRequests() []*UninstallRequest {
	s.reqMu.RLock()
	defer s.reqMu.RUnlock()
	out := make([]*UninstallRequest, 0, len(s.uninstallReq))
	for _, r := range s.uninstallReq {
		cp := *r
		out = append(out, &cp)
	}
	return out
}

// RemoveAgent 移除主机（卸载批准后清理 / 管理员删除离线主机）。
// 删除在内存中总是完成（本会话内黑名单立即生效）；返回的错误是黑名单
// 落盘失败——调用方不报告的话，重启后已删主机重新注册即可复活，而管理
// 员以为删除早已生效。
func (s *Store) RemoveAgent(agentID string) error {
	s.agentsMu.Lock()
	// 机器维度黑名单需要 machineid：先取出再删记录
	mid := ""
	if a, ok := s.agents[agentID]; ok {
		mid = a.MachineID
	}
	delete(s.agents, agentID)
	if mid != "" {
		// 同一台机器可能有多条记录（改名重连后旧名记录仍在）：
		// 仅当被删记录是该 machineid 的最后一条时才拉黑机器维度，
		// 否则删除闲置旧名会误杀同机在线的新名记录
		for _, a := range s.agents {
			if a.MachineID == mid {
				mid = ""
				break
			}
		}
	}
	s.agentsMu.Unlock()

	// series/logs 各归各锁（Store 头注释的分锁纪律同样约束删除）：
	// delete 也是对 map 的写——与 UpdateMetrics 的 seriesMu 追加、
	// AddLog 的 logsMu 追加并发时，只持 agentsMu 的裸 delete 与
	// 持锁 append 同写一张 map，race 检测必报，运气差时直接
	// "concurrent map writes" 崩掉整个进程。卸载路径的 RemoveAgent
	// 与在线上报天然并发（2.5s 宽限 goroutine vs 1s 指标节奏）。
	s.seriesMu.Lock()
	delete(s.series, agentID)
	s.seriesMu.Unlock()

	s.logsMu.Lock()
	delete(s.logs, agentID)
	s.logsMu.Unlock()

	// 加入黑名单：该主机重新连接/被发现时拒绝注册，防止删除后重出现。
	// 同时以 machineid 维度拉黑——同一台机器改名/重装 agent 重连同样拒绝
	s.tombMu.Lock()
	s.tombstones[agentID] = true
	if mid != "" {
		s.tombstones[machineTombKey(mid)] = true
	}
	s.tombMu.Unlock()
	return s.saveTombstones()
}

// SetAgentRemark 设置/清除主机备注名，返回是否存在该 agent
func (s *Store) SetAgentRemark(agentID, remark string) bool {
	s.agentsMu.Lock()
	defer s.agentsMu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return false
	}
	a.Remark = remark
	// 备注是用户维护数据（OnPersist 文档明列"资产/备注"），与 SetAsset
	// 同样变更即异步落盘：离线主机设备注后没有指标/告警/资产写入会再
	// 顺带触发保存，此前漏了触发——静默期一次重启备注即丢。
	if s.OnPersist != nil {
		go s.OnPersist()
	}
	return true
}

// SetAsset 更新主机 CMDB 资产信息（整体替换；调用方负责合并与校验），变更后触发持久化
func (s *Store) SetAsset(agentID string, asset *AssetInfo) bool {
	s.agentsMu.Lock()
	a, ok := s.agents[agentID]
	if ok {
		a.Asset = asset
	}
	if ok && s.OnPersist != nil {
		go s.OnPersist()
	}
	s.agentsMu.Unlock()
	return ok
}

// GetAsset 读取主机资产信息副本（不存在返回 nil）
func (s *Store) GetAsset(agentID string) *AssetInfo {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	if a, ok := s.agents[agentID]; ok && a.Asset != nil {
		cp := *a.Asset
		return &cp
	}
	return nil
}

// ClearOrgRefs 清理所有资产中对指定部门的归属引用（删除部门时调用）
func (s *Store) ClearOrgRefs(orgID string) int {
	s.agentsMu.Lock()
	n := 0
	for _, a := range s.agents {
		if a.Asset != nil && a.Asset.OrgID == orgID {
			a.Asset.OrgID = ""
			n++
		}
	}
	if n > 0 && s.OnPersist != nil {
		go s.OnPersist()
	}
	s.agentsMu.Unlock()
	return n
}

// ClearAssetOwner 清理所有资产中对指定账户的责任人引用（删除账户时调用）。
// 责任人清空后按 assetOwner 语义回落默认 admin——否则资产悬挂已删用户名，
// 同名新账户重建时会静默继承全部"遗产"资产。与 ClearOrgRefs 对称。
func (s *Store) ClearAssetOwner(username string) int {
	s.agentsMu.Lock()
	n := 0
	for _, a := range s.agents {
		if a.Asset != nil && a.Asset.Owner == username {
			a.Asset.Owner = ""
			n++
		}
	}
	if n > 0 && s.OnPersist != nil {
		go s.OnPersist()
	}
	s.agentsMu.Unlock()
	return n
}

// IsTombstoned 检查主机是否已被管理员删除（黑名单）
func (s *Store) IsTombstoned(agentID string) bool {
	s.tombMu.RLock()
	defer s.tombMu.RUnlock()
	return s.tombstones[agentID]
}
