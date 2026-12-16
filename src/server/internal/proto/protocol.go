package proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const Version = 1
const MaxMessageSize = 32 << 20

const (
	MsgRegister       = "register"
	MsgHeartbeat      = "heartbeat"
	MsgMetrics        = "metrics"
	MsgLog            = "log"
	MsgTerminalOpen   = "terminal_open"
	MsgTerminalInput  = "terminal_input"
	MsgTerminalOutput = "terminal_output"
	MsgTerminalClose  = "terminal_close"
	MsgConfigGet      = "config_get"
	MsgConfigSet      = "config_set"
	MsgFileList       = "file_list"
	MsgFileRead       = "file_read"
	MsgFileWrite      = "file_write"
	MsgFileDelete     = "file_delete"
	MsgFileRename     = "file_rename"
	MsgFileMkdir      = "file_mkdir"
	MsgAck            = "ack"
	MsgError          = "error"
	MsgDiscover       = "discover"       // agent 广播发现
	MsgDiscoverReply  = "discover_reply" // server 回应发现
	// 系统服务管理
	MsgServiceList   = "service_list"
	MsgServiceAction = "service_action"
	// 软件包管理
	MsgPkgUpdates = "pkg_updates"
	MsgPkgUpgrade = "pkg_upgrade"
	MsgPkgHistory = "pkg_history"
	// 安全管理
	MsgSecurityAudit = "security_audit"
	// 延迟测量
	MsgPing = "ping"
	MsgPong = "pong"
	// 系统账户管理
	MsgSysUserList   = "sys_user_list"
	MsgSysUserPasswd = "sys_user_passwd"
	MsgSysUserLock   = "sys_user_lock"
	// 系统日志
	MsgSysLog = "sys_log"
	// 网络监控
	MsgNetTraffic = "net_traffic"
	MsgNetConn    = "net_conn"
	// 远程命令
	MsgCmdExec = "cmd_exec"
	// 批准制握手
	MsgHandshakeReq = "handshake_req"
	MsgHandshakeAck = "handshake_ack"
	MsgOffline      = "offline"
	// 定时任务
	MsgTaskRun    = "task_run"
	MsgTaskResult = "task_result"
	// 异常上报
	MsgAnomaly = "anomaly"
	// 端口转发
	MsgPortForwardOpen  = "pf_open"
	MsgPortForwardClose = "pf_close"
	MsgPortForwardData  = "pf_data"
	// 远程升级 / 卸载
	MsgUpgrade   = "upgrade"
	MsgUninstall = "uninstall"
	// 硬件信息与磁盘 IO
	MsgHardware = "hardware"
	MsgDiskIO   = "disk_io"
	// 磁盘 SMART 原始数据（agent 上报，服务端解析）
	MsgDiskSmart = "disk_smart"

	// ---- 登录 / 重启日志 ----

	MsgLoginLog  = "login_log"
	MsgRebootLog = "reboot_log"

	// ---- 认证 / 内核 / 定时任务 / 软件包日志 ----

	MsgAuthLog   = "auth_log"
	MsgKernelLog = "kernel_log"
	MsgCronLog   = "cron_log"
	MsgPkgLog    = "pkg_log"
	// 宕机分析：崩溃 dmesg 与 Call Trace 采集
	MsgCrashLog = "crash_log"
	// Docker 管理
	MsgDockerList    = "docker_list"
	MsgDockerAction  = "docker_action"
	MsgDockerLogs    = "docker_logs"
	MsgDockerImages  = "docker_images"
	MsgDockerInspect = "docker_inspect"
	MsgDockerCreate  = "docker_create"
	MsgDockerCompose = "docker_compose"

	// 虚拟机管理（libvirt）
	MsgLibvirtList   = "libvirt_list"
	MsgLibvirtInfo   = "libvirt_info"
	MsgLibvirtAction = "libvirt_action"

	// CTForge eBPF 框架桥接消息
	MsgCtfLsmod  = "ctf_lsmod"
	MsgCtfInsmod = "ctf_insmod"
	MsgCtfRmmod  = "ctf_rmmod"
	MsgCtfMod    = "ctf_mod"
	MsgCtfStatus = "ctf_status"
	MsgCtfShow   = "ctf_show"   // payload_dir 全量模块目录（name/loaded/path）
	MsgCtfEvents = "ctf_events" // 事件收集器状态
	MsgCtfTtl    = "ctf_ttl"    // 限时规则（list/apply/cancel）
	// ctforged 守护进程状态上报
	MsgCtfDaemon = "ctf_daemon"
)

type Message struct {
	ID        string          `json:"id,omitempty"`
	Type      string          `json:"type"`
	Version   int             `json:"version,omitempty"`
	AgentID   string          `json:"agent_id,omitempty"`
	Token     string          `json:"token,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

type RegisterPayload struct {
	AgentID   string `json:"agent_id"`
	MachineID string `json:"machineid,omitempty"` // 主机唯一标识（机器级，重装/改名不变）
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	IP        string `json:"ip"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Version   string `json:"version"`
}

// DiscoverPayload 是 agent 广播的发现消息
// agent 通过 UDP 广播到局域网，server 收到后记录
// 并可通过 HTTP API 触发主动连接（server→agent 反向连接暂不实现，
// 本期 agent 仍然主动连 server，discover 仅用于在控制台展示"有哪些 agent 在线"）
type DiscoverPayload struct {
	AgentID     string  `json:"agent_id"`
	Name        string  `json:"name"`
	Hostname    string  `json:"hostname"`
	IP          string  `json:"ip"`
	OS          string  `json:"os"`
	OSVersion   string  `json:"os_version,omitempty"`
	Kernel      string  `json:"kernel,omitempty"`
	Arch        string  `json:"arch"`
	Version     string  `json:"version"`
	DiskPercent float64 `json:"disk_percent,omitempty"`
	Port        int     `json:"port"` // agent 控制通道端口（备用）
}

// MetricsClass 分级上报的 class 标记值（见 MetricsPayload.Class）
const (
	MetricsClassFast = "fast" // 1s：cpu/mem/swap + net/disk_io/tcp
	MetricsClassTemp = "temp" // 5s：hwmon 温度
	MetricsClassDisk = "disk" // 30s：磁盘容量使用率
	MetricsClassHost = "host" // 60s：uptime/load/procs
)

type MetricsPayload struct {
	Timestamp int64 `json:"timestamp"`
	// Class 分级上报标记（v2 agent）：fast/temp/disk/host 四级频率各自独立上报，
	// 每级报文只携带本级字段的最新值，未携带字段为零值。
	// 空 = 旧版全量报文（所有字段一次上报），服务端按全量处理。
	Class          string        `json:"class,omitempty"`
	UptimeSec      uint64        `json:"uptime_sec"`
	CPUPercent     float64       `json:"cpu_percent"`
	CPUStealPct    float64       `json:"cpu_steal_percent,omitempty"` // 虚机被宿主偷走的时间占比
	Load1          float64       `json:"load1"`
	Load5          float64       `json:"load5"`
	Load15         float64       `json:"load15"`
	MemTotalKB     uint64        `json:"mem_total_kb"`
	MemUsedKB      uint64        `json:"mem_used_kb"`
	MemPercent     float64       `json:"mem_percent"`
	MemAvailableKB uint64        `json:"mem_available_kb,omitempty"` // 可用内存（权威值）
	MemCachedKB    uint64        `json:"mem_cached_kb,omitempty"`
	MemBuffersKB   uint64        `json:"mem_buffers_kb,omitempty"`
	SwapTotalKB    uint64        `json:"swap_total_kb"`
	SwapUsedKB     uint64        `json:"swap_used_kb"`
	SwapPercent    float64       `json:"swap_percent,omitempty"` // swap 使用率（内存压力领先指标）
	DiskTotalKB    uint64        `json:"disk_total_kb"`
	DiskUsedKB     uint64        `json:"disk_used_kb"`
	DiskPercent    float64       `json:"disk_percent"`
	Net            []NetRateItem `json:"net,omitempty"`     // 周期扩展：网卡速率
	DiskIO         []DiskIOItem  `json:"disk_io,omitempty"` // 周期扩展：磁盘 IO（独立基线）
	TCP            *TCPStates    `json:"tcp,omitempty"`     // 周期扩展：TCP 连接状态计数
	Temps          []TempItem    `json:"temps,omitempty"`   // 周期扩展：hwmon 温度
	Procs          int           `json:"procs"`
}

// NetRateItem 网卡速率（agent 差分窗口内的 bytes/s）
type NetRateItem struct {
	Name  string  `json:"name"`
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
}

// DiskIOItem 物理盘 IO（agent 按上次采样间隔差分）
type DiskIOItem struct {
	Name      string  `json:"name"`
	ReadKbps  float64 `json:"read_kbps"`
	WriteKbps float64 `json:"write_kbps"`
	ReadIops  float64 `json:"read_iops"`
	WriteIops float64 `json:"write_iops"`
	UtilPct   float64 `json:"util_pct"`
}

// TCPStates socket 状态聚合（ss/netstat 输出）
type TCPStates struct {
	Total       int `json:"total"`
	Established int `json:"established"`
	TimeWait    int `json:"time_wait"`
	CloseWait   int `json:"close_wait"`
	Listen      int `json:"listen"`
	SynRecv     int `json:"syn_recv"`
	SynSent     int `json:"syn_sent"`
}

// TempItem hwmon 传感器读数
type TempItem struct {
	Name      string  `json:"name"`
	Label     string  `json:"label,omitempty"`
	TempIndex int     `json:"temp_index"`
	Celsius   float64 `json:"celsius"`
}

type HeartbeatPayload struct {
	Timestamp   int64   `json:"timestamp"`
	UptimeSec   uint64  `json:"uptime_sec"`
	IP          string  `json:"ip,omitempty"` // agent 自报对外地址：部署侧 NAT/docker 网关改写来源地址时以自报为准；老 agent 不带则空
	Load1       float64 `json:"load1"`
	MemPercent  float64 `json:"mem_percent"`
	DiskPercent float64 `json:"disk_percent"`
}

type LogPayload struct {
	Timestamp int64  `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

type AckPayload struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

type ErrorPayload struct {
	Error string `json:"error"`
}

type TerminalOpenPayload struct {
	Cols  int    `json:"cols,omitempty"`
	Rows  int    `json:"rows,omitempty"`
	Shell string `json:"shell,omitempty"`
}

type TerminalInputPayload struct {
	DataBase64 string `json:"data_base64"`
}

type TerminalOutputPayload struct {
	DataBase64 string `json:"data_base64"`
	Closed     bool   `json:"closed,omitempty"`
}

type ConfigKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type ConfigGetResult struct {
	Config map[string]string `json:"config"`
}

type FileListPayload struct {
	Path string `json:"path"`
}

type FileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime int64  `json:"mod_time"`
}

type FileListResult struct {
	Path  string      `json:"path"`
	Files []FileEntry `json:"files"`
}

type FileReadPayload struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset,omitempty"`
	Limit  int64  `json:"limit,omitempty"`
}

type FileReadResult struct {
	Path          string `json:"path"`
	Size          int64  `json:"size"`
	ContentBase64 string `json:"content_base64"`
	Truncated     bool   `json:"truncated"`
}

type FileWritePayload struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
	Append        bool   `json:"append,omitempty"`
}

type FilePathPayload struct {
	Path string `json:"path"`
}

type FileRenamePayload struct {
	From string `json:"from"`
	To   string `json:"to"`
}

func Encode(w io.Writer, m *Message) error {
	if m.Version == 0 {
		m.Version = Version
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxMessageSize {
		return fmt.Errorf("message too large: %d", len(b))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func Decode(r io.Reader) (*Message, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxMessageSize {
		return nil, fmt.Errorf("invalid message size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	var m Message
	if err := json.Unmarshal(buf, &m); err != nil {
		return nil, err
	}
	if m.Type == "" {
		return nil, errors.New("empty message type")
	}
	return &m, nil
}

func MustPayload(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func DecodePayload[T any](m *Message, out *T) error {
	if len(m.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(m.Payload, out)
}

// ---- 系统服务管理 ----

type ServiceListPayload struct {
	Filter string `json:"filter,omitempty"`
}

type ServiceEntry struct {
	Name        string `json:"name"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
	Enabled     string `json:"enabled"`
}

type ServiceListResult struct {
	Services []ServiceEntry `json:"services"`
}

type ServiceActionPayload struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// ---- 软件包管理 ----

type PkgEntry struct {
	Name    string `json:"name"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	Update  string `json:"update"`
	Repo    string `json:"repo"`
}

type PkgUpdatesResult struct {
	Manager string     `json:"manager"`
	Count   int        `json:"count"`
	Updates []PkgEntry `json:"updates"`
}

type PkgUpgradePayload struct {
	Packages []string `json:"packages,omitempty"`
}

type PkgUpgradeResult struct {
	OK      bool   `json:"ok"`
	Output  string `json:"output"`
	Message string `json:"message"`
}

type PkgHistoryEntry struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Action  string `json:"action"`
	Package string `json:"package"`
}

type PkgHistoryResult struct {
	Entries []PkgHistoryEntry `json:"entries"`
}

// ---- 安全审计 ----

type SecurityAuditResult struct {
	Firewall FirewallInfo `json:"firewall"`
	Ports    []PortInfo   `json:"ports"`
	SSH      SSHInfo      `json:"ssh"`
	Checks   []SecCheck   `json:"checks"`
}

type FirewallInfo struct {
	Active  bool     `json:"active"`
	Backend string   `json:"backend"`
	Zones   []string `json:"zones,omitempty"`
}

type PortInfo struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Process string `json:"process"`
	Address string `json:"address"`
}

type SSHInfo struct {
	Port            int  `json:"port"`
	PermitRootLogin bool `json:"permit_root_login"`
	PasswordAuth    bool `json:"password_auth"`
	PubkeyAuth      bool `json:"pubkey_auth"`
	MaxAuthTries    int  `json:"max_auth_tries"`
}

type SecCheck struct {
	Item    string `json:"item"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Suggest string `json:"suggest,omitempty"`
}

// ---- 延迟测量 ----

type PingPayload struct {
	Timestamp int64 `json:"timestamp"`
}

type PongPayload struct {
	Timestamp int64 `json:"timestamp"`
	AgentTime int64 `json:"agent_time"`
}

// ---- 系统账户管理 ----

type SysUserEntry struct {
	Username  string `json:"username"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	Home      string `json:"home"`
	Shell     string `json:"shell"`
	Locked    bool   `json:"locked"`
	LastLogin string `json:"last_login,omitempty"`
}

type SysUserListResult struct {
	Users []SysUserEntry `json:"users"`
}

type SysUserPasswdPayload struct {
	Username    string `json:"username"`
	NewPassword string `json:"new_password"`
}

type SysUserLockPayload struct {
	Username string `json:"username"`
	Lock     bool   `json:"lock"`
}

// ---- 系统日志 ----

type SysLogPayload struct {
	Source   string `json:"source,omitempty"`
	Priority string `json:"priority,omitempty"`
	Unit     string `json:"unit,omitempty"`
	Keyword  string `json:"keyword,omitempty"`
	Lines    int    `json:"lines,omitempty"`
}

type SysLogEntry struct {
	Timestamp int64  `json:"timestamp"`
	Priority  string `json:"priority"`
	Unit      string `json:"unit,omitempty"`
	Message   string `json:"message"`
}

type SysLogResult struct {
	Entries []SysLogEntry `json:"entries"`
	Total   int           `json:"total"`
}

// ---- 网络流量 ----

type NetInterfaceIO struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	RxErrs    uint64 `json:"rx_errs"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxPackets uint64 `json:"tx_packets"`
	TxErrs    uint64 `json:"tx_errs"`
	Up        bool   `json:"up"`
}

type NetTrafficResult struct {
	Timestamp  int64            `json:"timestamp"`
	Interfaces []NetInterfaceIO `json:"interfaces"`
}

// ---- 网络连接状态 ----

type NetRemoteEntry struct {
	Address string `json:"address"`
	Count   int    `json:"count"`
}

type NetProcessEntry struct {
	Name  string `json:"name"`
	PID   int    `json:"pid"`
	Count int    `json:"count"`
}

type NetConnResult struct {
	Timestamp    int64             `json:"timestamp"`
	TCPStates    map[string]int    `json:"tcp_states"`
	UDPCount     int               `json:"udp_count"`
	TotalTCP     int               `json:"total_tcp"`
	TopRemotes   []NetRemoteEntry  `json:"top_remotes"`
	TopProcesses []NetProcessEntry `json:"top_processes"`
}

// ---- 远程命令 ----

type CmdExecPayload struct {
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
	Shell      string `json:"shell,omitempty"`
}

type CmdExecResult struct {
	OK       bool   `json:"ok"`
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Duration int64  `json:"duration_ms"`
	TimedOut bool   `json:"timed_out"`
}

// ---- 批准制握手 ----

type HandshakeReqPayload struct {
	AgentID       string  `json:"agent_id"`
	MachineID     string  `json:"machineid,omitempty"` // 主机唯一标识（机器级，重装/改名不变）
	Name          string  `json:"name"`
	Hostname      string  `json:"hostname"`
	IP            string  `json:"ip"`
	OS            string  `json:"os"`
	OSVersion     string  `json:"os_version"`
	Kernel        string  `json:"kernel"`
	Arch          string  `json:"arch"`
	Version       string  `json:"version"`
	DiskTotalKB   uint64  `json:"disk_total_kb"`
	DiskUsedKB    uint64  `json:"disk_used_kb"`
	DiskPercent   float64 `json:"disk_percent"`
	BoundServerID string  `json:"bound_server_id,omitempty"`
}

type HandshakeAckPayload struct {
	Approved   bool   `json:"approved"`
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name"`
	ServerIP   string `json:"server_ip"`
	ServerPort int    `json:"server_port"`
	Message    string `json:"message,omitempty"`
	// 换绑提示：agent 自报绑定在其他服务端时置 true——旧版 agent
	// （仍做身份校验）据此覆盖本地绑定，无感迁移到本服务端
	Rebind bool `json:"rebind,omitempty"`
}

// ---- 定时任务 ----

type TaskRunPayload struct {
	TaskID     string `json:"task_id"`
	TaskName   string `json:"task_name"`
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

type TaskResultPayload struct {
	TaskID     string `json:"task_id"`
	OK         bool   `json:"ok"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Duration   int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
	ExecutedAt int64  `json:"executed_at"`
}

// ---- 异常上报 ----

type AnomalyPayload struct {
	Kind    string `json:"kind"`
	Level   string `json:"level"`
	Detail  string `json:"detail"`
	Metrics string `json:"metrics,omitempty"`
	// ssh_fail 聚合上报的补充结构：本轮新增失败次数与来源 IP 样本
	// （逗号分隔）。Count=0 表示本轮无新增（服务端忽略）。
	Count int    `json:"count,omitempty"`
	IPs   string `json:"ips,omitempty"`
}

// ---- 端口转发 ----

// PortForwardOpenPayload 服务端要求客户端把本地端口流量转发到服务端
type PortForwardOpenPayload struct {
	ForwardID  string `json:"forward_id"`
	TargetHost string `json:"target_host"`          // 服务端视角的目标（通常 127.0.0.1）
	TargetPort int    `json:"target_port"`          // 服务端监听端口
	LocalHost  string `json:"local_host,omitempty"` // 客户端侧目标主机（默认 127.0.0.1）
	LocalPort  int    `json:"local_port"`           // 客户端侧目标端口
}

type PortForwardDataPayload struct {
	ForwardID  string `json:"forward_id"`
	ConnID     string `json:"conn_id"`
	DataBase64 string `json:"data_base64"`
	Closed     bool   `json:"closed,omitempty"`
}

// ---- 远程升级 ----

type UpgradePayload struct {
	URL     string `json:"url"` // 新版本二进制下载地址
	SHA256  string `json:"sha256,omitempty"`
	Version string `json:"version"`
}

type UpgradeResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	Version string `json:"version"`
}

// ---- 硬件信息 ----

type HardwareResult struct {
	CPUModel    string        `json:"cpu_model"`
	CPUCores    int           `json:"cpu_cores"`
	CPUThreads  int           `json:"cpu_threads"`
	CPUMHz      float64       `json:"cpu_mhz,omitempty"`
	MemTotalKB  uint64        `json:"mem_total_kb"`
	SwapTotalKB uint64        `json:"swap_total_kb"`
	Disks       []DiskInfo    `json:"disks"`
	NetCards    []NetCardInfo `json:"net_cards"`
	// PCI/USB 不用 omitempty：老 agent 上报里没有这两个字段，解码为 nil，
	// 服务端原样输出 null——前端以 null=需升级、[]=已采集但无设备 区分。
	PCIDevs        []PCIItem `json:"pci"`
	USBDevs        []USBItem `json:"usb"`
	Virtualization string    `json:"virtualization,omitempty"`
	MachineID      string    `json:"machine_id,omitempty"`
	BIOSVendor     string    `json:"bios_vendor,omitempty"`
	BoardName      string    `json:"board_name,omitempty"`
}

type DiskInfo struct {
	Name    string  `json:"name"`
	Model   string  `json:"model,omitempty"`
	SizeGB  float64 `json:"size_gb"`
	Type    string  `json:"type,omitempty"` // ssd / hdd / unknown
	MountOn string  `json:"mount_on,omitempty"`
	FSType  string  `json:"fs_type,omitempty"`
}

type NetCardInfo struct {
	Name   string `json:"name"`
	MAC    string `json:"mac"`
	Speed  string `json:"speed,omitempty"`
	Driver string `json:"driver,omitempty"`
}

// PCIItem 单个 PCI 功能（domain:bus:dev.func）。
// 名称字段来自 agent 侧 hwdata 解析，数据库缺失时为空、由前端回显裸 ID。
type PCIItem struct {
	Addr      string `json:"addr"`
	VendorID  string `json:"vendor_id"`
	DeviceID  string `json:"device_id"`
	Vendor    string `json:"vendor,omitempty"`
	Device    string `json:"device,omitempty"`
	Class     string `json:"class,omitempty"`
	Revision  string `json:"revision,omitempty"`
	Subsystem string `json:"subsystem,omitempty"`
	Driver    string `json:"driver,omitempty"`
}

// USBItem 单个 USB 物理设备（根 hub 已在 PCI 侧体现，agent 跳过）。
// Vendor/Product 优先取内核读好的字符串描述符，缺失时由 usb.ids 兜底。
type USBItem struct {
	Bus       int    `json:"bus"`
	Dev       int    `json:"dev"`
	VendorID  string `json:"vendor_id"`
	ProductID string `json:"product_id"`
	Vendor    string `json:"vendor,omitempty"`
	Product   string `json:"product,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Class     string `json:"class,omitempty"`
	Speed     string `json:"speed,omitempty"`
}

// ---- 磁盘 IO ----

type DiskIOPayload struct {
	Timestamp int64       `json:"timestamp"`
	Devices   []DiskIODev `json:"devices"`
}

type DiskIODev struct {
	Name      string  `json:"name"`
	ReadKBps  float64 `json:"read_kbps"`
	WriteKBps float64 `json:"write_kbps"`
	ReadIOPS  float64 `json:"read_iops"`
	WriteIOPS float64 `json:"write_iops"`
	UtilPct   float64 `json:"util_pct"`
}

// ---- 磁盘 SMART（agent 上报原始 base64，服务端解析为结构化健康数据） ----

type DiskSmartResult struct {
	Disks       []DiskSmartRaw `json:"disks"`
	CollectedAt int64          `json:"collected_at,omitempty"` // 快照采集时刻（unix 秒），0=首次采集中
}

type DiskSmartRaw struct {
	Name          string `json:"name"`
	Device        string `json:"device"`
	Model         string `json:"model,omitempty"`
	Serial        string `json:"serial,omitempty"`
	Firmware      string `json:"firmware,omitempty"`
	SizeBytes     uint64 `json:"size_bytes"`
	Rotational    int    `json:"rotational"`
	Transport     string `json:"transport"`
	MountOn       string `json:"mount_on,omitempty"`
	SmartFormat   string `json:"smart_format,omitempty"`   // nvme_health / ata_smart / 空
	SmartRaw      string `json:"smart_raw,omitempty"`      // base64(512B)
	IdentifyRaw   string `json:"identify_raw,omitempty"`   // base64(512B)，ATA 专用
	AtaStatusMid  int    `json:"ata_status_mid,omitempty"` // SMART RETURN STATUS LBA_MID
	AtaStatusHigh int    `json:"ata_status_high,omitempty"`
	SmartError    string `json:"smart_error,omitempty"`
}

// ---- 登录 / 重启日志（agent 解析 wtmp/btmp/procfs，服务端原样转发视图） ----

type LoginLogEntry struct {
	Time     int64  `json:"time"`
	User     string `json:"user,omitempty"`
	Terminal string `json:"terminal,omitempty"` // pts/0、tty1 等
	Host     string `json:"host,omitempty"`     // 来源地址，本地登录为空
	Status   string `json:"status"`             // success / failed
}

type LoginLogResult struct {
	Entries []LoginLogEntry `json:"entries"`
	Total   int             `json:"total"`
}

type RebootBoot struct {
	BootTime     int64  `json:"boot_time"`
	ShutdownTime int64  `json:"shutdown_time,omitempty"` // 0=未记录（运行中/异常）
	DurationSec  int64  `json:"duration_sec,omitempty"`
	State        string `json:"state"` // running / clean / crash
	Kernel       string `json:"kernel,omitempty"`
}

type RebootCurrent struct {
	BootTime  int64 `json:"boot_time"`
	UptimeSec int64 `json:"uptime_sec"`
}

type RebootLogResult struct {
	Boots   []RebootBoot   `json:"boots"`
	Current *RebootCurrent `json:"current,omitempty"`
	Total   int            `json:"total"`
}

// ---- 认证 / 内核 / 定时任务 / 软件包日志（agent 文本日志结构化解析） ----

type AuthLogEntry struct {
	Time   int64  `json:"time"`
	Kind   string `json:"kind"` // sudo / su / ssh_ok / ssh_fail / ssh_invalid / session_open / session_close
	User   string `json:"user,omitempty"`
	Host   string `json:"host,omitempty"` // 来源地址
	Detail string `json:"detail,omitempty"`
}

type AuthLogResult struct {
	Entries []AuthLogEntry `json:"entries"`
	Total   int            `json:"total"`
}

type KernelLogEntry struct {
	Time      int64  `json:"time"`
	Level     int    `json:"level"`
	LevelName string `json:"level_name"` // emerg..debug
	Message   string `json:"message"`
}

type KernelLogResult struct {
	Entries []KernelLogEntry `json:"entries"`
	Total   int              `json:"total"`
}

/* ---- 宕机分析：崩溃 dmesg 与 Call Trace（agent crash.c 采集） ---- */

// CrashFrame 是 Call Trace 中的一帧。Raw 保留 func+0xOFF/0xSIZE 原始段。
type CrashFrame struct {
	Func   string `json:"func"`
	Raw    string `json:"raw"`
	Module string `json:"module,omitempty"` // 非模块帧省略；前端以有无区分内核态/模块态
}

// CrashEvent 是崩溃现场的伴生事件（OOM/lockup/hung task/RCU stall 等）。
type CrashEvent struct {
	Kind string `json:"kind"` // oom|soft_lockup|hard_lockup|hung_task|rcu_stall|fs_error|io_error|hw_error|segfault
	Line string `json:"line"`
}

// CrashLogEntry 是单次崩溃现场。Source 标数据来源：
// vmcore（kdump 落盘，最权威）/ journal_prev（上次启动）/ journal_current（当前启动）。
type CrashLogEntry struct {
	Source    string       `json:"source"`
	CrashTime int64        `json:"crash_time"` // epoch 秒；0=不可得
	Panic     string       `json:"panic,omitempty"`
	Frames    []CrashFrame `json:"frames"` // 刻意不加 omitempty：null=agent 未升级
	Events    []CrashEvent `json:"events"`
	Tainted   string       `json:"tainted,omitempty"`
	RawTail   string       `json:"raw_tail"`
	Path      string       `json:"path,omitempty"` // vmcore 崩溃文件位置
}

// CrashLogResult 是一次宕机采集的整包结果。
type CrashLogResult struct {
	Entries     []CrashLogEntry `json:"entries"`
	Total       int             `json:"total"`
	Kernel      string          `json:"kernel,omitempty"`
	CollectedAt int64           `json:"collected_at"`    // epoch 毫秒
	Stale       bool            `json:"stale,omitempty"` // 服务端标记：离线回看的缓存结果（agent 不发）
}

type CronLogEntry struct {
	Time    int64  `json:"time"`
	User    string `json:"user,omitempty"`
	Command string `json:"command,omitempty"`
}

type CronLogResult struct {
	Entries []CronLogEntry `json:"entries"`
	Total   int            `json:"total"`
}

type PkgLogEntry struct {
	Time       int64  `json:"time"`
	Action     string `json:"action"` // install / upgrade / remove / purge
	Package    string `json:"package"`
	Version    string `json:"version,omitempty"`
	OldVersion string `json:"old_version,omitempty"`
}

type PkgLogResult struct {
	Entries []PkgLogEntry `json:"entries"`
	Total   int           `json:"total"`
}

// ---- Docker ----

type DockerContainer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	Status  string `json:"status"`
	State   string `json:"state"`
	Ports   string `json:"ports"`
	Created string `json:"created"`
	CPU     string `json:"cpu,omitempty"`
	Mem     string `json:"mem,omitempty"`
}

type DockerListResult struct {
	Available  bool              `json:"available"`
	Containers []DockerContainer `json:"containers"`
	Error      string            `json:"error,omitempty"`
}

// ---- 虚拟机管理（libvirt）----

type LibvirtDomain struct {
	Name  string `json:"name"`
	ID    string `json:"id"` // 运行中的域为 libvirt 域编号，关机域为 "-"
	State string `json:"state"`
}

type LibvirtListResult struct {
	OK      bool            `json:"ok"`
	Libvirt bool            `json:"libvirt"` // libvirtd 是否可用
	Domains []LibvirtDomain `json:"domains"`
	Error   string          `json:"error,omitempty"`
}

type LibvirtInfoPayload struct {
	Domain string `json:"domain"`
}

type LibvirtDisk struct {
	Type   string `json:"type"`
	Device string `json:"device"`
	Target string `json:"target"`
	Source string `json:"source"` // 卷路径，可含空格
}

type LibvirtIface struct {
	Type   string `json:"type"`
	Source string `json:"source"`
	Model  string `json:"model"`
	MAC    string `json:"mac"`
}

type LibvirtInfoResult struct {
	OK            bool           `json:"ok"`
	Domain        string         `json:"domain"`
	ID            string         `json:"id"`
	State         string         `json:"state"`
	UUID          string         `json:"uuid"`
	OS            string         `json:"os"`
	CPUs          int            `json:"cpus"`
	MaxMemoryKiB  int64          `json:"max_memory_kib"`
	UsedMemoryKiB int64          `json:"used_memory_kib"`
	Autostart     bool           `json:"autostart"`
	Persistent    bool           `json:"persistent"`
	Disks         []LibvirtDisk  `json:"disks"`
	Ifaces        []LibvirtIface `json:"ifaces"`
	Error         string         `json:"error,omitempty"`
}

type LibvirtActionPayload struct {
	Domain string `json:"domain"`
	Action string `json:"action"` // start/shutdown/destroy/reboot/reset/pause/resume
}

type LibvirtActionResult struct {
	OK     bool   `json:"ok"`
	Domain string `json:"domain"`
	Action string `json:"action"`
	Error  string `json:"error,omitempty"`
}

type DockerActionPayload struct {
	ContainerID string `json:"container_id"`
	Action      string `json:"action"` // start/stop/restart/rm/pause/unpause
}

type DockerLogsPayload struct {
	ContainerID string `json:"container_id"`
	Lines       int    `json:"lines,omitempty"`
}

type DockerLogsResult struct {
	Logs string `json:"logs"`
}

type DockerImage struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Size       string `json:"size"`
	Created    string `json:"created"`
}

type DockerImagesResult struct {
	Images []DockerImage `json:"images"`
}

// ---- Docker 详细能力 ----

type DockerInspectResult struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Image     string            `json:"image"`
	State     string            `json:"state"`
	Status    string            `json:"status"`
	Created   string            `json:"created"`
	Restart   string            `json:"restart"`
	Env       []string          `json:"env"`
	Ports     []DockerPortMap   `json:"ports"`
	Mounts    []DockerMount     `json:"mounts"`
	Labels    map[string]string `json:"labels"`
	Network   string            `json:"network"`
	LogDriver string            `json:"log_driver"`
	Error     string            `json:"error,omitempty"`
}

type DockerPortMap struct {
	HostIP   string `json:"host_ip"`
	HostPort string `json:"host_port"`
	Proto    string `json:"proto"`
	ContPort string `json:"container_port"`
}

type DockerMount struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

type DockerCreatePayload struct {
	Name       string            `json:"name"`
	Image      string            `json:"image"`
	Cmd        string            `json:"cmd,omitempty"`
	Env        []string          `json:"env,omitempty"`
	Ports      []DockerPortMap   `json:"ports,omitempty"`
	Mounts     []DockerMount     `json:"mounts,omitempty"`
	Restart    string            `json:"restart,omitempty"`
	Network    string            `json:"network,omitempty"`
	Privileged bool              `json:"privileged,omitempty"`
	AutoStart  bool              `json:"auto_start,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

type DockerComposePayload struct {
	Action  string `json:"action"` // up / down / ps / restart
	WorkDir string `json:"work_dir,omitempty"`
	Content string `json:"content,omitempty"` // 若提供则先写 docker-compose.yml
}

type DockerExecResult struct {
	OK       bool   `json:"ok"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}
