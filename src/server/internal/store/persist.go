package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Persistence 持久化批准状态与离线计数（服务端重启后恢复）。
// 只存必要的稳定字段，不存指标/日志等易变数据。
type PersistRecord struct {
	AgentID   string `json:"agent_id"`
	MachineID string `json:"machineid,omitempty"` // 主机唯一标识（跨重启恢复，供改名重连继承）
	// 身份展示字段：agent 注册时上报，服务端重启后离线主机无法重报——
	// 不持久化的话重启即丢，主机列表出现一批"无名"离线主机
	Name          string     `json:"name,omitempty"`
	Hostname      string     `json:"hostname,omitempty"`
	IP            string     `json:"ip,omitempty"`
	OS            string     `json:"os,omitempty"`
	Arch          string     `json:"arch,omitempty"`
	Version       string     `json:"version,omitempty"`
	Approval      string     `json:"approval"`
	Remark        string     `json:"remark,omitempty"`
	BoundServerID string     `json:"bound_server_id,omitempty"`
	ApprovedAt    int64      `json:"approved_at,omitempty"`
	OfflineCount  int        `json:"offline_count"`
	OnlineAt      int64      `json:"online_at,omitempty"`  // 最近上线时刻（SetOnline false→true 转变记录）：主机详情「上线」横幅锚点
	OfflineAt     int64      `json:"offline_at,omitempty"` // 最近掉线时刻（AddOfflineEvent）：离线主机重启后的唯一时间锚点
	Discovered    bool       `json:"discovered,omitempty"` // 局域网发现（未注册）：恢复后 PruneDiscovered 仍要能剪掉停播的 pending 预记录
	OSVersion     string     `json:"os_version,omitempty"`
	Kernel        string     `json:"kernel,omitempty"`
	DiskTotalKB   uint64     `json:"disk_total_kb,omitempty"`
	DiskUsedKB    uint64     `json:"disk_used_kb,omitempty"`
	DiskPercent   float64    `json:"disk_percent,omitempty"`
	Asset         *AssetInfo `json:"asset,omitempty"`      // CMDB 资产信息（责任人/环境等，管理员维护）
	AlertRule     *AlertRule `json:"alert_rule,omitempty"` // 主机级告警规则（流量/SSH 登录阈值）
	Alerts        []*Alert   `json:"alerts,omitempty"`     // 告警环快照（未解决告警+已解决历史）：不落盘则重启即无声消警
}

type Persister struct {
	mu   sync.Mutex
	path string
	st   *Store
	// OnSaveError 异步落盘失败回调（main.go 接日志；nil 时无操作）。
	// 只在 SaveAsync 的 goroutine 里读：挂好后再触发，运行期只读。
	OnSaveError func(error)
}

func NewPersister(path string, st *Store) *Persister {
	return &Persister{path: path, st: st}
}

// backupCorrupt 把损坏的状态文件挪到 <path>.corrupt 并返回包装错误。
// Load 系列的调用方（main）对加载失败一律降级为空 store 继续运行，
// 随后的第一次保存（审批变更/告警触发都会异步落盘）就会用近乎空的
// 数据覆盖原文件——一次瞬时的坏文件被放大成不可逆的数据毁灭
// （批准状态/告警环/发现标志/上下线时间戳一并抹掉）。先挪走再报错：
// 数据保留最近一代供人工抢救（重命名覆盖式，一代足够定位）。
// 只在 Unmarshal 失败（内容确定不可用）时调用；读错误（权限/IO）
// 不算损坏，那种场景下后续保存多半同样失败，不会覆盖原文件。
func backupCorrupt(path string, parseErr error) error {
	if rerr := os.Rename(path, path+".corrupt"); rerr != nil {
		return parseErr // 备份自身失败不淹没根因
	}
	return fmt.Errorf("状态文件损坏（已备份为 %s.corrupt）: %w", path, parseErr)
}

// Load 从磁盘恢复批准状态
func (p *Persister) Load() error {
	data, err := os.ReadFile(p.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var list []*PersistRecord
	if err := json.Unmarshal(data, &list); err != nil {
		return backupCorrupt(p.path, err)
	}
	p.st.agentsMu.Lock()
	defer p.st.agentsMu.Unlock()
	for _, r := range list {
		// 黑名单检查：被管理员删除的主机跳过恢复，防止重启后重出现
		if p.st.IsTombstoned(r.AgentID) {
			continue
		}
		a, ok := p.st.agents[r.AgentID]
		if !ok {
			a = &Agent{AgentID: r.AgentID, MachineID: r.MachineID, Approval: r.Approval}
			p.st.agents[r.AgentID] = a
		}
		a.Approval = r.Approval
		a.MachineID = r.MachineID
		a.Remark = r.Remark
		// Discovered 往返保留：丢失后 PruneDiscovered 对「重启前还在
		// 广播、重启后停播」的 pending 预记录失效——僵尸「待接入」
		// 永不清理。不得改成「pending 一律置 true」：已注册未批准的
		// agent 不是广播预记录，离线 3 分钟就被误删。
		a.Discovered = r.Discovered
		/* 身份字段仅在记录值非空时回填：Load 早于监听启动，这里通常
		 * 是空 map 直接建记录；若同 ID 记录已存在（理论上不发生），
		 * 不用持久化的旧值覆盖活体已上报的新值 */
		if r.Name != "" {
			a.Name = r.Name
		}
		if r.Hostname != "" {
			a.Hostname = r.Hostname
		}
		if r.IP != "" {
			a.IP = r.IP
		}
		if r.OS != "" {
			a.OS = r.OS
		}
		if r.Arch != "" {
			a.Arch = r.Arch
		}
		if r.Version != "" {
			a.Version = r.Version
		}
		a.BoundServerID = r.BoundServerID
		a.ApprovedAt = r.ApprovedAt
		a.OfflineCount = r.OfflineCount
		// 上线/掉线时刻恢复：LastSeen 属易变数据不落盘，离线主机重启后
		// 这两个时间戳是仅存的时间锚点——丢失即「这主机几点掉的线」
		// 无从回答（前端 HostHeader 上线/离线横幅、OverviewPanel 离线
		// 横幅的「最后在线」都锚定它们）。
		a.OnlineAt = r.OnlineAt
		a.OfflineAt = r.OfflineAt
		a.Asset = r.Asset
		a.AlertRule = r.AlertRule
		// 告警环恢复：未解决告警是运维事实（主机带病运行的可见凭据），
		// 已解决历史是审计窗口——不恢复=重启无声消警。恢复态可能带出
		// 超上限旧环（旧版本/手改数据），收敛到环上限。
		if len(r.Alerts) > 0 {
			a.Alerts = r.Alerts
			trimAlertsLocked(a)
		}
		if r.OSVersion != "" {
			a.OSVersion = r.OSVersion
			a.Kernel = r.Kernel
			a.DiskTotalKB = r.DiskTotalKB
			a.DiskUsedKB = r.DiskUsedKB
			a.DiskPercent = r.DiskPercent
		}
	}
	return nil
}

// snapshotAsset 深拷贝资产指针：PersistRecord 的 marshal 在 agentsMu 外跑，
// 捕获共享指针会与 ClearOrgRefs 的原地改 OrgID 数据竞争
// （ListAgents/GetAgent 的快照出口做同样处理，这里此前漏了）。
func snapshotAsset(a *AssetInfo) *AssetInfo {
	if a == nil {
		return nil
	}
	cp := *a
	return &cp
}

// snapshotAlertRule 深拷贝告警规则指针（与 snapshotAsset 同一原因）。
func snapshotAlertRule(r *AlertRule) *AlertRule {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

// snapshotAlerts 深拷贝告警环（与 snapshotAsset 同一原因：marshal 在
// agentsMu 外跑，而 AddAlert/Resolve 对既有元素原地改写——共享指针会
// 读到撕裂状态）。nil 元素占位保持环序与长度语义。
func snapshotAlerts(src []*Alert) []*Alert {
	if len(src) == 0 {
		return nil
	}
	out := make([]*Alert, len(src))
	for i, e := range src {
		if e == nil {
			continue
		}
		ec := *e
		out[i] = &ec
	}
	return out
}

// records 取当前批准状态快照（锁内深拷贝，Asset 不与活对象共享）。
func (p *Persister) records() []*PersistRecord {
	p.st.agentsMu.RLock()
	defer p.st.agentsMu.RUnlock()
	list := make([]*PersistRecord, 0, len(p.st.agents))
	for _, a := range p.st.agents {
		if a.Approval == "" {
			continue
		}
		list = append(list, &PersistRecord{
			AgentID: a.AgentID, MachineID: a.MachineID,
			Name: a.Name, Hostname: a.Hostname, IP: a.IP,
			OS: a.OS, Arch: a.Arch, Version: a.Version,
			Approval: a.Approval, Remark: a.Remark,
			Discovered:    a.Discovered,
			BoundServerID: a.BoundServerID, ApprovedAt: a.ApprovedAt,
			OfflineCount: a.OfflineCount,
			OnlineAt:     a.OnlineAt,
			OfflineAt:    a.OfflineAt,
			OSVersion:    a.OSVersion, Kernel: a.Kernel,
			DiskTotalKB: a.DiskTotalKB, DiskUsedKB: a.DiskUsedKB,
			DiskPercent: a.DiskPercent,
			Asset:       snapshotAsset(a.Asset),
			AlertRule:   snapshotAlertRule(a.AlertRule),
			Alerts:      snapshotAlerts(a.Alerts),
		})
	}
	return list
}

// Save 把当前批准状态落盘
func (p *Persister) Save() error {
	list := p.records()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	dir := filepath.Dir(p.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p.path)
}

// SaveAsync 异步落盘（状态变更后调用，避免阻塞协议处理）。
// 落盘失败经 OnSaveError 上报（store 包保持纯库不引日志）；未挂
// 回调时静默降级，与既有行为一致。
func (p *Persister) SaveAsync() {
	go func() {
		if err := p.Save(); err != nil && p.OnSaveError != nil {
			p.OnSaveError(err)
		}
	}()
}

// ---- 卸载请求持久化 ----

type uninstallFile struct {
	Requests []*UninstallRequest `json:"requests"`
}

// SaveUninstall 落盘卸载请求
func (p *Persister) SaveUninstall() error {
	p.st.agentsMu.RLock()
	list := make([]*UninstallRequest, 0, len(p.st.uninstallReq))
	for _, r := range p.st.uninstallReq {
		cp := *r
		list = append(list, &cp)
	}
	p.st.agentsMu.RUnlock()

	data, err := json.MarshalIndent(uninstallFile{Requests: list}, "", "  ")
	if err != nil {
		return err
	}
	path := p.path + ".uninstall"
	tmp := path + ".tmp"
	// 写盘段与 Save 共享 p.mu：并发卸载审批回调各自触发 SaveUninstall
	// 时，无串行化会在同名 .tmp 上互踩撕裂写（O_TRUNC 截断先到者）。
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadUninstall 恢复卸载请求
func (p *Persister) LoadUninstall() error {
	path := p.path + ".uninstall"
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f uninstallFile
	if err := json.Unmarshal(data, &f); err != nil {
		return backupCorrupt(path, err)
	}
	p.st.reqMu.Lock()
	defer p.st.reqMu.Unlock()
	for _, r := range f.Requests {
		p.st.uninstallReq[r.AgentID] = r
	}
	return nil
}
