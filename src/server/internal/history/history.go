// Package history 记录客户端上下线事件与延迟统计。
package history

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event 上下线事件
type Event struct {
	AgentID   string  `json:"agent_id"`
	Hostname  string  `json:"hostname"`
	IP        string  `json:"ip"`
	Kind      string  `json:"kind"` // online / offline
	At        int64   `json:"at"`
	DurationS int64   `json:"duration_s,omitempty"` // offline 事件的持续时长（恢复后回填）
	LatencyMs float64 `json:"latency_ms,omitempty"`
}

type Manager struct {
	mu      sync.RWMutex
	saveMu  sync.Mutex // 落盘串行：按进入顺序快照，后跑的 save 只会带更新的事件
	flushMu sync.Mutex // 序列化 saving 的 Add/Wait，避免 WaitGroup 并发复用
	saving  sync.WaitGroup
	path    string
	events  []*Event
	max     int
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{path: path, max: 5000}
	if err := m.load(); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return m, nil
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var evts []*Event
	if err := json.Unmarshal(data, &evts); err != nil {
		// 历史是遥测数据：一份坏文件不该拦住服务启动——main 对
		// NewManager 失败是 log.Fatalf。Unmarshal 失败＝内容确定不可用，
		// 先挪 .corrupt 留最近一代供人工抢救（重命名覆盖式，一代足够定位），
		// 降级空历史继续跑；备份自身失败则原样上抛根因、不动原文件。
		if rerr := os.Rename(m.path, m.path+".corrupt"); rerr == nil {
			log.Printf("[history] 历史文件损坏，已备份为 %s.corrupt，从空历史继续: %v", m.path, err)
			return nil
		}
		return err
	}
	m.events = evts
	return nil
}

func (m *Manager) save() error {
	// 落盘串行化：先到先跑；快照在拿到 saveMu 之后取，
	// 因此最后完成的 save 必然带着最新的全量事件
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	// 快照在 m.mu 下取：与 Record 的 append / CloseOfflineEvent 的回填互斥，
	// marshal 放锁外，不拖住上下线回调
	m.mu.RLock()
	snapshot := make([]*Event, len(m.events))
	for i, e := range m.events {
		if e == nil {
			continue
		}
		c := *e
		snapshot[i] = &c
	}
	m.mu.RUnlock()
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	// 并发 save 各写各的临时文件：固定 .tmp 路径会被同时触发的两份落盘互相覆盖
	tmp, err := os.CreateTemp(dir, filepath.Base(m.path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(name)
		return werr
	}
	return os.Rename(name, m.path)
}

// saveAsync 异步落盘一次（Record/CloseOfflineEvent 触发）：先注册进在途
// 集合再起 goroutine，Flush 才等得到它收尾
func (m *Manager) saveAsync() {
	m.flushMu.Lock()
	m.saving.Add(1)
	m.flushMu.Unlock()
	go func() {
		defer m.saving.Done()
		_ = m.save()
	}()
}

// Flush 等在途落盘全部收口，再同步落一次最新快照。返回即保证：此前全部
// 事件已入磁盘，且不再有后台写。进程退出前可调用收尾；测试也用它等待
// 异步落盘收口。
func (m *Manager) Flush() error {
	m.waitSaves()
	return m.save()
}

// waitSaves 等待所有在途落盘 goroutine 结束：flushMu 与 saveAsync 里的
// Add 互斥，WaitGroup 不会在被 Wait 的同时被 Add
func (m *Manager) waitSaves() {
	m.flushMu.Lock()
	m.saving.Wait()
	m.flushMu.Unlock()
}

// Record 记录一条事件（拷贝入参，接管事件生命周期，调用方可复用原结构体）
func (m *Manager) Record(e *Event) {
	m.mu.Lock()
	c := *e
	c.At = time.Now().UnixMilli()
	m.events = append(m.events, &c)
	if len(m.events) > m.max {
		m.events = m.events[len(m.events)-m.max:]
	}
	m.mu.Unlock()
	m.saveAsync()
}

// List 查询最近事件（返回事件副本：调用方在锁外 marshal，
// 与 CloseOfflineEvent 回填 DurationS 并发时共享指针是数据竞争）
func (m *Manager) List(agentID string, limit int) []*Event {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := make([]*Event, 0, limit)
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := m.events[i]
		if e == nil {
			continue
		}
		if agentID == "" || e.AgentID == agentID {
			c := *e
			out = append(out, &c)
		}
	}
	return out
}

// ListVisible 同 List，但只返回 allowed 集合内主机的最新 limit 条
// （allowed=nil 表示全部——admin / 授权 scope.all 时不需要）。
// 聚合型查询（agentID 为空跨全量主机）必须传会话可见集合：
// List 的 fetch cap 先到先得，若可见性过滤放在调用方，不可见主机
// 刷满 fetch 配额后可见主机的新事件整批被挤出 fetch 结果——受限
// 用户看到的"最新事件"里可见主机凭空消失。与 StatsVisible 同一纪律：
// 过滤在锁内遍历中进行，配额只花在可见主机。
func (m *Manager) ListVisible(agentID string, allowed map[string]bool, limit int) []*Event {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := make([]*Event, 0, limit)
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := m.events[i]
		if e == nil {
			continue
		}
		if agentID != "" && e.AgentID != agentID {
			continue
		}
		if allowed != nil && !allowed[e.AgentID] {
			continue
		}
		c := *e
		out = append(out, &c)
	}
	return out
}

// Stats 统计指定时间段内上下线次数、平均离线时长、平均延迟
func (m *Manager) Stats(agentID string, sinceMs int64) map[string]any {
	return m.StatsVisible(agentID, nil, sinceMs)
}

// StatsVisible 同 Stats，但只统计 allowed 集合内的主机
// （allowed=nil 表示全部——admin / 授权 scope.all / 指定单台时不需要）。
// 聚合型查询（agentID 为空跨全量主机）必须传会话可见集合：
// httpapi.handleHistoryStats 的空参路径按 visibleAgentSet 隔离，
// 否则受限用户会读到不可见主机的上下线/离线时长/延迟统计。
func (m *Manager) StatsVisible(agentID string, allowed map[string]bool, sinceMs int64) map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var online, offline int
	var totalOfflineDur, offlineCnt int64
	var latencySum float64
	var latencyCnt int
	for _, e := range m.events {
		if agentID != "" && e.AgentID != agentID {
			continue
		}
		if allowed != nil && !allowed[e.AgentID] {
			continue
		}
		if e.At < sinceMs {
			continue
		}
		switch e.Kind {
		case "online":
			online++
		case "offline":
			offline++
			if e.DurationS > 0 {
				totalOfflineDur += e.DurationS
				offlineCnt++
			}
		}
		if e.LatencyMs > 0 {
			latencySum += e.LatencyMs
			latencyCnt++
		}
	}
	out := map[string]any{
		"online_count":  online,
		"offline_count": offline,
	}
	if offlineCnt > 0 {
		out["avg_offline_s"] = totalOfflineDur / offlineCnt
	}
	if latencyCnt > 0 {
		out["avg_latency_ms"] = latencySum / float64(latencyCnt)
	}
	return out
}

// CloseOfflineEvent 客户端恢复时回填离线时长
func (m *Manager) CloseOfflineEvent(agentID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UnixMilli()
	for i := len(m.events) - 1; i >= 0; i-- {
		e := m.events[i]
		if e.AgentID == agentID && e.Kind == "offline" && e.DurationS == 0 {
			// 回填量是 now 与事件落点的毫秒差：亚秒闪断向下取整
			// 会得到 0——落点值与"未闭合"哨兵无法区分。之后任何一次
			// 不发离线事件的快速重连（连接被顶替的路径就是）都会让回填
			// 扫描重新匹配到这条已闭合的 0 事件，用当下时刻二次盖章出
			// 数小时的假时长，毒化 avg_offline_s。亚秒段向上取整为 1：
			// 闭合过的离线事件在时间轴上永远只前进。
			d := (now - e.At) / 1000
			if d == 0 {
				d = 1
			}
			e.DurationS = d
			break
		}
	}
	m.saveAsync()
}
