// Package monitor 服务端告警引擎：定期检查所有已批准 agent 的状态，
// 生成告警（离线/CPU高/内存高/磁盘高/SSH爆破）并通过 notify 分发。
package monitor

import (
	"fmt"
	"log"
	"sync"
	"time"

	"ctforge/server/internal/notify"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

type Engine struct {
	st     *store.Store
	rules  *rules.Manager
	sender *notify.Sender
	stopCh chan struct{}
	mu     sync.Mutex
	// 已告警的 agent（避免重复）
	alerted map[string]string // agentID|kind -> level
	// 资源类阈值连续命中轮数（agentID|kind -> n）：单轮超阈可能是
	// 采样毛刺/瞬时抖动，需连续 rounds 轮命中才 raise。
	// 仅 check goroutine 访问，无需加锁。
	streak map[string]int
}

func NewEngine(st *store.Store, r *rules.Manager, s *notify.Sender) *Engine {
	return &Engine{
		st: st, rules: r, sender: s,
		stopCh:  make(chan struct{}),
		alerted: make(map[string]string),
		streak:  make(map[string]int),
	}
}

func (e *Engine) Start() {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-e.stopCh:
				return
			case <-t.C:
				e.check()
			}
		}
	}()
}

func (e *Engine) Stop() { close(e.stopCh) }

func (e *Engine) check() {
	agents := e.st.ListAgents()
	now := time.Now()

	for _, a := range agents {
		if a.Approval != "approved" {
			continue
		}

		// ---- 离线检测 ----
		if !a.Online {
			// 离线打断资源阈值的连续命中：streak 若跨离线期冻结，重连首轮
			// （读的还是离线前的陈旧 LastMetric）会直接达标告警，
			// 连续 rounds 轮的防毛刺语义在闪断场景完全失效。
			e.miss(a.AgentID, "high_cpu")
			e.miss(a.AgentID, "high_mem")
			e.miss(a.AgentID, "high_disk")
			// 从未在线过（刚批准还没连上）跳过
			if a.LastSeen.IsZero() {
				continue
			}
			offlineSec := int64(now.Sub(a.LastSeen).Seconds())
			if offlineSec > 60 { // 超过 1 分钟未心跳视为离线
				e.raise(a.AgentID, a.Hostname, "offline", "warning",
					fmt.Sprintf("%s 已离线 %d 分钟", a.Hostname, offlineSec/60),
					fmt.Sprintf("最后心跳：%s\n离线时长：%d 分钟\nIP：%s",
						a.LastSeen.Format("2006-01-02 15:04:05"), offlineSec/60, a.IP))
			}
			continue
		}

		// 在线：清除离线告警
		e.clear(a.AgentID, "offline")

		// ---- 资源阈值检测 ----
		// CPU/内存/磁盘：连续 2 轮（约 60s）超阈才告警——单轮命中可能只是
		// 采样毛刺或瞬时抖动，不值得 critical 通知
		if m := a.LastMetric; m != nil {
			if m.CPUPercent >= 90 {
				if e.hit(a.AgentID, "high_cpu", 2) {
					e.raise(a.AgentID, a.Hostname, "high_cpu", "critical",
						fmt.Sprintf("%s CPU 使用率 %.1f%%", a.Hostname, m.CPUPercent),
						fmt.Sprintf("CPU：%.1f%%\n负载：%.2f / %.2f / %.2f\n进程数：%d",
							m.CPUPercent, m.Load1, m.Load5, m.Load15, m.Procs))
				}
			} else {
				e.miss(a.AgentID, "high_cpu")
				e.clear(a.AgentID, "high_cpu")
			}

			if m.MemPercent >= 90 {
				if e.hit(a.AgentID, "high_mem", 2) {
					e.raise(a.AgentID, a.Hostname, "high_mem", "critical",
						fmt.Sprintf("%s 内存使用率 %.1f%%", a.Hostname, m.MemPercent),
						fmt.Sprintf("内存：%.1f%%（%d MB / %d MB）\n可用：约 %d MB\nSwap：%.1f%%",
							m.MemPercent, m.MemUsedKB/1024, m.MemTotalKB/1024, m.MemAvailableKB/1024, m.SwapPercent))
				}
			} else {
				e.miss(a.AgentID, "high_mem")
				e.clear(a.AgentID, "high_mem")
			}

			// swap 使用率：内存压力的领先指标——页面缓存被挤压、匿名页
			// 开始换出时 swap 先于主内存百分比抬头。仅对配置了 swap 的
			// 主机生效（无 swap 的容器/精简镜像恒 0 不触发）；阈值 80%，
			// 连续 2 轮防抖，级别 warning（尚未到内存耗尽的 critical 程度）
			if m.SwapTotalKB > 0 && m.SwapPercent >= 80 {
				if e.hit(a.AgentID, "high_swap", 2) {
					e.raise(a.AgentID, a.Hostname, "high_swap", "warning",
						fmt.Sprintf("%s 交换分区使用率 %.1f%%", a.Hostname, m.SwapPercent),
						fmt.Sprintf("Swap：%.1f%%（%d MB / %d MB）\n内存使用率：%.1f%%",
							m.SwapPercent, m.SwapUsedKB/1024, m.SwapTotalKB/1024, m.MemPercent))
				}
			} else {
				e.miss(a.AgentID, "high_swap")
				e.clear(a.AgentID, "high_swap")
			}

			if m.DiskPercent >= 90 {
				if e.hit(a.AgentID, "high_disk", 2) {
					e.raise(a.AgentID, a.Hostname, "high_disk", "critical",
						fmt.Sprintf("%s 磁盘使用率 %.1f%%", a.Hostname, m.DiskPercent),
						fmt.Sprintf("磁盘：%.1f%%（%.1f GB / %.1f GB）",
							m.DiskPercent, float64(m.DiskUsedKB)/1024/1024, float64(m.DiskTotalKB)/1024/1024))
				}
			} else {
				e.miss(a.AgentID, "high_disk")
				e.clear(a.AgentID, "high_disk")
			}
		}

		// ---- 网络流量突增 ----
		// 基准：历史平均的 5 倍且绝对值 > 50MB/s
		if a.NetRxRate > 50*1024*1024 || a.NetTxRate > 50*1024*1024 {
			e.raise(a.AgentID, a.Hostname, "net_spike", "warning",
				fmt.Sprintf("%s 网络流量异常", a.Hostname),
				fmt.Sprintf("接收：%.1f MB/s\n发送：%.1f MB/s\nTCP 连接：%d",
					a.NetRxRate/1024/1024, a.NetTxRate/1024/1024, a.NetConns))
		} else {
			// 流量回落即解决（与 CPU/内存/磁盘的阈值清除对称）
			e.clear(a.AgentID, "net_spike")
		}
	}
}

// hit 资源类阈值连续命中计数：达到 rounds 轮才放行 raise。
// 超阈调用 hit（计数+判断），回落调用 miss（清零）。
func (e *Engine) hit(agentID, kind string, rounds int) bool {
	key := agentID + "|" + kind
	e.streak[key]++
	return e.streak[key] >= rounds
}

// miss 阈值回落的连续命中清零。
func (e *Engine) miss(agentID, kind string) {
	delete(e.streak, agentID+"|"+kind)
}

// raise 生成告警并发送通知。
// 去重分两层：引擎 alerted map 管通知（同级已通知不刷屏）；
// store 的未解决告警管可见性。二者职责不同——若告警被外部解决
// （操作员手动解决/重连清算）而条件仍满足，必须把告警补回 store
// 恢复可见性，但不再重复通知。
func (e *Engine) raise(agentID, hostname, kind, level, title, detail string) {
	e.mu.Lock()
	key := agentID + "|" + kind
	notified := false  // 该级别是否已通知过（决定本次是否发通知）
	escalated := false // 级别是否变化（决定更新型告警是否重新通知）
	if prev, ok := e.alerted[key]; ok {
		if prev == level {
			notified = true
			if e.hasActiveAlert(agentID, kind) {
				e.mu.Unlock()
				return // 同级别已告警且告警仍在，不重复
			}
			// 告警被外部解决而条件仍满足：仅补回，不重新通知
		} else {
			// 级别变化（如 agent 上报异常 warning → critical 升级）：
			// store 去重只会更新原告警、返回 false——若只看 isNew，
			// 升级永远静默。alerted map 按级别比较的设计意图就是
			// 级别变化要重新通知。
			escalated = true
		}
	}
	e.alerted[key] = level
	e.mu.Unlock()

	isNew := e.st.AddAlert(&store.Alert{
		ID:        fmt.Sprintf("%s-%s-%d", agentID, kind, time.Now().UnixMilli()),
		AgentID:   agentID,
		Kind:      kind,
		Level:     level,
		Title:     title,
		Detail:    detail,
		CreatedAt: time.Now().UnixMilli(),
	})

	// 新增告警或级别变化（升级/降级）才发通知；同级重复不刷屏
	if (!isNew && !escalated) || notified {
		return
	}

	channels := e.rules.Match(agentID, kind, level, time.Now())
	if len(channels) == 0 {
		return
	}
	msg := &notify.Message{
		Title: title, Content: detail, Level: level,
		AgentID: agentID, At: time.Now(),
	}
	for _, ch := range channels {
		go func(c *notify.Channel) {
			if err := e.sender.Send(c, msg); err != nil {
				log.Printf("[monitor] notify %s failed: %v", c.Name, err)
			} else {
				log.Printf("[monitor] notify %s sent: %s", c.Name, title)
			}
		}(ch)
	}
}

// hasActiveAlert store 中该 agent 是否存在未解决的指定类型告警。
func (e *Engine) hasActiveAlert(agentID, kind string) bool {
	for _, al := range e.st.AllAlerts(false) {
		if al.AgentID == agentID && al.Kind == kind {
			return true
		}
	}
	return false
}

func (e *Engine) clear(agentID, kind string) {
	e.mu.Lock()
	delete(e.alerted, agentID+"|"+kind)
	e.mu.Unlock()
	e.st.ResolveAlert(agentID, kind)
}

// ReportAnomaly agent 主动上报的异常（如 SSH 爆破）
func (e *Engine) ReportAnomaly(agentID, hostname, kind, level, detail string) {
	titles := map[string]string{
		"ssh_brute": "SSH 暴力破解尝试",
		"net_spike": "网络流量异常",
		"high_cpu":  "CPU 使用率过高",
		"custom":    "客户端异常",
	}
	title := titles[kind]
	if title == "" {
		title = "客户端异常"
	}
	e.raise(agentID, hostname, kind, level,
		fmt.Sprintf("%s %s", hostname, title), detail)
}
