// Package monitor 服务端告警引擎：定期检查所有已批准 agent 的状态，
// 生成告警（离线/CPU高/内存高/磁盘高/SSH爆破）并通过 notify 分发。
package monitor

import (
	"fmt"
	"log"
	"sync"
	"time"

	"ctforge/server/internal/notify"
	"ctforge/server/internal/proto"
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
	// 流量规则快循环的连续命中轮数（仅 checkTraffic goroutine 访问）
	trafficStreak map[string]int
	// SSH 登录失败滑动窗口事件与状态快照（sshMu 保护；重启即空，
	// 状态是展示用，事件窗口重累计）
	sshMu     sync.Mutex
	sshEvents map[string][]sshEvent
	sshStat   map[string]*SSHStatus
}

// sshEvent 一轮 agent 上报的 SSH 失败增量（agent 每 ~15s 聚合一次）。
type sshEvent struct {
	at  time.Time
	n   int
	ips string
}

// SSHStatus 主机详情「SSH 登录告警」面板的状态快照。
type SSHStatus struct {
	WindowSec   int    `json:"window_sec"`              // 当前规则统计窗口
	WindowFails int    `json:"window_fails"`            // 窗口内累计失败次数
	LastIPs     string `json:"last_ips,omitempty"`      // 最近一轮失败来源 IP
	LastFailAt  int64  `json:"last_fail_at,omitempty"`  // 最近失败（毫秒）
	LastLoginAt int64  `json:"last_login_at,omitempty"` // 最近成功登录（毫秒）
	LastLogin   string `json:"last_login,omitempty"`    // 最近登录 "user from ip"
}

func NewEngine(st *store.Store, r *rules.Manager, s *notify.Sender) *Engine {
	return &Engine{
		st: st, rules: r, sender: s,
		stopCh:        make(chan struct{}),
		alerted:       make(map[string]string),
		streak:        make(map[string]int),
		trafficStreak: make(map[string]int),
		sshEvents:     make(map[string][]sshEvent),
		sshStat:       make(map[string]*SSHStatus),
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
	// 流量规则快循环：主机级阈值 + 持续窗口需要比 30s 主循环更快的
	// 评估节奏（fast 族 1s 速率已就绪，5s 轮询开销可忽略）；
	// SSH 爆破的窗口冷却恢复清算也搭这班车
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-e.stopCh:
				return
			case <-t.C:
				e.checkTraffic()
				e.sshSweep()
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
			// 清单必须覆盖全部走 hit/miss 的阈值项（swap 后加时曾漏）。
			e.miss(a.AgentID, "high_cpu")
			e.miss(a.AgentID, "high_mem")
			e.miss(a.AgentID, "high_disk")
			e.miss(a.AgentID, "high_swap")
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

		// ---- 网络流量突增（未配置规则主机的全局兜底）----
		// 配置了主机级规则的主机由 5s 快循环按每主机阈值 + 持续窗口
		// 评估（规则停用 = 明确退出流量告警），此处跳过避免双重告警
		if a.AlertRule == nil {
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
}

// checkTraffic 流量规则快循环：按每主机阈值（接收/发送任一方向超限）
// + 持续窗口（连续 need 轮命中，5s/轮）评估；回落即解决。
func (e *Engine) checkTraffic() {
	for _, a := range e.st.ListAgents() {
		if a.Approval != "approved" || !a.Online || a.AlertRule == nil {
			// 跳过即断续：冻结的 trafficStreak 跨过离线/未批准/规则
			// 摘除期，重连首轮读的还是离线前的陈旧 NetRxRate（指标
			// 未刷新），冻结计数＋陈旧速率直达 need 轮 → 凭旧数据
			// 假告警。30s 主循环对资源 streak 已有同款处理（见
			// check() 离线分支注释），快循环跳过时同样清零 streak，
			// 恢复评估从零重新积累。
			delete(e.trafficStreak, a.AgentID+"|net_spike")
			continue
		}
		rule := store.EffectiveAlertRule(a)
		key := a.AgentID + "|net_spike"
		if !rule.TrafficEnabled || (rule.TrafficRxBps <= 0 && rule.TrafficTxBps <= 0) {
			delete(e.trafficStreak, key)
			e.clear(a.AgentID, "net_spike") // 规则停用：清算遗留告警
			continue
		}
		// 单侧阈值为 0 表示该方向不监控（校验层仅拒绝双侧全 0）：
		// 若在 0 阈值方向上直接比较，空闲主机（0 >= 0）恒命中，
		// 只配另一侧阈值的主机在持续窗口到期后必然误报。
		rxHit := rule.TrafficRxBps > 0 && a.NetRxRate >= rule.TrafficRxBps
		txHit := rule.TrafficTxBps > 0 && a.NetTxRate >= rule.TrafficTxBps
		if rxHit || txHit {
			e.trafficStreak[key]++
			need := (rule.TrafficSec + 4) / 5 // ceil(持续秒/5s)，至少 1 轮
			if need < 1 {
				need = 1
			}
			if e.trafficStreak[key] >= need {
				e.raise(a.AgentID, a.Hostname, "net_spike", "warning",
					fmt.Sprintf("%s 网络流量异常", a.Hostname),
					fmt.Sprintf("接收：%.1f MB/s（阈值 %.1f MB/s）\n发送：%.1f MB/s（阈值 %.1f MB/s）\n已持续约 %d 秒",
						a.NetRxRate/1024/1024, rule.TrafficRxBps/1024/1024,
						a.NetTxRate/1024/1024, rule.TrafficTxBps/1024/1024,
						e.trafficStreak[key]*5))
			}
		} else {
			delete(e.trafficStreak, key)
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
	// 事件型告警（如 ssh_login）：每次触发都是独立条目、必须逐次通知——
	// 走 notified 去重会吞掉后续登录事件，直接绕过
	if store.IsEventAlert(kind) {
		e.st.AddAlert(&store.Alert{
			ID:        fmt.Sprintf("%s-%s-%d", agentID, kind, time.Now().UnixNano()),
			AgentID:   agentID,
			Kind:      kind,
			Level:     level,
			Title:     title,
			Detail:    detail,
			CreatedAt: time.Now().UnixMilli(),
		})
		e.notify(agentID, kind, level, title, detail)
		return
	}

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
	e.notify(agentID, kind, level, title, detail)
}

// notify 按通知规则匹配渠道并发送（异步，失败仅记日志）。
func (e *Engine) notify(agentID, kind, level, title, detail string) {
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

// ReportAnomaly agent 主动上报的异常路由：
//   - ssh_fail：滑动窗口累计，达规则阈值 → ssh_brute（状态型，窗口冷却自动恢复）
//   - ssh_login：成功登录事件；规则开启逐次通知 → ssh_login（事件型，逐条确认）
//   - ssh_brute：旧版 agent 的聚合上报直通（未升级 agent 的兼容路径）
//   - 其余：generic raise（沿用 title 映射）
func (e *Engine) ReportAnomaly(agentID, hostname string, p proto.AnomalyPayload) {
	rule := store.DefaultAlertRule()
	if a, ok := e.st.GetAgent(agentID); ok && a != nil {
		rule = store.EffectiveAlertRule(a)
	}
	now := time.Now()
	switch p.Kind {
	case "ssh_fail":
		if p.Count <= 0 {
			return
		}
		sum, ips, trip := e.recordSSHFail(agentID, rule, now, p.Count, p.IPs)
		if trip {
			e.raise(agentID, hostname, "ssh_brute", "critical",
				fmt.Sprintf("%s SSH 暴力破解尝试", hostname),
				fmt.Sprintf("近 %d 秒 SSH 登录失败 %d 次（阈值 %d 次）\n来源 IP：%s",
					rule.SSHWindowSec, sum, rule.SSHFailLimit, ips))
		}
	case "ssh_login":
		e.recordSSHLogin(agentID, now, p.Detail)
		if rule.SSHNotifyLogin {
			e.raise(agentID, hostname, "ssh_login", "info",
				fmt.Sprintf("%s SSH 登录", hostname), p.Detail)
		}
	case "ssh_brute", "net_spike", "high_cpu", "custom":
		titles := map[string]string{
			"ssh_brute": "SSH 暴力破解尝试",
			"net_spike": "网络流量异常",
			"high_cpu":  "CPU 使用率过高",
			"custom":    "客户端异常",
		}
		title := titles[p.Kind]
		if title == "" {
			title = "客户端异常"
		}
		e.raise(agentID, hostname, p.Kind, p.Level,
			fmt.Sprintf("%s %s", hostname, title), p.Detail)
	default:
		e.raise(agentID, hostname, p.Kind, p.Level,
			fmt.Sprintf("%s 客户端异常", hostname), p.Detail)
	}
}

// recordSSHFail 记录一轮 SSH 失败增量并按规则窗口判断是否触发阈值。
// 触发即清空窗口（下一窗口重新累计）：持续爆破会周期性重新评估，
// raise 的同级去重避免通知刷屏、store 条目原地续期。
// 返回触发时刻的窗口累计值与最新来源 IP（供告警明细）。
func (e *Engine) recordSSHFail(agentID string, rule *store.AlertRule, now time.Time, n int, ips string) (sum int, lastIPs string, trip bool) {
	e.sshMu.Lock()
	defer e.sshMu.Unlock()
	evs := append(e.sshEvents[agentID], sshEvent{at: now, n: n, ips: ips})
	cut := now.Add(-time.Duration(rule.SSHWindowSec) * time.Second)
	kept := evs[:0]
	for _, ev := range evs {
		if ev.at.After(cut) {
			kept = append(kept, ev)
			sum += ev.n
			lastIPs = ev.ips
		}
	}
	e.sshEvents[agentID] = kept
	st := e.sshStatOf(agentID)
	st.LastFailAt = now.UnixMilli()
	if lastIPs != "" {
		st.LastIPs = lastIPs
	}
	trip = rule.SSHEnabled && rule.SSHFailLimit > 0 && sum >= rule.SSHFailLimit
	if trip {
		e.sshEvents[agentID] = nil
	}
	return sum, lastIPs, trip
}

// recordSSHLogin 记录最近一次成功登录（状态展示用；告警与否由规则决定）。
func (e *Engine) recordSSHLogin(agentID string, now time.Time, detail string) {
	e.sshMu.Lock()
	defer e.sshMu.Unlock()
	st := e.sshStatOf(agentID)
	st.LastLogin = detail
	st.LastLoginAt = now.UnixMilli()
}

// sshStatOf 取/建状态条目（调用方须持 sshMu）。
func (e *Engine) sshStatOf(agentID string) *SSHStatus {
	st := e.sshStat[agentID]
	if st == nil {
		st = &SSHStatus{}
		e.sshStat[agentID] = st
	}
	return st
}

// SSHStatusFor 主机详情面板读状态：按当前规则窗口重算失败累计与最新来源。
func (e *Engine) SSHStatusFor(agentID string, rule *store.AlertRule) SSHStatus {
	e.sshMu.Lock()
	defer e.sshMu.Unlock()
	var st SSHStatus
	if base := e.sshStat[agentID]; base != nil {
		st = *base
	}
	st.WindowSec = rule.SSHWindowSec
	st.WindowFails = 0
	cut := time.Now().Add(-time.Duration(rule.SSHWindowSec) * time.Second)
	for _, ev := range e.sshEvents[agentID] {
		if ev.at.After(cut) {
			st.WindowFails += ev.n
			if ev.ips != "" {
				st.LastIPs = ev.ips
			}
		}
	}
	return st
}

// sshSweep SSH 爆破恢复清算：规则窗口内无新失败事件且告警仍在 → 解决。
func (e *Engine) sshSweep() {
	hot := map[string]bool{}
	for _, al := range e.st.AllAlerts(false) {
		if al.Kind == "ssh_brute" {
			hot[al.AgentID] = true
		}
	}
	now := time.Now()
	for id := range hot {
		rule := store.DefaultAlertRule()
		if a, ok := e.st.GetAgent(id); ok && a != nil {
			rule = store.EffectiveAlertRule(a)
		}
		e.sshMu.Lock()
		cut := now.Add(-time.Duration(rule.SSHWindowSec) * time.Second)
		fresh := false
		for _, ev := range e.sshEvents[id] {
			if ev.at.After(cut) {
				fresh = true
				break
			}
		}
		lastFail := int64(0)
		if s := e.sshStat[id]; s != nil {
			lastFail = s.LastFailAt
		}
		e.sshMu.Unlock()
		// 冷却＝静默满一个窗口：事件面之外还要看最近失败时刻。
		// trip 时窗口被清空（防单次新失败立即重触发），只看事件的话
		// 攻击恰好停止时告警在下一轮 5s sweep 就被解决——存活仅数秒，
		// 且 alerted 随 clear 删除后 burst-pause 型攻击每轮 burst
		// 都重新首报通知＝刷屏（连续攻击反而只通知一次）。
		if !fresh && (lastFail <= 0 || now.UnixMilli()-lastFail >= int64(rule.SSHWindowSec)*1000) {
			e.clear(id, "ssh_brute")
		}
	}
}
