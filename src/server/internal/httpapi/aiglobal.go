package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"time"

	"ctforge/server/internal/ai"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/store"
)

// ==================== AI 安全 / AI 运营（全局） ====================
//
// 与单主机 AI 分析同一条链路（Analyzer → OpenAI 兼容端点 → 约定 JSON 输出），
// 差别只在：数据源改为平台全局（告警/审计缓存/历史/任务），人设换成
// 安全分析师（威胁研判）与值班工程师（值班摘要）。权限点同为 system.ai。

// anomalyKinds agent 主动上报的安全类异常（MsgAnomaly → rules → 告警）。
var anomalyKinds = map[string]bool{
	"ssh_brute": true,
	"net_spike": true,
	"custom":    true,
}

// collectThreatData 组装威胁研判输入（近 window 的安全告警 + 可见主机安全摘要）。
func (s *Server) collectThreatData(sess *auth.Session, window time.Duration) ai.ThreatData {
	cutoff := time.Now().Add(-window).UnixMilli()
	visible := s.visibleAgentSet(sess) // nil = 全部
	agents := filterAgents(s.st.ListAgents(), visible)

	// agent_id → 主机名（告警条目喂模型用主机名，比机器 ID 可读）
	hostNames := map[string]string{}
	for _, a := range agents {
		hostNames[a.AgentID] = a.Hostname
	}

	// AllAlerts 跨主机是 agents map 的随机迭代序：先到 60 先停，截断就会
	// 落在随机子集上——多主机风暴（窗口内 >60 条）下最需要给模型看的
	// 最新告警可能整批被挤掉。先全量收集，按发生时间倒序后再截断：
	// 最新的必然保留，同数据每次输出也可复现。
	matched := []*store.Alert{}
	for _, al := range s.st.AllAlerts(true) {
		if al.CreatedAt < cutoff || !anomalyKinds[al.Kind] {
			continue
		}
		if visible != nil && !visible[al.AgentID] {
			continue
		}
		matched = append(matched, al)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].CreatedAt > matched[j].CreatedAt })
	alerts := []ai.AlertBrief{}
	for _, al := range matched {
		alerts = append(alerts, ai.AlertBrief{
			Host: hostNames[al.AgentID], Kind: al.Kind, Level: al.Level, Title: al.Title,
			Detail: ai.TrimDetail(al.Detail, 160), At: ai.FmtTime(al.CreatedAt), Resolved: al.Resolved,
		})
		if len(alerts) >= 60 {
			break // 窗口内过多时保留最新 60 条，控制 prompt 体积
		}
	}
	hosts := []ai.HostSecBrief{}
	for _, a := range agents {
		hb := ai.HostSecBrief{Host: a.Hostname, Online: a.Online, CtforgeState: a.CtforgeState}
		if res, okp := parseAuditFull(a.Security); okp {
			hb.Audited = true
			hb.FirewallActive = res.Firewall.Active
			hb.SSHRootLogin = res.SSH.PermitRootLogin
			hb.SSHPassword = res.SSH.PasswordAuth
			for _, c := range res.Checks {
				switch c.Status {
				case "pass":
					hb.Pass++
				case "warn":
					hb.Warn++
				default:
					hb.Fail++
				}
			}
		}
		hosts = append(hosts, hb)
	}
	win := "24h"
	if window == time.Hour {
		win = "1h"
	}
	return ai.ThreatData{Window: win, Alerts: alerts, HostStates: hosts}
}

// collectDutyData 组装值班摘要输入（近 24h：主机/上下线/告警/定时任务）。
func (s *Server) collectDutyData(sess *auth.Session, window time.Duration) ai.DutyData {
	cutoff := time.Now().Add(-window).UnixMilli()
	visible := s.visibleAgentSet(sess) // nil = 全部
	agents := filterAgents(s.st.ListAgents(), visible)
	hostNames := map[string]string{}

	d := ai.DutyData{Window: "24h", Hosts: []ai.HostBrief{}, Events: []ai.EventBrief{}, Alerts: []ai.AlertBrief{}, Tasks: []ai.TaskBrief{}}
	online, total := 0, 0
	for _, a := range agents {
		hostNames[a.AgentID] = a.Hostname
		total++
		hb := ai.HostBrief{Host: a.Hostname, Online: a.Online}
		if a.Online {
			online++
			if a.LastMetric != nil {
				hb.CPU = a.LastMetric.CPUPercent
				hb.Mem = a.LastMetric.MemPercent
				hb.Disk = a.LastMetric.DiskPercent
			}
		}
		d.Hosts = append(d.Hosts, hb)
	}
	if total > 0 {
		d.OnlineRate = float64(int(float64(online)/float64(total)*1000)) / 10
	}

	for _, e := range s.hist.ListVisible("", visible, 200) {
		// 可见性隔离已由 ListVisible 在锁内遍历中完成（配额只花在
		// 可见主机——List 的 fetch cap 先到先得，不可见主机刷满 200
		// 条时可见主机的新事件整批被挤出 fetch 结果，摘要里可见主机
		// 凭空消失）；与同函数的告警/任务段、StatsVisible 同一纪律
		if e.At < cutoff {
			continue
		}
		eb := ai.EventBrief{Host: e.Hostname, Kind: e.Kind, At: ai.FmtTime(e.At)}
		if e.Kind == "offline" && e.DurationS > 0 {
			eb.Note = "离线 " + (time.Duration(e.DurationS) * time.Second).String()
		}
		d.Events = append(d.Events, eb)
		if len(d.Events) >= 40 {
			break
		}
	}

	// 与同函数的事件（hist.List 最新在前）、任务记录（Records 倒序）同一
	// 纪律：AllAlerts 是 agents map 的随机迭代序，直进 prompt 意味着同一
	// 份数据每次喂给模型的顺序都不同。先全量收集按发生时间倒序，再截断
	// 到 60 条——最新优先保留，输出可复现。
	dutyAlerts := []*store.Alert{}
	for _, al := range s.st.AllAlerts(true) {
		if al.CreatedAt < cutoff {
			continue
		}
		if visible != nil && !visible[al.AgentID] {
			continue
		}
		dutyAlerts = append(dutyAlerts, al)
	}
	sort.Slice(dutyAlerts, func(i, j int) bool { return dutyAlerts[i].CreatedAt > dutyAlerts[j].CreatedAt })
	for _, al := range dutyAlerts {
		d.Alerts = append(d.Alerts, ai.AlertBrief{
			Host: hostNames[al.AgentID], Kind: al.Kind, Level: al.Level, Title: al.Title,
			Detail: ai.TrimDetail(al.Detail, 120), At: ai.FmtTime(al.CreatedAt), Resolved: al.Resolved,
		})
		if len(d.Alerts) >= 60 {
			break
		}
	}

	for _, rec := range s.tasks.Records(200) {
		if rec.StartedAt < cutoff {
			continue
		}
		// 可见性隔离：与同函数的事件/告警循环、handleTaskRecords 同一
		// 纪律——范围外主机的任务记录（含命令输出摘要）不得进 prompt
		// （主机名与 stderr 尾巴会经模型输出泄给受限用户）；AgentID=="*"
		// （空目标任务的执行扇出）与全部主机相关，仅不受限用户可见。
		// 放在配额截断之前，配额只花在可见主机。
		if visible != nil && (rec.AgentID == "*" || !visible[rec.AgentID]) {
			continue
		}
		d.TaskTotal++
		tb := ai.TaskBrief{Task: rec.TaskName, Host: hostNames[rec.AgentID], OK: rec.OK, At: ai.FmtTime(rec.StartedAt)}
		if rec.OK {
			d.TaskOK++
		} else {
			d.TaskFail++
			note := rec.Error
			if note == "" {
				note = rec.Stderr
			}
			if rec.TimedOut {
				note = "执行超时"
			}
			tb.Note = ai.TrimDetail(note, 100)
		}
		d.Tasks = append(d.Tasks, tb)
		if len(d.Tasks) >= 60 {
			break
		}
	}
	return d
}

// handleAIThreat POST /api/ai/threat —— AI 威胁研判（AI 安全）。
func (s *Server) handleAIThreat(w http.ResponseWriter, r *http.Request) {
	s.handleAIGlobal(w, r, "ai_threat", ai.ThreatSysPrompt(), func(sess *auth.Session) (string, error) {
		return ai.BuildThreatPrompt(s.collectThreatData(sess, 24*time.Hour)), nil
	})
}

// handleAIDuty POST /api/ai/duty —— AI 值班摘要（AI 运营；近 24h 平台运行情况）。
func (s *Server) handleAIDuty(w http.ResponseWriter, r *http.Request) {
	s.handleAIGlobal(w, r, "ai_duty", ai.DutySysPrompt(), func(sess *auth.Session) (string, error) {
		return ai.BuildDutyPrompt(s.collectDutyData(sess, 24*time.Hour)), nil
	})
}

// handleAIGlobal 全局 AI 分析的公共骨架：全局 system.ai 权限 + 启用检查 + 数据组装 + 审计。
func (s *Server) handleAIGlobal(w http.ResponseWriter, r *http.Request, auditAction, sys string, build func(*auth.Session) (string, error)) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, "system.ai", "") {
		fail(w, http.StatusForbidden, 40300, "无 AI 分析权限")
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.ai == nil || !s.ai.Enabled() {
		fail(w, http.StatusBadRequest, 40010, "AI 分析未启用，请先在系统设置中配置 API Key")
		return
	}
	prompt, err := build(sess)
	if err != nil {
		fail(w, http.StatusBadRequest, 40011, err.Error())
		return
	}
	res, err := s.ai.AnalyzeAs(r.Context(), sys, prompt)
	if err != nil {
		// 与单机 AI 分析同一限流语义（预算见 ai.aiBudgetPerMin）
		if errors.Is(err, ai.ErrRateLimited) {
			fail(w, http.StatusTooManyRequests, 42900, "AI 调用过于频繁，请稍后再试")
			return
		}
		fail(w, http.StatusBadGateway, 50212, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, auditAction, "", clientIP(r), true, "")
	ok(w, res)
}
