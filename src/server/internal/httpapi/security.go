package httpapi

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"

	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// ==================== 安全中心（全局） ====================
//
// 单主机的安全审计（/api/agents/{id}/security）是按需代理 agent 执行并
// 缓存结果（store.Agent.Security / SecurityAt）。安全中心的三张全局页在
// 不改 agent 的前提下基于这些缓存聚合：
//   - 安全态势：各主机最新审计摘要 + 全局通过率 + 检查项分布
//   - 合规基线：主机 × 检查项矩阵（数据同源，前端换一种呈现）
//   - 全量复检：对可见在线主机并发跑一次 security_audit 刷新缓存

// PostureHost 安全态势单主机行
type PostureHost struct {
	AgentID         string `json:"agent_id"`
	Hostname        string `json:"hostname"`
	Online          bool   `json:"online"`
	CtforgeState    string `json:"ctforge_state,omitempty"`
	AuditAt         int64  `json:"audit_at,omitempty"` // 毫秒；0=从未巡检
	Pass            int    `json:"pass"`
	Warn            int    `json:"warn"`
	Fail            int    `json:"fail"`
	FirewallActive  bool   `json:"firewall_active"`
	SSHRootLogin    bool   `json:"ssh_root_login"`
	SSHPasswordAuth bool   `json:"ssh_password_auth"`
}

// PostureItem 检查项聚合（跨主机）
type PostureItem struct {
	Item  string `json:"item"`
	Pass  int    `json:"pass"`
	Warn  int    `json:"warn"`
	Fail  int    `json:"fail"`
	Total int    `json:"total"`
}

// PostureSummary 全局概要
type PostureSummary struct {
	HostsTotal     int     `json:"hosts_total"`
	HostsOnline    int     `json:"hosts_online"`
	HostsAudited   int     `json:"hosts_audited"`
	HostsWithFail  int     `json:"hosts_with_fail"`
	ChecksTotal    int     `json:"checks_total"`
	PassRate       float64 `json:"pass_rate"` // 0-100
	CtforgeRunning int     `json:"ctforge_running"`
}

// Posture 安全态势响应
type Posture struct {
	Hosts    []PostureHost               `json:"hosts"`
	Items    []PostureItem               `json:"items"`     // 检查项聚合（态势页分布条用）
	ItemsRaw map[string][]proto.SecCheck `json:"items_raw"` // host → 该机各检查项状态（基线矩阵用）
	Summary  PostureSummary              `json:"summary"`
}

// summarizeAudit 解析单主机缓存的 security_audit JSON，统计通过/警告/失败。
// parseAuditFull 解析完整审计结果（聚合与复检共用）。
func parseAuditFull(raw json.RawMessage) (*proto.SecurityAuditResult, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var res proto.SecurityAuditResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, false
	}
	return &res, true
}

// buildPosture 对可见主机聚合安全态势（纯函数，便于测试）。
func buildPosture(agents []*store.Agent) *Posture {
	p := &Posture{Hosts: []PostureHost{}, Items: []PostureItem{}, ItemsRaw: map[string][]proto.SecCheck{}}
	itemIdx := map[string]*PostureItem{}
	itemOrder := []*PostureItem{} // 首次出现顺序（p.Items 最后物化，避免值拷贝丢计数）
	var passTotal, checkTotal int
	for _, a := range agents {
		ph := PostureHost{
			AgentID:      a.AgentID,
			Hostname:     a.Hostname,
			Online:       a.Online,
			CtforgeState: a.CtforgeState,
			AuditAt:      a.SecurityAt,
		}
		if a.CtforgeState == "running" {
			p.Summary.CtforgeRunning++
		}
		if res, ok := parseAuditFull(a.Security); ok {
			ph.FirewallActive = res.Firewall.Active
			ph.SSHRootLogin = res.SSH.PermitRootLogin
			ph.SSHPasswordAuth = res.SSH.PasswordAuth
			for _, c := range res.Checks {
				checkTotal++
				switch c.Status {
				case "pass":
					ph.Pass++
					passTotal++
				case "warn":
					ph.Warn++
				default:
					ph.Fail++
				}
				it, exists := itemIdx[c.Item]
				if !exists {
					it = &PostureItem{Item: c.Item}
					itemIdx[c.Item] = it
					itemOrder = append(itemOrder, it)
				}
				it.Total++
				switch c.Status {
				case "pass":
					it.Pass++
				case "warn":
					it.Warn++
				default:
					it.Fail++
				}
			}
			if ph.Pass+ph.Warn+ph.Fail > 0 {
				p.Summary.HostsAudited++
			}
			if ph.Fail > 0 {
				p.Summary.HostsWithFail++
			}
			p.ItemsRaw[a.AgentID] = res.Checks
		}
		p.Summary.HostsTotal++
		if a.Online {
			p.Summary.HostsOnline++
		}
		p.Hosts = append(p.Hosts, ph)
	}
	p.Summary.ChecksTotal = len(itemOrder)
	if checkTotal > 0 {
		p.Summary.PassRate = float64(int(float64(passTotal)/float64(checkTotal)*1000)) / 10
	}
	for _, it := range itemOrder {
		p.Items = append(p.Items, *it)
	}
	// 主机按风险排序：失败多在前，其次警告；同分按主机名
	sort.SliceStable(p.Hosts, func(i, j int) bool {
		hi, hj := p.Hosts[i], p.Hosts[j]
		if hi.Fail != hj.Fail {
			return hi.Fail > hj.Fail
		}
		if hi.Warn != hj.Warn {
			return hi.Warn > hj.Warn
		}
		return hi.Hostname < hj.Hostname
	})
	// ItemsRaw 键稳定化（map 直接序列化即可，键为 agentID）
	return p
}

// handleSecurityPosture GET /api/security/posture —— 安全态势聚合（读缓存，秒回）。
func (s *Server) handleSecurityPosture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusUnauthorized, 40100, "unauthorized")
		return
	}
	// filterAgents(nil 集 = 全部，admin/scope.all)
	agents := filterAgents(s.st.ListAgents(), s.visibleAgentSet(sess))
	ok(w, buildPosture(agents))
}

// BaselineRefreshResult 全量复检单主机结果
type BaselineRefreshResult struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Pass     int    `json:"pass"`
	Warn     int    `json:"warn"`
	Fail     int    `json:"fail"`
}

// handleBaselineRefresh POST /api/security/baseline/refresh —— 对可见在线主机
// 并发跑一次 security_audit 刷新缓存（有界并发，单机 30s 超时）。
// 需要对应主机的 agent.security 权限（与单主机安全审计一致）。
func (s *Server) handleBaselineRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusUnauthorized, 40100, "unauthorized")
		return
	}
	visible := s.visibleAgentSet(sess) // nil = 全部
	type job struct {
		id   string
		host string
	}
	jobs := []job{}
	for _, a := range s.st.ListAgents() {
		if !a.Online || (visible != nil && !visible[a.AgentID]) {
			continue
		}
		if !s.hasPerm(sess.Username, "agent.security", a.AgentID) {
			continue
		}
		jobs = append(jobs, job{a.AgentID, a.Hostname})
	}
	results := make([]BaselineRefreshResult, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8) // 有界并发：最多同时 8 台
	for i, jb := range jobs {
		wg.Add(1)
		go func(i int, jb job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := BaselineRefreshResult{AgentID: jb.id, Hostname: jb.host}
			ac, online := s.agent.Get(jb.id)
			if !online {
				res.Error = "agent offline"
				results[i] = res
				return
			}
			resp, err := ac.Request(proto.MsgSecurityAudit, "", nil, 30*time.Second)
			if err != nil {
				res.Error = err.Error()
				results[i] = res
				return
			}
			s.st.CacheResult(jb.id, "security", resp.Payload)
			if audit, okp := parseAuditFull(resp.Payload); okp {
				for _, c := range audit.Checks {
					switch c.Status {
					case "pass":
						res.Pass++
					case "warn":
						res.Warn++
					default:
						res.Fail++
					}
				}
			}
			res.OK = true
			results[i] = res
		}(i, jb)
	}
	wg.Wait()
	succeeded := 0
	for _, x := range results {
		if x.OK {
			succeeded++
		}
	}
	s.auth.AddAudit(sess.Username, "security_rescan", "", clientIP(r), true, "")
	ok(w, map[string]any{
		"results": results,
		"total":   len(results),
		"ok":      succeeded,
		"failed":  len(results) - succeeded,
	})
}
