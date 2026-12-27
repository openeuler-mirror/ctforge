// 扩展管理端点：权限分组与授权、上下线历史、端口转发、AI 分析配置、
// 硬件/磁盘 IO 采集、统计总览与网络拓扑。
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"ctforge/server/internal/ai"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/crash"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/portfwd"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/smart"
	"ctforge/server/internal/store"
	"golang.org/x/crypto/ssh"
)

// ==================== 权限元信息 ====================

// GET /api/perms/meta
func (s *Server) handlePermsMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ok(w, map[string]any{
		"groups": perms.PermGroups,
		"perms":  perms.AllPerms(),
		"levels": map[string]int{
			"readonly": 1, "operator": 2, "advanced": 3, "admin": 4,
		},
	})
}

// ==================== 分组管理 ====================

// GET/POST /api/groups
func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// 分组为全站引用数据（过滤/展示），登录即可读
		ok(w, s.perms.ListGroups())
	case http.MethodPost:
		// 分组维护（菜单 perm: system.group）
		sess := s.requirePerm(w, r, perms.PermGroup, "")
		if sess == nil {
			return
		}
		var g perms.Group
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil || g.Name == "" {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect {name,agents}")
			return
		}
		if err := s.perms.UpsertGroup(&g); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "group_create", g.ID, clientIP(r), true, g.Name)
		ok(w, g)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// PUT/DELETE /api/groups/{id}
func (s *Server) handleGroupByID(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermGroup, "")
	if sess == nil {
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/groups/"), "/")
	if id == "" {
		fail(w, http.StatusBadRequest, 40001, "missing group id")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var g perms.Group
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		g.ID = id
		if err := s.perms.UpsertGroup(&g); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "group_update", id, clientIP(r), true, g.Name)
		ok(w, g)
	case http.MethodDelete:
		if err := s.perms.DeleteGroup(id); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "group_delete", id, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// ==================== 账户授权 ====================

// GET /api/grants
func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 授权列表含全部用户权限面：system.accounts
	if s.requirePerm(w, r, perms.PermAccounts, "") == nil {
		return
	}
	ok(w, s.perms.ListGrants())
}

// GET/PUT/DELETE /api/grants/{username}
func (s *Server) handleGrantByUser(w http.ResponseWriter, r *http.Request) {
	// 用户授权管理：system.accounts（RBAC 页账户授权区）
	sess := s.requirePerm(w, r, perms.PermAccounts, "")
	if sess == nil {
		return
	}
	username := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/grants/"), "/")
	if username == "" {
		fail(w, http.StatusBadRequest, 40001, "missing username")
		return
	}
	switch r.Method {
	case http.MethodGet:
		g := s.perms.GetGrant(username)
		if g == nil {
			// 未配置：返回空授权（admin 默认全权）
			if a := s.findAccount(username); a != nil && a.Role == auth.RoleAdmin {
				g = &perms.Grant{
					Username:    username,
					Permissions: []string{perms.PermBilling},
					Scope:       perms.MachineScope{All: true},
				}
			} else {
				g = &perms.Grant{Username: username, Permissions: []string{}}
			}
		}
		ok(w, g)
	case http.MethodPut:
		var g perms.Grant
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		g.Username = username
		g.UpdatedBy = sess.Username
		if err := s.perms.UpsertGrant(&g); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "grant_update", username, clientIP(r), true,
			strconv.Itoa(len(g.Permissions))+" perms")
		ok(w, g)
	case http.MethodDelete:
		if err := s.perms.DeleteGrant(username); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "grant_delete", username, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) findAccount(username string) *auth.AccountView {
	for _, a := range s.auth.ListAccounts() {
		if a.Username == username {
			return a
		}
	}
	return nil
}

// myGrant 当前登录用户的授权（含可见主机）
// handleMySSHKeys 当前用户 SSH 公钥管理（GET 读取 / PUT 整体替换）
func (s *Server) handleMySSHKeys(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusUnauthorized, 40100, "未登录")
		return
	}
	switch r.Method {
	case http.MethodGet:
		ok(w, map[string]any{"keys": s.auth.GetSSHPublicKeys(sess.Username)})
	case http.MethodPut:
		var req struct {
			Keys []string `json:"keys"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect {keys: [...]}")
			return
		}
		// 校验公钥格式：ssh-rsa/ssh-ed25519/ecdsa-sha2-*/sk-*（FIDO2）。
		// 用 ssh.ParseAuthorizedKey 解析——此前只查 "ssh-" 前缀：
		// ①ecdsa-sha2-* 与 sk-* 公钥全被拒（注释却声称接受 ecdsa），
		//   而 sshgateway 的 PublicKeyCallback 按密钥 blob 匹配、
		//   x/crypto/ssh 全类型支持——上传侧把合法钥拒之门外；
		// ②"ssh-rsa 任意垃圾" 反而放行，存成一把永远匹配不上的废钥
		var pubKeyErrs []string
		for _, k := range req.Keys {
			_, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(k))
			if perr != nil {
				pubKeyErrs = append(pubKeyErrs, k)
			}
		}
		if len(pubKeyErrs) > 0 {
			fail(w, http.StatusBadRequest, 40002,
				fmt.Sprintf("公钥格式错误（需 OpenSSH authorized_keys 格式，支持 ssh-ed25519/ecdsa-sha2/ssh-rsa/sk-*）: %s",
					strings.Join(pubKeyErrs, "; ")))
			return
		}
		if err := s.auth.SetSSHPublicKeys(sess.Username, req.Keys, clientIP(r)); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		ok(w, map[string]any{"ok": true, "count": len(req.Keys)})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

func (s *Server) handleMyGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	sess := s.requireAuth(w, r)
	if sess == nil {
		return
	}
	g := s.perms.GetGrant(sess.Username)
	permissions := []string{}
	var scope perms.MachineScope
	var expiresAt int64
	if g != nil && len(g.Permissions) > 0 {
		permissions = append(permissions, g.Permissions...)
		scope = g.Scope
		expiresAt = g.ExpiresAt
	}
	if s.perms != nil {
		// 用户组授权并集：权限点合并；机器范围任一全部主机即全部
		permissions = append(permissions, s.perms.EffectivePerms(sess.Username)...)
		if s.perms.EffectiveScopeAll(sess.Username) {
			scope.All = true
		}
	}
	if len(permissions) == 0 {
		// 未配置授权：admin 全权；其他角色默认 L1 只读 + 仅名下/所属部门主机
		// （服务端按可见性过滤 /api/agents，操作权限需 RBAC 授权扩展）
		switch sess.Role {
		case auth.RoleAdmin:
			permissions = []string{perms.PermBilling}
			scope = perms.MachineScope{All: true}
		default:
			permissions = perms.PermGroups[0].Perms
			scope = perms.MachineScope{}
		}
	}
	// 去重（直接授权与组授权可能重叠）
	seen := map[string]bool{}
	uniq := make([]string, 0, len(permissions))
	for _, p := range permissions {
		if !seen[p] {
			seen[p] = true
			uniq = append(uniq, p)
		}
	}
	ok(w, map[string]any{
		"username":    sess.Username,
		"role":        sess.Role,
		"permissions": uniq,
		"scope":       scope,
		"expires_at":  expiresAt,
		"valid":       s.perms == nil || s.perms.Check(sess.Username, "agent.view", ""),
	})
}

// ==================== 上下线历史 ====================

// GET /api/history?agent_id=&limit=
func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 上下线历史属机器级数据：按可见性过滤（非 admin 仅可见主机）
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusUnauthorized, 40100, "unauthorized")
		return
	}
	agentID := r.URL.Query().Get("agent_id")
	if agentID != "" && !s.hasPerm(sess.Username, perms.PermAgentView, agentID) {
		fail(w, http.StatusForbidden, 40300, "权限不足")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	// 可见性过滤必须发生在 fetch 内（ListVisible）：List 尾向取「最新
	// limit 条」不看可见性，fetch 后再过滤时窗口内不可见主机刷满配额
	// 会把可见主机的事件整批挤出 fetch 结果——受限用户的历史列表里
	// 可见主机凭空消失。与 StatsVisible、值班摘要事件段同一纪律：
	// 配额只花在可见主机。admin（可见集 nil）行为与 List 完全一致。
	events := s.hist.ListVisible(agentID, s.visibleAgentSet(sess), limit)
	ok(w, events)
}

// GET /api/history/stats?agent_id=&hours=24
func (s *Server) handleHistoryStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 720 {
		hours = 24
	}
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusUnauthorized, 40100, "unauthorized")
		return
	}
	agentID := r.URL.Query().Get("agent_id")
	if agentID != "" && !s.hasPerm(sess.Username, perms.PermAgentView, agentID) {
		fail(w, http.StatusForbidden, 40300, "权限不足")
		return
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli()
	// 聚合查询（agent_id 为空，跨全量主机）必须按可见集合隔离：
	// 非 admin 只统计可见主机。事件列表（handleHistory）此前已按
	// visibleAgentSet 过滤，而统计路径无任何可见性过滤——不可见主机
	// 的上下线次数/离线时长/延迟会泄进受限用户的聚合结果。
	if agentID == "" {
		if set := s.visibleAgentSet(sess); set != nil {
			ok(w, s.hist.StatsVisible("", set, since))
			return
		}
	}
	ok(w, s.hist.Stats(agentID, since))
}

// ==================== 端口转发 ====================

// GET/POST /api/portforwards
func (s *Server) handlePortForwards(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, perms.PermPortForward, "") {
		fail(w, http.StatusForbidden, 40300, "无端口转发权限")
		return
	}
	switch r.Method {
	case http.MethodGet:
		// 列表同样按机器范围隔离（与 create/delete 同口径）：转发条目
		// 携带目标主机的内部服务端口与创建人，此前对持权用户全量吐出
		// ——仅被授权 h1 的用户也能看到 h2 上开了哪些内部服务、谁开的。
		list := s.pf.List()
		mine := make([]*portfwd.Forward, 0, len(list))
		for _, f := range list {
			if s.hasPerm(sess.Username, perms.PermPortForward, f.AgentID) {
				mine = append(mine, f)
			}
		}
		ok(w, mine)
	case http.MethodPost:
		var f portfwd.Forward
		if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		if f.AgentID == "" || f.LocalPort <= 0 || f.TargetPort <= 0 {
			fail(w, http.StatusBadRequest, 40002, "需要 agent_id / local_port / target_port")
			return
		}
		if f.TargetPort < 1024 {
			fail(w, http.StatusBadRequest, 40003, "服务端监听端口需 >= 1024")
			return
		}
		// 机器范围绑定：入口的空目标 hasPerm 是列表级粗门（任意 scope
		// 有授权即过），建转发必须对目标主机精确校验——否则仅被授权
		// h1 的用户可打通 h2 的网络服务
		if !s.hasPerm(sess.Username, perms.PermPortForward, f.AgentID) {
			fail(w, http.StatusForbidden, 40301, "无该主机的端口转发权限")
			return
		}
		f.CreatedBy = sess.Username
		if err := s.pf.Create(r.Context(), &f); err != nil {
			fail(w, http.StatusBadGateway, 50211, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "portfwd_create", f.AgentID, clientIP(r), true,
			strconv.Itoa(f.TargetPort)+"->"+strconv.Itoa(f.LocalPort))
		ok(w, f)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// DELETE /api/portforwards/{id}
func (s *Server) handlePortForwardByID(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, perms.PermPortForward, "") {
		fail(w, http.StatusForbidden, 40300, "无端口转发权限")
		return
	}
	if r.Method != http.MethodDelete {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/portforwards/"), "/")
	// 解析转发归属主机后按机器范围校验（与 create 同口径）：入口的
	// 空目标检查会让任何持权用户删掉他人在别的主机上的转发。
	// 转发不存在时跳过（保持原有的 not found 应答）
	target := ""
	for _, fw := range s.pf.List() {
		if fw.ID == id {
			target = fw.AgentID
			break
		}
	}
	if target != "" && !s.hasPerm(sess.Username, perms.PermPortForward, target) {
		fail(w, http.StatusForbidden, 40301, "无该主机的端口转发权限")
		return
	}
	if err := s.pf.Close(id); err != nil {
		fail(w, http.StatusBadRequest, 40004, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "portfwd_close", id, clientIP(r), true, "")
	ok(w, map[string]any{"ok": true})
}

// ==================== AI 分析 ====================

// GET/PUT /api/ai/config
func (s *Server) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermAI, "")
	if sess == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cp := s.ai.Config()
		if cp.APIKey != "" {
			cp.APIKey = "configured"
		}
		ok(w, cp)
	case http.MethodPut:
		var cfg ai.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		// 若前端回传 "configured" 表示未修改，保留原 key
		if cfg.APIKey == "configured" {
			cfg.APIKey = s.ai.Config().APIKey
		}
		// 落盘：tmp+rename 原子写（与 auth/perms/rules/tasks 的保存纪律
		// 一致——原地 WriteFile 崩溃时会留下截断的 JSON）。写失败必须当场
		// 500：此前错误被整体丢弃，管理员拿到 ok:true 而配置从未落盘，
		// 「已保存」的假象要维持到重启才穿帮；内存态与审计只在成功后更新。
		data, err := json.MarshalIndent(&cfg, "", "  ")
		if err == nil {
			tmp := s.aiCfgPath + ".tmp"
			err = os.WriteFile(tmp, data, 0600)
			if err == nil {
				err = os.Rename(tmp, s.aiCfgPath)
			}
		}
		if err != nil {
			s.auth.AddAudit(sess.Username, "ai_config", "", clientIP(r), false, "落盘失败: "+err.Error())
			fail(w, http.StatusInternalServerError, 50020, "AI 配置落盘失败: "+err.Error())
			return
		}
		s.ai.UpdateCfg(cfg)
		s.auth.AddAudit(sess.Username, "ai_config", "", clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// POST /api/agents/{id}/ai-analyze
func (s *Server) handleAIAnalyze(w http.ResponseWriter, r *http.Request, id string) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, perms.PermAI, id) {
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
	a, found := s.st.GetAgent(id)
	if !found {
		fail(w, http.StatusNotFound, 40401, "agent not found")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}

	// 采集硬件信息
	hw := map[string]any{}
	if resp, err := ac.Request(r.Context(), proto.MsgHardware, "", nil, 25*time.Second); err == nil {
		_ = json.Unmarshal(resp.Payload, &hw)
	}

	metrics := map[string]any{}
	if a.LastMetric != nil {
		metrics["cpu_percent"] = a.LastMetric.CPUPercent
		metrics["mem_percent"] = a.LastMetric.MemPercent
		metrics["mem_used_mb"] = a.LastMetric.MemUsedKB / 1024
		metrics["mem_total_mb"] = a.LastMetric.MemTotalKB / 1024
		metrics["disk_percent"] = a.LastMetric.DiskPercent
		metrics["disk_used_gb"] = float64(a.LastMetric.DiskUsedKB) / 1024 / 1024
		metrics["disk_total_gb"] = float64(a.LastMetric.DiskTotalKB) / 1024 / 1024
		metrics["load1"] = a.LastMetric.Load1
		metrics["load5"] = a.LastMetric.Load5
		metrics["load15"] = a.LastMetric.Load15
		metrics["procs"] = a.LastMetric.Procs
		metrics["uptime_sec"] = a.LastMetric.UptimeSec
	}
	metrics["net_rx_rate_bps"] = a.NetRxRate
	metrics["net_tx_rate_bps"] = a.NetTxRate
	metrics["tcp_conns"] = a.NetConns
	metrics["latency_ms"] = a.LatencyMs
	metrics["offline_count"] = a.OfflineCount

	prompt := ai.BuildPrompt(a.Hostname, a.OSVersion, a.Kernel, metrics, hw)
	res, err := s.ai.Analyze(r.Context(), prompt)
	if err != nil {
		// 全局预算限流是「稍后再试」而非上游故障：429 与 502 分开，
		// 前端提示与重试语义才不失真（预算见 ai.aiBudgetPerMin）
		if errors.Is(err, ai.ErrRateLimited) {
			fail(w, http.StatusTooManyRequests, 42900, "AI 调用过于频繁，请稍后再试")
			return
		}
		fail(w, http.StatusBadGateway, 50212, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "ai_analyze", id, clientIP(r), true, "")
	ok(w, res)
}

// ==================== 硬件 / 磁盘 IO ====================

// GET /api/agents/{id}/hardware
func (s *Server) handleHardware(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgHardware, "", nil, 25*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var hw proto.HardwareResult
	if err := proto.DecodePayload(resp, &hw); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, hw)
}

// GET /api/agents/{id}/disk-io
func (s *Server) handleDiskIO(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDiskIO, "", nil, 15*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var io proto.DiskIOPayload
	if err := proto.DecodePayload(resp, &io); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, io)
}

// GET /api/agents/{id}/disk-smart
// 磁盘清单 + SMART 健康视图。agent 后台每 5 分钟刷新 SMART 快照并本地缓存，
// 此处请求直接命中缓存（毫秒级返回）；collected_at 透传采集时刻，0 表示
// agent 刚启动首个快照还在采集中，前端轮询等待。超时保留 60s 仅作兜底。
func (s *Server) handleDiskSmart(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDiskSmart, "", nil, 60*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var result proto.DiskSmartResult
	if err := proto.DecodePayload(resp, &result); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	disks := make([]smart.DiskView, 0, len(result.Disks))
	for _, d := range result.Disks {
		disks = append(disks, smart.Enrich(d))
	}
	ok(w, map[string]any{"disks": disks, "collected_at": result.CollectedAt})
}

// GET /api/agents/{id}/login-log
// 登录历史：agent 解析 wtmp（成功登录）/ btmp（失败尝试），最近在前。
func (s *Server) handleLoginLog(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermSysLog, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgLoginLog, "", nil, 15*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.LoginLogResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// GET /api/agents/{id}/reboot-log
// 重启历史：开机/关机配对与当前开机状态，agent 从 wtmp 与 procfs 得出。
func (s *Server) handleRebootLog(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermSysLog, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgRebootLog, "", nil, 15*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.RebootLogResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// 通用：无参数日志视图转发（认证/内核/定时任务/软件包同型面板）
func handleAgentLog[T any](s *Server, w http.ResponseWriter, r *http.Request, id string, msg string, res *T) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermSysLog, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), msg, "", nil, 15*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	if err := proto.DecodePayload(resp, res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// GET /api/agents/{id}/auth-log
// 认证事件：sudo/su/SSH 成功失败与无效用户、会话开启关闭，agent 解析 auth.log/secure。
func (s *Server) handleAuthLog(w http.ResponseWriter, r *http.Request, id string) {
	var res proto.AuthLogResult
	handleAgentLog(s, w, r, id, proto.MsgAuthLog, &res)
}

// GET /api/agents/{id}/kernel-log
// 内核日志：环形缓冲最近事件（级别+墙钟时间）。
func (s *Server) handleKernelLog(w http.ResponseWriter, r *http.Request, id string) {
	var res proto.KernelLogResult
	handleAgentLog(s, w, r, id, proto.MsgKernelLog, &res)
}

// pullCrashLog 拉取目标主机的宕机采集；在线拉取失败或 agent 离线时降级
// 回放缓存（Stale=true）。返回 (结果, 0, "") 或 (nil, 业务码, 消息)。
func (s *Server) pullCrashLog(ctx context.Context, id string) (*proto.CrashLogResult, int, string) {
	serveCached := func() (*proto.CrashLogResult, bool) {
		data, _ := s.st.CachedCrashLog(id)
		if len(data) == 0 {
			return nil, false
		}
		var cached proto.CrashLogResult
		if json.Unmarshal(data, &cached) != nil {
			return nil, false
		}
		cached.Stale = true
		return &cached, true
	}
	ac, online := s.agent.Get(id)
	if !online {
		if cached, hit := serveCached(); hit {
			return cached, 0, ""
		}
		return nil, 50201, "agent offline"
	}
	// journalctl 两级查询各 15s 超时 + vmcore 读取，整体预算放宽到 45s
	resp, err := ac.Request(ctx, proto.MsgCrashLog, "", nil, 45*time.Second)
	if err != nil {
		if cached, hit := serveCached(); hit {
			return cached, 0, ""
		}
		return nil, 50401, err.Error()
	}
	var res proto.CrashLogResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		return nil, 50001, err.Error()
	}
	s.st.CacheCrashLog(id, resp.Payload)
	return &res, 0, ""
}

// crashCacheTTL 缓存优先窗口：窗口内重复打开面板/匹配/分析直接回放缓存，
// 不再每次都触发 agent 侧 45s 预算的 journalctl 双查询。
const crashCacheTTL = 10 * time.Minute

// getCrashLog 采集口径统一入口。默认缓存优先：TTL 内的缓存直接回放
// （agent 恰好离线时补标 stale），refresh=true 跳过缓存强制在线重采；
// 缓存缺失、超龄或重采失败时走 pullCrashLog 的降级回看。
func (s *Server) getCrashLog(ctx context.Context, id string, refresh bool) (*proto.CrashLogResult, int, string) {
	if !refresh {
		if data, at := s.st.CachedCrashLog(id); len(data) > 0 && time.Since(time.UnixMilli(at)) < crashCacheTTL {
			var res proto.CrashLogResult
			if json.Unmarshal(data, &res) == nil {
				if _, online := s.agent.Get(id); !online {
					res.Stale = true
				}
				return &res, 0, ""
			}
		}
	}
	return s.pullCrashLog(ctx, id)
}

// GET /api/agents/{id}/crash-log
// 宕机采集：kdump vmcore / journalctl 上次启动 / 当前启动三源提取崩溃原因与
// Call Trace。采集昂贵（journalctl 双查询），成功即缓存于 store；agent 离线或
// 本次拉取失败时降级回看最近缓存（stale=true）。
func (s *Server) handleCrashLog(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermSysLog, id) == nil {
		return
	}
	res, code, msg := s.getCrashLog(r.Context(), id, r.URL.Query().Get("refresh") == "1")
	if res == nil {
		fail(w, statusOfCode(code), code, msg)
		return
	}
	ok(w, res)
}

// POST /api/agents/{id}/crash-log/match
// 拉取（或回放缓存）宕机采集，对全库知识执行堆栈匹配，返回逐现场命中报告。
func (s *Server) handleCrashMatch(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermSysLog, id) == nil {
		return
	}
	res, code, msg := s.getCrashLog(r.Context(), id, r.URL.Query().Get("refresh") == "1")
	if res == nil {
		fail(w, statusOfCode(code), code, msg)
		return
	}
	rep := crash.MatchAll(s.crashKB.Patterns(), id, res)
	if len(rep.Reports) > 0 {
		s.auth.AddAudit(sessionFrom(r.Context()).Username, "crash_match", id, clientIP(r), true,
			fmt.Sprintf("sites=%d matched=%d", len(rep.Reports), rep.Matched))
	}
	ok(w, rep)
}

// POST /api/agents/{id}/crash-analyze
// 大模型宕机分析：拉取崩溃现场 → 知识库匹配 → 组装 prompt → AI 网关。
// 返回 {analysis, match}：AI 结论与知识库命中报告一并带回。
func (s *Server) handleCrashAnalyze(w http.ResponseWriter, r *http.Request, id string) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, perms.PermAI, id) {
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
	a, found := s.st.GetAgent(id)
	if !found {
		fail(w, http.StatusNotFound, 40401, "agent not found")
		return
	}
	res, code, msg := s.getCrashLog(r.Context(), id, r.URL.Query().Get("refresh") == "1")
	if res == nil {
		fail(w, statusOfCode(code), code, msg)
		return
	}
	if len(res.Entries) == 0 {
		fail(w, http.StatusBadRequest, 40011, "未采集到崩溃现场（目标主机可能没有宕机记录）")
		return
	}
	rep := crash.MatchAll(s.crashKB.Patterns(), id, res)

	// 组装 AI 输入：每个现场收敛建堆栈 + 伴生事件 + 原文尾巴 + 命中摘要
	data := ai.CrashData{Host: a.Hostname, Kernel: res.Kernel, Stale: res.Stale}
	if rep.Matched == 0 {
		data.Note = "宕机知识库未命中：请重点解读 Call Trace，判断是否为新崩溃模式"
	}
	for i := range rep.Reports {
		er := &rep.Reports[i]
		if er.Entry == nil {
			continue
		}
		brief := ai.CrashSiteBrief{
			Source:    er.Source,
			CrashTime: ai.FmtTime(er.CrashTime * 1000),
			Panic:     er.Panic,
			Tainted:   er.Entry.Tainted,
			RawTail:   ai.TrimDetail(er.Entry.RawTail, 6000),
		}
		for _, f := range er.Entry.Frames {
			line := f.Raw
			if f.Module != "" {
				line += " [" + f.Module + "]"
			}
			brief.Frames = append(brief.Frames, line)
		}
		for _, ev := range er.Entry.Events {
			brief.Events = append(brief.Events, ev.Kind+": "+ev.Line)
		}
		for _, h := range er.Hits {
			brief.Hits = append(brief.Hits, ai.CrashHitBrief{Pattern: h.Name, Confidence: h.Confidence, Reason: h.Reason})
		}
		data.Sites = append(data.Sites, brief)
	}

	analysis, err := s.ai.AnalyzeAs(r.Context(), ai.CrashSysPrompt(), ai.BuildCrashPrompt(data))
	if err != nil {
		// 与单机指标分析同一限流语义（预算见 ai.aiBudgetPerMin）
		if errors.Is(err, ai.ErrRateLimited) {
			fail(w, http.StatusTooManyRequests, 42900, "AI 调用过于频繁，请稍后再试")
			return
		}
		fail(w, http.StatusBadGateway, 50212, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "crash_analyze", id, clientIP(r), true,
		fmt.Sprintf("sites=%d matched=%d", len(rep.Reports), rep.Matched))
	ok(w, map[string]any{"analysis": analysis, "match": rep})
}

// GET /api/agents/{id}/cron-log
// 定时任务：cron 执行记录（用户+命令）。
func (s *Server) handleCronLog(w http.ResponseWriter, r *http.Request, id string) {
	var res proto.CronLogResult
	handleAgentLog(s, w, r, id, proto.MsgCronLog, &res)
}

// GET /api/agents/{id}/pkg-log
// 软件包流水：安装/升级/卸载（dpkg.log/yum.log）。
func (s *Server) handlePkgLog(w http.ResponseWriter, r *http.Request, id string) {
	var res proto.PkgLogResult
	handleAgentLog(s, w, r, id, proto.MsgPkgLog, &res)
}

// ==================== 统计 ====================

// GET /api/stats/overview
func (s *Server) handleStatsOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 统计视图权限点（菜单 perm: system.stats）
	if s.requirePerm(w, r, perms.PermStats, "") == nil {
		return
	}
	agents := s.st.ListAgents()
	// 可见性隔离：非 admin 仅统计其可见主机（授权范围 ∪ 名下 ∪ 部门）
	var visible map[string]bool
	if sess := sessionFrom(r.Context()); sess != nil {
		visible = s.visibleAgentSet(sess)
		agents = filterAgents(agents, visible)
	}
	var online, offline, pending int
	var cpuSum, memSum, diskSum, latSum float64
	var cpuN, memN, diskN, latN int
	var offlineTotal int
	for _, a := range agents {
		switch a.Approval {
		case "pending":
			pending++
		case "approved":
			if a.Online {
				online++
			} else {
				offline++
			}
		}
		offlineTotal += a.OfflineCount
		// 平均资源只取在线主机：离线主机残留的是下线前的陈旧快照
		if a.Online {
			if a.LastMetric != nil {
				cpuSum += a.LastMetric.CPUPercent
				cpuN++
				memSum += a.LastMetric.MemPercent
				memN++
				diskSum += a.LastMetric.DiskPercent
				diskN++
			}
			if a.LatencyMs > 0 {
				latSum += a.LatencyMs
				latN++
			}
		}
	}
	avg := func(sum float64, n int) float64 {
		if n == 0 {
			return 0
		}
		return float64(int(sum/float64(n)*100)) / 100
	}
	total := online + offline
	avail := 0.0
	if total > 0 {
		avail = float64(online) / float64(total) * 100
	}
	// 未恢复告警：仅统计可见主机（visible=nil 表示全部）
	alertsOpen := 0
	for _, al := range s.st.AllAlerts(false) {
		if visible == nil || visible[al.AgentID] {
			alertsOpen++
		}
	}
	ok(w, map[string]any{
		"total":         total,
		"online":        online,
		"offline":       offline,
		"pending":       pending,
		"availability":  float64(int(avail*100)) / 100,
		"avg_cpu":       avg(cpuSum, cpuN),
		"avg_mem":       avg(memSum, memN),
		"avg_disk":      avg(diskSum, diskN),
		"avg_latency":   avg(latSum, latN),
		"offline_total": offlineTotal,
		"alerts_open":   alertsOpen,
	})
}

// GET /api/stats/agents — 每台主机的 24h 统计
func (s *Server) handleStatsAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 统计视图权限点 + 可见性隔离（非 admin 仅返回可见主机）
	sess := s.requirePerm(w, r, perms.PermStats, "")
	if sess == nil {
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 720 {
		hours = 24
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli()
	visible := s.visibleAgentSet(sess)
	out := make([]map[string]any, 0)
	for _, a := range s.st.ListAgents() {
		if a.Approval != "approved" {
			continue
		}
		if visible != nil && !visible[a.AgentID] {
			continue
		}
		st := s.hist.Stats(a.AgentID, since)
		m := map[string]any{
			"agent_id":   a.AgentID,
			"hostname":   a.Hostname,
			"online":     a.Online,
			"latency_ms": a.LatencyMs,
		}
		for k, v := range st {
			m[k] = v
		}
		if a.LastMetric != nil {
			m["cpu"] = a.LastMetric.CPUPercent
			m["mem"] = a.LastMetric.MemPercent
			m["disk"] = a.LastMetric.DiskPercent
		}
		out = append(out, m)
	}
	ok(w, out)
}

// ==================== 拓扑 ====================

// GET /api/topology
func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 拓扑权限点（菜单 perm: system.topology）+ 可见性隔离
	sess := s.requirePerm(w, r, perms.PermTopology, "")
	if sess == nil {
		return
	}
	visible := s.visibleAgentSet(sess)
	serverID := ""
	serverName := ""
	if s.ident != nil {
		serverID = s.ident.ServerID()
		serverName = s.ident.ServerName()
	}
	if serverName == "" {
		serverName = "CTForge Server"
	}
	nodes := make([]map[string]any, 0)
	edges := make([]map[string]any, 0)
	var segs = map[string]int{}

	// 按 /16 网段聚合
	for _, a := range s.st.ListAgents() {
		if a.Approval != "approved" {
			continue
		}
		if visible != nil && !visible[a.AgentID] {
			continue
		}
		nodes = append(nodes, map[string]any{
			"id":        a.AgentID,
			"label":     a.Hostname,
			"type":      "agent",
			"ip":        a.IP,
			"source_ip": a.SourceIP,
			"online":    a.Online,
			"os":        a.OSVersion,
			"kernel":    a.Kernel,
			"latency":   a.LatencyMs,
			"cpu":       metricVal(a, "cpu"),
			"mem":       metricVal(a, "mem"),
			"disk":      metricVal(a, "disk"),
			"groups":    s.perms.GroupsOfAgent(a.AgentID),
			"alerts":    openAlertCount(a),
		})
		edges = append(edges, map[string]any{
			"from":    serverID,
			"to":      a.AgentID,
			"latency": a.LatencyMs,
			"online":  a.Online,
		})
		if seg := subnet16(a.IP); seg != "" {
			segs[seg]++
		}
	}
	segList := make([]map[string]any, 0, len(segs))
	for k, v := range segs {
		segList = append(segList, map[string]any{"subnet": k, "count": v})
	}
	sort.Slice(segList, func(i, j int) bool {
		return segList[i]["subnet"].(string) < segList[j]["subnet"].(string)
	})
	ok(w, map[string]any{
		"server":  map[string]any{"id": serverID, "label": serverName, "type": "server"},
		"nodes":   nodes,
		"edges":   edges,
		"subnets": segList,
	})
}

func metricVal(a *store.Agent, k string) float64 {
	if a.LastMetric == nil {
		return 0
	}
	switch k {
	case "cpu":
		return a.LastMetric.CPUPercent
	case "mem":
		return a.LastMetric.MemPercent
	case "disk":
		return a.LastMetric.DiskPercent
	}
	return 0
}

func openAlertCount(a *store.Agent) int {
	n := 0
	for _, al := range a.Alerts {
		if !al.Resolved {
			n++
		}
	}
	return n
}

func subnet16(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return ""
	}
	return parts[0] + "." + parts[1] + ".0.0/16"
}

// ==================== 远程升级 / 卸载 ====================

// POST /api/agents/{id}/upgrade {url?, sha256?, version?}
func (s *Server) handleRemoteUpgrade(w http.ResponseWriter, r *http.Request, id string) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, perms.PermUpgrade, id) {
		fail(w, http.StatusForbidden, 40300, "无远程升级权限")
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	var req struct {
		URL     string `json:"url"`
		SHA256  string `json:"sha256"`
		Version string `json:"version"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	// agent 实际架构（x86_64→amd64 / aarch64→arm64），默认 URL 与校验信息按此适配
	archA := "amd64"
	if a, found := s.st.GetAgent(id); found && a.Arch != "" {
		archA = archKey(a.Arch)
	}
	if req.URL == "" {
		// 默认从本服务端下载（按 agent 架构分发；已发布版本优先）
		host := ""
		if s.deploy != nil && s.deploy.ServerHost != "" {
			host = s.deploy.ServerHost
		} else {
			host = detectOutboundIP()
		}
		req.URL = "http://" + host + ":8080/download/agent?arch=" + archA
		// 自动补全校验与目标版本：升级下发后 agent 侧先验 sha256 再换代，
		// 版本号进审计与 agent 上报口径
		if _, sha, ver := s.releaseFileInfo(archA); sha != "" {
			if req.SHA256 == "" {
				req.SHA256 = sha
			}
			if req.Version == "" {
				req.Version = ver
			}
		}
	}
	resp, err := ac.Request(r.Context(), proto.MsgUpgrade, "", proto.UpgradePayload{
		URL: req.URL, SHA256: req.SHA256, Version: req.Version,
	}, 320*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.UpgradeResult
	_ = proto.DecodePayload(resp, &res)
	s.auth.AddAudit(sess.Username, "agent_upgrade", id, clientIP(r), res.OK, req.Version)
	ok(w, res)
}

// POST /api/agents/{id}/remote-uninstall
func (s *Server) handleRemoteUninstall(w http.ResponseWriter, r *http.Request, id string) {
	sess := sessionFrom(r.Context())
	if sess == nil || !s.hasPerm(sess.Username, perms.PermUninstall, id) {
		fail(w, http.StatusForbidden, 40300, "无远程卸载权限")
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	if err := ac.SendNoWait(proto.MsgUninstall, "", map[string]any{"reason": "remote uninstall by admin"}); err != nil {
		fail(w, http.StatusBadGateway, 50213, err.Error())
		return
	}
	// 服务端主动卸载：标记批准、从主机列表彻底移除（含指标/日志/告警）
	s.st.DecideUninstall(id, true, sess.Username)
	go func(agentID string) {
		// 给客户端 2s 执行自删（服务端等 2.5s，留 0.5s 余量）再清理服务端记录
		time.Sleep(2500 * time.Millisecond)
		if err := s.st.RemoveAgent(agentID); err != nil {
			// 异步清理没有响应面：落盘失败至少要留痕，否则重启后主机
			// 复活时无从追查
			log.Printf("[httpapi] tombstone persist failed for %s: %v", agentID, err)
		}
	}(id)
	s.auth.AddAudit(sess.Username, "agent_remote_uninstall", id, clientIP(r), true, "")
	ok(w, map[string]any{"ok": true, "message": "uninstall command sent, agent will be removed"})
}

// requirePerm 统一功能权限门：校验会话 + 权限点（含机器范围与授权有效期，
// 无授权时按角色兜底），失败写 403 并记入操作审计（perm_denied）。
// agentID 非空时同时完成机器级校验（hasPerm 内部含可见性判定）。
// 返回通过校验的会话；未通过返回 nil（响应已写）。
func (s *Server) requirePerm(w http.ResponseWriter, r *http.Request, perm, agentID string) *auth.Session {
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusUnauthorized, 40100, "unauthorized")
		return nil
	}
	if !s.hasPerm(sess.Username, perm, agentID) {
		target := perm
		if agentID != "" {
			target = perm + ":" + agentID
		}
		s.auth.AddAudit(sess.Username, "perm_denied", target, clientIP(r), false, "")
		fail(w, http.StatusForbidden, 40300, "权限不足: "+target)
		return nil
	}
	return sess
}

// hasPerm 综合权限判断（无授权配置时按角色兜底）
func (s *Server) hasPerm(username, perm, agentID string) bool {
	if s.perms == nil {
		return true
	}
	// 用户存在任何显式授权（直接授权或所属用户组的组授权）→ 严格按授权判定；
	// 完全未配置时按默认策略兜底：admin 全权，其他角色仅 L1 只读且仅限
	// 可见主机（名下/所属部门），操作权限需通过 RBAC 授权扩展
	if !s.perms.HasAnyGrant(username) {
		for _, a := range s.auth.ListAccounts() {
			if a.Username != username {
				continue
			}
			switch a.Role {
			case auth.RoleAdmin:
				return true
			default:
				if perms.PermLevel(perm) > 1 {
					return false
				}
				return agentID == "" || s.agentVisible(username, agentID)
			}
		}
		return false
	}
	return s.perms.Check(username, perm, agentID)
}

// ==================== Docker 管理 ====================

// GET /api/agents/{id}/docker/containers
func (s *Server) handleDockerContainers(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// Docker 页面级 perm 与菜单一致：查看按 agent.view，操作按 agent.docker
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerList, "", nil, 30*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.DockerListResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// GET /api/agents/{id}/docker/images
func (s *Server) handleDockerImages(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerImages, "", nil, 25*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.DockerImagesResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res.Images)
}

// POST /api/agents/{id}/docker/action {container_id, action}
func (s *Server) handleDockerAction(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.requirePerm(w, r, perms.PermDocker, id)
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	var p proto.DockerActionPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.ContainerID == "" || p.Action == "" {
		fail(w, http.StatusBadRequest, 40001, "invalid body")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerAction, "", p, 70*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var ack proto.AckPayload
	_ = proto.DecodePayload(resp, &ack)
	s.auth.AddAudit(sess.Username, "docker_"+p.Action, id+":"+p.ContainerID, clientIP(r), ack.OK, "")
	ok(w, ack)
}

// GET /api/agents/{id}/docker/logs?container_id=x&lines=200
func (s *Server) handleDockerLogs(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 || lines > 2000 {
		lines = 200
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerLogs, "", proto.DockerLogsPayload{
		ContainerID: r.URL.Query().Get("container_id"),
		Lines:       lines,
	}, 35*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.DockerLogsResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// ==================== Docker 详细能力 ====================

// GET /api/agents/{id}/docker/inspect?container_id=x
func (s *Server) handleDockerInspect(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	cid := r.URL.Query().Get("container_id")
	if cid == "" {
		fail(w, http.StatusBadRequest, 40001, "missing container_id")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerInspect, "", map[string]string{"container_id": cid}, 30*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	// agent 返回 {"data":{...原始 inspect JSON...}}，直接透传 data 部分
	var raw struct {
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	if raw.Error != "" {
		fail(w, http.StatusBadGateway, 50202, raw.Error)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write([]byte(fmt.Sprintf(`{"code":0,"data":%s,"message":"success"}`, raw.Data)))
}

// POST /api/agents/{id}/docker/create
func (s *Server) handleDockerCreate(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.requirePerm(w, r, perms.PermDocker, id)
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	var p proto.DockerCreatePayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		fail(w, http.StatusBadRequest, 40001, "invalid body")
		return
	}
	if p.Image == "" || p.Name == "" {
		fail(w, http.StatusBadRequest, 40002, "需要 image 和 name")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerCreate, "", p, 120*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.DockerExecResult
	_ = proto.DecodePayload(resp, &res)
	s.auth.AddAudit(sess.Username, "docker_create", id+":"+p.Name, clientIP(r), res.OK, p.Image)
	ok(w, res)
}

// POST /api/agents/{id}/docker/compose
func (s *Server) handleDockerCompose(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.requirePerm(w, r, perms.PermDocker, id)
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	var p proto.DockerComposePayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		fail(w, http.StatusBadRequest, 40001, "invalid body")
		return
	}
	if p.Action == "" {
		fail(w, http.StatusBadRequest, 40002, "需要 action")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgDockerCompose, "", p, 180*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.DockerExecResult
	_ = proto.DecodePayload(resp, &res)
	s.auth.AddAudit(sess.Username, "docker_compose_"+p.Action, id, clientIP(r), res.OK, p.WorkDir)
	ok(w, res)
}

// ==================== 修改客户端 IP（服务端地址变更） ====================

// POST /api/agents/{id}/server-ip {server_host, server_port}
// 让客户端把配置里的 server_host 改为新地址，并自动重连
// handleSetRemark 设置/清除主机备注名（POST /api/agents/{id}/remark，body: {remark})
func (s *Server) handleSetRemark(w http.ResponseWriter, r *http.Request, id string) {
	// 备注为机器可见即可编辑的轻量元数据（agent.view）
	sess := s.requirePerm(w, r, perms.PermAgentView, id)
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	var req struct {
		Remark string `json:"remark"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, 40001, "invalid body: expect {remark}")
		return
	}
	// 备注会持久化进 agents.json，并随每次主机列表/统计/拓扑轮询广播给
	// 所有查看者——一条近 8MB（body cap 上限）的备注被一次写入后会持续
	// 放大每一次响应。前端是 window.prompt 无长度约束，API 调用方可直接
	// 越界：在 HTTP 边界设限（512 字节，与 ctforge 子命令 cap 同口径）。
	if len(req.Remark) > 512 {
		fail(w, http.StatusBadRequest, 40004, "remark too long (max 512 bytes)")
		return
	}
	if !s.st.SetAgentRemark(id, req.Remark) {
		fail(w, http.StatusNotFound, 40401, "agent not found")
		return
	}
	s.auth.AddAudit(sess.Username, "set_remark", id, clientIP(r), true, req.Remark)
	ok(w, map[string]any{"ok": true, "remark": req.Remark})
}

func (s *Server) handleChangeServerIP(w http.ResponseWriter, r *http.Request, id string) {
	// 改服务端地址属客户端配置变更（agent.file.edit，L3）
	sess := s.requirePerm(w, r, perms.PermFileEdit, id)
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	var req struct {
		ServerHost string `json:"server_host"`
		ServerPort int    `json:"server_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ServerHost == "" {
		fail(w, http.StatusBadRequest, 40001, "invalid body: expect {server_host,server_port}")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}

	// 依次下发：server_host → server_port，最后触发重连
	type kv = proto.ConfigKV
	if _, err := ac.Request(r.Context(), proto.MsgConfigSet, "", kv{Key: "server_host", Value: req.ServerHost}, 10*time.Second); err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, "set server_host: "+err.Error())
		return
	}
	if req.ServerPort > 0 {
		portStr := strconv.Itoa(req.ServerPort)
		if _, err := ac.Request(r.Context(), proto.MsgConfigSet, "", kv{Key: "server_port", Value: portStr}, 10*time.Second); err != nil {
			fail(w, http.StatusGatewayTimeout, 50401, "set server_port: "+err.Error())
			return
		}
	}
	s.auth.AddAudit(sess.Username, "change_server_ip", id, clientIP(r), true,
		req.ServerHost+":"+strconv.Itoa(req.ServerPort))
	ok(w, map[string]any{
		"ok":      true,
		"message": "客户端配置已更新，将在下次重连时生效",
	})
}

// POST /api/agents/{id}/reconnect — 主动让客户端重连（应用新配置）
func (s *Server) handleReconnect(w http.ResponseWriter, r *http.Request, id string) {
	// 强制重连属服务级运维操作（agent.service）
	sess := s.requirePerm(w, r, perms.PermService, id)
	if sess == nil {
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}
	// 发送 offline 消息让客户端主动断开重连
	_ = ac.SendNoWait(proto.MsgOffline, "", map[string]any{"reason": "reconnect requested"})
	s.auth.AddAudit(sess.Username, "agent_reconnect", id, clientIP(r), true, "")
	ok(w, map[string]any{"ok": true, "message": "reconnect signal sent"})
}
