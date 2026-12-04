// 主机级告警规则与主机告警视图：/api/agents/{id}/alert-rules、/api/agents/{id}/alerts。
//
// 主机详情「告警」功能（流量告警 / SSH 登录告警）的数据面：
//   - GET  alert-rules → {rule, ssh_status}：生效规则（未配置回默认）+
//     SSH 状态快照（窗口失败累计、最近来源与最近登录）
//   - PUT  alert-rules：整体替换规则（校验边界），持久化随 PersistRecord
//   - GET  alerts → 该主机告警条目（含已解决，最多 50 条），
//     面板按 kind 前缀过滤展示（net_* / ssh_*）
//   - 处置复用全局 POST /api/alerts/{id}/{kind}/resolve（机器级
//     PermAlert 校验；事件型条目可带 {"id"} 逐条解决）
//
// 权限：规则读写与告警查看按 agent.view（与备注一致的轻量元数据——
// 机器可见即可维护）；处置沿用告警中心的 PermAlert。
package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

func (s *Server) handleAlertRules(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.requirePerm(w, r, perms.PermAgentView, id)
	if sess == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		a, okA := s.st.GetAgent(id)
		if !okA {
			fail(w, http.StatusNotFound, 40401, "agent not found")
			return
		}
		rule := store.EffectiveAlertRule(a)
		resp := map[string]any{"rule": rule}
		if s.engine != nil {
			resp["ssh_status"] = s.engine.SSHStatusFor(id, rule)
		}
		ok(w, resp)
	case http.MethodPut:
		var rule store.AlertRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect AlertRule")
			return
		}
		if msg := validateAlertRule(&rule); msg != "" {
			fail(w, http.StatusBadRequest, 40002, msg)
			return
		}
		if !s.st.SetAlertRule(id, &rule) {
			fail(w, http.StatusNotFound, 40401, "agent not found")
			return
		}
		s.auth.AddAudit(sess.Username, "set_alert_rules", id, clientIP(r), true, fmt.Sprintf(
			"traffic=%v rx=%.0fB/s tx=%.0fB/s sec=%d; ssh=%v limit=%d window=%d notify_login=%v",
			rule.TrafficEnabled, rule.TrafficRxBps, rule.TrafficTxBps, rule.TrafficSec,
			rule.SSHEnabled, rule.SSHFailLimit, rule.SSHWindowSec, rule.SSHNotifyLogin))
		ok(w, map[string]any{"ok": true, "rule": &rule})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// validateAlertRule 规则边界：非法配置直接 400（而非静默钳制——
// 阈值 0 而开关开启会让引擎每轮恒触发或恒跳过，属配置错误）。
func validateAlertRule(r *store.AlertRule) string {
	const maxBps = 100 * 1024 * 1024 * 1024 // 100GB/s（万兆以上留裕量）
	if r.TrafficRxBps < 0 || r.TrafficTxBps < 0 || r.TrafficRxBps > maxBps || r.TrafficTxBps > maxBps {
		return "流量阈值必须在 0 ~ 100GB/s 之间"
	}
	if r.TrafficEnabled && r.TrafficRxBps == 0 && r.TrafficTxBps == 0 {
		return "开启流量告警时接收/发送阈值不能全为 0"
	}
	if r.TrafficSec < 1 || r.TrafficSec > 3600 {
		return "流量持续窗口必须在 1 ~ 3600 秒之间"
	}
	if r.SSHFailLimit < 1 || r.SSHFailLimit > 100000 {
		return "SSH 失败阈值必须在 1 ~ 100000 次之间"
	}
	if r.SSHWindowSec < 10 || r.SSHWindowSec > 3600 {
		return "SSH 统计窗口必须在 10 ~ 3600 秒之间"
	}
	return ""
}

func (s *Server) handleAgentAlerts(w http.ResponseWriter, r * http.Request, id string) {
	if s.requirePerm(w, r, perms.PermAgentView, id) == nil {
		return
	}
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	a, okA := s.st.GetAgent(id)
	if !okA {
		fail(w, http.StatusNotFound, 40401, "agent not found")
		return
	}
	list := append([]*store.Alert(nil), a.Alerts...)
	// 新的在前（面板历史倒序展示）
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt > list[j].CreatedAt })
	ok(w, list)
}
