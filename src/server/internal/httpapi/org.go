// 组织架构（部门树）与主机可见性隔离。
//
// 联动模型：
//   - CMDB 资产：owner（责任人，单用户）+ org_id（归属部门）
//   - 组织架构：部门树 + 成员；父部门成员可见下级部门主机
//   - RBAC 授权：扩展操作权限与主机范围（scope.all → 全部主机）
//
// 可见性规则（服务端强制）：
//
//	admin 或 授权 scope.all         → 全部主机
//	其他用户：可见 = 授权范围 ∪ 名下主机(owner=自己) ∪ 部门主机(含下级部门)
//
// 默认操作权限（未配置任何 RBAC 授权）：非 admin 仅 L1 只读且仅限可见主机；
// 管理员全量全权（hasPerm 兜底）。
//
// 端点：
//
//	GET  /api/orgs            部门列表（登录可见）
//	POST /api/orgs            新建部门（admin）
//	PUT  /api/orgs/{id}       更新部门（admin）
//	DELETE /api/orgs/{id}     删除部门（admin；子部门上提、资产引用清理）
package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// ==================== 可见性引擎 ====================

// visibleAgentSetOf 用户可见主机 ID 集合；nil 表示全部。
// admin 或有效授权 scope.All → nil（全部）。
func (s *Server) visibleAgentSetOf(username string) map[string]bool {
	if acc := s.findAccount(username); acc != nil && acc.Role == auth.RoleAdmin {
		return nil
	}
	agents := s.st.ListAgents()
	ids := make([]string, 0, len(agents))
	for _, a := range agents {
		ids = append(ids, a.AgentID)
	}
	set := s.perms.AllowedAgents(username, ids)
	if set == nil {
		return nil // 授权范围含全部主机
	}
	// 名下主机 ∪ 部门主机（所在部门含下级部门）
	orgs := s.perms.OrgVisibleSet(username)
	for _, a := range agents {
		if set[a.AgentID] {
			continue
		}
		if a.Asset != nil {
			if assetOwner(a.Asset) == username {
				set[a.AgentID] = true
				continue
			}
			if a.Asset.OrgID != "" && orgs[a.Asset.OrgID] {
				set[a.AgentID] = true
			}
		}
	}
	return set
}

// visibleAgentSet 会话用户可见主机集合；nil=全部（admin / scope.all 授权）
func (s *Server) visibleAgentSet(sess *auth.Session) map[string]bool {
	if sess == nil {
		return map[string]bool{}
	}
	if sess.Role == auth.RoleAdmin {
		return nil
	}
	return s.visibleAgentSetOf(sess.Username)
}

// agentVisible 单台主机是否对用户可见（hasPerm 默认路径/派发层门使用）
func (s *Server) agentVisible(username, agentID string) bool {
	set := s.visibleAgentSetOf(username)
	return set == nil || set[agentID]
}

// filterAgents 按可见集合过滤主机列表（set=nil 全量）
func filterAgents(list []*store.Agent, set map[string]bool) []*store.Agent {
	if set == nil {
		return list
	}
	out := make([]*store.Agent, 0, len(list))
	for _, a := range list {
		if set[a.AgentID] {
			out = append(out, a)
		}
	}
	return out
}

// requireAgentVisible 派发层统一可见性门：非可见主机返回 false 并写 403
func (s *Server) requireAgentVisible(w http.ResponseWriter, r *http.Request, id string) bool {
	sess := sessionFrom(r.Context())
	if sess == nil {
		return true // 未登录由路由层 withAuth 拦截
	}
	if set := s.visibleAgentSet(sess); set != nil && !set[id] {
		fail(w, http.StatusForbidden, 40301, "无权访问该主机（仅名下/所属部门主机可见）")
		return false
	}
	return true
}

// ==================== 组织部门 API ====================

// GET/POST /api/orgs
func (s *Server) handleOrgs(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	switch r.Method {
	case http.MethodGet:
		ok(w, s.perms.ListOrgs())
	case http.MethodPost:
		if sess = s.requirePerm(w, r, perms.PermGroup, ""); sess == nil {
			return
		}
		var o perms.OrgUnit
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil || o.Name == "" {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect {name,members}")
			return
		}
		if msg := s.validateMembers(o.Members); msg != "" {
			fail(w, http.StatusBadRequest, 40050, msg)
			return
		}
		if err := s.perms.UpsertOrg(&o); err != nil {
			s.writeOrgErr(w, err)
			return
		}
		s.auth.AddAudit(sess.Username, "org_create", o.ID, clientIP(r), true, o.Name)
		ok(w, o)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// PUT/DELETE /api/orgs/{id}
func (s *Server) handleOrgByID(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermGroup, "")
	if sess == nil {
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/orgs/"), "/")
	if id == "" {
		fail(w, http.StatusBadRequest, 40001, "missing org id")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var o perms.OrgUnit
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil || o.Name == "" {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		o.ID = id
		if msg := s.validateMembers(o.Members); msg != "" {
			fail(w, http.StatusBadRequest, 40050, msg)
			return
		}
		if err := s.perms.UpsertOrg(&o); err != nil {
			s.writeOrgErr(w, err)
			return
		}
		s.auth.AddAudit(sess.Username, "org_update", id, clientIP(r), true, o.Name)
		ok(w, o)
	case http.MethodDelete:
		if err := s.perms.DeleteOrg(id); err != nil {
			s.writeOrgErr(w, err)
			return
		}
		n := s.st.ClearOrgRefs(id)
		s.auth.AddAudit(sess.Username, "org_delete", id, clientIP(r), true,
			"cleared asset refs: "+strconv.Itoa(n))
		ok(w, map[string]any{"ok": true, "cleared_assets": n})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// writeOrgErr 组织操作错误映射
func (s *Server) writeOrgErr(w http.ResponseWriter, err error) {
	switch err {
	case perms.ErrOrgNotFound:
		fail(w, http.StatusNotFound, 40460, "上级部门不存在")
	case perms.ErrOrgCycle:
		fail(w, http.StatusBadRequest, 40061, "不能以本部门或其下级部门作为上级部门")
	default:
		fail(w, http.StatusInternalServerError, 50001, err.Error())
	}
}
