// RBAC 用户组与组授权（perms.Manager 配套端点）：
//
//	GET  /api/user-groups               用户组列表（登录可见）
//	POST /api/user-groups               新建用户组（admin）
//	PUT  /api/user-groups/{id}          更新用户组（admin）
//	DELETE /api/user-groups/{id}        删除用户组（admin；组授权一并删除）
//	GET  /api/group-grants              组授权列表（admin）
//	GET  /api/group-grants/{gid}        单组授权（admin；未配置返回空壳）
//	PUT  /api/group-grants/{gid}        保存组授权（admin；组须存在）
//	DELETE /api/group-grants/{gid}      删除组授权（admin）
//
// 组授权（Grant.SubjectType="group"）：组成员共享权限点与机器范围，
// 鉴权时与用户直接授权取并集（perms.Check）。
package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"ctforge/server/internal/perms"
)

// ==================== 用户组 ====================

// GET/POST /api/user-groups
func (s *Server) handleUserGroups(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	switch r.Method {
	case http.MethodGet:
		ok(w, s.perms.ListUserGroups())
	case http.MethodPost:
		if sess = s.requirePerm(w, r, perms.PermGroup, ""); sess == nil {
			return
		}
		var g perms.UserGroup
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil || g.Name == "" {
			fail(w, http.StatusBadRequest, 40001, "invalid body: expect {name,members}")
			return
		}
		// 成员须为存在且未禁用的账户
		if msg := s.validateMembers(g.Members); msg != "" {
			fail(w, http.StatusBadRequest, 40050, msg)
			return
		}
		if err := s.perms.UpsertUserGroup(&g); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "usergroup_create", g.ID, clientIP(r), true, g.Name)
		ok(w, g)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// PUT/DELETE /api/user-groups/{id}
func (s *Server) handleUserGroupByID(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermGroup, "")
	if sess == nil {
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/user-groups/"), "/")
	if id == "" {
		fail(w, http.StatusBadRequest, 40001, "missing user group id")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var g perms.UserGroup
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil || g.Name == "" {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		g.ID = id
		if msg := s.validateMembers(g.Members); msg != "" {
			fail(w, http.StatusBadRequest, 40050, msg)
			return
		}
		if err := s.perms.UpsertUserGroup(&g); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "usergroup_update", id, clientIP(r), true, g.Name)
		ok(w, g)
	case http.MethodDelete:
		if err := s.perms.DeleteUserGroup(id); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "usergroup_delete", id, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// validateMembers 成员校验：须为存在且未禁用的账户（返回空串=通过）
func (s *Server) validateMembers(members []string) string {
	seen := map[string]bool{}
	for _, u := range members {
		if seen[u] {
			return "成员重复: " + u
		}
		seen[u] = true
		acc := s.findAccount(u)
		if acc == nil {
			return "成员不是存在的账户: " + u
		}
		if acc.Disabled {
			return "成员账户已被禁用: " + u
		}
	}
	return ""
}

// ==================== 组授权 ====================

// GET /api/group-grants
func (s *Server) handleGroupGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 组授权列表：system.group（RBAC 页授权面板）
	if s.requirePerm(w, r, perms.PermGroup, "") == nil {
		return
	}
	ok(w, s.perms.ListGroupGrants())
}

// GET/PUT/DELETE /api/group-grants/{groupID}
func (s *Server) handleGroupGrantByID(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePerm(w, r, perms.PermGroup, "")
	if sess == nil {
		return
	}
	gid := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/group-grants/"), "/")
	if gid == "" {
		fail(w, http.StatusBadRequest, 40001, "missing group id")
		return
	}
	switch r.Method {
	case http.MethodGet:
		g := s.perms.GetGroupGrant(gid)
		if g == nil {
			g = &perms.Grant{Username: gid, SubjectType: "group", Permissions: []string{}}
		}
		ok(w, g)
	case http.MethodPut:
		var g perms.Grant
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
			fail(w, http.StatusBadRequest, 40001, "invalid body")
			return
		}
		g.Username = gid
		g.SubjectType = "group"
		g.UpdatedBy = sess.Username
		if err := s.perms.UpsertGroupGrant(&g); err != nil {
			if err == perms.ErrGroupNotFound {
				fail(w, http.StatusNotFound, 40450, "用户组不存在: "+gid)
				return
			}
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "group_grant_update", gid, clientIP(r), true,
			strconv.Itoa(len(g.Permissions))+" perms")
		ok(w, g)
	case http.MethodDelete:
		if err := s.perms.DeleteGroupGrant(gid); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sess.Username, "group_grant_delete", gid, clientIP(r), true, "")
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}
