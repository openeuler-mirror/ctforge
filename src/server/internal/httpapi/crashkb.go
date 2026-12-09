package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/crash"
)

// 宕机知识库（全局）：内置 + 自定义崩溃模式管理。
//
//	GET    /api/crash/patterns             列全量（含停用，管理视图）
//	POST   /api/crash/patterns             新增自定义模式
//	PUT    /api/crash/patterns/{id}        改写自定义模式
//	DELETE /api/crash/patterns/{id}        删除自定义模式（内置拒绝）
//	POST   /api/crash/patterns/{id}/enable | /disable   启停
//	POST   /api/crash/patterns/reset       恢复出厂（清自定义与停用记录）

func (s *Server) requireOperator(w http.ResponseWriter, r *http.Request) bool {
	sess := sessionFrom(r.Context())
	if sess == nil || !requireRole(sess, auth.RoleOperator) {
		fail(w, http.StatusForbidden, 40300, "权限不足")
		return false
	}
	return true
}

func decodeCrashPattern(w http.ResponseWriter, r *http.Request) (crash.Pattern, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var p crash.Pattern
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		fail(w, http.StatusBadRequest, 40001, "bad request body")
		return p, false
	}
	return p, true
}

// statusOfCode 把业务码映射回 HTTP 状态（拉取类端点共用）。
func statusOfCode(code int) int {
	switch code {
	case 40001, 40002:
		return http.StatusBadRequest
	case 50201:
		return http.StatusBadGateway
	case 50401:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}

// GET/POST /api/crash/patterns
func (s *Server) handleCrashPatterns(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ok(w, s.crashKB.All())
	case http.MethodPost:
		if !s.requireOperator(w, r) {
			return
		}
		p, valid := decodeCrashPattern(w, r)
		if !valid {
			return
		}
		created, err := s.crashKB.Create(p)
		if err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sessionFrom(r.Context()).Username, "crash_pattern_create", created.ID, clientIP(r), true, created.Name)
		ok(w, created)
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}

// PUT/DELETE/POST(enable|disable) /api/crash/patterns/{id}[/action]
func (s *Server) handleCrashPatternByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/crash/patterns/")
	parts := splitPath(rest)
	if len(parts) == 0 || parts[0] == "" {
		fail(w, http.StatusNotFound, 40400, "not found")
		return
	}
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	if action == "enable" || action == "disable" {
		if r.Method != http.MethodPost {
			fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
			return
		}
		if !s.requireOperator(w, r) {
			return
		}
		if err := s.crashKB.SetEnabled(id, action == "enable"); err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sessionFrom(r.Context()).Username, "crash_pattern_toggle", id, clientIP(r), true, action)
		ok(w, map[string]any{"id": id, "enabled": action == "enable"})
		return
	}
	if id == "reset" && action == "" {
		// POST /api/crash/patterns/reset（reset 当作无 id 的动作段——
		// 路径切段后 id="reset"、action 为空。此前条件误写成
		// action=="reset" && id=="reset"，文档与前端调用的单段路径
		// 全部落进 method switch 吃 405，恢复出厂不可达。）
		if r.Method != http.MethodPost {
			fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
			return
		}
		if !s.requireOperator(w, r) {
			return
		}
		if err := s.crashKB.Reset(); err != nil {
			fail(w, http.StatusInternalServerError, 50001, err.Error())
			return
		}
		s.auth.AddAudit(sessionFrom(r.Context()).Username, "crash_pattern_reset", "", clientIP(r), true, "")
		ok(w, s.crashKB.All())
		return
	}
	if action != "" {
		fail(w, http.StatusNotFound, 40400, "not found")
		return
	}
	switch r.Method {
	case http.MethodPut:
		if !s.requireOperator(w, r) {
			return
		}
		p, valid := decodeCrashPattern(w, r)
		if !valid {
			return
		}
		if err := s.crashKB.Update(id, p); err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sessionFrom(r.Context()).Username, "crash_pattern_update", id, clientIP(r), true, p.Name)
		ok(w, map[string]any{"id": id})
	case http.MethodDelete:
		if !s.requireOperator(w, r) {
			return
		}
		if err := s.crashKB.Delete(id); err != nil {
			fail(w, http.StatusBadRequest, 40002, err.Error())
			return
		}
		s.auth.AddAudit(sessionFrom(r.Context()).Username, "crash_pattern_delete", id, clientIP(r), true, "")
		ok(w, map[string]any{"id": id})
	default:
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
	}
}
