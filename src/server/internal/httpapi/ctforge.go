// eBPF 控制通道：经 agentconn 向目标机 ctforged 下发 payload 模块指令
// （insmod/rmmod/mod）。模块名不带 ctforge_ 前缀，payload 文件约定
// ctforge_<name>.so.xz，加载时由 ctforged 校验尾签名后 dlopen。
package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
)

// ==================== CTForge eBPF 框架 API ====================

// ctforgeRequest 是 ctforge 操作的通用请求体
type ctforgeRequest struct {
	Module string `json:"module,omitempty"` // 模块名（insmod/rmmod/mod 用）
	Subcmd string `json:"subcmd,omitempty"` // 子命令（mod 用）
	Params string `json:"params,omitempty"` // ttl 原始参数（list/apply/cancel）
	Lines  int    `json:"lines,omitempty"`  // 日志行数（logs 用，默认 200）
}

// handleCtforge 路由 ctforge 子命令到对应 handler
// PATH: /api/agents/{id}/ctforge/{sub}
func (s *Server) handleCtforge(w http.ResponseWriter, r *http.Request, id string, sub string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 读类子命令（lsmod/status/show/events/logs/eventlog）按 agent.view；
	// 模块变更类（insmod/rmmod/mod/ttl）按 agent.upgrade（内核模块级写操作）
	readSubs := map[string]bool{"lsmod": true, "status": true, "show": true, "events": true, "logs": true, "eventlog": true}
	required := perms.PermUpgrade
	if readSubs[sub] {
		required = perms.PermAgentView
	}
	sess := s.requirePerm(w, r, required, id)
	if sess == nil {
		return
	}

	// 先校验子命令合法性，避免对在线状态的旁路探测
	var msgType string
	var needModule bool
	switch sub {
	case "lsmod":
		msgType = proto.MsgCtfLsmod
	case "status":
		msgType = proto.MsgCtfStatus
	case "insmod":
		msgType = proto.MsgCtfInsmod
		needModule = true
	case "rmmod":
		msgType = proto.MsgCtfRmmod
		needModule = true
	case "mod":
		msgType = proto.MsgCtfMod
		needModule = true
	case "show":
		msgType = proto.MsgCtfShow
	case "events":
		msgType = proto.MsgCtfEvents
	case "ttl":
		msgType = proto.MsgCtfTtl
	case "logs":
		// 日志读取不桥接 ctforged，服务端经 cmd_exec 读固定日志文件
		s.handleCtforgeLogs(w, r, id)
		return
	case "eventlog":
		// 事件读取同 logs 模式：服务端经 cmd_exec tail 事件 JSONL，
		// 结构化解析与模块过滤在服务端完成（旧 agent 免升级兼容）
		s.handleCtforgeEventlog(w, r, id)
		return
	default:
		fail(w, http.StatusNotFound, 40400, "unknown ctforge subcommand: "+sub)
		return
	}

	// 解析请求体并校验必填字段（限制 body 大小防止内存耗尽攻击）
	var req ctforgeRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB
		json.NewDecoder(r.Body).Decode(&req)
	}
	if needModule && req.Module == "" {
		fail(w, http.StatusBadRequest, 40001, "module name required")
		return
	}
	// 模块名同 daemon 门（payload.c do_one_insmod_impl 的 [A-Za-z0-9_-]，
	// 前者恰好是合法文件名成分——路径穿越/换行被拒）。垃圾名在此拒绝，
	// 不再烧一次 20s 超时的 agent RPC 往返；daemon 侧签名门仍是最终边界
	if needModule && !isCtforgeModuleIdent(req.Module) {
		fail(w, http.StatusBadRequest, 40005, "invalid module name")
		return
	}
	// mod 子命令 subcmd 透传 ctforged（agent 侧 512 缓冲区截断）：
	// 长度封顶，服务端拒绝比静默截断可预期
	if sub == "mod" && len(req.Subcmd) > 512 {
		fail(w, http.StatusBadRequest, 40005, "mod subcmd too long")
		return
	}
	// insmod 参数（kmod module-params / elf 子进程 argv）：空格
	// 分隔的 key=value 词法，长度封顶（agent 侧同样封顶）
	if sub == "insmod" {
		p := strings.TrimSpace(req.Params)
		if len(p) > 256 {
			fail(w, http.StatusBadRequest, 40004, "insmod params too long")
			return
		}
		req.Params = p
	}
	// ttl 参数：首词限定 list/apply/cancel，长度封顶
	if sub == "ttl" {
		p := strings.TrimSpace(req.Params)
		if p == "" {
			p = "list"
		}
		head := p
		if i := strings.IndexAny(p, " \t"); i >= 0 {
			head = p[:i]
		}
		if head != "list" && head != "apply" && head != "cancel" {
			fail(w, http.StatusBadRequest, 40002, "ttl params must start with list/apply/cancel")
			return
		}
		if len(p) > 512 {
			fail(w, http.StatusBadRequest, 40003, "ttl params too long")
			return
		}
		req.Params = p
	}

	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}

	// 构建 agent 消息 payload
	var payload any
	switch sub {
	case "insmod":
		// params 可选：空则不带字段，agent 侧按裸加载处理
		if req.Params != "" {
			payload = map[string]string{"module": req.Module, "params": req.Params}
		} else {
			payload = map[string]string{"module": req.Module}
		}
	case "rmmod":
		payload = map[string]string{"module": req.Module}
	case "mod":
		payload = map[string]string{"module": req.Module, "subcmd": req.Subcmd}
	case "ttl":
		payload = map[string]string{"params": req.Params}
	}

	// 发请求给 agent：按子命令分级超时——
	// 控制面只读（status/events/show/lsmod/ttl-list）是页面高频路径，
	// 挂死时越快暴露错误越好（10s）；模块原语（insmod/rmmod）涉及
	// 模块加载/卸载等待（20s）；mod 子命令含表单 update 与 meta 读取（15s）。
	timeout := 10 * time.Second
	switch sub {
	case "insmod", "rmmod":
		timeout = 20 * time.Second
	case "mod":
		timeout = 15 * time.Second
	}
	resp, err := ac.Request(r.Context(), msgType, "", payload, timeout)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}

	// 变更类操作记审计（操作人/目标主机/参数）
	switch sub {
	case "insmod":
		detail := req.Module
		if req.Params != "" {
			detail += " " + req.Params
		}
		s.auth.AddAudit(sess.Username, "ctforge_"+sub, id, clientIP(r), true,
			detail)
	case "rmmod":
		s.auth.AddAudit(sess.Username, "ctforge_"+sub, id, clientIP(r), true,
			req.Module)
	case "mod":
		// update 类子命令是配置变更（新增/解除封禁规则等），纳入审计；
		// dump/log/help 为只读操作不记
		if strings.HasPrefix(req.Subcmd, "update") {
			detail := req.Module + " " + req.Subcmd
			if len(detail) > 512 {
				detail = detail[:512]
			}
			s.auth.AddAudit(sess.Username, "ctforge_mod", id, clientIP(r), true, detail)
		}
	case "ttl":
		if strings.HasPrefix(req.Params, "apply") || strings.HasPrefix(req.Params, "cancel") {
			s.auth.AddAudit(sess.Username, "ctforge_ttl", id, clientIP(r), true, req.Params)
		}
	}

	// 提取 payload 包进标准信封返回：ctforged 响应自带 code 字段
	// （如 {"code":0,"rules":[...]}），裸透传会被前端拦截器误当信封解包，
	// 必须由服务端统一包裹，前端解包后拿到原始 payload。
	if resp.Payload != nil {
		ok(w, json.RawMessage(resp.Payload))
		return
	}

	// agent 返回了空 payload
	ok(w, map[string]any{"result": "ok"})
}

// handleCtforgeLogs 读取目标主机 ctforged 日志（服务日志 + 内核侧日志尾部）。
// 走既有 cmd_exec 通道执行服务端拼装的固定命令（无用户可控 shell 内容），
// 旧版 agent 无需升级即可使用。GET/POST /api/agents/{id}/ctforge/logs
func (s *Server) handleCtforgeLogs(w http.ResponseWriter, r *http.Request, id string) {
	sess := sessionFrom(r.Context())
	if sess == nil || !requireRole(sess, auth.RoleOperator) {
		fail(w, http.StatusForbidden, 40300, "权限不足")
		return
	}

	var req ctforgeRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		json.NewDecoder(r.Body).Decode(&req)
	}
	lines := req.Lines
	if lines <= 0 {
		lines = 200
	}
	if lines > 2000 {
		lines = 2000 // 与命令行注入面隔离：行数钳制为整数
	}

	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}

	// 固定命令：tail 两个日志文件（ctforged 服务日志 + 内核侧日志），
	// 行数是服务端钳制后的整数，无用户可控内容
	cmd := fmt.Sprintf(
		"for f in /var/log/ctforge/ctforge_service.log /var/log/ctforge/ctforge_kernel.log; do"+
			" if [ -f \"$f\" ]; then echo \"===== $f =====\"; tail -n %d \"$f\"; fi; done", lines)

	resp, err := ac.Request(r.Context(), proto.MsgCmdExec, "", proto.CmdExecPayload{
		Command:    cmd,
		TimeoutSec: 20,
		Shell:      "/bin/sh",
	}, 25*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}

	var res proto.CmdExecResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// ctforgeEventRecord 事件收集器 JSONL 行
// （v1 结构化记录 ev 字段；legacy 记录 msg 字段；elf 子进程事件 elf 字段——
// 三类记录其余字段不一致，均以 RawMessage 透传给前端）
type ctforgeEventRecord struct {
	Ts     string          `json:"ts"`
	Module string          `json:"module"`
	Ev     json.RawMessage `json:"ev"`
	Elf    json.RawMessage `json:"elf"`
	Msg    string          `json:"msg"`
}

// isCtforgeModuleIdent 模块名是标识符（与 daemon 侧模块名白名单同口径：
// payload.c do_one_insmod_impl 只收 [A-Za-z0-9_-]——合法文件名成分，
// 路径穿越/换行进不来），该值不进 shell（过滤在服务端内存做），
// 校验只为尽早拒绝脏输入
func isCtforgeModuleIdent(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c == '-' || (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// handleCtforgeEventlog 读取目标主机 ctforged 事件收集器当日 JSONL 尾部，
// 返回结构化事件数组。走既有 cmd_exec 通道执行服务端拼装的固定命令
// （无用户可控 shell 内容），旧版 agent 无需升级即可使用。
// POST /api/agents/{id}/ctforge/eventlog  {"lines":200, "module":"auditproc"}
func (s *Server) handleCtforgeEventlog(w http.ResponseWriter, r *http.Request, id string) {
	sess := sessionFrom(r.Context())
	if sess == nil || !requireRole(sess, auth.RoleOperator) {
		fail(w, http.StatusForbidden, 40300, "权限不足")
		return
	}

	var req ctforgeRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		json.NewDecoder(r.Body).Decode(&req)
	}
	lines := req.Lines
	if lines <= 0 {
		lines = 200
	}
	if lines > 2000 {
		lines = 2000
	}
	module := strings.TrimSpace(req.Module)
	if module != "" && !isCtforgeModuleIdent(module) {
		fail(w, http.StatusBadRequest, 40004, "invalid module name")
		return
	}

	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}

	// 固定命令：tail 当日事件 JSONL（collector 持久层）；路径与文件名均固定，
	// 行数是服务端钳制后的整数，无用户可控内容。模块过滤时多 tail 原始行，
	// 在服务端过滤后仍能凑够请求数量
	rawTail := lines
	if module != "" {
		rawTail = lines * 5
		if rawTail > 4000 {
			rawTail = 4000
		}
	}
	cmd := fmt.Sprintf(
		"f=/var/log/ctforge/events/events-$(date +%%Y%%m%%d).jsonl; "+
			"if [ -f \"$f\" ]; then tail -n %d \"$f\"; fi", rawTail)

	resp, err := ac.Request(r.Context(), proto.MsgCmdExec, "", proto.CmdExecPayload{
		Command:    cmd,
		TimeoutSec: 20,
		Shell:      "/bin/sh",
	}, 25*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}

	var res proto.CmdExecResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	if !res.OK {
		fail(w, http.StatusBadGateway, 50202, "eventlog tail failed: "+res.Stderr)
		return
	}

	// 逐行解析 JSONL（collector 保证一行一条合法 JSON；解析失败的行跳过），
	// module 过滤在服务端内存做，最后截取最近 lines 条
	events := make([]json.RawMessage, 0, lines)
	skipped := 0
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec ctforgeEventRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Ts == "" {
			skipped++
			continue
		}
		if module != "" && rec.Module != module {
			continue
		}
		events = append(events, json.RawMessage(line))
		if len(events) > lines {
			events = events[1:]
		}
	}

	ok(w, map[string]any{
		"ok":        true,
		"count":     len(events),
		"module":    module,
		"events":    events,
		"skipped":   skipped,
		"truncated": len(events) == lines,
	})
}

// handleCtforgeDeploy 通过 agent 下发命令在目标主机部署 ctforged
// 复用 cmd_exec 通道：下载部署脚本并以 --ctforged-only 模式执行
// POST /api/agents/{id}/ctforge/deploy
func (s *Server) handleCtforgeDeploy(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 在目标机部署 ctforged 属部署域：system.deploy
	sess := s.requirePerm(w, r, perms.PermDeploy, id)
	if sess == nil {
		return
	}

	ac, online := s.agent.Get(id)
	if !online {
		fail(w, http.StatusBadGateway, 50201, "agent offline")
		return
	}

	// 生成部署命令：优先使用批准管理保存的地址
	host := ""
	if s.deploy != nil && s.deploy.ServerHost != "" {
		host = s.deploy.ServerHost
	} else {
		host = detectOutboundIP()
	}
	cmd := fmt.Sprintf(
		"curl -fsSL http://%s:8080/api/deploy/script.sh | sh -s -- --ctforged-only",
		host)

	resp, err := ac.Request(r.Context(), proto.MsgCmdExec, "", proto.CmdExecPayload{
		Command:    cmd,
		TimeoutSec: 120,
		Shell:      "/bin/sh",
	}, 130*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}

	var res proto.CmdExecResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "ctforge_deploy", id, clientIP(r), res.OK, cmd)
	ok(w, res)
}
