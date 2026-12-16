// 虚拟机管理（libvirt）：检测、管控、运维目标环境中的虚机。
//
// 端点（与 Docker 面板同构）：
//
//	GET  /api/agents/{id}/libvirt/list           全部虚机（agent.view）
//	GET  /api/agents/{id}/libvirt/info?domain=x  单机详情（agent.view）
//	POST /api/agents/{id}/libvirt/action         生命周期动作（agent.libvirt）
//
// 域名与动作在服务端白名单再校验一次（纵深防御）：agent 侧的
// libvirt.c 白名单是第二道，两道规则保持一致。
package httpapi

import (
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
)

// libvirtDomainRe 域名白名单：首字符字母数字（杜绝把域名解析成
// virsh 选项的注入面），整体 [A-Za-z0-9._+-]{1,64}——与 agent 侧
// libvirt_domain_ok 一致。
var libvirtDomainRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$`)

// libvirtActions 动作白名单：与 agent libvirt.c 完全一致。
// 注意暂停的 CLI 动词是 suspend（pause 只是 libvirt API 侧名字）；
// undefine/snapshot 一类破坏性原语刻意不在内。
var libvirtActions = map[string]bool{
	"start": true, "shutdown": true, "destroy": true,
	"reboot": true, "reset": true, "suspend": true, "resume": true,
}

// LibvirtDomainOK 服务端域名校验（测试与 handler 共用）
func LibvirtDomainOK(name string) bool {
	return libvirtDomainRe.MatchString(name)
}

// GET /api/agents/{id}/libvirt/list
func (s *Server) handleLibvirtList(w http.ResponseWriter, r *http.Request, id string) {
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
	resp, err := ac.Request(r.Context(), proto.MsgLibvirtList, "", nil, 35*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.LibvirtListResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// GET /api/agents/{id}/libvirt/info?domain=x
func (s *Server) handleLibvirtInfo(w http.ResponseWriter, r *http.Request, id string) {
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
	domain := r.URL.Query().Get("domain")
	if !LibvirtDomainOK(domain) {
		fail(w, http.StatusBadRequest, 40002, "invalid domain")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgLibvirtInfo, "", proto.LibvirtInfoPayload{
		Domain: domain,
	}, 35*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.LibvirtInfoResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	ok(w, res)
}

// POST /api/agents/{id}/libvirt/action {domain, action}
func (s *Server) handleLibvirtAction(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.requirePerm(w, r, perms.PermLibvirt, id)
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
	var p proto.LibvirtActionPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil ||
		p.Domain == "" || p.Action == "" {
		fail(w, http.StatusBadRequest, 40001, "invalid body")
		return
	}
	if !LibvirtDomainOK(p.Domain) {
		fail(w, http.StatusBadRequest, 40002, "invalid domain")
		return
	}
	if !libvirtActions[p.Action] {
		fail(w, http.StatusBadRequest, 40003, "action not allowed")
		return
	}
	resp, err := ac.Request(r.Context(), proto.MsgLibvirtAction, "", p, 60*time.Second)
	if err != nil {
		fail(w, http.StatusGatewayTimeout, 50401, err.Error())
		return
	}
	var res proto.LibvirtActionResult
	if err := proto.DecodePayload(resp, &res); err != nil {
		fail(w, http.StatusInternalServerError, 50001, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "libvirt_"+p.Action, id+":"+p.Domain,
		clientIP(r), res.OK, res.Error)
	ok(w, res)
}
