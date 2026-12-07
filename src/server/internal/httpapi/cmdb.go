// CMDB 资产管理：主机资产信息（责任人/环境/部门/位置/描述）。
// 语义：所有主机默认属于管理员（admin），管理员可分配给其他账户用户。
// 端点：
//
//	GET /api/cmdb                 资产列表（登录可见；未维护的记录按 owner=admin 呈现）
//	PUT /api/cmdb/{agent_id}      更新资产（仅管理员；责任人须为存在且启用的账户）
package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

// cmdbRow 资产列表行（主机基础信息 + 资产字段）
type cmdbRow struct {
	AgentID    string `json:"agent_id"`
	MachineID  string `json:"machineid,omitempty"`
	Name       string `json:"name"`
	Hostname   string `json:"hostname"`
	Remark     string `json:"remark,omitempty"`
	IP         string `json:"ip"`
	OS         string `json:"os"`
	OSVersion  string `json:"os_version,omitempty"`
	Arch       string `json:"arch"`
	Online     bool   `json:"online"`
	Discovered bool   `json:"discovered,omitempty"`
	Owner      string `json:"owner"`
	OrgID      string `json:"org_id,omitempty"`
	Env        string `json:"env,omitempty"`
	Department string `json:"department,omitempty"`
	Location   string `json:"location,omitempty"`
	Project    string `json:"project,omitempty"`
	ArchTier   string `json:"arch_tier,omitempty"`
	Desc       string `json:"description,omitempty"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
	UpdatedBy  string `json:"updated_by,omitempty"`
}

// assetOwner 资产责任人（未维护/为空 → 默认 admin：主机默认属于管理员）
func assetOwner(a *store.AssetInfo) string {
	if a == nil || a.Owner == "" {
		return "admin"
	}
	return a.Owner
}

// handleCMDB GET /api/cmdb
func (s *Server) handleCMDB(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	all := s.st.ListAgents()
	// 可见性隔离：与 /api/agents 一致（admin/授权 scope.all 全量）
	if sess := sessionFrom(r.Context()); sess != nil {
		all = filterAgents(all, s.visibleAgentSet(sess))
	}
	rows := []cmdbRow{}
	for _, a := range all {
		row := cmdbRow{
			AgentID: a.AgentID, MachineID: a.MachineID,
			Name: a.Name, Hostname: a.Hostname, Remark: a.Remark,
			IP: a.IP, OS: a.OS, OSVersion: a.OSVersion, Arch: a.Arch,
			Online: a.Online, Discovered: a.Discovered,
		}
		if a.Asset != nil {
			row.Owner = assetOwner(a.Asset)
			row.OrgID = a.Asset.OrgID
			row.Env = a.Asset.Env
			row.Department = a.Asset.Department
			row.Location = a.Asset.Location
			row.Project = a.Asset.Project
			row.ArchTier = a.Asset.ArchTier
			row.Desc = a.Asset.Description
			row.UpdatedAt = a.Asset.UpdatedAt
			row.UpdatedBy = a.Asset.UpdatedBy
		} else {
			row.Owner = "admin"
		}
		rows = append(rows, row)
	}
	ok(w, rows)
}

// handleCMDBByAgent PUT /api/cmdb/{agent_id}（system.cmdb：资产信息维护）
func (s *Server) handleCMDBByAgent(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/cmdb/"), "/")
	if id == "" {
		fail(w, http.StatusBadRequest, 40001, "missing agent id")
		return
	}
	if r.Method != http.MethodPut {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	// 权限校验必须绑定目标主机：system.cmdb 按机器范围授权的运维者
	// 不得改范围外主机的资产信息（与 GET 列表的可见性隔离对称）
	sess := s.requirePerm(w, r, perms.PermCMDB, id)
	if sess == nil {
		return
	}

	var req struct {
		Owner       *string `json:"owner"`
		OrgID       *string `json:"org_id"`
		Env         *string `json:"env"`
		Department  *string `json:"department"`
		Location    *string `json:"location"`
		Project     *string `json:"project"`
		ArchTier    *string `json:"arch_tier"`
		Description *string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, 40001, "invalid body")
		return
	}

	// 责任人校验：空=回落默认 admin；非空须为存在且未禁用的账户
	owner := ""
	if req.Owner != nil {
		owner = strings.TrimSpace(*req.Owner)
	}
	if owner != "" {
		acc := s.findAccount(owner)
		if acc == nil {
			fail(w, http.StatusBadRequest, 40040, "责任人不是存在的账户: "+owner)
			return
		}
		if acc.Disabled {
			fail(w, http.StatusBadRequest, 40041, "责任人账户已被禁用: "+owner)
			return
		}
	}

	// 归属部门校验：非空须为存在的组织部门
	orgID := ""
	if req.OrgID != nil {
		orgID = strings.TrimSpace(*req.OrgID)
	}
	if orgID != "" && s.perms.GetOrg(orgID) == nil {
		fail(w, http.StatusBadRequest, 40060, "归属部门不存在: "+orgID)
		return
	}

	// 合并存量（未提供的字段保留原值）
	var asset *store.AssetInfo
	if old := s.st.GetAsset(id); old != nil {
		asset = old
	} else {
		asset = &store.AssetInfo{}
	}
	if req.Owner != nil {
		asset.Owner = owner
	}
	if req.OrgID != nil {
		asset.OrgID = orgID
	}
	if req.Env != nil {
		asset.Env = strings.TrimSpace(*req.Env)
	}
	if req.Department != nil {
		asset.Department = strings.TrimSpace(*req.Department)
	}
	if req.Location != nil {
		asset.Location = strings.TrimSpace(*req.Location)
	}
	if req.Project != nil {
		asset.Project = strings.TrimSpace(*req.Project)
	}
	if req.ArchTier != nil {
		asset.ArchTier = strings.TrimSpace(*req.ArchTier)
	}
	if req.Description != nil {
		asset.Description = strings.TrimSpace(*req.Description)
	}
	asset.UpdatedAt = time.Now().Unix()
	asset.UpdatedBy = sess.Username
	if !s.st.SetAsset(id, asset) {
		fail(w, http.StatusNotFound, 40401, "agent not found: "+id)
		return
	}

	s.auth.AddAudit(sess.Username, "cmdb_update", id, clientIP(r), true,
		"owner="+assetOwner(asset)+" org="+asset.OrgID)
	ok(w, asset)
}
