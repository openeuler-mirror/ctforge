// Package perms 实现细粒度权限：机器范围、功能权限点、分组、有效期。
//
// 设计：
//   - 权限点（permission）用字符串常量表示，按等级分为若干组
//   - 账户授权（Grant）可以限定机器范围（全部 / 分组 / 指定主机）
//   - 授权可设置有效期，过期自动失效
package perms

import (
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ErrGroupNotFound 组授权的目标用户组不存在
var ErrGroupNotFound = errors.New("user group not found")

// ErrOrgNotFound 组织（部门）不存在
var ErrOrgNotFound = errors.New("org not found")

// ErrOrgCycle 组织架构不能形成环（不能把自己或自己的后代设为上级部门）
var ErrOrgCycle = errors.New("org parent cycle")

// ---- 功能权限点 ----

const (
	PermAgentView    = "agent.view"      // 查看主机
	PermAgentMetrics = "agent.metrics"   // 查看指标
	PermAgentLogs    = "agent.logs"      // 查看日志
	PermTerminal     = "agent.terminal"  // 远程终端
	PermFileView     = "agent.file.view" // 查看文件
	PermFileEdit     = "agent.file.edit" // 编辑/上传/删除文件
	PermCmdExec      = "agent.cmd.exec"  // 执行命令
	PermService      = "agent.service"   // 服务管理
	PermPkg          = "agent.pkg"       // 软件包管理
	PermSysUser      = "agent.sysuser"   // 系统账户管理
	PermSysLog       = "agent.syslog"    // 系统日志
	PermSecurity     = "agent.security"  // 安全审计
	PermPortForward  = "agent.portfwd"   // 端口转发
	PermDocker       = "agent.docker"    // Docker 容器操作（启停/删除/创建/compose）
	PermLibvirt      = "agent.libvirt"   // 虚拟机操作（libvirt 域生命周期启停/强制/暂停恢复）
	PermUpgrade      = "agent.upgrade"   // 远程升级
	PermUninstall    = "agent.uninstall" // 远程卸载
	PermDeploy       = "system.deploy"   // 部署新客户端
	PermApproval     = "system.approval" // 批准/拒绝客户端
	PermTask         = "system.task"     // 定时任务
	PermAlert        = "system.alert"    // 告警管理
	PermNotify       = "system.notify"   // 通知配置
	PermAccounts     = "system.accounts" // 账户管理
	PermAudit        = "system.audit"    // 审计日志
	PermStats        = "system.stats"    // 统计
	PermTopology     = "system.topology" // 拓扑
	PermAI           = "system.ai"       // AI 分析
	PermGroup        = "system.group"    // 分组管理
	PermCMDB         = "system.cmdb"     // 资产信息维护（CMDB 编辑）
	PermBilling      = "system.all"      // 全部（超管）
)

// PermGroup 功能权限组（按等级分组，便于前端展示）
type PermGroupDef struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Level int      `json:"level"` // 1=只读 2=运维 3=管理 4=超管
	Perms []string `json:"perms"`
}

// PermGroups 预定义权限组
var PermGroups = []PermGroupDef{
	{
		ID: "readonly", Name: "只读监控", Level: 1,
		Perms: []string{PermAgentView, PermAgentMetrics, PermAgentLogs, PermSysLog, PermSecurity, PermStats, PermTopology},
	},
	{
		ID: "operator", Name: "日常运维", Level: 2,
		Perms: []string{
			PermAgentView, PermAgentMetrics, PermAgentLogs, PermSysLog, PermSecurity, PermStats, PermTopology,
			PermTerminal, PermFileView, PermService, PermPkg, PermCmdExec,
		},
	},
	{
		ID: "advanced", Name: "高级运维", Level: 3,
		Perms: []string{
			PermAgentView, PermAgentMetrics, PermAgentLogs, PermSysLog, PermSecurity, PermStats, PermTopology,
			PermTerminal, PermFileView, PermService, PermPkg, PermCmdExec,
			PermFileEdit, PermSysUser, PermPortForward, PermDocker, PermLibvirt, PermUpgrade, PermUninstall,
			PermTask, PermAlert, PermApproval, PermAI, PermCMDB,
		},
	},
	{
		ID: "admin", Name: "系统管理", Level: 4,
		Perms: []string{PermBilling}, // 特殊：代表全部
	},
}

// adminPlane 管理面权限点：仅超管/显式授权可用（不进 L1-L3 预设组，
// 供 PermLevel 返回等级 4，兜底策略据此对无授权用户拒绝）。
var adminPlane = map[string]int{
	PermDeploy:   4, // 部署脚本/版本发布
	PermNotify:   4, // 通知配置
	PermAccounts: 4, // 账户与授权管理
	PermAudit:    4, // 操作审计（全局）
	PermGroup:    4, // 分组/部门/RBAC 管理
	PermBilling:  4, // 超管
}

// AllPerms 返回全部权限点（供前端勾选）
func AllPerms() []string {
	return []string{
		PermAgentView, PermAgentMetrics, PermAgentLogs, PermTerminal,
		PermFileView, PermFileEdit, PermCmdExec, PermService, PermPkg,
		PermSysUser, PermSysLog, PermSecurity, PermPortForward, PermDocker, PermLibvirt,
		PermUpgrade, PermUninstall, PermDeploy, PermApproval, PermTask,
		PermAlert, PermNotify, PermAccounts, PermAudit, PermStats,
		PermTopology, PermAI, PermGroup, PermCMDB,
	}
}

// PermLevel 返回权限点所属等级（1=只读 2=运维 3=高级 4=管理面）。
// 预设组未覆盖的管理面权限点查 adminPlane；未知权限点返回 0。
func PermLevel(p string) int {
	for _, g := range PermGroups {
		for _, x := range g.Perms {
			if x == p {
				return g.Level
			}
		}
	}
	return adminPlane[p]
}

// ---- 分组 ----

type Group struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Agents      []string `json:"agents"` // 组内主机（一个主机可在多组）
	CreatedAt   int64    `json:"created_at"`
}

// ---- 用户组（RBAC：一组用户共享授权） ----

type UserGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"` // 成员用户名
	CreatedAt   int64    `json:"created_at"`
}

// ---- 组织架构（部门树：主机归属 → 成员默认可见） ----

// OrgUnit 组织部门：树形结构（ParentID 指向上级部门）。
// 联动语义：主机资产（CMDB）归属某部门（org_id）后，该部门及其
// 下级部门的成员默认可见该主机（只读）；责任人与部门均可分配主机。
type OrgUnit struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	ParentID    string   `json:"parent_id,omitempty"` // 上级部门（空=顶级）
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"` // 成员账户
	CreatedAt   int64    `json:"created_at"`
}

// ---- 授权 ----

// MachineScope 机器范围
type MachineScope struct {
	All    bool     `json:"all"`              // 全部主机
	Groups []string `json:"groups,omitempty"` // 允许的分组
	Agents []string `json:"agents,omitempty"` // 额外指定的主机
}

// Grant 账户授权
// SubjectType 区分授权对象："user"（默认，Username=用户名）与
// "group"（Username=用户组 ID，组成员共享本授权）
type Grant struct {
	Username    string       `json:"username"`
	SubjectType string       `json:"subject_type,omitempty"` // "" / "user" = 用户；"group" = 用户组
	Permissions []string     `json:"permissions"`
	Scope       MachineScope `json:"scope"`
	ExpiresAt   int64        `json:"expires_at"` // 0 = 永不过期
	CreatedAt   int64        `json:"created_at"`
	UpdatedAt   int64        `json:"updated_at"`
	UpdatedBy   string       `json:"updated_by,omitempty"`
}

// Valid 授权是否有效
func (g *Grant) Valid(now time.Time) bool {
	if g == nil {
		return false
	}
	if g.ExpiresAt == 0 {
		return true
	}
	return now.UnixMilli() < g.ExpiresAt
}

// Has 是否具备某权限
func (g *Grant) Has(perm string) bool {
	if g == nil {
		return false
	}
	for _, p := range g.Permissions {
		if p == PermBilling || p == perm {
			return true
		}
	}
	return false
}

// CanAccess 是否能操作某主机（需结合分组信息）
func (g *Grant) CanAccess(agentID string, agentGroups []string) bool {
	if g == nil {
		return false
	}
	if g.Scope.All {
		return true
	}
	for _, a := range g.Scope.Agents {
		if a == agentID {
			return true
		}
	}
	for _, ag := range agentGroups {
		for _, sg := range g.Scope.Groups {
			if ag == sg {
				return true
			}
		}
	}
	return false
}

// cloneGrant 深拷贝授权：Permissions 与 Scope 的切片不与内部状态共享。
// Check/Effective* 在锁外读这些切片，而 DeleteGroup 会就地过滤
// Scope.Groups（gr.Scope.Groups[:0] 原地写）——浅拷贝即数据竞争，
// 与 rules/persist 的导出隔离修复同族。
func cloneGrant(g *Grant) *Grant {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Permissions = append([]string(nil), g.Permissions...)
	cp.Scope.Groups = append([]string(nil), g.Scope.Groups...)
	cp.Scope.Agents = append([]string(nil), g.Scope.Agents...)
	return &cp
}

func cloneGroup(g *Group) *Group {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Agents = append([]string(nil), g.Agents...)
	return &cp
}

func cloneUserGroup(g *UserGroup) *UserGroup {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Members = append([]string(nil), g.Members...)
	return &cp
}

func cloneOrg(o *OrgUnit) *OrgUnit {
	if o == nil {
		return nil
	}
	cp := *o
	cp.Members = append([]string(nil), o.Members...)
	return &cp
}

// ---- 管理器 ----

type Manager struct {
	mu          sync.RWMutex
	path        string
	groups      map[string]*Group     // 主机分组
	userGroups  map[string]*UserGroup // 用户组
	orgs        map[string]*OrgUnit   // 组织部门
	grants      map[string]*Grant     // 用户授权（key=用户名）
	groupGrants map[string]*Grant     // 用户组授权（key=组 ID）
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{
		path:        path,
		groups:      make(map[string]*Group),
		userGroups:  make(map[string]*UserGroup),
		orgs:        make(map[string]*OrgUnit),
		grants:      make(map[string]*Grant),
		groupGrants: make(map[string]*Grant),
	}
	if err := m.load(); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		if err := m.save(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

type persistShape struct {
	Groups      []*Group     `json:"groups"`
	Grants      []*Grant     `json:"grants"`
	UserGroups  []*UserGroup `json:"user_groups,omitempty"`
	GroupGrants []*Grant     `json:"group_grants,omitempty"`
	Orgs        []*OrgUnit   `json:"orgs,omitempty"`
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var s persistShape
	if err := json.Unmarshal(data, &s); err != nil {
		// 权限库坏一个字节不该拦住服务启动——main 对 NewManager
		// 失败是 log.Fatalf。Unmarshal 失败＝内容确定不可用，先挪
		// .corrupt 留最近一代供人工抢救（重命名覆盖式，一代足够定位），
		// 降级空权限表继续跑（首次写入时自然落盘）；备份自身失败则
		// 原样上抛根因、不动原文件。
		if rerr := os.Rename(m.path, m.path+".corrupt"); rerr == nil {
			log.Printf("[perms] 权限库损坏，已备份为 %s.corrupt，从空权限表继续: %v", m.path, err)
			return nil
		}
		return err
	}
	for _, g := range s.Groups {
		m.groups[g.ID] = g
	}
	for _, g := range s.Grants {
		m.grants[g.Username] = g
	}
	for _, g := range s.UserGroups {
		m.userGroups[g.ID] = g
	}
	for _, g := range s.GroupGrants {
		m.groupGrants[g.Username] = g
	}
	for _, o := range s.Orgs {
		m.orgs[o.ID] = o
	}
	return nil
}

func (m *Manager) save() error {
	s := persistShape{}
	for _, g := range m.groups {
		s.Groups = append(s.Groups, g)
	}
	for _, g := range m.grants {
		s.Grants = append(s.Grants, g)
	}
	for _, g := range m.userGroups {
		s.UserGroups = append(s.UserGroups, g)
	}
	for _, g := range m.groupGrants {
		s.GroupGrants = append(s.GroupGrants, g)
	}
	for _, o := range m.orgs {
		s.Orgs = append(s.Orgs, o)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// ---- 分组操作 ----

func (m *Manager) ListGroups() []*Group {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Group, 0, len(m.groups))
	for _, g := range m.groups {
		out = append(out, cloneGroup(g))
	}
	return out
}

func (m *Manager) UpsertGroup(g *Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g.ID == "" {
		g.ID = "grp-" + time.Now().Format("20060102150405")
	}
	if g.CreatedAt == 0 {
		g.CreatedAt = time.Now().UnixMilli()
	}
	// 存深拷贝而非调用方指针：调用方（httpapi）在 Upsert 返回后锁外
	// marshal 同一对象回响应，而内部无任何就地写伙伴——但入向隔离
	// 与出向隔离（clone* 导出口）是同一契约，别名入口一个不留。
	m.groups[g.ID] = cloneGroup(g)
	return m.save()
}

func (m *Manager) DeleteGroup(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.groups, id)
	// 同步从所有授权里移除该组
	for _, gr := range m.grants {
		out := gr.Scope.Groups[:0]
		for _, g := range gr.Scope.Groups {
			if g != id {
				out = append(out, g)
			}
		}
		gr.Scope.Groups = out
	}
	for _, gr := range m.groupGrants {
		out := gr.Scope.Groups[:0]
		for _, g := range gr.Scope.Groups {
			if g != id {
				out = append(out, g)
			}
		}
		gr.Scope.Groups = out
	}
	return m.save()
}

// ---- 用户组操作 ----

func (m *Manager) ListUserGroups() []*UserGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*UserGroup, 0, len(m.userGroups))
	for _, g := range m.userGroups {
		out = append(out, cloneUserGroup(g))
	}
	return out
}

func (m *Manager) GetUserGroup(id string) *UserGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if g, ok := m.userGroups[id]; ok {
		return cloneUserGroup(g)
	}
	return nil
}

func (m *Manager) UpsertUserGroup(g *UserGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g.ID == "" {
		g.ID = "ug-" + time.Now().Format("20060102150405")
	}
	if g.CreatedAt == 0 {
		g.CreatedAt = time.Now().UnixMilli()
	}
	// 存深拷贝而非调用方指针（入向隔离，同 UpsertGroup）。
	m.userGroups[g.ID] = cloneUserGroup(g)
	return m.save()
}

func (m *Manager) DeleteUserGroup(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.userGroups, id)
	// 组授权一并删除（授权对象已不存在）
	delete(m.groupGrants, id)
	return m.save()
}

// UserGroupsOfUser 用户所属的用户组 ID 列表
func (m *Manager) UserGroupsOfUser(username string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []string{}
	for id, g := range m.userGroups {
		for _, u := range g.Members {
			if u == username {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

// randOrgID 部门 ID：时间戳 + 随机后缀（避免同秒创建父子部门时 ID 撞车）
func randOrgID() string {
	b := make([]byte, 3)
	if _, err := crand.Read(b); err != nil {
		return fmt.Sprintf("org-%d", time.Now().UnixNano())
	}
	return "org-" + time.Now().Format("20060102150405") + "-" + hex.EncodeToString(b)
}

// ---- 组织部门操作 ----

// ListOrgs 部门列表（按创建时间排序）
func (m *Manager) ListOrgs() []*OrgUnit {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*OrgUnit, 0, len(m.orgs))
	for _, o := range m.orgs {
		out = append(out, cloneOrg(o))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// GetOrg 按 ID 取部门副本（不存在返回 nil）
func (m *Manager) GetOrg(id string) *OrgUnit {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if o, ok := m.orgs[id]; ok {
		return cloneOrg(o)
	}
	return nil
}

// isDescendant 判断 ancestor 是否为 org 的祖先（沿 ParentID 向上走）
// 调用方持有写锁或已保证一致性快照
func (m *Manager) isDescendantLocked(orgID, ancestor string) bool {
	seen := map[string]bool{}
	cur := orgID
	for cur != "" && !seen[cur] {
		seen[cur] = true
		if cur == ancestor {
			return true
		}
		o, ok := m.orgs[cur]
		if !ok {
			return false
		}
		cur = o.ParentID
	}
	return false
}

// UpsertOrg 新建/更新部门：父部门须存在；不能以自身或后代为父（防环）
func (m *Manager) UpsertOrg(o *OrgUnit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if o.ID == "" {
		o.ID = randOrgID()
	}
	if o.ParentID != "" && o.ParentID != o.ID {
		if _, ok := m.orgs[o.ParentID]; !ok {
			return ErrOrgNotFound
		}
	}
	if o.ParentID != "" && (o.ParentID == o.ID || m.isDescendantLocked(o.ParentID, o.ID)) {
		return ErrOrgCycle
	}
	if o.CreatedAt == 0 {
		o.CreatedAt = time.Now().UnixMilli()
	}
	// 存深拷贝而非调用方指针：调用方（httpapi）在 Upsert 返回后锁外
	// marshal 同一对象回响应（ok(w, o)），而 DeleteOrg 会对存储子部门
	// 的 ParentID 就地改写——存储指针若就是调用方指针即数据竞争
	// （入向隔离，与 cloneOrg 导出口同契约）。
	m.orgs[o.ID] = cloneOrg(o)
	return m.save()
}

// DeleteOrg 删除部门：子部门上提到被删部门的上级（顶级则置空）；
// 资产引用清理由调用方（httpapi）触发 store.ClearOrgRefs。
func (m *Manager) DeleteOrg(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.orgs[id]
	if !ok {
		return ErrOrgNotFound
	}
	parent := o.ParentID
	delete(m.orgs, id)
	for _, c := range m.orgs {
		if c.ParentID == id {
			c.ParentID = parent
		}
	}
	return m.save()
}

// OrgsOfUser 用户所在部门 ID 列表
func (m *Manager) OrgsOfUser(username string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []string{}
	for id, o := range m.orgs {
		for _, u := range o.Members {
			if u == username {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

// OrgDescendants 部门的所有下级部门 ID（含自身；用于父部门成员可见子部门主机）
func (m *Manager) OrgDescendants(orgID string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []string{orgID}
	children := map[string][]string{}
	for id, o := range m.orgs {
		if o.ParentID != "" {
			children[o.ParentID] = append(children[o.ParentID], id)
		}
	}
	queue := []string{orgID}
	seen := map[string]bool{orgID: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, c := range children[cur] {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
				queue = append(queue, c)
			}
		}
	}
	return out
}

// OrgVisibleSet 用户可见的部门 ID 集合：所在部门 ∪ 其全部下级部门
func (m *Manager) OrgVisibleSet(username string) map[string]bool {
	set := map[string]bool{}
	for _, id := range m.OrgsOfUser(username) {
		for _, d := range m.OrgDescendants(id) {
			set[d] = true
		}
	}
	return set
}

// ---- 组授权操作 ----

func (m *Manager) ListGroupGrants() []*Grant {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Grant, 0, len(m.groupGrants))
	for _, g := range m.groupGrants {
		out = append(out, cloneGrant(g))
	}
	return out
}

func (m *Manager) GetGroupGrant(groupID string) *Grant {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if g, ok := m.groupGrants[groupID]; ok {
		return cloneGrant(g)
	}
	return nil
}

func (m *Manager) UpsertGroupGrant(g *Grant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.userGroups[g.Username]; !ok {
		return ErrGroupNotFound // 组不存在
	}
	g.SubjectType = "group"
	g.UpdatedAt = time.Now().UnixMilli()
	if g.CreatedAt == 0 {
		if old, ok := m.groupGrants[g.Username]; ok {
			g.CreatedAt = old.CreatedAt
		} else {
			g.CreatedAt = g.UpdatedAt
		}
	}
	// 存深拷贝而非调用方指针：调用方（httpapi）在 Upsert 返回后锁外
	// 读/marshal 同一对象回响应，而 DeleteGroup 会对存储授权的
	// Scope.Groups 就地 [:0] 过滤——存储指针若就是调用方指针即数据
	// 竞争（入向隔离，与 cloneGrant 导出口同契约）。
	m.groupGrants[g.Username] = cloneGrant(g)
	return m.save()
}

func (m *Manager) DeleteGroupGrant(groupID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.groupGrants, groupID)
	return m.save()
}

// GroupsOfAgent 返回主机所属的所有分组 ID
func (m *Manager) GroupsOfAgent(agentID string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []string
	for id, g := range m.groups {
		for _, a := range g.Agents {
			if a == agentID {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

// ---- 授权操作 ----

func (m *Manager) GetGrant(username string) *Grant {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if g, ok := m.grants[username]; ok {
		return cloneGrant(g)
	}
	return nil
}

func (m *Manager) ListGrants() []*Grant {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Grant, 0, len(m.grants))
	for _, g := range m.grants {
		out = append(out, cloneGrant(g))
	}
	return out
}

func (m *Manager) UpsertGrant(g *Grant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g.UpdatedAt = time.Now().UnixMilli()
	if g.CreatedAt == 0 {
		if old, ok := m.grants[g.Username]; ok {
			g.CreatedAt = old.CreatedAt
		} else {
			g.CreatedAt = g.UpdatedAt
		}
	}
	// 存深拷贝而非调用方指针：调用方（httpapi handleGrant PUT）在
	// Upsert 返回后锁外 marshal 同一对象回响应（ok(w, g)），而
	// DeleteGroup 会对存储授权的 Scope.Groups 就地 [:0] 过滤——存储
	// 指针若就是调用方指针即数据竞争（入向隔离，与 cloneGrant 导出
	// 口同契约；r629 tasks.Create / r630 auth 公钥匹配同族）。
	m.grants[g.Username] = cloneGrant(g)
	return m.save()
}

func (m *Manager) DeleteGrant(username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.grants, username)
	return m.save()
}

// Check 综合判断：权限点 + 机器范围 + 有效期。
// 授权来源取并集：直接用户授权，或用户所属用户组的任一组授权满足即通过。
func (m *Manager) Check(username, perm, agentID string) bool {
	now := time.Now()
	check := func(g *Grant) bool {
		if g == nil || !g.Valid(now) || !g.Has(perm) {
			return false
		}
		if agentID == "" {
			return true
		}
		return g.CanAccess(agentID, m.GroupsOfAgent(agentID))
	}
	m.mu.RLock()
	gr := cloneGrant(m.grants[username])
	// 用户所属组 → 组授权副本
	ugIDs := []string{}
	for id, g := range m.userGroups {
		for _, u := range g.Members {
			if u == username {
				ugIDs = append(ugIDs, id)
				break
			}
		}
	}
	ggs := make([]*Grant, 0, len(ugIDs))
	for _, id := range ugIDs {
		if gg, ok := m.groupGrants[id]; ok {
			ggs = append(ggs, cloneGrant(gg))
		}
	}
	m.mu.RUnlock()

	if gr != nil && check(gr) {
		return true
	}
	for _, gg := range ggs {
		if check(gg) {
			return true
		}
	}
	return false
}

// HasAnyGrant 用户是否存在任何有效显式授权（用户直接授权或所属组的组授权，
// 均含有效期校验）。无有效授权时调用方按账户角色兜底（见 httpapi.hasPerm、
// sshgateway）：过期授权在 Check/Effective* 里已全拒，若此处仍计为"有授权"，
// 限时授权到期一刻会把按角色兜底的账户一并锁死——过期授权唯一还能做的
// 事不该是拦门。
func (m *Manager) HasAnyGrant(username string) bool {
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if g, ok := m.grants[username]; ok && len(g.Permissions) > 0 && g.Valid(now) {
		return true
	}
	for id, g := range m.userGroups {
		for _, u := range g.Members {
			if u != username {
				continue
			}
			if gg, ok := m.groupGrants[id]; ok && len(gg.Permissions) > 0 && gg.Valid(now) {
				return true
			}
			break
		}
	}
	return false
}

// EffectivePerms 用户生效权限点并集（直接授权 ∪ 所属组授权；均含有效期校验），
// 供 /api/me/grant 输出（前端菜单过滤依据）。
func (m *Manager) EffectivePerms(username string) []string {
	now := time.Now()
	m.mu.RLock()
	gr := cloneGrant(m.grants[username])
	ggs := []*Grant{}
	for id, g := range m.userGroups {
		for _, u := range g.Members {
			if u == username {
				if gg, ok := m.groupGrants[id]; ok {
					ggs = append(ggs, cloneGrant(gg))
				}
				break
			}
		}
	}
	m.mu.RUnlock()

	seen := map[string]bool{}
	out := []string{}
	add := func(list []string) {
		for _, p := range list {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if gr != nil && gr.Valid(now) {
		add(gr.Permissions)
	}
	for _, gg := range ggs {
		if gg.Valid(now) {
			add(gg.Permissions)
		}
	}
	return out
}

// EffectiveScopeAll 生效机器范围是否含全部主机（任一有效授权 scope.All 即全部）
func (m *Manager) EffectiveScopeAll(username string) bool {
	now := time.Now()
	m.mu.RLock()
	gr := cloneGrant(m.grants[username])
	ggs := []*Grant{}
	for id, g := range m.userGroups {
		for _, u := range g.Members {
			if u == username {
				if gg, ok := m.groupGrants[id]; ok {
					ggs = append(ggs, cloneGrant(gg))
				}
				break
			}
		}
	}
	m.mu.RUnlock()
	if gr != nil && gr.Valid(now) && gr.Scope.All {
		return true
	}
	for _, gg := range ggs {
		if gg.Valid(now) && gg.Scope.All {
			return true
		}
	}
	return false
}

// AllowedAgents 返回该用户可见的主机集合；nil 表示全部。
// 用户授权与所属组授权取并集。
func (m *Manager) AllowedAgents(username string, allAgents []string) map[string]bool {
	now := time.Now()
	m.mu.RLock()
	gr := cloneGrant(m.grants[username])
	ugIDs := []string{}
	for id, g := range m.userGroups {
		for _, u := range g.Members {
			if u == username {
				ugIDs = append(ugIDs, id)
				break
			}
		}
	}
	ggs := make([]*Grant, 0, len(ugIDs))
	for _, id := range ugIDs {
		if gg, ok := m.groupGrants[id]; ok {
			ggs = append(ggs, cloneGrant(gg))
		}
	}
	m.mu.RUnlock()

	var grants []*Grant
	if gr != nil && gr.Valid(now) {
		grants = append(grants, gr)
	}
	for _, gg := range ggs {
		if gg.Valid(now) {
			grants = append(grants, gg)
		}
	}
	if len(grants) == 0 {
		return map[string]bool{}
	}
	for _, g := range grants {
		if g.Scope.All {
			return nil // 全部
		}
	}
	allowed := make(map[string]bool)
	for _, g := range grants {
		for _, a := range g.Scope.Agents {
			allowed[a] = true
		}
		for _, ag := range allAgents {
			groups := m.GroupsOfAgent(ag)
			for _, grp := range groups {
				for _, sg := range g.Scope.Groups {
					if grp == sg {
						allowed[ag] = true
					}
				}
			}
		}
	}
	return allowed
}
