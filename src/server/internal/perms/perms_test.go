package perms

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestAllPermsHaveLevel 企业级 RBAC 回归护栏：任何新权限点必须声明等级，
// 否则无授权用户的兜底判定（PermLevel>1 才拒绝）会把它误放行为"低权操作"。
func TestAllPermsHaveLevel(t *testing.T) {
	for _, p := range AllPerms() {
		if PermLevel(p) == 0 {
			t.Errorf("权限点 %s 未声明等级（PermLevel=0），兜底策略将误放行", p)
		}
	}
}

// TestPermLevelExpectations 关键权限点的等级快照（防漂移）
func TestPermLevelExpectations(t *testing.T) {
	cases := map[string]int{
		PermAgentView:   1,
		PermAgentLogs:   1,
		PermStats:       1,
		PermTopology:    1,
		PermCmdExec:     2,
		PermTerminal:    2,
		PermFileView:    2,
		PermService:     2,
		PermPkg:         2,
		PermFileEdit:    3,
		PermSysUser:     3,
		PermPortForward: 3,
		PermDocker:      3,
		PermUpgrade:     3,
		PermUninstall:   3,
		PermTask:        3,
		PermAlert:       3,
		PermApproval:    3,
		PermAI:          3,
		PermCMDB:        3,
		PermDeploy:      4,
		PermNotify:      4,
		PermAccounts:    4,
		PermAudit:       4,
		PermGroup:       4,
		PermBilling:     4,
	}
	for p, want := range cases {
		if got := PermLevel(p); got != want {
			t.Errorf("PermLevel(%s) = %d, want %d", p, got, want)
		}
	}
}

func TestGrantCheckScopeAndExpiry(t *testing.T) {
	g := &Grant{
		Username:    "u1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Agents: []string{"agent-1"}},
	}
	if !g.Valid(time.Now()) {
		t.Error("永不过期的授权应有效")
	}
	if !g.Has(PermCmdExec) || g.Has(PermFileEdit) {
		t.Error("权限点判定错误")
	}
	// 范围：指定主机外不可访问
	if !g.CanAccess("agent-1", nil) || g.CanAccess("agent-2", nil) {
		t.Error("机器范围判定错误")
	}
	// 分组范围
	g2 := &Grant{
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Groups: []string{"g1"}},
	}
	if !g2.CanAccess("agent-9", []string{"g1"}) || g2.CanAccess("agent-9", []string{"g2"}) {
		t.Error("分组范围判定错误")
	}
	// 过期
	exp := &Grant{Permissions: []string{PermCmdExec}, ExpiresAt: time.Now().Add(-time.Hour).UnixMilli()}
	if exp.Valid(time.Now()) {
		t.Error("过期授权应无效")
	}
	// system.all 授权通配全部权限点
	all := &Grant{Permissions: []string{PermBilling}}
	if !all.Has(PermFileEdit) || !all.Has(PermDeploy) {
		t.Error("system.all 应通配全部权限点")
	}
}

// TestGrantEgressIsolatedCopy 授权导出口（ListGrants/GetGrant）的副本不得
// 与内部授权共享切片：Check/Effective*/AllowedAgents 在锁外读 Permissions
// 与 Scope 切片，而 DeleteGroup 会就地过滤 Scope.Groups（gr.Scope.Groups[:0]
// 原地写）——共享即数据竞争；调用方改返回值还会穿透内部授权。
func TestGrantEgressIsolatedCopy(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.UpsertGrant(&Grant{
		Username:    "u1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Agents: []string{"a1"}, Groups: []string{"g1"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}

	got := m.ListGrants()
	got[0].Permissions[0] = "hacked"
	got[0].Scope.Agents[0] = "hacked"
	got[0].Scope.Groups[0] = "hacked"
	if re := m.GetGrant("u1"); re.Permissions[0] != PermCmdExec || re.Scope.Agents[0] != "a1" || re.Scope.Groups[0] != "g1" {
		t.Fatalf("ListGrants 返回值与内部授权共享切片（被穿透）: %+v", re)
	}

	single := m.GetGrant("u1")
	single.Permissions[0] = "hacked2"
	single.Scope.Agents[0] = "hacked2"
	if re := m.GetGrant("u1"); re.Permissions[0] != PermCmdExec || re.Scope.Agents[0] != "a1" {
		t.Fatalf("GetGrant 返回值与内部授权共享切片（被穿透）")
	}
}

// TestCatalogEgressIsolatedCopy 分组/用户组/部门导出口的副本不得与内部
// 状态共享 Agents/Members 切片：调用方改返回值会穿透配置，锁外读与
// Delete* 的就地改写并发是竞争。
func TestCatalogEgressIsolatedCopy(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.UpsertGroup(&Group{ID: "grp1", Name: "g", Agents: []string{"a1"}}); err != nil {
		t.Fatalf("UpsertGroup: %v", err)
	}
	if err := m.UpsertUserGroup(&UserGroup{ID: "ug1", Name: "u", Members: []string{"u1"}}); err != nil {
		t.Fatalf("UpsertUserGroup: %v", err)
	}
	if err := m.UpsertOrg(&OrgUnit{ID: "org1", Name: "o", Members: []string{"u1"}}); err != nil {
		t.Fatalf("UpsertOrg: %v", err)
	}

	gs := m.ListGroups()
	gs[0].Agents[0] = "hacked"
	if g2 := m.ListGroups(); g2[0].Agents[0] != "a1" {
		t.Fatalf("ListGroups 返回值与内部分组共享 Agents（被穿透）")
	}

	ug := m.GetUserGroup("ug1")
	ug.Members[0] = "hacked"
	if ug2 := m.GetUserGroup("ug1"); ug2.Members[0] != "u1" {
		t.Fatalf("GetUserGroup 返回值与内部用户组共享 Members（被穿透）")
	}

	orgs := m.ListOrgs()
	orgs[0].Members[0] = "hacked"
	if o2 := m.GetOrg("org1"); o2.Members[0] != "u1" {
		t.Fatalf("ListOrgs/GetOrg 返回值与内部部门共享 Members（被穿透）")
	}
}

// TestNewManagerBacksUpCorruptFile 权限库损坏必须先抢救再降级：main 对
// NewManager 失败是 log.Fatalf——权限库坏一个字节不该拦住整个服务启动。
// 抢救副本留最近一代供人工恢复；降级后的首次写入不得殃及副本。
func TestNewManagerBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perms.json")
	garbage := []byte("{not json")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("损坏的权限库应降级为空权限表继续运行（main 对该失败是 Fatal），实际 err=%v", err) // RED on HEAD
	}
	bak, err := os.ReadFile(path + ".corrupt")
	if err != nil {
		t.Fatalf("损坏文件应被备份为 .corrupt 供人工抢救: %v", err) // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件逐字节一致，实际 %q", bak)
	}

	// 降级后服务可继续：授权正常入库落盘，原路径写新快照，副本原样
	if err := m.UpsertGrant(&Grant{Username: "alice", Permissions: []string{PermAgentView}}); err != nil {
		t.Fatalf("降级后的管理器应可正常授权: %v", err)
	}
	if bak2, err := os.ReadFile(path + ".corrupt"); err != nil || string(bak2) != string(garbage) {
		t.Fatalf("降级后的落盘不得破坏抢救副本: %v", err)
	}
	m2, err := NewManager(path)
	if err != nil {
		t.Fatalf("降级后落盘的新快照应可重载: %v", err)
	}
	if g := m2.GetGrant("alice"); g == nil || len(g.Permissions) != 1 || g.Permissions[0] != PermAgentView {
		t.Fatalf("重载后应为降级后保存的授权，实际 %+v", g)
	}

	// 读错误（此处路径是目录）不算损坏：不上备份、原样上抛——文件可能
	// 是好的，降级反而会掩盖真实故障
	dirPath := filepath.Join(t.TempDir(), "perms.json")
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dirPath); err == nil {
		t.Fatal("读错误应原样上抛，不走降级")
	}
}

// TestHasAnyGrantIgnoresExpiredGrants 过期授权不得再计入"存在显式授权"：
// HasAnyGrant 是调用方（httpapi.hasPerm、httpapi 账户面、sshgateway）决定
// "严格按 RBAC 判定还是按账户角色兜底"的开关。限时授权到期一刻，
// Check/Effective* 已全拒——若此处仍计为"有授权"，按角色兜底的账户（如
// admin）会被一张过期授权整体锁死，且这是过期授权唯一还能产生的效应。
// 包语义是"过期自动失效"：过期即归零，兜底路径恢复。
func TestHasAnyGrantIgnoresExpiredGrants(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	past := time.Now().Add(-time.Hour).UnixMilli()
	future := time.Now().Add(time.Hour).UnixMilli()

	// 无授权：不算
	if m.HasAnyGrant("alice") {
		t.Fatal("无任何授权时不应计为有显式授权")
	}
	// 过期用户授权：不得计入（应回落账户角色兜底）
	if err := m.UpsertGrant(&Grant{Username: "alice", Permissions: []string{PermCmdExec}, ExpiresAt: past}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	if m.HasAnyGrant("alice") {
		t.Fatal("过期授权不得计入 HasAnyGrant：限时授权到期会把按角色兜底的账户一并锁死") // RED on HEAD
	}
	// 续期后：计入
	if err := m.UpsertGrant(&Grant{Username: "alice", Permissions: []string{PermCmdExec}, ExpiresAt: future}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	if !m.HasAnyGrant("alice") {
		t.Fatal("有效授权应计入 HasAnyGrant")
	}
	// 永不过期（ExpiresAt=0）：计入
	if err := m.UpsertGrant(&Grant{Username: "bob", Permissions: []string{PermAgentView}}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	if !m.HasAnyGrant("bob") {
		t.Fatal("永不过期的授权应计入 HasAnyGrant")
	}
	// 过期组授权：成员不得计入
	if err := m.UpsertUserGroup(&UserGroup{ID: "ug1", Name: "u", Members: []string{"carol"}}); err != nil {
		t.Fatalf("UpsertUserGroup: %v", err)
	}
	if err := m.UpsertGroupGrant(&Grant{Username: "ug1", Permissions: []string{PermCmdExec}, ExpiresAt: past}); err != nil {
		t.Fatalf("UpsertGroupGrant: %v", err)
	}
	if m.HasAnyGrant("carol") {
		t.Fatal("过期组授权不得计入成员的 HasAnyGrant")
	}
	// 组授权续期后：成员计入
	if err := m.UpsertGroupGrant(&Grant{Username: "ug1", Permissions: []string{PermCmdExec}, ExpiresAt: future}); err != nil {
		t.Fatalf("UpsertGroupGrant: %v", err)
	}
	if !m.HasAnyGrant("carol") {
		t.Fatal("有效组授权应计入成员的 HasAnyGrant")
	}
}

// TestCheckUnionOfUserGroupGrants 钉 RBAC 并集主链路：成员经用户组授权通过
// 权限+机器范围判定，范围外/权限外/非成员拒绝；直接授权与组授权并存；
// 组授权过期即失效；DeleteUserGroup 级联清掉组授权而不动直接授权。
func TestCheckUnionOfUserGroupGrants(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.UpsertGroup(&Group{ID: "g1", Agents: []string{"a1"}}); err != nil {
		t.Fatalf("UpsertGroup: %v", err)
	}
	if err := m.UpsertUserGroup(&UserGroup{ID: "ug1", Members: []string{"alice"}}); err != nil {
		t.Fatalf("UpsertUserGroup: %v", err)
	}
	if err := m.UpsertGroupGrant(&Grant{
		Username:    "ug1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Groups: []string{"g1"}},
	}); err != nil {
		t.Fatalf("UpsertGroupGrant: %v", err)
	}
	// 成员经组授权：权限点 + 范围组内主机通过
	if !m.Check("alice", PermCmdExec, "a1") {
		t.Fatal("组成员应经组授权通过权限+范围判定")
	}
	// 全局权限判定（agentID 为空）不查机器范围
	if !m.Check("alice", PermCmdExec, "") {
		t.Fatal("agentID 为空时应只判权限点与有效期")
	}
	// 范围外主机 / 未授予权限点 / 非成员 全部拒绝
	if m.Check("alice", PermCmdExec, "a2") {
		t.Fatal("范围组外主机不应通过")
	}
	if m.Check("alice", PermFileEdit, "a1") {
		t.Fatal("未授予的权限点不应通过")
	}
	if m.Check("bob", PermCmdExec, "a1") {
		t.Fatal("非组成员不应吃到组授权")
	}
	// 直接授权与组授权并存：两条路径都可用
	if err := m.UpsertGrant(&Grant{
		Username:    "alice",
		Permissions: []string{PermFileEdit},
		Scope:       MachineScope{Agents: []string{"a2"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	if !m.Check("alice", PermFileEdit, "a2") || !m.Check("alice", PermCmdExec, "a1") {
		t.Fatal("直接授权与组授权应并存生效")
	}
	// 组授权过期：成员立即失去组路径，直接授权不受影响
	if err := m.UpsertGroupGrant(&Grant{
		Username:    "ug1",
		Permissions: []string{PermCmdExec},
		ExpiresAt:   time.Now().Add(-time.Hour).UnixMilli(),
		Scope:       MachineScope{All: true},
	}); err != nil {
		t.Fatalf("UpsertGroupGrant(过期): %v", err)
	}
	if m.Check("alice", PermCmdExec, "a1") {
		t.Fatal("过期组授权不应继续放行成员")
	}
	if !m.Check("alice", PermFileEdit, "a2") {
		t.Fatal("组授权过期不应影响直接授权")
	}
	// 级联：删除用户组即清掉组授权，成员只剩直接授权路径
	if err := m.UpsertGroupGrant(&Grant{
		Username:    "ug1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Groups: []string{"g1"}},
	}); err != nil {
		t.Fatalf("UpsertGroupGrant(恢复): %v", err)
	}
	if err := m.DeleteUserGroup("ug1"); err != nil {
		t.Fatalf("DeleteUserGroup: %v", err)
	}
	if m.GetGroupGrant("ug1") != nil {
		t.Fatal("删除用户组应级联删除其组授权")
	}
	if m.Check("alice", PermCmdExec, "a1") {
		t.Fatal("删除用户组后组授权应失效")
	}
	if !m.Check("alice", PermFileEdit, "a2") {
		t.Fatal("删除用户组不应影响直接授权")
	}
}

// TestDeleteGroupFiltersScopeReferences 钉 DeleteGroup 双表联动：删除主机
// 分组时，用户授权与用户组授权里的 Scope.Groups 引用都要就地剔除，其余
// 分组与直接指定主机保留，范围判定随之收缩。
func TestDeleteGroupFiltersScopeReferences(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.UpsertGroup(&Group{ID: "g1", Agents: []string{"a1"}}); err != nil {
		t.Fatalf("UpsertGroup(g1): %v", err)
	}
	if err := m.UpsertGroup(&Group{ID: "g2", Agents: []string{"a2"}}); err != nil {
		t.Fatalf("UpsertGroup(g2): %v", err)
	}
	if err := m.UpsertUserGroup(&UserGroup{ID: "ug1", Members: []string{"alice"}}); err != nil {
		t.Fatalf("UpsertUserGroup: %v", err)
	}
	if err := m.UpsertGrant(&Grant{
		Username:    "u1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Groups: []string{"g1", "g2"}, Agents: []string{"a9"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	if err := m.UpsertGroupGrant(&Grant{
		Username:    "ug1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Groups: []string{"g1", "g2"}},
	}); err != nil {
		t.Fatalf("UpsertGroupGrant: %v", err)
	}
	// 删前：g1/g2 范围内主机都通过
	if !m.Check("u1", PermCmdExec, "a1") || !m.Check("u1", PermCmdExec, "a2") {
		t.Fatal("删组前 g1/g2 范围内主机都应通过")
	}
	if err := m.DeleteGroup("g1"); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	// 删后：双表 Scope.Groups 都剔除 g1、保留 g2；直接指定主机不受影响
	re := m.GetGrant("u1")
	if re == nil || len(re.Scope.Groups) != 1 || re.Scope.Groups[0] != "g2" {
		t.Fatalf("用户授权 Scope.Groups 应剔除 g1 保留 g2: %+v", re)
	}
	if len(re.Scope.Agents) != 1 || re.Scope.Agents[0] != "a9" {
		t.Fatalf("删除分组不应动 Scope.Agents: %+v", re)
	}
	gg := m.GetGroupGrant("ug1")
	if gg == nil || len(gg.Scope.Groups) != 1 || gg.Scope.Groups[0] != "g2" {
		t.Fatalf("组授权 Scope.Groups 应剔除 g1 保留 g2: %+v", gg)
	}
	if m.Check("u1", PermCmdExec, "a1") {
		t.Fatal("g1 已删，a1 不应再通过")
	}
	if !m.Check("u1", PermCmdExec, "a2") || !m.Check("u1", PermCmdExec, "a9") {
		t.Fatal("g2 与直接指定主机应继续通过")
	}
}

// TestUpsertGroupGrantRequiresExistingGroup 钉组授权的目标校验与语义标记：
// 用户组不存在时拒绝（ErrGroupNotFound），成功写入的组授权 SubjectType
// 强制为 group（导出面据此区分授权对象）。
func TestUpsertGroupGrantRequiresExistingGroup(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.UpsertGroupGrant(&Grant{Username: "ug-nope", Permissions: []string{PermCmdExec}}); err != ErrGroupNotFound {
		t.Fatalf("不存在的用户组应返回 ErrGroupNotFound，得到 %v", err)
	}
	if err := m.UpsertUserGroup(&UserGroup{ID: "ug1", Members: []string{"alice"}}); err != nil {
		t.Fatalf("UpsertUserGroup: %v", err)
	}
	if err := m.UpsertGroupGrant(&Grant{
		Username:    "ug1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{All: true},
	}); err != nil {
		t.Fatalf("UpsertGroupGrant: %v", err)
	}
	gg := m.GetGroupGrant("ug1")
	if gg == nil {
		t.Fatal("GetGroupGrant(ug1) 不应为空")
	}
	if gg.SubjectType != "group" {
		t.Fatalf("组授权 SubjectType 应强制为 group，得到 %q", gg.SubjectType)
	}
}

// TestOrgLifecycleAndVisibility 钉部门树生命周期与可见集：未知父部门拒绝、
// 自身/后代为父拒绝（防环）、删除部门把子部门上提到其上级、可见集 =
// 所在部门 ∪ 其全部下级，删除中层部门后同步收缩。
func TestOrgLifecycleAndVisibility(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.UpsertOrg(&OrgUnit{ID: "org-root", Name: "root", Members: []string{"alice"}}); err != nil {
		t.Fatalf("UpsertOrg(root): %v", err)
	}
	if err := m.UpsertOrg(&OrgUnit{ID: "org-mid", Name: "mid", ParentID: "org-root"}); err != nil {
		t.Fatalf("UpsertOrg(mid): %v", err)
	}
	if err := m.UpsertOrg(&OrgUnit{ID: "org-leaf", Name: "leaf", ParentID: "org-mid"}); err != nil {
		t.Fatalf("UpsertOrg(leaf): %v", err)
	}
	// 未知父部门 / 自身为父 / 后代为父
	if err := m.UpsertOrg(&OrgUnit{ID: "org-x", Name: "x", ParentID: "ghost"}); err != ErrOrgNotFound {
		t.Fatalf("未知父部门应返回 ErrOrgNotFound，得到 %v", err)
	}
	if err := m.UpsertOrg(&OrgUnit{ID: "org-root", Name: "root", ParentID: "org-root"}); err != ErrOrgCycle {
		t.Fatalf("自身为父应返回 ErrOrgCycle，得到 %v", err)
	}
	if err := m.UpsertOrg(&OrgUnit{ID: "org-root", Name: "root", ParentID: "org-leaf"}); err != ErrOrgCycle {
		t.Fatalf("后代为父应返回 ErrOrgCycle，得到 %v", err)
	}
	// 可见集：alice 在 root → root ∪ mid ∪ leaf；非成员为空
	vis := m.OrgVisibleSet("alice")
	if !vis["org-root"] || !vis["org-mid"] || !vis["org-leaf"] {
		t.Fatalf("root 成员应可见 root 及全部下级: %v", vis)
	}
	if len(m.OrgVisibleSet("bob")) != 0 {
		t.Fatal("非成员可见集应为空")
	}
	// 删除 mid：leaf 上提到 root，可见集同步收缩
	if err := m.DeleteOrg("org-mid"); err != nil {
		t.Fatalf("DeleteOrg: %v", err)
	}
	if o := m.GetOrg("org-leaf"); o == nil || o.ParentID != "org-root" {
		t.Fatalf("删除 mid 后 leaf 应上提到 root，得到 %+v", o)
	}
	vis = m.OrgVisibleSet("alice")
	if !vis["org-root"] || !vis["org-leaf"] || vis["org-mid"] {
		t.Fatalf("删除 mid 后可见集应为 root+leaf: %v", vis)
	}
}

// TestUpsertIngressIsolatedCopy 入向隔离（TestGrantEgressIsolatedCopy 钉
// 出向的对照篇）：五个 Upsert* 必须存调用方对象的深拷贝，不得存指针本身。
// 生产链路（httpapi）：Decode 进栈对象 → Upsert*(&x) → ok(w, x) 在锁外
// marshal 同一对象回响应；而 DeleteGroup 对存储授权的 Scope.Groups 就地
// [:0] 过滤、DeleteOrg 对子部门 ParentID 就地改写——存储指针若就是调用
// 方指针，响应 marshal 的锁外读与管理员的就地写构成数据竞争
// （r629 tasks.Create / r630 auth 公钥匹配同族）。
// 缺陷树：直接存指针 → 身份断言失败；-race 探针（锁外读调用方对象 vs
// DeleteGroup 写锁内就地过滤）另出检测器报告。
func TestUpsertIngressIsolatedCopy(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/perms.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// ---- Grant：身份断言 + DeleteGroup 就地过滤不得穿透调用方对象 ----
	g := &Grant{
		Username:    "u1",
		Permissions: []string{PermCmdExec},
		Scope:       MachineScope{Groups: []string{"g1"}, Agents: []string{"a1"}},
	}
	if err := m.UpsertGrant(g); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	m.mu.RLock()
	stored := m.grants["u1"]
	m.mu.RUnlock()

	// 并发探针：调用方锁外读（模拟 ok(w, g) 响应 marshal）与 DeleteGroup
	// 写锁内就地过滤同时进行。缺陷树上 stored == g；修复后是独立副本。
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200000; i++ {
			_ = len(g.Scope.Groups) // 锁外读
		}
	}()
	if err := m.DeleteGroup("g1"); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	<-done

	if stored == g {
		t.Fatalf("UpsertGrant 存了调用方指针本身：响应 marshal（ok(w,g)）与 DeleteGroup 就地过滤是数据竞争")
	}
	// 隔离语义：内部状态正确剔除 g1；调用方对象不被内部操作穿透
	if re := m.GetGrant("u1"); re == nil || len(re.Scope.Groups) != 0 || len(re.Scope.Agents) != 1 {
		t.Fatalf("存储授权的 Scope.Groups 应已剔除 g1 且不动 Agents: %+v", re)
	}
	if len(g.Scope.Groups) != 1 || g.Scope.Groups[0] != "g1" {
		t.Fatalf("调用方对象被 DeleteGroup 的就地写穿透: %+v", g.Scope)
	}

	// ---- Group / UserGroup / GroupGrant：身份断言（同族统一纪律） ----
	grp := &Group{ID: "gg1", Name: "g", Agents: []string{"a1"}}
	if err := m.UpsertGroup(grp); err != nil {
		t.Fatalf("UpsertGroup: %v", err)
	}
	m.mu.RLock()
	storedGrp := m.groups["gg1"]
	m.mu.RUnlock()
	if storedGrp == grp {
		t.Fatalf("UpsertGroup 存了调用方指针本身")
	}

	ug := &UserGroup{ID: "ugx", Name: "u", Members: []string{"alice"}}
	if err := m.UpsertUserGroup(ug); err != nil {
		t.Fatalf("UpsertUserGroup: %v", err)
	}
	m.mu.RLock()
	storedUG := m.userGroups["ugx"]
	m.mu.RUnlock()
	if storedUG == ug {
		t.Fatalf("UpsertUserGroup 存了调用方指针本身")
	}

	gg := &Grant{Username: "ugx", Permissions: []string{PermAgentView}, Scope: MachineScope{Groups: []string{"g2"}}}
	if err := m.UpsertGroupGrant(gg); err != nil {
		t.Fatalf("UpsertGroupGrant: %v", err)
	}
	m.mu.RLock()
	storedGG := m.groupGrants["ugx"]
	m.mu.RUnlock()
	if storedGG == gg {
		t.Fatalf("UpsertGroupGrant 存了调用方指针本身")
	}

	// ---- Org：身份断言 + DeleteOrg 就地改父不得穿透调用方对象 ----
	parent := &OrgUnit{ID: "orgx", Name: "p", Members: []string{"alice"}}
	if err := m.UpsertOrg(parent); err != nil {
		t.Fatalf("UpsertOrg(parent): %v", err)
	}
	child := &OrgUnit{ID: "orgc", Name: "c", ParentID: "orgx"}
	if err := m.UpsertOrg(child); err != nil {
		t.Fatalf("UpsertOrg(child): %v", err)
	}
	if err := m.DeleteOrg("orgx"); err != nil {
		t.Fatalf("DeleteOrg: %v", err)
	}
	m.mu.RLock()
	storedChild := m.orgs["orgc"]
	m.mu.RUnlock()
	if storedChild == child {
		t.Fatalf("UpsertOrg 存了调用方指针本身：响应 marshal（ok(w,o)）与 DeleteOrg 就地改父是数据竞争")
	}
	// 隔离语义：存储子部门被上提到顶级；调用方对象保持原值
	if storedChild.ParentID != "" {
		t.Fatalf("存储子部门应被上提到顶级: %+v", storedChild)
	}
	if child.ParentID != "orgx" {
		t.Fatalf("调用方对象被 DeleteOrg 的就地改父穿透: %+v", child)
	}
}
