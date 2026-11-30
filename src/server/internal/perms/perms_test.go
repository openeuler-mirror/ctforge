package perms

import (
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
