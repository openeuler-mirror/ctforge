package auth

import (
	"path/filepath"
	"testing"
)

func TestManagerLifecycle(t *testing.T) {
	dir := t.TempDir()
	accountsFile := filepath.Join(dir, "accounts.json")

	mgr, err := NewManager(accountsFile)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	// 初始时应至少有一个 admin 账户（首次自动创建）
	accounts := mgr.ListAccounts()
	if len(accounts) == 0 {
		t.Error("expected at least one default account")
	}

	// 添加新用户
	err = mgr.CreateAccount("testuser", "testpass", RoleViewer, "Test User", "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	// 登录验证（需要 ip 参数）
	sess, err := mgr.Login("testuser", "testpass", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if sess == nil || sess.Username != "testuser" {
		t.Errorf("unexpected session: %+v", sess)
	}
	if sess.Role != RoleViewer {
		t.Errorf("expected role=viewer, got %s", sess.Role)
	}

	// 校验 token
	verified, ok := mgr.Verify(sess.Token)
	if !ok {
		t.Fatal("Verify failed for valid token")
	}
	if verified.Username != "testuser" {
		t.Errorf("Verify returned wrong username: %s", verified.Username)
	}

	// 登出
	mgr.Logout(sess.Token, "127.0.0.1", "test-agent")
	_, ok = mgr.Verify(sess.Token)
	if ok {
		t.Error("expected Verify to fail after Logout")
	}
}

func TestCheckPassword(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	if err := mgr.CreateAccount("checkuser", "checkpass", RoleOperator, "", "127.0.0.1"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	// 正确密码
	acct, ok := mgr.CheckPassword("checkuser", "checkpass")
	if !ok {
		t.Fatal("CheckPassword failed with correct password")
	}
	if acct.Role != RoleOperator {
		t.Errorf("expected role=operator, got %s", acct.Role)
	}

	// 错误密码
	_, ok = mgr.CheckPassword("checkuser", "wrongpass")
	if ok {
		t.Error("expected CheckPassword to fail with wrong password")
	}

	// 不存在用户
	_, ok = mgr.CheckPassword("nonexistent", "checkpass")
	if ok {
		t.Error("expected CheckPassword to fail for nonexistent user")
	}
}

func TestRoleConstants(t *testing.T) {
	if RoleAdmin != "admin" {
		t.Errorf("RoleAdmin = %s, want admin", RoleAdmin)
	}
	if RoleOperator != "operator" {
		t.Errorf("RoleOperator = %s, want operator", RoleOperator)
	}
	if RoleViewer != "viewer" {
		t.Errorf("RoleViewer = %s, want viewer", RoleViewer)
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	accountsFile := filepath.Join(dir, "accounts.json")

	mgr1, err := NewManager(accountsFile)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr1.CreateAccount("persist", "pass123", RoleOperator, "", "127.0.0.1"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	// 重新加载
	mgr2, err := NewManager(accountsFile)
	if err != nil {
		t.Fatalf("NewManager reload failed: %v", err)
	}
	if _, err := mgr2.Login("persist", "pass123", "127.0.0.1", "test-agent"); err != nil {
		t.Errorf("Login after reload failed: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	if err := mgr.CreateAccount("pwuser", "oldpass", RoleViewer, "", "127.0.0.1"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	// 修改密码
	if err := mgr.ChangePassword("pwuser", "oldpass", "newpass"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	// 旧密码不能登录
	_, err = mgr.Login("pwuser", "oldpass", "127.0.0.1", "test-agent")
	if err == nil {
		t.Error("expected Login to fail with old password")
	}

	// 新密码可以登录
	_, err = mgr.Login("pwuser", "newpass", "127.0.0.1", "test-agent")
	if err != nil {
		t.Errorf("expected Login to succeed with new password, got: %v", err)
	}
}

// TestUpdateAccountKicksSessionsOnRoleChange 角色变更必须踢掉旧会话：
// Session 在登录时快照 Role，UpdateAccount 原来只改账户不踢会话——
// 降级后的旧会话仍以旧角色存活到自然过期（最长 12 小时）。
func TestUpdateAccountKicksSessionsOnRoleChange(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.CreateAccount("op9", "passwd123", RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	sess, err := mgr.Login("op9", "passwd123", "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	// 降级 admin → viewer
	viewer := RoleViewer
	if err := mgr.UpdateAccount("op9", &viewer, nil, "", ""); err != nil {
		t.Fatalf("UpdateAccount: %v", err)
	}
	if _, ok := mgr.Verify(sess.Token); ok {
		t.Fatal("角色降级后旧会话仍有效（快照角色未失效，最长可再用 12 小时）")
	}
	// 同值角色更新不得误踢（避免无谓登出）
	opSess, err := mgr.Login("op9", "passwd123", "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("re-Login: %v", err)
	}
	same := RoleViewer
	if err := mgr.UpdateAccount("op9", &same, nil, "", ""); err != nil {
		t.Fatalf("same-role UpdateAccount: %v", err)
	}
	if _, ok := mgr.Verify(opSess.Token); !ok {
		t.Fatal("同值角色更新误踢了会话")
	}
}

// TestUpdateAccountPasswordResetKicksSessions 管理员重置密码＝失陷处置：
// 既有会话必须全部下线。禁用/删除都踢会话，重置密码却不踢——
// 攻击者手里的会话在密码重置后依旧有效到过期。
func TestUpdateAccountPasswordResetKicksSessions(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.CreateAccount("op8", "passwd123", RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	sess, err := mgr.Login("op8", "passwd123", "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := mgr.UpdateAccount("op8", nil, nil, "newpass456", ""); err != nil {
		t.Fatalf("UpdateAccount reset: %v", err)
	}
	if _, ok := mgr.Verify(sess.Token); ok {
		t.Fatal("密码被管理员重置后旧会话仍有效")
	}
}

// TestUpdateAccountValidatesBeforeMutating UpdateAccount 的密码长度校验
// 必须先于任何内存变异与踢会话。此前校验写在变异之后：携带短密码的
// 组合请求（改角色+禁用+重置密码）先把角色降级、把账户禁用、把既有
// 会话踢光，然后才因密码过短返回 400——调用方以为整单失败，实际半套
// 变更已生效（无审计、未落盘，还会被后续任一 saveLocked 顺手持久化）。
// 与 CreateAccount/ChangePassword 的先校验后变异同口径。
func TestUpdateAccountValidatesBeforeMutating(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.CreateAccount("alice", "passwd123", RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}
	sess, err := mgr.Login("alice", "passwd123", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}

	// 组合更新：角色降级 + 禁用 + 重置密码过短 → 必须整体拒绝且零副作用
	viewer := RoleViewer
	yes := true
	if err := mgr.UpdateAccount("alice", &viewer, &yes, "abc", ""); err == nil {
		t.Fatalf("短密码必须被拒绝")
	}

	// 副作用检查一：会话不应被踢（HEAD 上角色/禁用分支已先踢过）
	if _, ok := mgr.Verify(sess.Token); !ok {
		t.Fatalf("被拒绝的更新请求不应有副作用：alice 的会话不应被踢")
	}
	// 副作用检查二：账户不应被禁用（HEAD 上 disabled 已先写进内存）
	if _, ok := mgr.CheckPassword("alice", "passwd123"); !ok {
		t.Fatalf("被拒绝的更新请求不应有副作用：alice 不应被禁用")
	}
	// 副作用检查三：角色不应被降级（重新登录取会话内角色快照）
	s2, err := mgr.Login("alice", "passwd123", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("Login re-check failed: %v", err)
	}
	if s2.Role != RoleOperator {
		t.Fatalf("被拒绝的更新请求不应有副作用：角色应保持 operator，实际 %s", s2.Role)
	}
}
