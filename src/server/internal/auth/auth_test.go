package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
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

// TestNewManagerBacksUpCorruptFile 账户文件损坏必须先抢救再降级：main 对
// NewManager 失败是 log.Fatalf——账户文件坏一个字节不该拦住整个服务启动。
// 降级回首次启动语义：重建默认管理员（空账户表没有恢复入口，无人能登录
// 等于服务仍然不可用）；抢救副本留最近一代供人工找回旧账户。
func TestNewManagerBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	garbage := []byte("{not json")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("损坏的账户文件应降级重建默认管理员（main 对该失败是 Fatal），实际 err=%v", err) // RED on HEAD
	}
	bak, err := os.ReadFile(path + ".corrupt")
	if err != nil {
		t.Fatalf("损坏文件应被备份为 .corrupt 供人工找回旧账户: %v", err) // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件逐字节一致，实际 %q", bak)
	}

	// 降级后有人能登录：默认管理员 admin/admin123，MustChange 强制改密
	acc, ok := m.CheckPassword("admin", "admin123")
	if !ok {
		t.Fatal("降级后应有可登录的默认管理员 admin/admin123")
	}
	if acc.Role != RoleAdmin || !acc.MustChange {
		t.Fatalf("默认管理员应为 admin 角色且强制改密，实际 role=%s mustChange=%v", acc.Role, acc.MustChange)
	}

	// 降级后的首次落盘写新快照，副本原样
	if bak2, err := os.ReadFile(path + ".corrupt"); err != nil || string(bak2) != string(garbage) {
		t.Fatalf("降级后的落盘不得破坏抢救副本: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var list []*Account
	if err := json.Unmarshal(data, &list); err != nil || len(list) != 1 {
		t.Fatalf("原路径应为降级后保存的账户快照（1 个默认管理员），实际 %s err=%v", data, err)
	}

	// 读错误（此处路径是目录）不算损坏：不上备份、原样上抛——文件可能
	// 是好的，降级反而会掩盖真实故障
	dirPath := filepath.Join(t.TempDir(), "accounts.json")
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dirPath); err == nil {
		t.Fatal("读错误应原样上抛，不走降级")
	}
}

// TestLoginDoesNotHoldLockAcrossBcrypt Login 不得把写锁握过 bcrypt 比较。
// m.mu 同时守着会话表——每个已认证请求的 Verify 都要拿读锁；旧实现把
// 整个登录（含数十 ms 的 bcrypt 比较）全程握在写锁里，一次登录无论对
// 错都阻塞全部 API 流量，而登录入口恰是未认证攻击者可随意并发驱动的
// 接口。探针＝登录进行期间做一次廉价写操作（AddAudit，纯内存 µs 级）
// 并计时：旧树要排到整个 bcrypt 做完（远超 25ms 预算），新树即刻完成。
func TestLoginDoesNotHoldLockAcrossBcrypt(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.CreateAccount("lockprobe", "password6", RoleViewer, "", "test"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = mgr.Login("lockprobe", "wrong-password", "127.0.0.1", "probe")
	}()

	// 5ms 起跑让位：登录 goroutine 必已进入 Login——旧树已握上写锁，
	// 新树已进入锁外比较段。
	time.Sleep(5 * time.Millisecond)

	start := time.Now()
	mgr.AddAudit("probe", "probe-op", "", "127.0.0.1", true, "")
	elapsed := time.Since(start)
	<-done

	if elapsed > 25*time.Millisecond {
		t.Fatalf("登录进行中一次廉价写操作耗时 %v：写锁被握过 bcrypt，全部 API 流量被冻结", elapsed) // RED on HEAD
	}
}

// TestCheckPasswordDoesNotHoldLockAcrossBcrypt SSH 网关认证回调驱动的
// CheckPassword 不得把 bcrypt 握在读锁里：:2222 没有验证码门，匿名客户端
// 可随意并发爆破；RWMutex 写者优先防饿死，等写锁的操作（登录会话写入/
// 建账/改密）会拖住其后排队的全部读请求——每个已认证 API 的 Verify 都要
// 拿读锁。可观测信号＝SSH 认证进行中一次廉价写操作（AddAudit）的耗时：
// 旧树等读锁跨 bcrypt 释放（≈30ms），修复树微秒级（同 Login 探针口径）。
func TestCheckPasswordDoesNotHoldLockAcrossBcrypt(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.CreateAccount("sshprobe", "password6", RoleViewer, "", "test"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = mgr.CheckPassword("sshprobe", "wrong-password")
	}()

	// 5ms 起跑让位：认证 goroutine 必已进入 CheckPassword——旧树已握上
	// 读锁（且在锁内 bcrypt），新树已进入锁外比较段。
	time.Sleep(5 * time.Millisecond)

	start := time.Now()
	mgr.AddAudit("sshprobe", "probe-op", "", "127.0.0.1", true, "")
	elapsed := time.Since(start)
	<-done

	if elapsed > 25*time.Millisecond {
		t.Fatalf("SSH 认证进行中一次廉价写操作耗时 %v：读锁被握过 bcrypt，等写锁的操作拖住全部读请求", elapsed) // RED on HEAD
	}

	// 功能非回归：三段式改写后认证语义不变
	if a, ok := mgr.CheckPassword("sshprobe", "password6"); !ok || a == nil || a.Username != "sshprobe" {
		t.Fatalf("正确密码应认证通过并返回账户快照，实际 ok=%v", ok)
	}
	if _, ok := mgr.CheckPassword("sshprobe", "nope"); ok {
		t.Fatal("错误密码不得通过")
	}
}

// TestFindAccountByPublicKeyReturnsSnapshot 公钥匹配必须返回账户快照而非
// 锁内对象。调用方（SSH 网关 PublicKeyCallback，:2222 匿名可并发驱动）在
// 锁外读 acct.Username/DisplayName/Role 构造 Permissions，而
// UpdateAccount/SetSSHPublicKeys 在写锁内原地改这些字段——共享指针即
// 数据竞争（Role 是 string 双字头，理论上可撕裂）。与 CheckPassword
// 「返回账户快照而非锁内对象」纪律同口径。
// 缺陷树：直接 return a → 身份断言失败；-race 探针（锁外读 vs
// UpdateAccount 锁内写）另出检测器报告。
func TestFindAccountByPublicKeyReturnsSnapshot(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.CreateAccount("sshkey", "password6", RoleViewer, "Key User", "test"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}
	if err := mgr.SetSSHPublicKeys("sshkey", []string{"ssh-ed25519 AAAATESTBLOB keytest@host"}, "test"); err != nil {
		t.Fatalf("SetSSHPublicKeys failed: %v", err)
	}

	acct, ok := mgr.FindAccountByPublicKey("AAAATESTBLOB")
	if !ok || acct == nil {
		t.Fatalf("公钥匹配应命中账户")
	}

	mgr.mu.RLock()
	stored := mgr.accounts["sshkey"]
	mgr.mu.RUnlock()

	// 并发探针：调用方锁外读 acct.Role（模拟 Permissions 构造）与
	// UpdateAccount 写锁内改 Role 同时进行。缺陷树上 acct 即 stored；
	// 修复后是独立快照，探针安静。
	newRole := RoleOperator
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200000; i++ {
			_ = acct.Role // 锁外读
		}
	}()
	if err := mgr.UpdateAccount("sshkey", &newRole, nil, "", "test"); err != nil {
		t.Fatalf("UpdateAccount failed: %v", err)
	}
	<-done

	// 身份断言（无 -race 时的确定性红光）
	if stored == acct {
		t.Fatalf("FindAccountByPublicKey 返回了锁内对象本身：SSH 回调的锁外读与 UpdateAccount 锁内写是数据竞争")
	}
	// 快照语义：字段值与匹配时刻一致，且不被其后的更新波及
	if acct.Username != "sshkey" || acct.DisplayName != "Key User" || acct.Role != RoleViewer {
		t.Fatalf("快照字段与匹配时刻不一致: %+v", acct)
	}
}

// TestChangePasswordDoesNotHoldLockAcrossBcrypt 改密的两次 bcrypt 必须在
// 锁外进行。/api/auth/password 仅 requireAuth（无角色门、无限流），任意
// 已认证账户（含 viewer）都能并发驱动；旧实现把 CompareHashAndPassword
// （~35ms）全程握在写锁里——RWMutex 写者优先，一个错误旧密码的请求就把
// 每个已认证 API 的 Verify 读锁拖住。与 Login/CheckPassword 已修复的
// 锁外 bcrypt 同族（本缺陷族第三例）。可观测信号＝改密 bcrypt 进行中
// 一次廉价读锁操作（Audit）的耗时：旧树等写锁跨 bcrypt 释放（≈30ms），
// 修复树微秒级（同族探针口径）。
func TestChangePasswordDoesNotHoldLockAcrossBcrypt(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.CreateAccount("chpw", "password6", RoleViewer, "", "test"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.ChangePassword("chpw", "wrong-old-password", "newpassword6")
	}()

	// 5ms 起跑让位：改密 goroutine 必已进入 ChangePassword——旧树已握上
	// 写锁（且在锁内 bcrypt），新树已进入锁外比较段。
	time.Sleep(5 * time.Millisecond)

	start := time.Now()
	_ = mgr.Audit(10) // 廉价读锁操作（每个已认证 API 的 Verify 同款）
	elapsed := time.Since(start)
	<-done

	if elapsed > 25*time.Millisecond {
		t.Fatalf("改密进行中一次廉价读锁操作耗时 %v：写锁被握过 bcrypt，全部已认证 API 的读锁被拖住", elapsed) // RED on HEAD
	}

	// 功能非回归：三段式改写后改密语义不变——旧密码校验、新密码生效、
	// 旧密码失效、MustChange 清位、哈希变化才复验拒绝
	if err := mgr.ChangePassword("chpw", "password6", "newpassword6"); err != nil {
		t.Fatalf("正确旧密码的改密应成功: %v", err)
	}
	if _, ok := mgr.CheckPassword("chpw", "newpassword6"); !ok {
		t.Fatal("新密码应可认证")
	}
	if _, ok := mgr.CheckPassword("chpw", "password6"); ok {
		t.Fatal("旧密码必须失效")
	}
	mgr.mu.RLock()
	mustChange := mgr.accounts["chpw"].MustChange
	mgr.mu.RUnlock()
	if mustChange {
		t.Fatal("改密成功后 MustChange 应清位")
	}
	if err := mgr.ChangePassword("chpw", "password6", "whatever6"); err == nil {
		t.Fatal("旧密码第二次使用必须被拒")
	}
}
