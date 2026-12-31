package auth

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoginPersistFailureIsLogged 登录成功路径的账户落盘失败必须留下日志。
// RED on HEAD：登录成功后 _ = m.saveLocked() 把落盘错误吞掉——磁盘持续
// 写坏（目录满、权限漂移）在日志里零痕迹，重启丢状态前完全不可见。
// 注入方式：占住 accounts.json.tmp 这个原子写临时名，对目录
// open(O_CREATE|O_WRONLY) 报 EISDIR，root 下也成立。
func TestLoginPersistFailureIsLogged(t *testing.T) {
	dir := t.TempDir()
	accountsFile := filepath.Join(dir, "accounts.json")

	mgr, err := NewManager(accountsFile)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.CreateAccount("persistuser", "persistpass", RoleViewer, "Persist User", "127.0.0.1"); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	// 注入落盘必败：saveLocked 的原子写临时名被目录占住
	if err := os.Mkdir(accountsFile+".tmp", 0o755); err != nil {
		t.Fatalf("inject persist failure: %v", err)
	}

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	if _, err := mgr.Login("persistuser", "persistpass", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("Login failed: %v", err)
	}

	if !strings.Contains(buf.String(), "登录后账户状态落盘失败") {
		t.Fatalf("persist failure not logged, buf=%q", buf.String())
	}
}

// TestRewriteLoginLogKeepsOldAuditWhenCloseFails 审计裁剪重写路径的
// 落盘失败必须保留旧审计文件。RED on HEAD：rewriteLoginLog 丢掉
// Close 错误后无条件 Rename，ENOSPC 时半成品 tmp 被改名就位，全部
// 登录审计历史被静默替换成截断文件。注入方式：把 .tmp 临时名做成
// 指向 /dev/full 的符号链接，首写即 ENOSPC（root 下也成立）。
func TestRewriteLoginLogKeepsOldAuditWhenCloseFails(t *testing.T) {
	dir := t.TempDir()
	auditFile := filepath.Join(dir, "login_audit.jsonl")

	// 现存审计历史：3 条合法 LoginEntry JSON 行
	old := []byte(
		`{"time":"2027-01-01T00:00:00Z","user":"alice","event":"login","ok":true,"ip":"127.0.0.1"}` + "\n" +
			`{"time":"2027-01-01T00:01:00Z","user":"bob","event":"login","ok":false,"reason":"bad password","ip":"127.0.0.2"}` + "\n" +
			`{"time":"2027-01-01T00:02:00Z","user":"carol","event":"logout","ok":true,"ip":"127.0.0.3"}` + "\n")
	if err := os.WriteFile(auditFile, old, 0o600); err != nil {
		t.Fatalf("seed audit file: %v", err)
	}

	mgr, err := NewManager(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if len(mgr.loginLog) != 3 {
		t.Fatalf("expected 3 loaded entries, got %d", len(mgr.loginLog))
	}

	// 注入裁剪重写必败：tmp 临时名是指向 /dev/full 的符号链接
	tmpName := auditFile + ".tmp"
	if err := os.Symlink("/dev/full", tmpName); err != nil {
		t.Fatalf("inject close failure: %v", err)
	}

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	mgr.rewriteLoginLog()

	// 旧审计文件必须原样保留：不能被半成品（或符号链接）替换
	fi, err := os.Lstat(auditFile)
	if err != nil {
		t.Fatalf("audit file missing after failed rewrite: %v", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("audit file was replaced by the half-written tmp (symlink)")
	}
	got, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	if string(got) != string(old) {
		t.Fatalf("audit file content replaced: got %q", got)
	}
}
