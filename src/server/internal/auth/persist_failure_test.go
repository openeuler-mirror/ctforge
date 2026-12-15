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
