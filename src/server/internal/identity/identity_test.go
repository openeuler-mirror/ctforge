package identity

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// uuidV4Re 标准 UUID v4 布局：版本半字节固定 4，变体位固定 10
var uuidV4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// TestServerIDGeneratedAsUUIDv4 首次启动生成 server_id：必须是 UUID v4 布局
// （agent 按此识别服务端，格式是对外契约的一部分）。
func TestServerIDGeneratedAsUUIDv4(t *testing.T) {
	m, err := NewManager(filepath.Join(t.TempDir(), "server_id"), "srv-1")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if !uuidV4Re.MatchString(m.ServerID()) {
		t.Fatalf("server_id 应为 UUID v4，实际 %q", m.ServerID())
	}
	if m.ServerName() != "srv-1" {
		t.Fatalf("ServerName 应原样返回，实际 %q", m.ServerName())
	}
	// 落盘文件带换行、0600 权限
	path := filepath.Join(t.TempDir(), "server_id")
	if _, err := NewManager(path, "srv"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("server_id 应已落盘: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("server_id 文件权限应为 0600，实际 %v", fi.Mode().Perm())
	}
}

// TestServerIDStableAcrossReload server_id 是 agent 信任锚点（「是否同一
// 服务端换了 IP」的判定依据）：重启后必须原样读回，绝不能重新生成——
// 否则全体 agent 的信任判定被静默重置。
func TestServerIDStableAcrossReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server_id")
	m1, err := NewManager(path, "srv")
	if err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(path, "srv")
	if err != nil {
		t.Fatal(err)
	}
	if m2.ServerID() != m1.ServerID() {
		t.Fatalf("重启后 server_id 必须不变: %q vs %q", m1.ServerID(), m2.ServerID())
	}
}

// TestServerIDRegeneratesOnBlankFile 空白文件（手误清空/首次写入被截断）
// 视同未初始化，重新生成而不是把空串当身份。
func TestServerIDRegeneratesOnBlankFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server_id")
	if err := os.WriteFile(path, []byte("   \n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path, "srv")
	if err != nil {
		t.Fatalf("空白文件应重新生成: %v", err)
	}
	if !uuidV4Re.MatchString(m.ServerID()) {
		t.Fatalf("空白文件后应生成 UUID v4，实际 %q", m.ServerID())
	}
	// 并已回写磁盘，下次启动直接读回
	m2, err := NewManager(path, "srv")
	if err != nil {
		t.Fatal(err)
	}
	if m2.ServerID() != m.ServerID() {
		t.Fatalf("重生后应持久化: %q vs %q", m.ServerID(), m2.ServerID())
	}
}
