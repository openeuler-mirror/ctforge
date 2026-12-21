package crash

import (
	"os"
	"path/filepath"
	"testing"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(filepath.Join(t.TempDir(), "crash_patterns.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

func TestManagerCreateAndList(t *testing.T) {
	m := newTestManager(t)
	p, err := m.Create(Pattern{Name: "自定义崩法", Severity: "warning", Keywords: []string{"  boom  ", ""}, Funcs: []string{}})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if p.ID == "" || p.Builtin {
		t.Fatalf("自定义条目应分配 ID 且非内置：%+v", p)
	}
	if len(p.Keywords) != 1 || p.Keywords[0] != "boom" {
		t.Fatalf("空白线索应被清洗，实际 %v", p.Keywords)
	}
	all := m.All()
	if len(all) != len(builtinPatterns)+1 {
		t.Fatalf("管理视图应含全部内置+自定义，实际 %d", len(all))
	}
	// 生效视图：新建即启用，应出现在 Patterns()
	found := false
	for _, q := range m.Patterns() {
		if q.ID == p.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("新建条目应出现在生效视图")
	}
}

func TestManagerValidate(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Create(Pattern{Name: "", Severity: "info", Keywords: []string{"x"}}); err == nil {
		t.Fatal("空名称应被拒绝")
	}
	if _, err := m.Create(Pattern{Name: "n", Severity: "fatal", Keywords: []string{"x"}}); err == nil {
		t.Fatal("非法严重度应被拒绝")
	}
	if _, err := m.Create(Pattern{Name: "n", Severity: "info"}); err == nil {
		t.Fatal("无线索应被拒绝")
	}
}

func TestManagerBuiltinProtection(t *testing.T) {
	m := newTestManager(t)
	if err := m.Delete("kb-oom"); err == nil {
		t.Fatal("内置条目应拒绝删除")
	}
	if err := m.Update("kb-oom", Pattern{Name: "x", Severity: "info", Keywords: []string{"y"}}); err == nil {
		t.Fatal("内置条目应拒绝改写")
	}
	// 停用内置：Patterns() 消失，All() 仍在（Enabled=false）
	if err := m.SetEnabled("kb-oom", false); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}
	for _, p := range m.Patterns() {
		if p.ID == "kb-oom" {
			t.Fatal("停用的内置条目不应出现在生效视图")
		}
	}
	for _, p := range m.All() {
		if p.ID == "kb-oom" && p.Enabled {
			t.Fatal("All() 中停用条目 Enabled 应为 false")
		}
	}
}

func TestManagerPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crash_patterns.json")
	m1, err := NewManager(path)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	created, err := m1.Create(Pattern{Name: "持久", Severity: "critical", Funcs: []string{"fn_a"}})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := m1.SetEnabled("kb-oom", false); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}
	// 重建实例：自定义与停用记录都应回来
	m2, err := NewManager(path)
	if err != nil {
		t.Fatalf("重开 Manager: %v", err)
	}
	foundCustom, oomDisabled := false, false
	for _, p := range m2.All() {
		if p.ID == created.ID {
			foundCustom = true
		}
		if p.ID == "kb-oom" && !p.Enabled {
			oomDisabled = true
		}
	}
	if !foundCustom || !oomDisabled {
		t.Fatalf("持久化回读不全：custom=%v oomDisabled=%v", foundCustom, oomDisabled)
	}
}

func TestManagerCorruptFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crash_patterns.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("损坏文件应降级重建: %v", err)
	}
	if len(m.Patterns()) != len(builtinPatterns) {
		t.Fatalf("降级后应只剩内置模式，实际 %d", len(m.Patterns()))
	}
	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatalf("损坏文件应被挪到 .corrupt: %v", err)
	}
}

func TestManagerReset(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Create(Pattern{Name: "待清理", Severity: "info", Keywords: []string{"k"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if len(m.All()) != len(builtinPatterns) {
		t.Fatalf("重置后应只剩内置，实际 %d", len(m.All()))
	}
}

func TestManagerUpdateCustom(t *testing.T) {
	m := newTestManager(t)
	p, err := m.Create(Pattern{Name: "v1", Severity: "info", Keywords: []string{"k1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Update(p.ID, Pattern{Name: "v2", Severity: "warning", Keywords: []string{"k2"}}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got := m.All()
	for _, q := range got {
		if q.ID == p.ID {
			if q.Name != "v2" || q.Severity != "warning" {
				t.Fatalf("更新未生效：%+v", q)
			}
			if len(q.Keywords) != 1 || q.Keywords[0] != "k2" {
				t.Fatalf("关键词未替换：%v", q.Keywords)
			}
		}
	}
	if err := m.Update("cp-not-exist", Pattern{Name: "x", Severity: "info", Keywords: []string{"y"}}); err == nil {
		t.Fatal("更新不存在的条目应报错")
	}
}

func TestNewManagerKeepsCorruptFileWhenBackupFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crash_patterns.json")
	bad := []byte("not-json")
	if err := os.WriteFile(path, bad, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// 同名目录占住 .corrupt 目标位，使备份 rename 失败。
	if err := os.Mkdir(path+".corrupt", 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := NewManager(path); err == nil {
		t.Fatal("备份失败必须原样上抛根因，不得静默覆盖损坏的知识库文件")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(bad) {
		t.Fatalf("损坏原件必须原样保留，实际 %q", got)
	}
}
