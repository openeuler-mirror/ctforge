package store

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSettingsDefaultOn 默认批准开关默认开启，且文件缺失时保持默认
func TestSettingsDefaultOn(t *testing.T) {
	s := NewSettings(filepath.Join(t.TempDir(), "settings.json"))
	if !s.AutoApprove() {
		t.Fatalf("默认批准开关应默认开启（默认准入），实际为关闭")
	}
	if err := s.Load(); err != nil {
		t.Fatalf("文件缺失时 Load 应返回 nil: %v", err)
	}
	if !s.AutoApprove() {
		t.Fatalf("文件缺失时 Load 后应保持默认开启")
	}
}

// TestSettingsPersistRoundtrip 开关修改应持久化并在重启（重新 Load）后恢复
func TestSettingsPersistRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s1 := NewSettings(path)
	if err := s1.SetAutoApprove(false); err != nil {
		t.Fatalf("SetAutoApprove 失败: %v", err)
	}
	if s1.AutoApprove() {
		t.Fatalf("关闭后读取应为 false")
	}
	// 模拟重启：新建实例从磁盘恢复
	s2 := NewSettings(path)
	if err := s2.Load(); err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if s2.AutoApprove() {
		t.Fatalf("重启后应恢复为关闭状态")
	}
	if err := s2.SetAutoApprove(true); err != nil {
		t.Fatalf("重新开启失败: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("settings.json 未落盘: %v", err)
	}
	want := "\"auto_approve\": true"
	if !contains(string(data), want) {
		t.Fatalf("落盘内容应包含 %s，实际: %s", want, string(data))
	}
}

// TestSettingsNilSafety 空指针安全（agentconn/httpapi 注入前可用）
func TestSettingsNilSafety(t *testing.T) {
	var s *Settings
	if s.AutoApprove() {
		t.Fatalf("nil Settings 的 AutoApprove 应返回 false（保守：不自动批准）")
	}
	if err := s.SetAutoApprove(true); err != nil {
		t.Fatalf("nil Settings 的 SetAutoApprove 应为 no-op: %v", err)
	}
}

// TestSettingsCorruptFailsClosed settings.json 损坏时失败关闭：
// 备份 .corrupt 留证＋开关落到保守值 false（不自动批准）。
// 旧实现：Unmarshal 失败只返回错误，内存值仍是构造默认 true——
// main 对加载错误只打日志继续启动，等于一次坏文件就把管理员
// 显式关闭的准入开关静默拉回「握手即自动批准」；且原文件不挪走，
// 随后第一次保存直接用重置后的设置覆盖原文件，坏文件被放大成不可逆抹除。
func TestSettingsCorruptFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatalf("写损坏文件失败: %v", err)
	}
	s := NewSettings(path)
	if err := s.Load(); err == nil {
		t.Fatalf("损坏文件 Load 应返回错误（供 main 记日志定位）")
	}
	if s.AutoApprove() {
		t.Fatalf("损坏文件应失败关闭：auto_approve 落到 false（不自动批准），实际仍为 true") // RED on HEAD
	}
	if _, rerr := os.Stat(path + ".corrupt"); rerr != nil {
		t.Fatalf("损坏文件应备份为 %s.corrupt 留证: %v", path, rerr) // RED on HEAD
	}
	// 原文件已挪走：随后的保存不应把重置设置写回原路径、抹掉抢救线索
	if _, serr := os.Stat(path); serr == nil {
		t.Fatalf("损坏的原文件应已挪走（避免后续保存覆盖留证）")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
