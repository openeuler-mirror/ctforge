package auth

import (
	"path/filepath"
	"testing"
)

// r774 普查发现：操作审计（auditLocked）只存内存——服务重启后审计面板
// 清空，最多 2000 条 RBAC 动作轨迹全部丢失；对照 loginLog 有「环形缓冲
// + JSONL 落盘」双轨设计，操作审计缺持久化轨道。
// 修复后操作审计与登录审计同款双轨：auditLocked 追加落盘 ops_audit.jsonl，
// NewManager 启动时回放。红灯（修复前）：重启（重建 Manager）后
// Audit() 为空。
func TestAuditSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts.json")
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	m.AddAudit("probe", "unit-test", "", "127.0.0.1", true, "r775 red light")
	if n := len(m.Audit(50)); n == 0 {
		t.Fatal("no audit entry recorded in memory")
	}

	// 重启语义：同一数据目录重建 Manager。
	m2, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	entries := m2.Audit(50)
	if len(entries) == 0 {
		t.Fatal("audit trail lost across restart: AddAudit entries are not persisted")
	}
	found := false
	for _, e := range entries {
		if e.User == "probe" && e.Action == "unit-test" && e.Detail == "r775 red light" {
			found = true
		}
	}
	if !found {
		t.Fatalf("persisted audit entries do not include the probe entry: %+v", entries)
	}
}
