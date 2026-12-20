package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRemoveAgentTombstonePersistFailure 锁定删除黑名单的落盘可见性与原子性。
// 此前 saveTombstones 原地 WriteFile 且错误整体丢弃：磁盘写失败时
// RemoveAgent 静默成功，墓碑只存在于内存——重启后 tombstones.json 还是
// 旧内容（或不存在），已删主机重新注册即可复活；崩溃还可能留下截断
// JSON，loadTombstones 解析失败会静默丢弃全部墓碑。修复后：tmp+rename
// 原子写；RemoveAgent 返回落盘错误（内存删除照常完成，本会话内黑名单
// 仍生效）；成功路径墓碑确实落盘，重开 Store 后仍然生效。
func TestRemoveAgentTombstonePersistFailure(t *testing.T) {
	st := New(t.TempDir())
	st.Register(&Agent{AgentID: "host-1", MachineID: "mid-1", Hostname: "h1"})

	// 落盘失败必须可见：tombFile 指向不存在的父目录 → 写必败
	st.tombFile = filepath.Join(t.TempDir(), "no-such-dir", "tombstones.json")
	if err := st.RemoveAgent("host-1"); err == nil {
		t.Fatalf("黑名单落盘失败必须返回错误，实际 nil")
	}
	// 内存删除照常完成：本会话内该主机仍被拒绝重新注册（host/mid 双维度）
	if !st.IsTombstoned("host-1") || !st.IsMachineTombstoned("mid-1") {
		t.Fatalf("落盘失败时内存黑名单仍应生效（host/mid 双维度）")
	}

	// 成功路径：可写目录 → 无错误 + 文件落盘（双维度）+ 无 .tmp 残留
	dir := t.TempDir()
	st2 := New(dir)
	st2.Register(&Agent{AgentID: "host-2", MachineID: "mid-2", Hostname: "h2"})
	if err := st2.RemoveAgent("host-2"); err != nil {
		t.Fatalf("可写路径下 RemoveAgent 应无错误，实际 %v", err)
	}
	data, err := os.ReadFile(st2.tombFile)
	if err != nil {
		t.Fatalf("墓碑应落盘: %v", err)
	}
	if !strings.Contains(string(data), `"host-2"`) || !strings.Contains(string(data), machineTombKey("mid-2")) {
		t.Fatalf("墓碑文件应含 agent 与机器双维度，实际 %s", data)
	}
	if _, serr := os.Stat(st2.tombFile + ".tmp"); !os.IsNotExist(serr) {
		t.Fatalf("原子写不得残留 .tmp 文件")
	}

	// 重开 Store：墓碑从磁盘恢复（这是墓碑持久化的全部意义）
	st3 := New(dir)
	if !st3.IsTombstoned("host-2") || !st3.IsMachineTombstoned("mid-2") {
		t.Fatalf("重开后墓碑应从磁盘恢复")
	}
}
