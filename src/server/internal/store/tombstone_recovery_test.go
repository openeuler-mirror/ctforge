package store

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadTombstonesCorruptRecovery 锁定黑名单坏文件的恢复形态。
// 此前 loadTombstones 对坏 JSON 静默跳过：整张删除黑名单无声丢失，被删
// 主机重启后重新注册即可复活；磁盘上的坏文件还会在下一次保存时被覆盖
// ——损坏现场一并销毁，无从追查。修复后与仓库既有纪律一致（auth/history/
// perms/rules/persist 共 8 处同款 + backupCorrupt 助手）：先挪 .corrupt
// 留最近一代供人工抢救，留日志，从空黑名单继续，恢复后保存链路照常。
func TestLoadTombstonesCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	corrupt := []byte(`{"tombstones": [`) // 截断 JSON：解析必败
	if err := os.WriteFile(filepath.Join(dir, "tombstones.json"), corrupt, 0o600); err != nil {
		t.Fatalf("准备坏文件: %v", err)
	}

	st := New(dir) // 加载路径遇坏文件

	// 现场保全：坏文件原样挪到 .corrupt（重命名覆盖式，一代足够定位）
	got, err := os.ReadFile(filepath.Join(dir, "tombstones.json.corrupt"))
	if err != nil {
		t.Fatalf("坏文件应备份为 .corrupt 供人工抢救: %v", err)
	}
	if string(got) != string(corrupt) {
		t.Fatalf(".corrupt 应保留原始坏字节，实际 %q", got)
	}
	// 原位不得留坏文件等着被下一次保存覆盖
	if _, serr := os.Stat(filepath.Join(dir, "tombstones.json")); !os.IsNotExist(serr) {
		t.Fatalf("坏文件应已挪走，不得留在原位等待覆盖")
	}
	// 从空黑名单继续：损坏不致命，也不得凭空造出墓碑
	if st.IsTombstoned("ghost") {
		t.Fatalf("坏文件不得凭空产生墓碑")
	}

	// 恢复后保存链路照常：下次保存落新文件，且不销毁 .corrupt 现场
	st.Register(&Agent{AgentID: "host-9", MachineID: "mid-9", Hostname: "h9"})
	if err := st.RemoveAgent("host-9"); err != nil {
		t.Fatalf("恢复后保存应照常: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "tombstones.json")); serr != nil {
		t.Fatalf("恢复后保存应落新黑名单文件: %v", serr)
	}
	got2, rerr := os.ReadFile(filepath.Join(dir, "tombstones.json.corrupt"))
	if rerr != nil || string(got2) != string(corrupt) {
		t.Fatalf("新保存不得销毁 .corrupt 现场: %v", rerr)
	}
}
