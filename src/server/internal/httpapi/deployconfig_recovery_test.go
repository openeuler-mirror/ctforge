package httpapi

import (
	"os"
	"path/filepath"
	"testing"

	"ctforge/server/internal/deploy"
)

// TestLoadDeployConfigCorruptRecovery 锁定部署配置坏文件的恢复形态。
// 此前 loadDeployConfig 对坏 JSON 静默跳过：管理员保存的自定义下载地址
// 无声回落自动检测，坏文件还留在原位等下一次保存覆盖——现场一并销毁。
// 修复后与仓库既有纪律一致（loadTombstones/r460 同款）：先挪 .corrupt
// 留最近一代供人工抢救，留日志，从默认（自动检测）继续，恢复后保存
// 链路照常且不销毁现场。
func TestLoadDeployConfigCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	corrupt := []byte(`{"server_host": "h`) // 截断 JSON：解析必败
	if err := os.WriteFile(filepath.Join(dir, "deploy_config.json"), corrupt, 0o600); err != nil {
		t.Fatalf("准备坏文件: %v", err)
	}

	s := &Server{deploy: &deploy.ScriptParams{}, dataDir: dir}
	s.loadDeployConfig() // 加载路径遇坏文件

	// 现场保全：坏文件原样挪到 .corrupt（重命名覆盖式，一代足够定位）
	got, err := os.ReadFile(filepath.Join(dir, "deploy_config.json.corrupt"))
	if err != nil {
		t.Fatalf("坏文件应备份为 .corrupt 供人工抢救: %v", err)
	}
	if string(got) != string(corrupt) {
		t.Fatalf(".corrupt 应保留原始坏字节，实际 %q", got)
	}
	// 原位不得留坏文件等着被下一次保存覆盖
	if _, serr := os.Stat(filepath.Join(dir, "deploy_config.json")); !os.IsNotExist(serr) {
		t.Fatalf("坏文件应已挪走，不得留在原位等待覆盖")
	}
	// 从默认继续：坏文件不得凭空产生自定义地址
	if s.deploy.ServerHost != "" {
		t.Fatalf("坏文件不得凭空产生自定义地址，实际 %q", s.deploy.ServerHost)
	}

	// 恢复后保存链路照常：下次保存落新文件，且不销毁 .corrupt 现场
	if err := s.saveDeployConfig("deploy.example.com"); err != nil {
		t.Fatalf("恢复后保存应照常: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "deploy_config.json")); serr != nil {
		t.Fatalf("恢复后保存应落新配置文件: %v", serr)
	}
	got2, rerr := os.ReadFile(filepath.Join(dir, "deploy_config.json.corrupt"))
	if rerr != nil || string(got2) != string(corrupt) {
		t.Fatalf("新保存不得销毁 .corrupt 现场: %v", rerr)
	}
}
