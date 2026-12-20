package httpapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadReleaseManifestCorruptRecovery 锁定发布清单坏文件的恢复形态。
// 此前 releasesLoad 把 Unmarshal 的错误整体丢弃：坏清单无声清零发布状态
// ——生效版本静默回退内置二进制（agent 更新拿到错误版本），半解析残留
// 还可能留在全局清单里，坏文件更会在下一次发布时被覆盖、现场销毁。
// 修复后与仓库既有纪律一致（loadTombstones/loadDeployConfig 同款）：
// 先挪 .corrupt 留最近一代供人工抢救，留日志，回到未发布继续；恢复后
// 发布保存链路照常且不销毁现场。
func TestLoadReleaseManifestCorruptRecovery(t *testing.T) {
	parent := t.TempDir()
	relDir := filepath.Join(parent, "agent-releases")
	if err := os.MkdirAll(relDir, 0o700); err != nil {
		t.Fatalf("准备目录: %v", err)
	}
	corrupt := []byte(`{"versions": [{"version": "0.1.`) // 截断 JSON：解析必败
	manFile := filepath.Join(relDir, "manifest.json")
	if err := os.WriteFile(manFile, corrupt, 0o600); err != nil {
		t.Fatalf("准备坏文件: %v", err)
	}

	// 坏清单 → 零清单（不得残留半解析状态）+ 现场保全 + 原位腾空
	man := loadReleaseManifest(relDir)
	if man.Latest != "" || len(man.Versions) != 0 {
		t.Fatalf("坏清单不得残留半解析状态，实际 latest=%q versions=%d", man.Latest, len(man.Versions))
	}
	got, err := os.ReadFile(manFile + ".corrupt")
	if err != nil {
		t.Fatalf("坏清单应备份为 .corrupt 供人工抢救: %v", err)
	}
	if string(got) != string(corrupt) {
		t.Fatalf(".corrupt 应保留原始坏字节，实际 %q", got)
	}
	if _, serr := os.Stat(manFile); !os.IsNotExist(serr) {
		t.Fatalf("坏清单应已挪走，不得留在原位等待覆盖")
	}

	// 无清单文件 → 零清单，且不造 .corrupt 现场（读错误不算损坏）
	noDir := t.TempDir()
	empty := loadReleaseManifest(noDir)
	if empty.Latest != "" || len(empty.Versions) != 0 {
		t.Fatalf("无清单文件应视为未发布")
	}
	if _, serr := os.Stat(filepath.Join(noDir, "manifest.json.corrupt")); !os.IsNotExist(serr) {
		t.Fatalf("读错误不算损坏，不得造 .corrupt 现场")
	}

	// 合法清单 → 正常解析
	okDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(okDir, "manifest.json"), []byte(`{"latest":"0.1.0"}`), 0o600); err != nil {
		t.Fatalf("准备合法清单: %v", err)
	}
	if man := loadReleaseManifest(okDir); man.Latest != "0.1.0" {
		t.Fatalf("合法清单应正常解析，实际 %q", man.Latest)
	}

	// 恢复后发布保存照常：落新清单且不销毁 .corrupt 现场；事后清零全局
	defer func() {
		relMu.Lock()
		relMani = releaseManifest{}
		relMu.Unlock()
	}()
	relMu.Lock()
	relMani = releaseManifest{Latest: "0.2.0"}
	relMu.Unlock()
	s := &Server{dataDir: parent}
	if err := s.releasesSave(); err != nil {
		t.Fatalf("恢复后发布保存应照常: %v", err)
	}
	data, rerr := os.ReadFile(manFile)
	if rerr != nil || !strings.Contains(string(data), "0.2.0") {
		t.Fatalf("恢复后发布保存应落新清单: %v", rerr)
	}
	got2, rerr := os.ReadFile(manFile + ".corrupt")
	if rerr != nil || string(got2) != string(corrupt) {
		t.Fatalf("新发布不得销毁 .corrupt 现场: %v", rerr)
	}
}
