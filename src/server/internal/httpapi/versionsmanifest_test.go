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

// TestLoadReleaseManifestCanonicalizes 旧清单 identity 归一化：历史上
// versionRe 同时接受两种拼写而存储名剥 v，同一版本可能以 0.2.1 与
// v0.2.1 两行共存——共享同一文件槽，先写行的 SHA256 早已对不上盘上
// 字节，而 releaseFind 先命中先写行，生效版本跟着撒谎。加载时必须
// 归一化 identity 并合并重复行：以 PublishedAt 较新者为主（发布侧
// rename 与清单落盘同一临界区，盘上字节属于最后写入的行），旧行补上
// 新行缺失的 arch（与发布合并同款 per-arch 语义）。
func TestLoadReleaseManifestCanonicalizes(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"versions":[` +
		`{"version":"0.2.1","published_at":100,"files":{"amd64":{"name":"agent-0.2.1-amd64","sha256":"aaa","size":10}}},` +
		`{"version":"v0.2.1","published_at":200,"files":{"amd64":{"name":"agent-0.2.1-amd64","sha256":"bbb","size":20},"arm64":{"name":"agent-0.2.1-arm64","sha256":"ccc","size":30}}}` +
		`],"latest":"v0.2.1"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(legacy), 0o600); err != nil {
		t.Fatalf("准备旧清单: %v", err)
	}
	man := loadReleaseManifest(dir)
	if len(man.Versions) != 1 {
		t.Fatalf("同一版本的两种拼写应合并为一行，实际 %d 行", len(man.Versions)) // RED on HEAD
	}
	v := man.Versions[0]
	if v.Version != "0.2.1" {
		t.Fatalf("identity 应归一化为无 v 前缀规范形，实际 %q", v.Version) // RED on HEAD
	}
	if v.PublishedAt != 200 {
		t.Fatalf("合并应保留较新的发布记录（盘上字节属于最后写入者），实际 published_at=%d", v.PublishedAt) // RED on HEAD
	}
	if v.Files["amd64"] == nil || v.Files["amd64"].SHA256 != "bbb" {
		t.Fatalf("共享槽位以最后写入为准，amd64 应为 bbb，实际 %+v", v.Files["amd64"]) // RED on HEAD
	}
	if v.Files["arm64"] == nil || v.Files["arm64"].SHA256 != "ccc" {
		t.Fatalf("新行缺失的 arch 由旧行补上，arm64 应为 ccc，实际 %+v", v.Files["arm64"])
	}
	if man.Latest != "0.2.1" {
		t.Fatalf("Latest 应归一化，实际 %q", man.Latest) // RED on HEAD
	}

	// 反序：v 前缀行在前（旧）、无前缀行在后（新）——合并仍以新者为主、旧者补缺
	rev := `{"versions":[` +
		`{"version":"v0.3.0","published_at":100,"files":{"amd64":{"name":"agent-0.3.0-amd64","sha256":"old","size":10},"arm64":{"name":"agent-0.3.0-arm64","sha256":"armold","size":11}}},` +
		`{"version":"0.3.0","published_at":200,"files":{"amd64":{"name":"agent-0.3.0-amd64","sha256":"new","size":20}}}` +
		`],"latest":"0.3.0"}`
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "manifest.json"), []byte(rev), 0o600); err != nil {
		t.Fatalf("准备反序清单: %v", err)
	}
	man = loadReleaseManifest(dir2)
	if len(man.Versions) != 1 || man.Versions[0].Version != "0.3.0" || man.Versions[0].PublishedAt != 200 {
		t.Fatalf("反序合并应归一为一行且以新者为主: %+v", man.Versions) // RED on HEAD
	}
	fa, fb := man.Versions[0].Files["amd64"], man.Versions[0].Files["arm64"]
	if fa == nil || fa.SHA256 != "new" || fb == nil || fb.SHA256 != "armold" {
		t.Fatalf("反序合并 per-arch 语义错误：amd64 应 new（新者覆盖）、arm64 应 armold（旧者补缺），实际 amd64=%+v arm64=%+v", fa, fb) // RED on HEAD
	}
}
