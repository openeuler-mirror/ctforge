package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"ctforge/server/internal/ai"
)

// TestLoadAICfgRecoversCorruptFile ai.json 是用户维护的配置（provider/api
// key/model）：内容损坏时不可静默按默认继续——下一次保存会把用户唯一副本
// 覆盖成默认。必须先挪 .corrupt 留最近一代供人工抢救，再降级零值继续
// （与 auth/rules/history 等加载点的 corrupt-recovery 形态一致）。
func TestLoadAICfgRecoversCorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ai.json")
	orig := `{"enabled":tru` // 截断的 JSON：确定不可用
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := loadAICfg(path)
	if err != nil {
		t.Fatalf("损坏文件应降级零值而不是失败: %v", err)
	}
	if cfg != (ai.Config{}) {
		t.Fatalf("损坏文件不得泄漏半解析字段: %+v", cfg)
	}
	data, rerr := os.ReadFile(path + ".corrupt")
	if rerr != nil {
		t.Fatalf("应留 .corrupt 备份: %v", rerr)
	}
	if string(data) != orig {
		t.Fatalf("备份内容应与原文件一致: %q", data)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatalf("原文件应已被挪走: %v", serr)
	}
}

// TestLoadAICfgPropagatesBackupFailure 备份失败必须上抛：静默继续会让下一
// 次保存直接覆盖唯一副本（用户 api key 永久丢失），上抛让 main 拒绝带病
// 启动；且失败路径不得动原文件。
func TestLoadAICfgPropagatesBackupFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ai.json")
	orig := `not-json`
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	// 占住 .corrupt 目标为一个目录：file→dir 的 rename 必败（root 也一样）
	if err := os.Mkdir(path+".corrupt", 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := loadAICfg(path); err == nil {
		t.Fatal("备份失败必须上抛而不是静默继续")
	}
	data, rerr := os.ReadFile(path)
	if rerr != nil || string(data) != orig {
		t.Fatalf("备份失败时不得动原文件: %v %q", rerr, data)
	}
}

// TestLoadAICfgMissingAndValid 边界契约：缺文件＝首次启动零值无错无备份；
// 合法文件字段如实加载且不产生备份。
func TestLoadAICfgMissingAndValid(t *testing.T) {
	dir := t.TempDir()
	cfg, err := loadAICfg(filepath.Join(dir, "ai.json"))
	if err != nil {
		t.Fatalf("缺文件应零值无错: %v", err)
	}
	if cfg != (ai.Config{}) {
		t.Fatalf("缺文件应零值: %+v", cfg)
	}

	path := filepath.Join(dir, "ai.json")
	want := ai.Config{
		Enabled: true, BaseURL: "https://api.example.com/v1",
		APIKey: "sk-test", Model: "gpt-4o-mini", MaxTokens: 512,
	}
	data, merr := json.Marshal(want)
	if merr != nil {
		t.Fatalf("marshal: %v", merr)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := loadAICfg(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, serr := os.Stat(path + ".corrupt"); !os.IsNotExist(serr) {
		t.Fatalf("合法文件不应产生备份: %v", serr)
	}
}
