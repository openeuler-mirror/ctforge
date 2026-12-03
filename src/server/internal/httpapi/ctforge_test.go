package httpapi

import (
	"encoding/json"
	"testing"
)

// TestCtforgeSubValidation 验证 ctforge 子命令校验逻辑
func TestCtforgeSubValidation(t *testing.T) {
	validSubs := []string{"lsmod", "status", "insmod", "rmmod", "mod", "show", "events", "ttl", "logs", "eventlog"}
	for _, sub := range validSubs {
		if !isValidCtforgeSub(sub) {
			t.Errorf("expected %s to be valid", sub)
		}
	}
	invalidSubs := []string{"", "exec", "shell", "eval", "lsmod; rm -rf /"}
	for _, sub := range invalidSubs {
		if isValidCtforgeSub(sub) {
			t.Errorf("expected %s to be invalid", sub)
		}
	}
}

// isValidCtforgeSub 与 ctforge.go 中的 switch case 保持同步
func isValidCtforgeSub(sub string) bool {
	switch sub {
	case "lsmod", "status", "insmod", "rmmod", "mod", "show", "events", "ttl", "logs", "eventlog":
		return true
	default:
		return false
	}
}

// TestCtforgeRequestParsing 验证请求体解析
func TestCtforgeRequestParsing(t *testing.T) {
	// 空请求
	req := ctforgeRequest{}
	if req.Module != "" {
		t.Errorf("expected empty module, got %s", req.Module)
	}

	// 有 module
	req = ctforgeRequest{Module: "firewall", Subcmd: "stats"}
	if req.Module != "firewall" {
		t.Errorf("expected module=firewall, got %s", req.Module)
	}
	if req.Subcmd != "stats" {
		t.Errorf("expected subcmd=stats, got %s", req.Subcmd)
	}
}

// TestCtforgeEventRecordParsing 验证事件 JSONL 三类记录的解析：
// eBPF v1 结构化（ev）、elf 子进程事件（elf）、legacy 字符串（msg）。
// eventlog 把整行作为 RawMessage 透传，这里的解析只服务 module 过滤
// 与 ts 健全性检查，任何一类记录不得让另一类消失。
func TestCtforgeEventRecordParsing(t *testing.T) {
	lines := []string{
		`{"ts":"2026-12-02T10:00:00","module":"auditfile","ev":{"ver":1,"type":3,"action":"deny"}}`,
		`{"ts":"2026-12-02T10:00:01","module":"gosample","elf":{"kind":"data","remote":"10.0.0.1:1234","line":"hello"}}`,
		`{"ts":"2026-12-02T10:00:02","module":"legacymod","msg":"denied open /etc/shadow"}`,
	}
	var elfSeen, evSeen, msgSeen bool
	for _, line := range lines {
		var rec ctforgeEventRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("record does not parse: %v (%s)", err, line)
		}
		if rec.Ts == "" || rec.Module == "" {
			t.Fatalf("ts/module missing: %s", line)
		}
		switch rec.Module {
		case "gosample":
			elfSeen = len(rec.Elf) > 0
			if len(rec.Ev) > 0 {
				t.Error("elf record carries an ev field")
			}
		case "auditfile":
			evSeen = len(rec.Ev) > 0
		case "legacymod":
			msgSeen = rec.Msg != ""
		}
	}
	if !elfSeen || !evSeen || !msgSeen {
		t.Fatalf("record classes lost: elf=%v ev=%v msg=%v", elfSeen, evSeen, msgSeen)
	}
}

// TestCtforgeModuleIdent 验证 eventlog 模块名标识符校验
func TestCtforgeModuleIdent(t *testing.T) {
	valid := []string{"auditfile", "ban_open", "Ban0", "antiko"}
	for _, m := range valid {
		if !isCtforgeModuleIdent(m) {
			t.Errorf("expected %s to be valid", m)
		}
	}
	invalid := []string{"", "a b", "a;b", "a/b", "../../etc", "a$(x)", "a\nb"}
	for _, m := range invalid {
		if isCtforgeModuleIdent(m) {
			t.Errorf("expected %q to be invalid", m)
		}
	}
}
