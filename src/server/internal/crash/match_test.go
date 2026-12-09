package crash

import (
	"strings"
	"testing"

	"ctforge/server/internal/proto"
)

// 表驱动：双线索/单线索/停用/空模式/不命中的全语义回归。
func TestMatchEntry(t *testing.T) {
	frames := []proto.CrashFrame{
		{Func: "hung_task_handler", Raw: "hung_task_handler+0x1a/0x40"},
		{Func: "xfs_da_read_buf", Raw: "xfs_da_read_buf+0xbe/0x100", Module: "xfs"},
	}
	tests := []struct {
		name          string
		pattern       Pattern
		entry         *proto.CrashLogEntry
		wantHit       bool
		wantConf      float64
		wantReasonHas string
	}{
		{
			name:    "双线索命中",
			pattern: Pattern{ID: "p1", Enabled: true, Keywords: []string{"blocked for more than"}, Funcs: []string{"hung_task_handler"}},
			entry:   &proto.CrashLogEntry{Panic: "kernel oops", Events: []proto.CrashEvent{{Kind: "hung_task", Line: "task blocked for more than 120 seconds"}}, Frames: frames},
			wantHit: true, wantConf: 0.95, wantReasonHas: "同时",
		},
		{
			name:    "仅堆栈签名命中",
			pattern: Pattern{ID: "p2", Enabled: true, Funcs: []string{"xfs_da_read_buf"}},
			entry:   &proto.CrashLogEntry{Panic: "xfs", Frames: frames},
			wantHit: true, wantConf: 0.75, wantReasonHas: "堆栈",
		},
		{
			name:    "仅关键词命中且大小写折叠",
			pattern: Pattern{ID: "p3", Enabled: true, Keywords: []string{"OUT OF MEMORY"}},
			entry:   &proto.CrashLogEntry{RawTail: "out of memory: killed process 1"},
			wantHit: true, wantConf: 0.75, wantReasonHas: "关键词",
		},
		{
			name:    "双线索只中一边不命中",
			pattern: Pattern{ID: "p4", Enabled: true, Keywords: []string{"Out of memory"}, Funcs: []string{"nope_func"}},
			entry:   &proto.CrashLogEntry{RawTail: "out of memory here", Frames: frames},
			wantHit: false,
		},
		{
			name:    "停用模式不参与",
			pattern: Pattern{ID: "p5", Enabled: false, Keywords: []string{"panic"}},
			entry:   &proto.CrashLogEntry{Panic: "Kernel panic"},
			wantHit: false,
		},
		{
			name:    "无线索模式不参与",
			pattern: Pattern{ID: "p6", Enabled: true},
			entry:   &proto.CrashLogEntry{Panic: "anything"},
			wantHit: false,
		},
	}
	for _, tt := range tests {
		hits := MatchEntry([]Pattern{tt.pattern}, tt.entry)
		if tt.wantHit {
			if len(hits) != 1 {
				t.Fatalf("%s: 期望命中 1 条，实际 %d", tt.name, len(hits))
			}
			if hits[0].Confidence != tt.wantConf {
				t.Errorf("%s: 置信度 %.2f，期望 %.2f", tt.name, hits[0].Confidence, tt.wantConf)
			}
			if !strings.Contains(hits[0].Reason, tt.wantReasonHas) {
				t.Errorf("%s: reason=%q 应包含 %q", tt.name, hits[0].Reason, tt.wantReasonHas)
			}
		} else if len(hits) != 0 {
			t.Fatalf("%s: 期望不命中，实际 %v", tt.name, hits)
		}
	}
}

func TestMatchEntrySortOrder(t *testing.T) {
	pats := []Pattern{
		{ID: "kw", Enabled: true, Severity: "info", Keywords: []string{"panic"}},
		{ID: "both", Enabled: true, Severity: "warning", Keywords: []string{"panic"}, Funcs: []string{"do_exit"}},
	}
	e := &proto.CrashLogEntry{Panic: "Kernel panic", Frames: []proto.CrashFrame{{Func: "do_exit"}}}
	hits := MatchEntry(pats, e)
	if len(hits) != 2 {
		t.Fatalf("期望 2 条命中，实际 %d", len(hits))
	}
	if hits[0].PatternID != "both" || hits[1].PatternID != "kw" {
		t.Fatalf("排序错误：高置信应在前，实际 %s -> %s", hits[0].PatternID, hits[1].PatternID)
	}
}

func TestMatchAllReport(t *testing.T) {
	pats := []Pattern{
		{ID: "kb-oom", Enabled: true, Severity: "critical", Keywords: []string{"Out of memory"}},
		{ID: "kb-kernel-panic", Enabled: true, Severity: "critical", Keywords: []string{"Kernel panic"}},
	}
	res := &proto.CrashLogResult{
		Kernel:      "5.10.0-test",
		CollectedAt: 1700000000000,
		Entries: []proto.CrashLogEntry{
			{Source: "journal_prev", Panic: "Kernel panic - not syncing", RawTail: "Kernel panic - not syncing: oops"},
			{Source: "journal_current", RawTail: "Out of memory: Killed process 99"},
		},
	}
	rep := MatchAll(pats, "agent-x", res)
	if rep.AgentID != "agent-x" || rep.Kernel != "5.10.0-test" {
		t.Fatalf("报告头不正确: %+v", rep)
	}
	if rep.Matched != 2 || len(rep.Reports) != 2 {
		t.Fatalf("期望两个现场都命中，实际 matched=%d reports=%d", rep.Matched, len(rep.Reports))
	}
	if rep.Reports[0].Hits[0].PatternID != "kb-kernel-panic" {
		t.Fatalf("第一现场应命中 panic 模式，实际 %v", rep.Reports[0].Hits)
	}
	if rep.Reports[1].Entry == nil {
		t.Fatal("Entry 应随报告带回供前端展示堆栈")
	}
}

func TestBuiltinPatternsSane(t *testing.T) {
	if len(builtinPatterns) < 14 {
		t.Fatalf("内置模式过少：%d 条", len(builtinPatterns))
	}
	seen := map[string]bool{}
	for _, p := range builtinPatterns {
		if seen[p.ID] {
			t.Fatalf("内置模式 ID 重复：%s", p.ID)
		}
		seen[p.ID] = true
		if !p.Enabled || !p.Builtin {
			t.Fatalf("内置模式初始应为启用态：%s", p.ID)
		}
		if p.Severity != "info" && p.Severity != "warning" && p.Severity != "critical" {
			t.Fatalf("内置模式严重度非法：%s=%s", p.ID, p.Severity)
		}
		if len(p.Keywords) == 0 && len(p.Funcs) == 0 {
			t.Fatalf("内置模式必须至少带一组线索：%s", p.ID)
		}
	}
}
