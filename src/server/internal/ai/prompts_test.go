package ai

import (
	"strings"
	"testing"
	"time"
)

// TestThreatPrompt 威胁研判 prompt：包含窗口、数据 JSON、输出约定。
func TestThreatPrompt(t *testing.T) {
	d := ThreatData{
		Window: "24h",
		Alerts: []AlertBrief{{Host: "web-1", Kind: "ssh_brute", Level: "warn",
			Title: "web-1 SSH 暴力破解尝试", At: "2026-12-02 10:00", Detail: "5 分钟内 32 次失败"}},
		HostStates: []HostSecBrief{{Host: "web-1", Online: true, CtforgeState: "running",
			Audited: true, Pass: 3, Warn: 1, Fail: 2, SSHRootLogin: true}},
	}
	p := BuildThreatPrompt(d)
	for _, want := range []string{"24h", "ssh_brute", "SSH 暴力破解尝试", "请研判当前整体安全态势"} {
		if !strings.Contains(p, want) {
			t.Fatalf("威胁 prompt 缺少 %q: %s", want, p)
		}
	}
}

// TestDutyPrompt 值班摘要 prompt：包含主机/事件/告警/任务数据。
func TestDutyPrompt(t *testing.T) {
	d := DutyData{
		Window: "24h", Hosts: []HostBrief{{Host: "db-1", Online: true, CPU: 12.5}},
		OnlineRate: 80, Events: []EventBrief{{Host: "db-1", Kind: "offline", At: "2026-12-02 03:00", Note: "离线 5m0s"}},
		Alerts:     []AlertBrief{{Host: "db-1", Kind: "offline", Level: "error", Title: "db-1 离线", At: "2026-12-02 03:00"}},
		Tasks:      []TaskBrief{{Task: "备份", Host: "db-1", OK: true, At: "2026-12-02 02:00"}},
		TaskTotal:  3, TaskOK: 2, TaskFail: 1,
	}
	p := BuildDutyPrompt(d)
	for _, want := range []string{"24h", "db-1", "离线 5m0s", "备份", "请生成值班交接摘要"} {
		if !strings.Contains(p, want) {
			t.Fatalf("值班 prompt 缺少 %q: %s", want, p)
		}
	}
}

// TestSysPrompts 人设 prompt 带输出 JSON 约定。
func TestSysPrompts(t *testing.T) {
	for name, sys := range map[string]string{"threat": ThreatSysPrompt(), "duty": DutySysPrompt()} {
		if !strings.Contains(sys, `"summary"`) || !strings.Contains(sys, `"issues"`) || !strings.Contains(sys, `"suggests"`) {
			t.Fatalf("%s 人设缺 JSON 输出约定: %s", name, sys)
		}
	}
}

// TestFmtTime 零值空串；正常值可读时间。
func TestFmtTime(t *testing.T) {
	if FmtTime(0) != "" {
		t.Fatal("零值应返回空串")
	}
	s := FmtTime(time.Date(2026, 12, 2, 10, 30, 0, 0, time.Local).UnixMilli())
	if !strings.Contains(s, "10:30") {
		t.Fatalf("时间格式错误: %s", s)
	}
}

// TestTrimDetail 长文本截断 + 短文本原样。
func TestTrimDetail(t *testing.T) {
	long := strings.Repeat("甲", 300)
	got := TrimDetail(long, 200)
	if len([]rune(got)) != 201 { // 200 + 省略号
		t.Fatalf("截断长度错误: %d", len([]rune(got)))
	}
	if TrimDetail("短", 200) != "短" {
		t.Fatal("短文本应原样返回")
	}
}
