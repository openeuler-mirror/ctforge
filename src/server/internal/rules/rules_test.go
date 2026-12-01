package rules

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"ctforge/server/internal/notify"
)

func testConfig() *Config {
	return &Config{
		Channels: []*notify.Channel{{
			ID: "c1", Name: "chan", Type: "webhook", Enabled: true,
			URL:     "http://example.com/hook",
			To:      []string{"ops@example.com"},
			Headers: map[string]string{"X-Test": "1"},
		}},
		Rules: []*Rule{{
			ID: "r1", Name: "all", Enabled: true,
			Kinds: []string{"*"}, MinLevel: "info",
			Channels:    []string{"c1"},
			TimeWindows: []string{"00:00-23:59"},
		}},
	}
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.SetCfg(testConfig()); err != nil {
		t.Fatalf("SetCfg: %v", err)
	}
	return m
}

// TestGetReturnsIsolatedCopy Get 泄过内部 cfg 指针：调用方改返回值会穿透到
// 内部状态，且 HTTP 序列化期间 Upsert* 的就地修改会产生撕裂读。返回值必须
// 与内部状态完全隔离。
func TestGetReturnsIsolatedCopy(t *testing.T) {
	m := newTestManager(t)

	got := m.Get()
	got.Rules[0].Name = "changed"
	got.Rules[0].Kinds[0] = "hacked"
	got.Rules[0].Channels[0] = "hacked"
	got.Channels[0].Name = "changed"
	got.Channels[0].To[0] = "hacked"
	got.Channels[0].Headers["hacked"] = "1"

	again := m.Get()
	if again.Rules[0].Name == "changed" || again.Rules[0].Kinds[0] == "hacked" || again.Rules[0].Channels[0] == "hacked" {
		t.Fatal("Get 返回值与内部规则共享内存（规则字段被穿透修改）")
	}
	if again.Channels[0].Name == "changed" || again.Channels[0].To[0] == "hacked" {
		t.Fatal("Get 返回值与内部渠道共享内存（渠道字段被穿透修改）")
	}
	if _, ok := again.Channels[0].Headers["hacked"]; ok {
		t.Fatal("Get 返回值与内部渠道共享 Headers map")
	}
}

// TestMatchReturnsIsolatedCopy Match 曾返回内部 cfg 的渠道指针：monitor 的
// 发送 goroutine 持有期间，UpsertChannel 可并发改写同一渠道。返回值必须是
// 拷贝。
func TestMatchReturnsIsolatedCopy(t *testing.T) {
	m := newTestManager(t)

	first := m.Match("a1", "high_cpu", "critical", time.Now())
	if len(first) != 1 {
		t.Fatalf("Match 返回 %d 个渠道，want 1", len(first))
	}
	first[0].Name = "changed"
	first[0].To[0] = "hacked"
	first[0].Headers["hacked"] = "1"

	second := m.Match("a1", "high_cpu", "critical", time.Now())
	if len(second) != 1 {
		t.Fatalf("第二次 Match 返回 %d 个渠道，want 1", len(second))
	}
	if second[0].Name == "changed" || second[0].To[0] == "hacked" {
		t.Fatal("Match 返回值与内部渠道共享内存")
	}
	if _, ok := second[0].Headers["hacked"]; ok {
		t.Fatal("Match 返回值与内部渠道共享 Headers map")
	}
}

// TestConcurrentReadersAndWriters 读方（Get 序列化 / Match 取渠道）与写方
// （UpsertRule）并发：-race 下旧实现（共享指针）必报数据竞争，快照实现干净。
func TestConcurrentReadersAndWriters(t *testing.T) {
	m := newTestManager(t)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = json.Marshal(m.Get())
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			r := &Rule{
				ID: "r1", Enabled: true,
				Kinds: []string{"*"}, MinLevel: "info", Channels: []string{"c1"},
			}
			if i%2 == 0 {
				r.Name = "even"
			}
			_ = m.UpsertRule(r)
			_ = m.Match("a1", "high_cpu", "critical", time.Now())
		}
	}()
	wg.Wait()
}
