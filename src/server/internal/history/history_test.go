package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRecordPersistAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.json")

	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.Record(&Event{AgentID: "a1", Hostname: "h1", IP: "10.0.0.1", Kind: "online", LatencyMs: 12.5})
	m.Record(&Event{AgentID: "a1", Hostname: "h1", Kind: "offline"})
	// 回填的是真实流逝秒数：把离线事件的落点拨回 90s 前，让 DurationS 可观测
	m.mu.Lock()
	for _, e := range m.events {
		if e.Kind == "offline" {
			e.At = time.Now().Add(-90 * time.Second).UnixMilli()
		}
	}
	m.mu.Unlock()
	m.CloseOfflineEvent("a1")

	// Record/CloseOfflineEvent 落盘是异步的：Flush 同步等待收口
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	m2, err := NewManager(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	got := m2.List("a1", 10)
	if len(got) != 2 {
		t.Fatalf("重载后事件数 = %d, want 2", len(got))
	}
	// List 倒序：先 offline 后 online
	if got[0].Kind != "offline" || got[1].Kind != "online" {
		t.Fatalf("事件顺序错: got[0]=%s got[1]=%s", got[0].Kind, got[1].Kind)
	}
	if got[0].DurationS < 89 || got[0].DurationS > 92 {
		t.Fatalf("offline 事件 DurationS = %d, want ≈90", got[0].DurationS)
	}
	if got[1].LatencyMs != 12.5 {
		t.Fatalf("online 事件 LatencyMs = %v, want 12.5", got[1].LatencyMs)
	}
	// 落盘文件是合法 JSON 且权限收紧
	if fi, err := os.Stat(path); err != nil {
		t.Fatalf("stat: %v", err)
	} else if fi.Mode().Perm() != 0600 {
		t.Fatalf("落盘权限 = %v, want 0600", fi.Mode().Perm())
	}
	if data, err := os.ReadFile(path); err != nil {
		t.Fatalf("read: %v", err)
	} else if !json.Valid(data) {
		t.Fatalf("落盘内容不是合法 JSON")
	}
}

func TestListReturnsCopies(t *testing.T) {
	m, err := NewManager(filepath.Join(t.TempDir(), "events.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.Record(&Event{AgentID: "a1", Kind: "offline"})
	out := m.List("a1", 10)
	if len(out) != 1 {
		t.Fatalf("List 条数 = %d, want 1", len(out))
	}
	// 改返回值不应影响管理器内部状态
	out[0].Hostname = "mutated"
	again := m.List("a1", 10)
	if again[0].Hostname == "mutated" {
		t.Fatalf("List 返回了内部指针，外部修改泄漏进管理器")
	}
	// 等异步落盘收口：否则测试结束时在途写会撞上 TempDir 清理
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}

func TestConcurrentRecordListClose(t *testing.T) {
	m, err := NewManager(filepath.Join(t.TempDir(), "events.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(3)
		go func() { // 持续上线
			defer wg.Done()
			for i := 0; i < 200; i++ {
				m.Record(&Event{AgentID: "a1", Kind: "online", LatencyMs: float64(i)})
			}
		}()
		go func() { // 持续掉线 + 回填
			defer wg.Done()
			for i := 0; i < 200; i++ {
				m.Record(&Event{AgentID: "a1", Kind: "offline"})
				m.CloseOfflineEvent("a1")
			}
		}()
		go func() { // 持续读
			defer wg.Done()
			for i := 0; i < 200; i++ {
				for _, e := range m.List("a1", 50) {
					_ = e.DurationS
				}
				_ = m.Stats("a1", 0)
			}
		}()
	}
	wg.Wait()
	// Flush 压平在途异步落盘，让 TempDir 清理时无 goroutine 还在写
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	// List 有 1000 条上限：总量用无上限的 Stats 断言（800 online + 800 offline）
	st := m.Stats("a1", 0)
	if st["online_count"] != 800 || st["offline_count"] != 800 {
		t.Fatalf("并发后计数 online=%v offline=%v, want 800/800", st["online_count"], st["offline_count"])
	}
}
