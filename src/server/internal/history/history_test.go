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

// TestNewManagerBacksUpCorruptFile 历史文件损坏必须先抢救再降级：main 对
// NewManager 失败是 log.Fatalf——一份坏遥测文件不该拦住整个服务启动。
// 抢救副本留最近一代供人工恢复；降级后的首次落盘不得殃及副本。
func TestNewManagerBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	garbage := []byte("{not json")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("损坏的历史文件应降级为空历史继续运行（main 对该失败是 Fatal），实际 err=%v", err) // RED on HEAD
	}
	bak, err := os.ReadFile(path + ".corrupt")
	if err != nil {
		t.Fatalf("损坏文件应被备份为 .corrupt 供人工抢救: %v", err) // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件逐字节一致，实际 %q", bak)
	}

	// 降级后服务可继续：新事件正常落盘，原路径写新快照，副本原样
	m.Record(&Event{AgentID: "a1", Kind: "online"})
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	if bak2, err := os.ReadFile(path + ".corrupt"); err != nil || string(bak2) != string(garbage) {
		t.Fatalf("降级后的落盘不得破坏抢救副本: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) {
		t.Fatalf("原路径应为降级后的新快照（合法 JSON），实际 %q", data)
	}

	// 读错误（此处路径是目录）不算损坏：不上备份、原样上抛——文件可能
	// 是好的，降级反而会掩盖真实故障
	dirPath := filepath.Join(t.TempDir(), "history.json")
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dirPath); err == nil {
		t.Fatal("读错误应原样上抛，不走降级")
	}
}

// TestCloseOfflineEventSubSecondDuration 亚秒闪断的回填时长不得为 0，
// 且已闭合事件对后续无离线事件的重连必须免疫。回填量向下取整时，
// 亚秒闪断闭合后 DurationS 仍是 0——与"未闭合"哨兵无法区分；之后任何
// 一次不发离线事件的快速重连（连接被顶替的路径：旧连接静默退场、新连接
// Register 恒触发 OnOnline→CloseOfflineEvent）都会让回填扫描重新匹配到
// 这条已闭合的事件，用当下时刻二次盖章出数小时的假时长（本测试把落点
// 拨回 3 小时放大可观测），毒化 avg_offline_s。
func TestCloseOfflineEventSubSecondDuration(t *testing.T) {
	m, err := NewManager(filepath.Join(t.TempDir(), "events.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.Record(&Event{AgentID: "a1", Kind: "offline"})
	// 亚秒闪断：落点拨回半秒前，留足余量防测试自身耗时越界
	m.mu.Lock()
	for _, e := range m.events {
		if e.Kind == "offline" {
			e.At = time.Now().Add(-500 * time.Millisecond).UnixMilli()
		}
	}
	m.mu.Unlock()
	m.CloseOfflineEvent("a1")

	got := m.List("a1", 10)
	if len(got) == 0 || got[0].Kind != "offline" {
		t.Fatalf("应有一条 offline 事件，实际 %d 条", len(got))
	}
	if got[0].DurationS == 0 {
		t.Fatal("亚秒闪断闭合后 DurationS 仍为 0：与未闭合哨兵无法区分") // RED on HEAD
	}

	// 其后一次无离线事件的重连：若闭合曾留下 0，回填扫描会重新匹配同
	// 一条事件并用当下时刻二次盖章。把落点拨回 3 小时放大观测。
	m.mu.Lock()
	for _, e := range m.events {
		if e.Kind == "offline" {
			e.At = time.Now().Add(-3 * time.Hour).UnixMilli()
		}
	}
	m.mu.Unlock()
	m.CloseOfflineEvent("a1")

	got = m.List("a1", 10)
	if got[0].DurationS > 60 {
		t.Fatalf("已闭合的离线事件被二次盖章出 %d 秒假时长，毒化 avg_offline_s", got[0].DurationS) // RED on HEAD
	}
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}

// TestListLimitClamp 锁定 List/ListVisible 的 limit 钳制：/api/history 的
// handler 把 limit 查询参数经 strconv.Atoi 后原样透传（handler 层不钳），
// 这两处钳制就是 viewer 角色公共端点输入的唯一边界——钳制一旦被去掉，
// 单次请求即可拉走全量事件并按任意值预分配切片。超界与非法值回退默认
// 窗口 200，与 task records / audit / logs 的 cap-to-default 约定一致。
func TestListLimitClamp(t *testing.T) {
	m, err := NewManager(filepath.Join(t.TempDir(), "history.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.mu.Lock()
	for i := 0; i < 1500; i++ {
		kind, agent := "online", "h-a"
		if i%2 == 1 {
			kind, agent = "offline", "h-b"
		}
		m.events = append(m.events, &Event{AgentID: agent, Kind: kind, At: int64(i)})
	}
	m.mu.Unlock()

	// 窗口内足额返回
	got := m.ListVisible("", nil, 3)
	if len(got) != 3 {
		t.Fatalf("limit=3 应返回 3 条，实际 %d", len(got))
	}
	// 最新在前：1499=offline、1498=online、1497=offline
	if got[0].Kind != "offline" || got[1].Kind != "online" || got[2].Kind != "offline" {
		t.Fatalf("应按最新在前排序（offline/online/offline），实际 %s/%s/%s",
			got[0].Kind, got[1].Kind, got[2].Kind)
	}
	// 上界 1000 足额兑现（List 与 ListVisible 同钳制）
	if n := len(m.ListVisible("", nil, 1000)); n != 1000 {
		t.Fatalf("ListVisible limit=1000 应返回 1000 条，实际 %d", n)
	}
	if n := len(m.List("", 1000)); n != 1000 {
		t.Fatalf("List limit=1000 应返回 1000 条，实际 %d", n)
	}
	// 超界与非法值回退默认窗口 200（cap-to-default 约定）
	for _, v := range []int{1001, 5000, 0, -1} {
		if n := len(m.ListVisible("", nil, v)); n != 200 {
			t.Fatalf("ListVisible limit=%d 应回退默认 200 条，实际 %d", v, n)
		}
		if n := len(m.List("", v)); n != 200 {
			t.Fatalf("List limit=%d 应回退默认 200 条，实际 %d", v, n)
		}
	}
	// agentID 过滤在钳制窗口内并存：配额只花在目标主机
	got = m.ListVisible("h-a", nil, 100)
	if len(got) != 100 {
		t.Fatalf("agentID=h-a 窗口 100 应返回 100 条，实际 %d", len(got))
	}
	if got[0].Kind != "online" || got[99].Kind != "online" {
		t.Fatalf("h-a 过滤应只含 online 事件（偶数序），首=%s 末=%s",
			got[0].Kind, got[99].Kind)
	}
}
