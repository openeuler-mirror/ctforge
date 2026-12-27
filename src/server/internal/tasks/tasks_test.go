package tasks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// newTestManager 构造使用临时目录的 Manager（tick/execute 可直接驱动）。
func newTestManager(t *testing.T) *Manager {
	t.Helper()
	return &Manager{
		path:   filepath.Join(t.TempDir(), "tasks.json"),
		tasks:  make(map[string]*Task),
		stopCh: make(chan struct{}),
		maxRec: 100,
	}
}

// TestTickUnreachableCronFiresOnce 不可达 cron（NextRun 失败）的到期任务：
// 本次到期照常执行一次，之后必须停摆（NextRunAt 清零并持久化）。
// 旧代码保留过期 NextRunAt 且照常 execute——每个 30s tick 重复执行一次，
// 一条 "0 0 31 2 *" 任务每 30s 对全部目标 agent 重跑命令，直到人工发现。
func TestTickUnreachableCronFiresOnce(t *testing.T) {
	m := newTestManager(t)
	m.tasks["t1"] = &Task{
		ID: "t1", Name: "never", Enabled: true,
		Cron: "0 0 31 2 *", Command: "echo hi",
		NextRunAt: time.Now().Add(-time.Minute).UnixMilli(), // 已到期
	}
	runs := make(chan struct{}, 16)
	m.SetRunner(func(agentID, command string, timeoutSec int) (bool, int, string, string, int64, bool, error) {
		runs <- struct{}{}
		return true, 0, "", "", 0, false, nil
	})

	now := time.Now()
	m.tick(now)
	m.tick(now.Add(30 * time.Second))
	m.tick(now.Add(60 * time.Second))

	select {
	case <-runs: // 第一次（合法的）到期执行
	case <-time.After(5 * time.Second):
		t.Fatalf("到期任务未执行")
	}
	// 留出窗口暴露不该有的重复执行（旧代码在此窗口内会再执行两次）
	time.Sleep(300 * time.Millisecond)
	if extra := len(runs); extra != 0 {
		t.Fatalf("不可达 cron 任务被重复执行 %d 次，期望恰好执行 1 次", extra)
	}
	if cur := m.tasks["t1"]; cur.NextRunAt != 0 {
		t.Fatalf("NextRunAt 未清零: %d", cur.NextRunAt)
	}
	// 持久化断言：重启（重新加载）后仍是停摆状态
	m2, err := NewManager(m.path)
	if err != nil {
		t.Fatalf("重新加载任务文件: %v", err)
	}
	if cur, ok := m2.tasks["t1"]; !ok || cur.NextRunAt != 0 {
		t.Fatalf("停摆状态未持久化: %+v", cur)
	}
}

// TestTickReschedulesReachableCron 正常可达 cron 不受影响：到期执行后
// 重排到未来时间，同一时刻不再重复执行。
func TestTickReschedulesReachableCron(t *testing.T) {
	m := newTestManager(t)
	now := time.Now()
	m.tasks["t2"] = &Task{
		ID: "t2", Name: "every-minute", Enabled: true,
		Cron: "* * * * *", Command: "echo x",
		NextRunAt: now.UnixMilli(), // 已到期
	}
	runs := make(chan struct{}, 16)
	m.SetRunner(func(agentID, command string, timeoutSec int) (bool, int, string, string, int64, bool, error) {
		runs <- struct{}{}
		return true, 0, "", "", 0, false, nil
	})

	m.tick(now) // 到期 → 执行一次并重排
	m.tick(now) // 同一时刻 → 不再执行
	select {
	case <-runs:
	case <-time.After(5 * time.Second):
		t.Fatalf("到期任务未执行")
	}
	time.Sleep(200 * time.Millisecond)
	if extra := len(runs); extra != 0 {
		t.Fatalf("同一时刻重复执行 %d 次", extra)
	}
	if cur := m.tasks["t2"]; cur.NextRunAt <= now.UnixMilli() {
		t.Fatalf("未重排到未来时间: %d", cur.NextRunAt)
	}
}

// TestUpdateUnreachableCronZeroesNextRun 修改为不可达 cron 时清零
// NextRunAt——旧代码沿用旧表达式的过期值，到期后进入 tick 的重复触发。
func TestUpdateUnreachableCronZeroesNextRun(t *testing.T) {
	m := newTestManager(t)
	now := time.Now()
	m.tasks["t3"] = &Task{
		ID: "t3", Name: "daily", Enabled: true,
		Cron: "0 4 * * *", Command: "echo y",
		NextRunAt: now.Add(24 * time.Hour).UnixMilli(),
	}
	if err := m.Update("t3", &Task{Enabled: true, Cron: "0 0 31 2 *"}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if cur := m.tasks["t3"]; cur.NextRunAt != 0 {
		t.Fatalf("不可达 cron 更新后 NextRunAt 未清零: %d", cur.NextRunAt)
	}
}

// TestCronDomDowOrSemantics 标准 Vixie cron 语义：日与周同时受限时命中取 OR。
// "0 12 13 * 5" 应为"每月 13 号或每周五的 12:00"；旧实现做纯 AND——
// 只在 13 号恰逢周五才触发，从标准 crontab 迁移来的任务会静默漏跑。
func TestCronDomDowOrSemantics(t *testing.T) {
	from := time.Date(2026, 12, 3, 10, 0, 0, 0, time.Local) // 周四

	// 双受限：OR → 最近命中是次日（周五）12:00；
	// 旧 AND 语义会扫到 2027-08-13（下一个"恰逢周五的 13 号"）
	got, err := NextRun("0 12 13 * 5", from)
	if err != nil {
		t.Fatalf("NextRun: %v", err)
	}
	want := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	if !got.Equal(want) {
		t.Fatalf("日/周双受限应取 OR：期望 %s（13 号或周五的最近者），实际 %s（旧 AND 语义？）", want, got)
	}

	// 对照：仅日受限 → 下一个 13 号（单受限语义不变）
	got, err = NextRun("0 12 13 * *", from)
	if err != nil {
		t.Fatalf("NextRun: %v", err)
	}
	want = time.Date(2026, 12, 13, 12, 0, 0, 0, time.Local)
	if !got.Equal(want) {
		t.Fatalf("仅日受限语义被改变：期望 %s，实际 %s", want, got)
	}

	// 对照：仅周受限 → 最近周五（单受限语义不变）
	got, err = NextRun("0 12 * * 5", from)
	if err != nil {
		t.Fatalf("NextRun: %v", err)
	}
	want = time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	if !got.Equal(want) {
		t.Fatalf("仅周受限语义被改变：期望 %s，实际 %s", want, got)
	}
}

// TestParseCronRejectsEmptySegments 逗号列表中的空段（双逗号/首尾逗号笔误）
// 必须整体拒绝：旧实现把空段当裸 "*" 展开——手滑多打一个逗号，任务从
// 每 5 分钟静默变成每分钟执行（超频 5 倍），且 Create/Update 校验无感放行。
func TestParseCronRejectsEmptySegments(t *testing.T) {
	for _, expr := range []string{"*/5,,10 * * * *", "*/5,10, * * * *", ",5 * * * *", "*/2,, * * * *"} {
		if _, err := ParseCron(expr); err == nil {
			t.Fatalf("含空段的 cron %q 应被拒绝（空段被静默展开为全范围，任务每分钟跑）", expr)
		}
	}
	// 合法列表不受影响
	if _, err := ParseCron("*/5,10 * * * *"); err != nil {
		t.Fatalf("合法列表不应被误拒: %v", err)
	}
	if _, err := ParseCron("0,30 3 * * *"); err != nil {
		t.Fatalf("合法多值不应被误拒: %v", err)
	}
}

// TestTruncateKeepsRuneBoundary 记录截断必须落在完整 rune 边界：
// 字节下刀会把中文（3 字节/字）从中间切断——无效字节进 JSON 序列化，
// 前端拿到 U+FFFD 乱码尾巴。上限内回退到最近边界，只少不坏。
func TestTruncateKeepsRuneBoundary(t *testing.T) {
	// 5 个中文＝15 字节，上限 14 落在第 5 字中间
	long := strings.Repeat("啊", 5)
	got := truncate(long, 14)
	if !utf8.ValidString(got) {
		t.Fatalf("截断结果含无效 UTF-8 序列: %q", got)
	}
	if got != strings.Repeat("啊", 4)+"...(truncated)" {
		t.Fatalf("应回退到第 4 字后截断，实际 %q", got)
	}
	// 恰好边界：不无故丢字
	got = truncate(long, 15)
	if got != long {
		t.Fatalf("边界命中不应截断或丢字，实际 %q", got)
	}
	// 短于上限：原样
	got = truncate("短", 4096)
	if got != "短" {
		t.Fatalf("短串应原样返回，实际 %q", got)
	}
	// JSON round-trip：截断结果必须能干净编解码
	for _, n := range []int{1, 2, 3, 4, 13, 14} {
		s := truncate(long, n)
		b, err := json.Marshal(map[string]string{"out": s})
		if err != nil {
			t.Fatalf("截断结果无法 JSON 序列化（n=%d）: %v", n, err)
		}
		var back map[string]string
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatalf("截断结果无法 JSON 反序列化（n=%d）: %v", n, err)
		}
		if !utf8.ValidString(back["out"]) {
			t.Fatalf("JSON 往返后含无效序列（n=%d）: %q", n, back["out"])
		}
	}
}

// TestUpdateValidatesCronBeforeMutating Update 的 cron 校验必须先于
// 任何内存变异。此前 Name/Enabled 先改、ParseCron 校验在后：携带坏
// cron 的更新请求返回 400，但名字已被改、启用态已被覆盖——未落盘，
// 且会被后续任一 save 顺手持久化。与 auth.UpdateAccount 同族
// （校验晚于变异），先校验后变异同口径。
func TestUpdateValidatesCronBeforeMutating(t *testing.T) {
	m := newTestManager(t)
	m.tasks["t1"] = &Task{
		ID: "t1", Name: "backup", Enabled: true,
		Cron: "*/5 * * * *", Command: "echo hi", TimeoutSec: 30,
	}

	// 携带坏 cron 的更新请求（改名字 + 禁用 + 换表达式一体）必须整体拒绝且零副作用
	err := m.Update("t1", &Task{
		Name: "evil-rename", Enabled: false, Cron: "99 * * * *",
	})
	if err == nil {
		t.Fatalf("坏 cron 必须被拒绝")
	}

	// 副作用检查一：名字不应被改
	if m.tasks["t1"].Name != "backup" {
		t.Fatalf("被拒绝的更新请求不应有副作用：名字应保持 backup，实际 %s", m.tasks["t1"].Name)
	}
	// 副作用检查二：启用态不应被覆盖
	if !m.tasks["t1"].Enabled {
		t.Fatalf("被拒绝的更新请求不应有副作用：任务不应被禁用")
	}
}

// TestNewManagerBacksUpCorruptFile 任务文件损坏必须先抢救再降级：main 对
// NewManager 失败是 log.Fatalf——任务文件坏一个字节不该拦住整个服务启动。
// 抢救副本留最近一代供人工恢复；降级后的首次写入不得殃及副本。
func TestNewManagerBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.json")
	garbage := []byte("{not json")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("损坏的任务文件应降级为空任务表继续运行（main 对该失败是 Fatal），实际 err=%v", err) // RED on HEAD
	}
	bak, err := os.ReadFile(path + ".corrupt")
	if err != nil {
		t.Fatalf("损坏文件应被备份为 .corrupt 供人工抢救: %v", err) // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件逐字节一致，实际 %q", bak)
	}

	// 降级后服务可继续：建任务正常入库落盘，原路径写新快照，副本原样
	if err := m.Create(&Task{Name: "hello", Cron: "*/5 * * * *", Command: "echo hi"}); err != nil {
		t.Fatalf("降级后的管理器应可正常建任务: %v", err)
	}
	if bak2, err := os.ReadFile(path + ".corrupt"); err != nil || string(bak2) != string(garbage) {
		t.Fatalf("降级后的落盘不得破坏抢救副本: %v", err)
	}
	m2, err := NewManager(path)
	if err != nil {
		t.Fatalf("降级后落盘的新快照应可重载: %v", err)
	}
	if got := m2.List(); len(got) != 1 || got[0].Name != "hello" {
		t.Fatalf("重载后应为降级后保存的任务，实际 %d 条", len(got))
	}

	// 读错误（此处路径是目录）不算损坏：不上备份、原样上抛——文件可能
	// 是好的，降级反而会掩盖真实故障
	dirPath := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dirPath); err == nil {
		t.Fatal("读错误应原样上抛，不走降级")
	}
}

// TestCreateCronErrorUnwraps Create 的 cron 校验错误必须以 %w 包装：
// Unwrap 非 nil 是调用方 errors.Is/As 可穿透的最小契约。旧实现用 %v
// 嵌入断链（Unwrap 恒 nil）。
func TestCreateCronErrorUnwraps(t *testing.T) {
	m := newTestManager(t)
	err := m.Create(&Task{Cron: "bad", Command: "x"})
	if err == nil {
		t.Fatal("expected cron validation error")
	}
	if errors.Unwrap(err) == nil { // RED on HEAD
		t.Fatalf("cron-unwrap-broken: Unwrap is nil: %v", err)
	}
}

// TestCreateStoresDetachedCopy Create 必须存调用方对象的副本，不得存
// 调用方指针本身。生产链路（httpapi handleTasks POST）：Decode 进栈上
// Task → Create(&t) → ok(w, t) 在锁外 marshal 同一对象回响应；而
// tick/execute 在锁内写存储对象的 NextRunAt/LastRunAt。存储指针若就是
// 调用方指针，响应 marshal 的锁外读与 tick 的锁内写构成数据竞争——
// 正是本文件 List() 注释（锁外 marshal + 共享指针 = 数据竞争）所约束、
// RunNow/execute 拷贝入参所回避的缺陷族。
// 缺陷树：m.tasks[t.ID] = t 直接存指针 → 身份断言失败；-race 下并发
// 探针（锁外读调用方对象 vs tick 写存储对象）另出检测器报告。
func TestCreateStoresDetachedCopy(t *testing.T) {
	m := newTestManager(t)
	tk := &Task{Name: "detached", Cron: "* * * * *", Command: "echo hi", Enabled: true}
	if err := m.Create(tk); err != nil {
		t.Fatalf("Create: %v", err)
	}

	m.mu.RLock()
	stored := m.tasks[tk.ID]
	m.mu.RUnlock()

	// 并发探针：调用方对象锁外读（模拟响应 marshal）与 tick 锁内写
	// 同时进行。缺陷树上二者是同一指针；修复后是不同对象，探针安静。
	m.mu.Lock()
	stored.NextRunAt = time.Now().Add(-time.Minute).UnixMilli() // 置为已到期
	m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200000; i++ {
			_ = tk.NextRunAt // 锁外读
		}
	}()
	m.tick(time.Now()) // tick 锁内写 stored.NextRunAt（runner 为 nil，execute 空转）
	<-done

	// 身份断言（无 -race 时的确定性红光）
	if stored == tk {
		t.Fatalf("Create 存了调用方指针本身：锁外 marshal（ok(w,t)）与 tick 锁内写 NextRunAt 是数据竞争")
	}
	// 行为等价：副本字段必须与回填后的调用方一致
	if stored.ID != tk.ID || stored.Cron != tk.Cron || stored.Command != tk.Command ||
		stored.Name != tk.Name || stored.Enabled != tk.Enabled || stored.NextRunAt != tk.NextRunAt {
		t.Fatalf("副本字段与调用方不一致: stored=%+v caller=%+v", stored, tk)
	}
}
