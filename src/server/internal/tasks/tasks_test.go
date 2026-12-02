package tasks

import (
	"path/filepath"
	"testing"
	"time"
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
