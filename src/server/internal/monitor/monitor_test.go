package monitor

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ctforge/server/internal/notify"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

func newTestEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st := store.New(dir)
	rm, err := rules.NewManager(dir + "/rules.json")
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	return NewEngine(st, rm, notify.NewSender()), st
}

func registerOnlineAgent(t *testing.T, st *store.Store, id string) {
	t.Helper()
	st.Register(&store.Agent{
		AgentID: id, Name: id, Hostname: id,
		IP: "127.0.0.1", OS: "linux", Arch: "amd64",
	})
	if _, ok := st.GetAgent(id); !ok {
		t.Fatalf("agent %s 注册失败（黑名单？）", id)
	}
	st.SetApproval(id, "approved", "srv")
	st.SetOnline(id, true)
}

func activeAlertKinds(st *store.Store, id string) map[string]bool {
	kinds := map[string]bool{}
	for _, al := range st.AllAlerts(false) {
		if al.AgentID == id {
			kinds[al.Kind] = true
		}
	}
	return kinds
}

// TestNetSpikeClearsWhenTrafficNormalizes net_spike 与 CPU/内存/磁盘阈值告警
// 对称：流量回落到阈值之下时告警应被解决。此前 net_spike 只有 raise 没有
// clear——一次流量高峰留下的告警永不自动解决（直到 agent 重连被全量清算）。
func TestNetSpikeClearsWhenTrafficNormalizes(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "a1")

	// 流量突增（接收 > 50MB/s）→ 告警
	st.RecordNet("a1", 80*1024*1024, 0, 10, nil)
	e.check()
	if !activeAlertKinds(st, "a1")["net_spike"] {
		t.Fatal("流量突增未产生 net_spike 告警")
	}

	// 流量回落（双低于 50MB/s）→ 告警应解决
	st.RecordNet("a1", 1024*1024, 512*1024, 10, nil)
	e.check()
	if activeAlertKinds(st, "a1")["net_spike"] {
		t.Fatal("流量回落后 net_spike 告警仍未解决（缺 clear 分支）")
	}
}

// TestResolvedConditionReRaises 告警条件持续满足时（CPU 长期 >= 90%），
// 若告警被外部解决（操作员手动解决等），下一轮 check 必须把告警补回
// store 恢复可见性（但不再重复通知）：引擎 alerted 去重只管通知防刷屏，
// 不能吞掉 store 里缺失的活动告警。
func TestResolvedConditionReRaises(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "a2")

	highCPU := &proto.MetricsPayload{CPUPercent: 99}
	// 资源类告警需连续 2 轮命中（防采样毛刺）
	st.UpdateMetrics("a2", highCPU)
	e.check()
	st.UpdateMetrics("a2", highCPU)
	e.check()
	if !activeAlertKinds(st, "a2")["high_cpu"] {
		t.Fatal("CPU >= 90 未产生 high_cpu 告警")
	}

	// 模拟告警被外部解决（操作员手动解决）
	st.ResolveAlert("a2", "high_cpu")
	// 条件仍满足 → 下一轮 check 必须重新入库（streak 已建立，单轮即放行）
	st.UpdateMetrics("a2", highCPU)
	e.check()
	if !activeAlertKinds(st, "a2")["high_cpu"] {
		t.Fatal("CPU 持续 >= 90 且告警已被解决，check 未重新入库告警")
	}

	// 条件消失 → 告警解决
	st.UpdateMetrics("a2", &proto.MetricsPayload{CPUPercent: 10})
	e.check()
	if activeAlertKinds(st, "a2")["high_cpu"] {
		t.Fatal("CPU 回落后 high_cpu 告警仍未解决")
	}
}

// TestHighCpuSingleRoundNoiseSuppressed 单轮超阈（采样毛刺）不再告警：
// 修复前 LastMetric 单个 100% 样本即触发 critical 告警；agent 微秒级
// 采样窗口的 0/100 二值噪声会把告警中心刷成间歇性误报。
func TestHighCpuSingleRoundNoiseSuppressed(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "a3")

	// 单轮毛刺：CPU 100% 一轮后立即回落 → 不产生告警
	st.UpdateMetrics("a3", &proto.MetricsPayload{CPUPercent: 100})
	e.check()
	if activeAlertKinds(st, "a3")["high_cpu"] {
		t.Fatal("单轮 CPU 毛刺即产生 high_cpu 告警（应连续 2 轮才告警）")
	}
	st.UpdateMetrics("a3", &proto.MetricsPayload{CPUPercent: 5})
	e.check()
	if activeAlertKinds(st, "a3")["high_cpu"] {
		t.Fatal("毛刺回落后仍产生告警")
	}

	// 持续高 CPU：连续 2 轮 → 告警
	for i := 0; i < 2; i++ {
		st.UpdateMetrics("a3", &proto.MetricsPayload{CPUPercent: 95})
		e.check()
	}
	if !activeAlertKinds(st, "a3")["high_cpu"] {
		t.Fatal("连续 2 轮 CPU >= 90 未产生 high_cpu 告警")
	}

	// 回落后 streak 清零：再来一个单轮毛刺不告警
	st.UpdateMetrics("a3", &proto.MetricsPayload{CPUPercent: 8})
	e.check()
	st.UpdateMetrics("a3", &proto.MetricsPayload{CPUPercent: 100})
	e.check()
	if activeAlertKinds(st, "a3")["high_cpu"] {
		t.Fatal("回零后的单轮毛刺再次产生告警（streak 未清零？）")
	}
}

// TestStreakResetAcrossOffline 离线必须打断资源阈值的连续命中：
// streak 只在阈值回落时清零，离线分支从不重置——超阈 1 轮后掉线的
// agent 重连首轮（读的还是离线前的陈旧 LastMetric）直接达标告警，
// "连续 rounds 轮"的防毛刺语义在闪断场景完全失效。
func TestStreakResetAcrossOffline(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "a4")

	highCPU := &proto.MetricsPayload{CPUPercent: 95}
	// 在线超阈 1 轮：streak=1，不到 2 不告警
	st.UpdateMetrics("a4", highCPU)
	e.check()
	if activeAlertKinds(st, "a4")["high_cpu"] {
		t.Fatal("首轮 CPU 超阈即告警（应连续 2 轮）")
	}

	// 掉线一轮：离线必须重置 streak
	st.SetOnline("a4", false)
	e.check()

	// 重连，CPU 仍高（LastMetric 未刷新）：首轮不得告警——
	// 离线打断了连续性，防毛刺保护要重新积累
	st.SetOnline("a4", true)
	e.check()
	if activeAlertKinds(st, "a4")["high_cpu"] {
		t.Fatal("离线重连后首轮 CPU 超阈不应直接告警（streak 应被离线重置）")
	}

	// 重连后第 2 轮仍超阈：正常告警（保护语义未被破坏）
	e.check()
	if !activeAlertKinds(st, "a4")["high_cpu"] {
		t.Fatal("重连后连续 2 轮 CPU 超阈未产生告警（streak 重置过度？）")
	}
}

// waitForHits 等待 webhook 命中（通知为异步发送）。
func waitForHits(t *testing.T, ch chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

// TestRaiseNotifiesOnLevelEscalation 级别变化必须重新通知：
// alerted map 按级别比较的设计意图就是"同级不刷屏、变化要再通知"。
// 旧实现的升级路径（warning→critical）落进 AddAlert 去重更新分支
// 返回 false，isNew=false 直接挡回——agent 上报异常升级到 critical
// 永远静默，通知渠道只知道 warning。
func TestRaiseNotifiesOnLevelEscalation(t *testing.T) {
	hits := make(chan struct{}, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- struct{}{}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	dir := t.TempDir()
	rulesFile := filepath.Join(dir, "rules.json")
	cfg := `{"channels":[{"id":"ch1","name":"test","type":"webhook","enabled":true,"url":"` + srv.URL + `","method":"POST","format":"json"}],"rules":[{"id":"r1","name":"all","enabled":true,"kinds":["*"],"min_level":"info","channels":["ch1"]}]}`
	if err := os.WriteFile(rulesFile, []byte(cfg), 0600); err != nil {
		t.Fatalf("write rules: %v", err)
	}

	st := store.New(dir)
	rm, err := rules.NewManager(rulesFile)
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	e := NewEngine(st, rm, notify.NewSender())
	registerOnlineAgent(t, st, "esc1")

	// warning 首报：新告警必须通知
	e.ReportAnomaly("esc1", "esc1", "ssh_brute", "warning", "first hit")
	waitForHits(t, hits, "首报 warning 未通知")

	// 升级 critical：必须重新通知
	e.ReportAnomaly("esc1", "esc1", "ssh_brute", "critical", "escalated")
	waitForHits(t, hits, "升级到 critical 未重新通知（去重更新吞掉了升级通知）")

	// 同级重复：不刷屏
	e.ReportAnomaly("esc1", "esc1", "ssh_brute", "critical", "same level repeat")
	select {
	case <-hits:
		t.Fatal("同级重复不应再通知")
	case <-time.After(300 * time.Millisecond):
	}
}
