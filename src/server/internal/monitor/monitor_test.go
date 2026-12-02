package monitor

import (
	"testing"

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
