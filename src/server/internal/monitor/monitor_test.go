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

// TestOfflineResetsHighSwapStreak 离线同样必须打断 high_swap 的连续
// 命中计数：swap 是后加的监控项，离线分支的 streak 重置清单只列了
// cpu/mem/disk。闪断主机（掉线前一轮 swap 超阈）重连首轮读的仍是
// 离线前的陈旧 LastMetric，冻结的计数直达 2 轮 → 假告警——与
// TestStreakResetAcrossOffline 已固化的语义完全同族。
func TestOfflineResetsHighSwapStreak(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "a5")

	highSwap := &proto.MetricsPayload{SwapTotalKB: 1024 * 1024, SwapPercent: 90}
	// 在线超阈 1 轮：streak=1，不到 2 不告警
	st.UpdateMetrics("a5", highSwap)
	e.check()
	if activeAlertKinds(st, "a5")["high_swap"] {
		t.Fatal("首轮 swap 超阈即告警（应连续 2 轮）")
	}

	// 掉线一轮：离线必须重置 streak（与 cpu/mem/disk 同语义）
	st.SetOnline("a5", false)
	e.check()

	// 重连，swap 仍高（LastMetric 未刷新）：首轮不得告警——
	// 离线打断了连续性，防毛刺保护要重新积累
	st.SetOnline("a5", true)
	e.check()
	if activeAlertKinds(st, "a5")["high_swap"] {
		t.Fatal("离线重连后首轮 swap 超阈不应直接告警（streak 应被离线重置）")
	}

	// 重连后第 2 轮仍超阈：正常告警（保护语义未被破坏）
	e.check()
	if !activeAlertKinds(st, "a5")["high_swap"] {
		t.Fatal("重连后连续 2 轮 swap 超阈未产生告警（streak 重置过度？）")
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
	e.ReportAnomaly("esc1", "esc1", proto.AnomalyPayload{Kind: "ssh_brute", Level: "warning", Detail: "first hit"})
	waitForHits(t, hits, "首报 warning 未通知")

	// 升级 critical：必须重新通知
	e.ReportAnomaly("esc1", "esc1", proto.AnomalyPayload{Kind: "ssh_brute", Level: "critical", Detail: "escalated"})
	waitForHits(t, hits, "升级到 critical 未重新通知（去重更新吞掉了升级通知）")

	// 同级重复：不刷屏
	e.ReportAnomaly("esc1", "esc1", proto.AnomalyPayload{Kind: "ssh_brute", Level: "critical", Detail: "same level repeat"})
	select {
	case <-hits:
		t.Fatal("同级重复不应再通知")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestTrafficRuleFastLoop 主机级流量规则：5s 快循环按每主机阈值 + 持续
// 窗口评估——连续 need 轮命中才告警（单轮毛刺不触发），回落即解决；
// 未配置规则的主机不走快循环（30s 主循环兜底），配置但停用的主机
// 明确退出流量告警（遗留告警被清算）。
func TestTrafficRuleFastLoop(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "tf1")

	// 规则：阈值 10MB/s、持续 10s（→need=2 轮）
	st.SetAlertRule("tf1", &store.AlertRule{TrafficEnabled: true, TrafficRxBps: 10 << 20, TrafficTxBps: 10 << 20, TrafficSec: 10})

	// 单轮超阈（毛刺）：不告警
	st.RecordNet("tf1", 20<<20, 0, 1, nil)
	e.checkTraffic()
	if kinds := activeAlertKinds(st, "tf1"); kinds["net_spike"] {
		t.Fatal("单轮毛刺不应告警（持续窗口防抖失效）")
	}

	// 第二轮仍超阈：告警
	st.RecordNet("tf1", 20<<20, 0, 1, nil)
	e.checkTraffic()
	if kinds := activeAlertKinds(st, "tf1"); !kinds["net_spike"] {
		t.Fatal("连续 2 轮超阈应告警")
	}

	// 回落：解决
	st.RecordNet("tf1", 1<<20, 0, 1, nil)
	e.checkTraffic()
	if kinds := activeAlertKinds(st, "tf1"); kinds["net_spike"] {
		t.Fatal("回落应自动解决")
	}

	// 规则停用：明确退出流量告警（超阈也不告警，遗留告警清算）
	st.SetAlertRule("tf1", &store.AlertRule{TrafficEnabled: false, TrafficRxBps: 10 << 20, TrafficTxBps: 10 << 20, TrafficSec: 10})
	st.RecordNet("tf1", 20<<20, 20<<20, 1, nil)
	for i := 0; i < 5; i++ {
		e.checkTraffic()
	}
	if kinds := activeAlertKinds(st, "tf1"); kinds["net_spike"] {
		t.Fatal("规则停用后不应再告警")
	}
}

// TestTrafficRuleZeroSideThresholdIdleHost 单侧阈值为 0 = 该方向不监控
// （校验层仅拒绝双侧全 0）。此前引擎在 0 阈值方向上用 >= 比较，
// 空闲主机（速率 0 >= 阈值 0）恒命中——只配发送阈值的空闲主机
// 也会在持续窗口到期后必然误报。
func TestTrafficRuleZeroSideThresholdIdleHost(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "tz1")

	// 只监控发送方向（接收阈值 0 = 不监控），持续 1s（need=1 轮）
	st.SetAlertRule("tz1", &store.AlertRule{TrafficEnabled: true, TrafficRxBps: 0, TrafficTxBps: 100 << 20, TrafficSec: 1})

	// 空闲主机：接收/发送都接近 0 → 不应告警
	st.RecordNet("tz1", 0, 0, 1, nil)
	for i := 0; i < 3; i++ {
		e.checkTraffic()
	}
	if kinds := activeAlertKinds(st, "tz1"); kinds["net_spike"] {
		t.Fatal("0 阈值方向不应视为命中：单侧规则下空闲主机误报")
	}

	// 发送方向真实超阈 → 仍应正常告警（配置了阈值的方向不受影响）
	st.RecordNet("tz1", 0, 200<<20, 1, nil)
	e.checkTraffic()
	if kinds := activeAlertKinds(st, "tz1"); !kinds["net_spike"] {
		t.Fatal("配置了阈值的方向超阈应告警")
	}
}

// TestTrafficStreakResetAcrossOffline 离线同样必须打断流量规则的
// 连续命中计数：checkTraffic 的跳过分支（未批准/离线/无规则）从不
// 重置 trafficStreak——超阈 1 轮后掉线的 agent 重连首轮（读的还是
// 离线前的陈旧 NetRxRate）冻结计数直达 need 轮 → 凭旧数据假告警，
// 与 TestStreakResetAcrossOffline（资源侧）/TestOfflineResetsHighSwapStreak
// 已固化的语义完全同族。规则摘除后恢复的同款冻结一并覆盖。
func TestTrafficStreakResetAcrossOffline(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "to1")

	// 规则：阈值 10MB/s、持续 10s（→need=2 轮）
	st.SetAlertRule("to1", &store.AlertRule{TrafficEnabled: true, TrafficRxBps: 10 << 20, TrafficTxBps: 10 << 20, TrafficSec: 10})

	// 在线超阈 1 轮：streak=1，不到 2 不告警
	st.RecordNet("to1", 20<<20, 0, 1, nil)
	e.checkTraffic()
	if activeAlertKinds(st, "to1")["net_spike"] {
		t.Fatal("首轮流量超阈即告警（应连续 2 轮）")
	}

	// 掉线一轮：离线必须重置 streak
	st.SetOnline("to1", false)
	e.checkTraffic()

	// 重连，速率仍高（NetRxRate 未刷新）：首轮不得告警——
	// 离线打断了连续性，防毛刺保护要重新积累
	st.SetOnline("to1", true)
	e.checkTraffic()
	if activeAlertKinds(st, "to1")["net_spike"] {
		t.Fatal("离线重连后首轮流量超阈不应直接告警（streak 应被离线重置）") // RED on HEAD
	}

	// 重连后第 2 轮仍超阈：正常告警（保护语义未被破坏）
	e.checkTraffic()
	if !activeAlertKinds(st, "to1")["net_spike"] {
		t.Fatal("重连后连续 2 轮流量超阈未产生告警（streak 重置过度？）")
	}
}

// TestSSHTripAndCoolDown ssh_fail 聚合上报 → 滑动窗口累计 → 达阈值
// ssh_brute 告警；窗口冷却（无新事件且超窗口）自动解决。
func TestSSHTripAndCoolDown(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "ssh1")
	// 规则：60s 窗口内 ≥5 次失败
	st.SetAlertRule("ssh1", &store.AlertRule{SSHEnabled: true, SSHFailLimit: 5, SSHWindowSec: 60})

	report := func(n int, ips string) {
		e.ReportAnomaly("ssh1", "ssh1", proto.AnomalyPayload{Kind: "ssh_fail", Count: n, IPs: ips, Detail: "fails"})
	}
	report(3, "1.1.1.1")
	if kinds := activeAlertKinds(st, "ssh1"); kinds["ssh_brute"] {
		t.Fatal("未达阈值不应告警")
	}
	// 状态快照：窗口累计 3
	if s := e.SSHStatusFor("ssh1", store.EffectiveAlertRule(mustGet(st, "ssh1"))); s.WindowFails != 3 {
		t.Fatalf("window fails = %d, want 3", s.WindowFails)
	}
	report(2, "2.2.2.2") // 累计 5 → 触发
	if kinds := activeAlertKinds(st, "ssh1"); !kinds["ssh_brute"] {
		t.Fatal("达阈值应告警 ssh_brute")
	}
	// 触发后窗口清空：再报 2 次不触发（新窗口重新累计）
	report(2, "3.3.3.3")
	if kinds := activeAlertKinds(st, "ssh1"); !kinds["ssh_brute"] {
		t.Fatal("ssh_brute 应保持（状态型未恢复）")
	}

	// 冷却：静默满一个窗口（事件与最近失败时刻都改到窗口外），sweep 应解决
	e.sshMu.Lock()
	for i := range e.sshEvents["ssh1"] {
		e.sshEvents["ssh1"][i].at = time.Now().Add(-2 * time.Minute)
	}
	if s := e.sshStat["ssh1"]; s != nil {
		s.LastFailAt = time.Now().Add(-2 * time.Minute).UnixMilli()
	}
	e.sshMu.Unlock()
	e.sshSweep()
	if kinds := activeAlertKinds(st, "ssh1"); kinds["ssh_brute"] {
		t.Fatal("窗口冷却后应自动解决")
	}
}

// TestSSHBruteAlertSurvivesWindowAfterTrip 攻击恰在达标后停止时，
// ssh_brute 告警必须存活整个窗口（冷却＝静默满一个窗口），而不是
// 下一轮 5s sweep 就解决：trip 时窗口事件被清空（防单次新失败立即
// 重触发），sweep 只看事件的话告警存活仅数秒——操作员收到 critical
// 通知打开控制台时告警已解决；且 alerted 随 clear 删除后，burst-pause
// 型攻击每轮 burst 都重新首报通知＝刷屏（连续攻击反而只通知一次）。
func TestSSHBruteAlertSurvivesWindowAfterTrip(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "sq1")
	st.SetAlertRule("sq1", &store.AlertRule{SSHEnabled: true, SSHFailLimit: 5, SSHWindowSec: 60})

	report := func(n int, ips string) {
		e.ReportAnomaly("sq1", "sq1", proto.AnomalyPayload{Kind: "ssh_fail", Count: n, IPs: ips, Detail: "fails"})
	}
	report(5, "1.1.1.1") // 一次 burst 达标
	if !activeAlertKinds(st, "sq1")["ssh_brute"] {
		t.Fatal("达阈值应告警 ssh_brute")
	}

	// 攻击停止（窗口已在 trip 时清空）：立刻 sweep 数轮不应解决
	for i := 0; i < 3; i++ {
		e.sshSweep()
	}
	if !activeAlertKinds(st, "sq1")["ssh_brute"] {
		t.Fatal("trip 后攻击停止：告警被下一轮 sweep 立即解决（冷却应持续整个窗口）") // RED on HEAD
	}

	// 静默满一个窗口（最近失败时刻改到窗口外）：sweep 解决
	e.sshMu.Lock()
	if s := e.sshStat["sq1"]; s != nil {
		s.LastFailAt = time.Now().Add(-2 * time.Minute).UnixMilli()
	}
	e.sshMu.Unlock()
	e.sshSweep()
	if activeAlertKinds(st, "sq1")["ssh_brute"] {
		t.Fatal("窗口静默期满后应自动解决")
	}
}

// TestSSHLoginEventAlerts 成功登录事件：规则开启逐次通知 → 每次登录
// 一条独立 ssh_login 告警（事件型不合并、不互相吞并）；关闭时仅记状态。
func TestSSHLoginEventAlerts(t *testing.T) {
	e, st := newTestEngine(t)
	registerOnlineAgent(t, st, "lg1")
	st.SetAlertRule("lg1", &store.AlertRule{SSHNotifyLogin: true})

	e.ReportAnomaly("lg1", "lg1", proto.AnomalyPayload{Kind: "ssh_login", Detail: "root from 10.0.0.8"})
	e.ReportAnomaly("lg1", "lg1", proto.AnomalyPayload{Kind: "ssh_login", Detail: "deploy from 10.0.0.9"})

	var logins int
	for _, al := range st.AllAlerts(true) {
		if al.AgentID == "lg1" && al.Kind == "ssh_login" {
			logins++
		}
	}
	if logins != 2 {
		t.Fatalf("ssh_login entries = %d, want 2（事件型不得合并）", logins)
	}
	// 状态快照：最近登录是第二条
	rule := store.EffectiveAlertRule(mustGet(st, "lg1"))
	if s := e.SSHStatusFor("lg1", rule); s.LastLogin != "deploy from 10.0.0.9" || s.LastLoginAt == 0 {
		t.Fatalf("last login state wrong: %+v", s)
	}

	// 关闭逐次通知：登录只记状态，不产生新告警
	st.SetAlertRule("lg1", &store.AlertRule{SSHNotifyLogin: false})
	e.ReportAnomaly("lg1", "lg1", proto.AnomalyPayload{Kind: "ssh_login", Detail: "root from 10.0.0.8"})
	for _, al := range st.AllAlerts(true) {
		if al.AgentID == "lg1" && al.Kind == "ssh_login" && al.Detail == "root from 10.0.0.8" {
			// 关闭前第一条登录也是 root from 10.0.0.8——计数应仍为 2
		}
	}
	var logins2 int
	for _, al := range st.AllAlerts(true) {
		if al.AgentID == "lg1" && al.Kind == "ssh_login" {
			logins2++
		}
	}
	if logins2 != 2 {
		t.Fatalf("ssh_login entries after disable = %d, want 2（关闭后不应新增）", logins2)
	}
}

// mustGet 测试助手：取主机（不存在即 fail）。
func mustGet(st *store.Store, id string) *store.Agent {
	a, ok := st.GetAgent(id)
	if !ok || a == nil {
		panic("agent missing: " + id)
	}
	return a
}
