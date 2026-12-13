package httpapi

import (
	"path/filepath"
	"testing"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/history"
	"ctforge/server/internal/monitor"
	"ctforge/server/internal/notify"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tasks"
)

// newAIGlobalTestServer 全局 AI 采集器测试装配：admin 会话 + 历史/任务
// 管理器（collectDutyData 依赖），无告警规则干扰。
func newAIGlobalTestServer(t *testing.T) (*Server, *auth.Session) {
	t.Helper()
	dir := t.TempDir()
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("boss", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(dir, "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	st := store.New(dir)
	rm, err := rules.NewManager(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	hm, err := history.NewManager(filepath.Join(dir, "history.json"))
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	tm, err := tasks.NewManager(filepath.Join(dir, "tasks.json"))
	if err != nil {
		t.Fatalf("tasks: %v", err)
	}
	s := &Server{
		st: st, auth: authMgr, perms: permsMgr,
		engine: monitor.NewEngine(st, rm, notify.NewSender()),
		hist:   hm, tasks: tm,
	}
	return s, &auth.Session{Username: "boss", Role: auth.RoleAdmin}
}

// seedStorm 播种一场跨 3 台主机、每轮 3 条（每分钟递减）的告警风暴，
// rounds 轮共 rounds×3 条；AllAlerts 每台主机的切片因此是「最新在前」。
// 全部标 Resolved：custom 等非事件型 kind 的未解决告警在 AddAlert 里走
// 合并分支原地覆盖（不追加），resolved 历史条目才逐条入环——这也是
// 24h 回看的真实数据形态。返回播种时间基准：断言用同一基准计算期望
// 分钟，避免捕获两个 now 之间跨分钟边界造成 flake。
func seedStorm(t *testing.T, s *Server, prefix, kind string, rounds int) int64 {
	t.Helper()
	now := time.Now().UnixMilli()
	for h := 0; h < 3; h++ {
		id := prefix + "-host-" + string(rune('a'+h))
		s.st.Register(&store.Agent{AgentID: id, Hostname: id, IP: "10.0.0.9", Approval: "approved"})
	}
	for i := 0; i < rounds; i++ {
		for h := 0; h < 3; h++ {
			s.st.AddAlert(&store.Alert{
				AgentID: prefix + "-host-" + string(rune('a'+h)),
				Kind:    kind, Level: "warning", Title: "probe",
				Detail: "probe", CreatedAt: now - int64(i)*60_000, Resolved: true,
			})
		}
	}
	return now
}

// TestCollectThreatDataKeepsNewestAlerts 威胁研判的告警段必须最新优先：
// AllAlerts 跨主机是 agents map 的随机迭代序，旧实现边遍历边在 60 条处
// 截断——多主机风暴（窗口内 >60 条）下截断落在随机子集上，60 条配额
// 没有花在最新的告警上。排序后截断：留下的 60 条必须恰为最新的 60 条
// （每分钟 3 条 × 最新的 20 分钟）。
func TestCollectThreatDataKeepsNewestAlerts(t *testing.T) {
	s, sess := newAIGlobalTestServer(t)
	base := seedStorm(t, s, "sec", "custom", 25) // 75 条，截断到 60

	d := s.collectThreatData(sess, 24*time.Hour)
	if len(d.Alerts) != 60 {
		t.Fatalf("告警段应截断到 60 条，实际 %d", len(d.Alerts))
	}
	for i, a := range d.Alerts {
		want := time.UnixMilli(base - int64(i/3)*60_000).Format("2006-01-02 15:04")
		if a.At != want {
			t.Fatalf("第 %d 条应为 %s（最新优先），实际 %s：随机序截断没有把配额花在最新告警上", i, want, a.At) // RED on HEAD
		}
	}
}

// TestCollectDutyDataEventsQuotaOnVisibleHosts 值班摘要事件段的配额必须
// 只花在可见主机：旧实现先 List("",200) 再在循环内过滤可见性——List 的
// fetch cap 先到先得（尾向取最新 200 条），窗口内不可见主机刷满 200 条
// 时可见主机的事件整批被挤出 fetch 结果，受限用户的摘要里可见主机凭空
// 消失。修复＝ListVisible 把过滤挪进锁内遍历，配额只花在可见主机。
// 构造：可见主机 1 条事件最先记录（切片最旧位）＋不可见主机 250 条
// 稍旧事件后记录——List 尾向取 200 条全是 no-see，can-see 落在 fetch
// 结果之外。旧实现：事件段为空；修复树：恰 1 条 can-see。
func TestCollectDutyDataEventsQuotaOnVisibleHosts(t *testing.T) {
	s, _ := newAIGlobalTestServer(t)
	// 收口后台落盘：Record 每条触发一次 saveAsync goroutine，测试返回后
	// 在途写仍可能与 t.TempDir 的 RemoveAll 竞争（"directory not empty"
	// 假 FAIL）。Flush 等在途全部收口再同步落一次（文档明示测试用它
	// 等待）；Cleanup 后注册先于 TempDir 清理（LIFO）执行。
	t.Cleanup(func() { _ = s.hist.Flush() })
	now := time.Now().UnixMilli()

	// 受限 operator：授权 scope 只含 can-see 一台（no-see 不可见）
	s.st.Register(&store.Agent{AgentID: "can-see", Hostname: "can-see", IP: "10.0.0.1", Approval: "approved"})
	s.st.Register(&store.Agent{AgentID: "no-see", Hostname: "no-see", IP: "10.0.0.2", Approval: "approved"})
	if err := s.auth.CreateAccount("restricted", "pw-test", auth.RoleOperator, "", "test"); err != nil {
		t.Fatalf("CreateAccount restricted: %v", err)
	}
	if err := s.perms.UpsertGrant(&perms.Grant{
		Username:    "restricted",
		Permissions: []string{perms.PermAgentView},
		Scope:       perms.MachineScope{Agents: []string{"can-see"}},
	}); err != nil {
		t.Fatalf("UpsertGrant restricted: %v", err)
	}
	sess := &auth.Session{Username: "restricted", Role: auth.RoleOperator}

	// 可见主机：1 条上线事件（最先记录＝切片最旧位）
	s.hist.Record(&history.Event{AgentID: "can-see", Hostname: "can-see", Kind: "online", At: now})
	// 不可见主机：250 条稍旧事件、全部后记录（List 尾向取最新 200 条
	// ＝最旧位之外的全部 no-see，can-see 落在 fetch 结果之外）
	for i := 0; i < 250; i++ {
		s.hist.Record(&history.Event{AgentID: "no-see", Hostname: "no-see", Kind: "offline", At: now - int64(i+1)*60_000})
	}

	d := s.collectDutyData(sess, 24*time.Hour)
	if len(d.Events) != 1 {
		t.Fatalf("受限会话的事件段应恰含可见主机的 1 条事件，实际 %d 条——List fetch cap 被不可见主机刷满，可见主机事件被挤出 fetch 结果（配额先于作用域）", len(d.Events)) // RED on HEAD
	}
	if d.Events[0].Host != "can-see" || d.Events[0].Kind != "online" {
		t.Fatalf("事件段应为可见主机 can-see 的上线事件，实际 %+v", d.Events[0]) // RED on HEAD
	}
}

// TestCollectDutyDataAlertsNewestFirst 值班摘要的告警段此前完全无序：
// AllAlerts 的 map 随机迭代序直进 prompt，同一份数据每次喂给模型的顺序
// 都不同。必须与事件段（hist.List 最新在前）、任务段（Records 倒序）
// 同一纪律：最新在前，输出可复现。
func TestCollectDutyDataAlertsNewestFirst(t *testing.T) {
	s, sess := newAIGlobalTestServer(t)
	seedStorm(t, s, "duty", "high_cpu", 5) // 15 条，不触发截断

	d := s.collectDutyData(sess, 24*time.Hour)
	if len(d.Alerts) != 15 {
		t.Fatalf("窗口内 15 条告警应全部进入值班数据，实际 %d", len(d.Alerts))
	}
	for i := 1; i < len(d.Alerts); i++ {
		if d.Alerts[i-1].At < d.Alerts[i].At {
			t.Fatalf("告警段应最新在前：%s 出现在 %s 之后（map 随机迭代序直进 prompt）", d.Alerts[i].At, d.Alerts[i-1].At) // RED on HEAD
		}
	}
}
