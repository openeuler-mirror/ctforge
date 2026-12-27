package rules

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

// TestInWindowsRejectsOutOfRange 越界时段（"25:00-23:00"、"09:70-18:00"、
// 负数小时）经 Sscanf 照样解析成功：大起点会退化成跨零点窗口，几乎全天
// 命中——想限时段的规则被静默蜕化成全天放行。越界窗口必须按无效处理，
// 绝不参与匹配。
func TestInWindowsRejectsOutOfRange(t *testing.T) {
	noon := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, w := range []string{"25:00-23:00", "09:00-24:00", "-9:00-22:00", "09:70-18:00"} {
		if inWindows([]string{w}, noon) {
			t.Fatalf("越界窗口 %q 参与了匹配", w)
		}
	}
	// 合法窗口与跨零点窗口不受影响
	if !inWindows([]string{"09:00-18:00"}, noon) {
		t.Fatal("合法窗口应命中")
	}
	if inWindows([]string{"09:00-11:00"}, noon) {
		t.Fatal("合法窗口外的时刻不应命中")
	}
	night := time.Date(2026, 12, 1, 23, 30, 0, 0, time.UTC)
	if !inWindows([]string{"22:00-06:00"}, night) {
		t.Fatal("跨零点窗口应命中")
	}
	morning := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	if !inWindows([]string{"22:00-06:00"}, morning) {
		t.Fatal("跨零点窗口（后半段）应命中")
	}
}

// TestDeleteChannelDropsRuleReferences 删除渠道必须同步清理规则中的
// 引用：留着的话 Match 静默跳过，配置界面上成为幽灵渠道，无从判断
// 规则是否还指向有效目标。
func TestDeleteChannelDropsRuleReferences(t *testing.T) {
	m := newTestManager(t)
	if err := m.DeleteChannel("c1"); err != nil {
		t.Fatalf("DeleteChannel: %v", err)
	}
	cfg := m.Get()
	if len(cfg.Channels) != 0 {
		t.Fatalf("渠道未删除: %+v", cfg.Channels)
	}
	for _, r := range cfg.Rules {
		for _, cid := range r.Channels {
			if cid == "c1" {
				t.Fatalf("规则 %s 仍引用已删除渠道 c1", r.ID)
			}
		}
	}
	// 持久化断言：重启（重新加载）后引用同样干净
	m2, err := NewManager(m.path)
	if err != nil {
		t.Fatalf("重新加载规则文件: %v", err)
	}
	for _, r := range m2.Get().Rules {
		for _, cid := range r.Channels {
			if cid == "c1" {
				t.Fatalf("停摆状态未持久化：规则 %s 仍引用 c1", r.ID)
			}
		}
	}
}

// TestMatchCooldownIsPerRule 静默期按规则独立计时。冷却时钟此前挂在
// agent|kind 一个共享键上，而冷却时长是每条规则各自的配置：无冷却规则
// 每次命中都刷新共享时间戳，带冷却规则的窗口永不到期、被永久静默；
// 停掉无冷却规则后又会一次性倾泻积压事件。同一时钟也无法同时兑现两条
// 规则各自不同的 CooldownSec。
func TestMatchCooldownIsPerRule(t *testing.T) {
	m := newTestManager(t)
	if err := m.SetCfg(&Config{
		Channels: []*notify.Channel{
			{ID: "c2", Name: "offline", Type: "webhook", Enabled: true, URL: "http://example.com/offline"},
			{ID: "c1", Name: "all", Type: "webhook", Enabled: true, URL: "http://example.com/all"},
		},
		Rules: []*Rule{
			{ID: "ra", Name: "offline-60s", Enabled: true, Kinds: []string{"offline"}, MinLevel: "info", Channels: []string{"c2"}, CooldownSec: 60},
			{ID: "rb", Name: "wildfire", Enabled: true, Kinds: []string{"*"}, MinLevel: "info", Channels: []string{"c1"}},
		},
	}); err != nil {
		t.Fatalf("SetCfg: %v", err)
	}
	contains := func(chs []*notify.Channel, id string) bool {
		for _, c := range chs {
			if c.ID == id {
				return true
			}
		}
		return false
	}

	t0 := time.Now()
	// 首次：两条规则都应命中
	got := m.Match("a1", "offline", "warning", t0)
	if !contains(got, "c1") || !contains(got, "c2") {
		t.Fatalf("首次事件两条规则都应命中: %v", got)
	}
	// 30s 后：无冷却规则继续命中，带冷却规则处于静默期
	got = m.Match("a1", "offline", "warning", t0.Add(30*time.Second))
	if !contains(got, "c1") {
		t.Fatalf("无冷却规则不应被静默: %v", got)
	}
	if contains(got, "c2") {
		t.Fatalf("静默期内带冷却规则应跳过: %v", got)
	}
	// 61s 后：ra 的 60s 窗口到期，应独立恢复命中
	// （缺陷形态：rb 的每次命中刷新共享时钟，ra 永不再发）
	got = m.Match("a1", "offline", "warning", t0.Add(61*time.Second))
	if !contains(got, "c2") {
		t.Fatalf("带冷却规则的静默窗口应独立到期恢复: %v", got)
	}
}

// TestSetCfgRejectsUnknownMinLevel 未知 min_level 必须在配置入口拒绝：
// Match 对未知值取映射缺省 0（等同 info）——「warning 起报」的笔误
// 规则会静默变成「全都报」（告警噪音疲劳），且配置界面上无从察觉。
func TestSetCfgRejectsUnknownMinLevel(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cfg := testConfig()
	cfg.Rules = []*Rule{{
		ID: "bad", Name: "typo", Enabled: true,
		Kinds: []string{"offline"}, MinLevel: "warn", Channels: []string{"c1"},
	}}
	if err := m.SetCfg(cfg); err == nil {
		t.Fatal("未知 min_level 应被拒绝（当前被静默接受，规则将按 info 全量发送）")
	}
	if got := m.Get(); len(got.Rules) != 0 {
		t.Fatalf("被拒绝的配置不得入库: %+v", got.Rules)
	}
	if err := m.UpsertRule(cfg.Rules[0]); err == nil {
		t.Fatal("UpsertRule 对未知 min_level 应拒绝")
	}
	// 合法值放行（info/warning/critical 全值域）
	cfg.Rules[0].MinLevel = "warning"
	if err := m.SetCfg(cfg); err != nil {
		t.Fatalf("合法 min_level 保存失败: %v", err)
	}
}

// TestSetCfgRejectsMalformedTimeWindow 畸形时段必须在配置入口拒绝：
// 此前静默入库，inWindows 解析失败即跳过——全部畸形时规则在配置
// 时段内静默哑火（一条窗口笔误也丢掉该窗口），配置界面无从察觉。
func TestSetCfgRejectsMalformedTimeWindow(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cfg := testConfig()
	cfg.Rules = []*Rule{{
		ID: "w", Name: "windows", Enabled: true,
		Kinds: []string{"offline"}, MinLevel: "info",
		Channels: []string{"c1"}, TimeWindows: []string{"09:00-22:00", "8:30-18"},
	}}
	if err := m.SetCfg(cfg); err == nil {
		t.Fatal("畸形时段应被拒绝（当前静默入库，Match 里解析失败被跳过——规则静默哑火）")
	}
	if got := m.Get(); len(got.Rules) != 0 {
		t.Fatalf("被拒绝的配置不得入库: %+v", got.Rules)
	}
	if err := m.UpsertRule(cfg.Rules[0]); err == nil {
		t.Fatal("UpsertRule 对畸形时段应拒绝")
	}
	// 合法时段放行：单位数小时＋跨零点窗口（与 inWindows 接受集一致）
	cfg.Rules[0].TimeWindows = []string{"9:00-22:00", "22:00-06:00"}
	if err := m.SetCfg(cfg); err != nil {
		t.Fatalf("合法时段保存失败: %v", err)
	}
}

// TestUpsertChannelRejectsUndeliverableConfig 渠道配置必须镜像发送器要求：
// UpsertChannel 此前零校验入库，httpapi 的 ErrInvalidConfig→400 分支是
// 死代码——缺 SMTP 主机/收件人、缺 URL、端口越界的渠道保存成功、界面
// 显示已启用，随后每条匹配告警都在投递时静默失败，运维只能靠
// 「通知怎么一直没来」倒推。坏配置必须在保存入口拒绝且不入库。
func TestUpsertChannelRejectsUndeliverableConfig(t *testing.T) {
	m := newTestManager(t)
	bad := []*notify.Channel{
		{ID: "b1", Type: "sms", Enabled: true},                                    // 未知类型
		{ID: "b2", Type: "webhook", Enabled: true},                                // 缺 URL
		{ID: "b3", Type: "webhook", URL: "ftp://example.com/hook", Enabled: true}, // 非 http(s)
		{ID: "b4", Type: "webhook", URL: "http://example.com/hook", Format: "telegram", Enabled: true},
		{ID: "b5", Type: "email", Enabled: true},                               // 缺 SMTP 主机
		{ID: "b6", Type: "email", SMTPHost: "smtp.example.com", Enabled: true}, // 缺收件人
		{ID: "b7", Type: "email", SMTPHost: "smtp.example.com", To: []string{"ops@example.com"}, SMTPPort: 70000, Enabled: true},
		{ID: "b8", Type: "webhook", URL: "http://example.com/hook", Method: "BREW", Enabled: true}, // 非法 method
	}
	for _, c := range bad {
		if err := m.UpsertChannel(c); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("渠道 %q 应按无效配置拒绝（ErrInvalidConfig→400），实际 err=%v", c.ID, err) // RED on HEAD: nil
		}
	}
	if got := m.Get(); len(got.Channels) != 1 {
		t.Fatalf("被拒绝的渠道不得入库: %+v", got.Channels)
	}
	// 合法渠道照常入库；端口 0 与发送器同一约定（默认 587）
	for _, c := range []*notify.Channel{
		{ID: "g1", Type: "webhook", URL: "https://example.com/hook", Enabled: true},
		{ID: "g2", Type: "email", SMTPHost: "smtp.example.com", To: []string{"ops@example.com"}, Enabled: true},
		{ID: "g3", Type: "email", SMTPHost: "smtp.example.com", SMTPPort: 0, To: []string{"ops@example.com"}, Enabled: true},
		{ID: "g4", Type: "webhook", URL: "https://example.com/hook", Method: "put", Enabled: true}, // 小写 method：归一化后合法
	} {
		if err := m.UpsertChannel(c); err != nil {
			t.Fatalf("合法渠道 %q 保存失败: %v", c.ID, err)
		}
	}
}

// TestSetCfgRejectsUndeliverableConfig 全量配置 PUT 是渠道的第二个入口，
// 同样必须校验——只堵 UpsertChannel 的话，配置界面整表保存仍能把
// 坏渠道写进存储。
func TestSetCfgRejectsUndeliverableConfig(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cfg := testConfig()
	cfg.Channels = append(cfg.Channels, &notify.Channel{ID: "bad", Type: "webhook", Enabled: true}) // 缺 URL
	if err := m.SetCfg(cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("坏渠道应被 SetCfg 拒绝，实际 err=%v", err) // RED on HEAD: nil
	}
	if got := m.Get(); len(got.Channels) != 0 {
		t.Fatalf("被拒绝的配置不得入库: %+v", got.Channels)
	}
}

// TestNewManagerBacksUpCorruptFile 配置文件损坏必须先抢救再降级：main 对
// NewManager 失败是 log.Fatalf——路由配置坏一个字节不该拦住整个监控栈
// 启动。抢救副本留最近一代供人工恢复；降级后的落盘不得殃及副本。
func TestNewManagerBacksUpCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	garbage := []byte("{not json")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatalf("损坏的配置文件应降级为空配置继续运行（main 对该失败是 Fatal），实际 err=%v", err) // RED on HEAD
	}
	bak, err := os.ReadFile(path + ".corrupt")
	if err != nil {
		t.Fatalf("损坏文件应被备份为 .corrupt 供人工抢救: %v", err) // RED on HEAD
	}
	if string(bak) != string(garbage) {
		t.Fatalf("备份内容应与原文件逐字节一致，实际 %q", bak)
	}

	// 降级后服务可继续：合法配置正常入库落盘，原路径写新快照，副本原样
	if err := m.SetCfg(testConfig()); err != nil {
		t.Fatalf("降级后的管理器应可正常保存配置: %v", err)
	}
	if bak2, err := os.ReadFile(path + ".corrupt"); err != nil || string(bak2) != string(garbage) {
		t.Fatalf("降级后的落盘不得破坏抢救副本: %v", err)
	}
	m2, err := NewManager(path)
	if err != nil {
		t.Fatalf("降级后落盘的新快照应可重载: %v", err)
	}
	got := m2.Get()
	if len(got.Channels) != 1 || len(got.Rules) != 1 {
		t.Fatalf("重载后配置应为降级后保存的完整配置，实际 channels=%d rules=%d", len(got.Channels), len(got.Rules))
	}

	// 读错误（此处路径是目录）不算损坏：不上备份、原样上抛——文件可能
	// 是好的，降级反而会掩盖真实故障
	dirPath := filepath.Join(t.TempDir(), "rules.json")
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dirPath); err == nil {
		t.Fatal("读错误应原样上抛，不走降级")
	}
}

// TestSetCfgPrunesOrphanCooldownKeys 规则集整表替换后，被移除规则的
// 静默时钟键必须一并清理。键 agent|kind|ruleID 只在 Match 命中时写入，
// 此前任何路径都不删：PUT /api/notify/config 整表保存是规则集变更的
// 唯一生产入口，移除一条规则后它的键就成了孤儿——每个曾命中的
// agent×kind 组合各留一条，服务常驻无界累积；同 ID 规则删后重建还会
// 继承前世时钟，被早已过期的旧静默期错误压制（新规则应从零起算）。
// 缺陷实现下本测试跑红：SetCfg 后孤儿键原样残留。
func TestSetCfgPrunesOrphanCooldownKeys(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	ch := &notify.Channel{ID: "c1", Name: "chan", Type: "webhook", Enabled: true, URL: "http://example.com/hook"}
	base := func(ids ...string) *Config {
		rs := make([]*Rule, 0, len(ids))
		for _, id := range ids {
			rs = append(rs, &Rule{ID: id, Enabled: true, Kinds: []string{id}, MinLevel: "info", Channels: []string{"c1"}, CooldownSec: 3600})
		}
		return &Config{Channels: []*notify.Channel{ch}, Rules: rs}
	}
	if err := m.SetCfg(base("keep", "drop")); err != nil {
		t.Fatalf("SetCfg: %v", err)
	}
	if got := m.Match("a1", "keep", "info", time.Now()); len(got) != 1 {
		t.Fatalf("预置失败：keep 规则应命中: %v", got)
	}
	if got := m.Match("a1", "drop", "info", time.Now()); len(got) != 1 {
		t.Fatalf("预置失败：drop 规则应命中: %v", got)
	}
	if _, ok := m.lastSent["a1|keep|keep"]; !ok {
		t.Fatal("预置失败：keep 的冷却键应已写入")
	}
	if _, ok := m.lastSent["a1|drop|drop"]; !ok {
		t.Fatal("预置失败：drop 的冷却键应已写入")
	}

	// 整表替换：新配置只剩 keep——drop 的键必须随之清掉
	if err := m.SetCfg(base("keep")); err != nil {
		t.Fatalf("SetCfg 替换: %v", err)
	}
	if _, ok := m.lastSent["a1|drop|drop"]; ok {
		t.Fatal("被移除规则的冷却键成为孤儿残留（无界累积 + 同 ID 重建被前世时钟压制）") // RED on HEAD
	}
	if _, ok := m.lastSent["a1|keep|keep"]; !ok {
		t.Fatal("存活规则的冷却键不得误删")
	}
}

// TestDeleteRulePrunesCooldownKeys DeleteRule 同款清理。当前无 HTTP
// 端点调用该方法（规则集变更走整表 SetCfg），此测试把包级 API 的
// 行为契约钉住：未来接入单条规则端点时不得把孤儿键缺陷一起带进去。
func TestDeleteRulePrunesCooldownKeys(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetCfg(&Config{
		Channels: []*notify.Channel{{ID: "c1", Name: "chan", Type: "webhook", Enabled: true, URL: "http://example.com/hook"}},
		Rules:    []*Rule{{ID: "r1", Enabled: true, Kinds: []string{"offline"}, MinLevel: "info", Channels: []string{"c1"}, CooldownSec: 3600}},
	}); err != nil {
		t.Fatalf("SetCfg: %v", err)
	}
	if got := m.Match("a1", "offline", "info", time.Now()); len(got) != 1 {
		t.Fatalf("预置失败：规则应命中: %v", got)
	}
	if _, ok := m.lastSent["a1|offline|r1"]; !ok {
		t.Fatal("预置失败：冷却键应已写入")
	}
	if err := m.DeleteRule("r1"); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}
	if _, ok := m.lastSent["a1|offline|r1"]; ok {
		t.Fatal("DeleteRule 后冷却键残留") // RED on HEAD
	}
}

// TestUpsertRuleKeepsCooldownClock 同 ID 规则就地更新（改名/改时段/
// 改渠道）不清时钟：静默期的语义是「该规则近期已通知过」，编辑配置
// 不应重置它而放行一波重复告警。UpsertRule 不做清理正是此契约。
func TestUpsertRuleKeepsCooldownClock(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	ch := &notify.Channel{ID: "c1", Name: "chan", Type: "webhook", Enabled: true, URL: "http://example.com/hook"}
	r := &Rule{ID: "r1", Enabled: true, Kinds: []string{"offline"}, MinLevel: "info", Channels: []string{"c1"}, CooldownSec: 3600}
	if err := m.SetCfg(&Config{Channels: []*notify.Channel{ch}, Rules: []*Rule{r}}); err != nil {
		t.Fatalf("SetCfg: %v", err)
	}
	if got := m.Match("a1", "offline", "info", time.Now()); len(got) != 1 {
		t.Fatalf("预置失败：规则应命中: %v", got)
	}
	// 就地更新：仅改名，时钟必须保留
	r2 := &Rule{ID: "r1", Name: "renamed", Enabled: true, Kinds: []string{"offline"}, MinLevel: "info", Channels: []string{"c1"}, CooldownSec: 3600}
	if err := m.UpsertRule(r2); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	if _, ok := m.lastSent["a1|offline|r1"]; !ok {
		t.Fatal("同 ID 就地更新不得清掉静默时钟")
	}
}

// TestDeleteChannelKeepsCooldownClock 删渠道不清规则时钟：规则本身
// 仍活着（只是其渠道引用被既有逻辑同步摘除），冷却键继续被 Match
// 的静默检查读到，语义不变。
func TestDeleteChannelKeepsCooldownClock(t *testing.T) {
	m, err := NewManager(t.TempDir() + "/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetCfg(&Config{
		Channels: []*notify.Channel{{ID: "c1", Name: "chan", Type: "webhook", Enabled: true, URL: "http://example.com/hook"}},
		Rules:    []*Rule{{ID: "r1", Enabled: true, Kinds: []string{"offline"}, MinLevel: "info", Channels: []string{"c1"}, CooldownSec: 3600}},
	}); err != nil {
		t.Fatalf("SetCfg: %v", err)
	}
	if got := m.Match("a1", "offline", "info", time.Now()); len(got) != 1 {
		t.Fatalf("预置失败：规则应命中: %v", got)
	}
	if err := m.DeleteChannel("c1"); err != nil {
		t.Fatalf("DeleteChannel: %v", err)
	}
	if _, ok := m.lastSent["a1|offline|r1"]; !ok {
		t.Fatal("删渠道不得清掉存活规则的静默时钟")
	}
}
