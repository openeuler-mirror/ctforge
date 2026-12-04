package httpapi

import (
	"path/filepath"
	"testing"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/history"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tasks"
)

// TestDutyDataEventsLimitedToVisibleAgents 值班摘要的事件输入必须按会话
// 可见集合隔离：同函数的告警循环、handleHistory 列表、StatsVisible 聚合
// 全都有可见性过滤，唯独事件循环裸取全量——不可见主机的主机名与上下线
// 活动会被喂进 AI prompt，并经模型输出泄给受限用户。
func TestDutyDataEventsLimitedToVisibleAgents(t *testing.T) {
	hm, err := history.NewManager(filepath.Join(t.TempDir(), "history.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	hm.Record(&history.Event{AgentID: "my-host", Hostname: "mine", Kind: "online", LatencyMs: 3})
	hm.Record(&history.Event{AgentID: "secret-host", Hostname: "secret", Kind: "offline"})
	if err := hm.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "my-host", Hostname: "mine", IP: "10.0.0.1"})
	st.Register(&store.Agent{AgentID: "secret-host", Hostname: "secret", IP: "10.0.0.2"})
	// my-host 资产责任人 = viewer（对 viewer 可见）；secret-host 默认 admin（不可见）
	st.SetAsset("my-host", &store.AssetInfo{Owner: "viewer"})

	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("viewer", "passwd123", auth.RoleViewer, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	tm, err := tasks.NewManager(filepath.Join(t.TempDir(), "tasks.json"))
	if err != nil {
		t.Fatalf("tasks.NewManager: %v", err)
	}
	s := &Server{hist: hm, st: st, auth: authMgr, perms: permsMgr, tasks: tm}

	// 受限用户：事件只含可见主机 mine；不可见主机 secret 的事件不得进 prompt 数据
	sess := &auth.Session{Username: "viewer", Role: auth.RoleViewer}
	d := s.collectDutyData(sess, 24*time.Hour)
	if len(d.Events) == 0 {
		t.Fatal("可见主机的事件应保留在值班数据中")
	}
	for _, e := range d.Events {
		if e.Host == "secret" {
			t.Fatalf("不可见主机的事件泄入值班摘要数据（会进 AI prompt 并经模型输出泄露）: %+v", e)
		}
	}
	found := false
	for _, e := range d.Events {
		if e.Host == "mine" {
			found = true
		}
	}
	if !found {
		t.Fatalf("可见主机 mine 的事件缺失: %+v", d.Events)
	}

	// admin（nil 可见集＝全量）：两台主机的事件都在
	adminSess := &auth.Session{Username: "admin", Role: auth.RoleAdmin}
	d2 := s.collectDutyData(adminSess, 24*time.Hour)
	got := map[string]bool{}
	for _, e := range d2.Events {
		got[e.Host] = true
	}
	if !got["mine"] || !got["secret"] {
		t.Fatalf("admin 值班数据应含两台主机事件，实际 %+v", d2.Events)
	}
}
