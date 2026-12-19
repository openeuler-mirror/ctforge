package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/history"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// TestStatsAgentsOfflineCountIsWindowScoped 锁定 /api/stats/agents 的
// offline_count 语义：必须是窗口内的历史离线次数，不是 store 的累计
// OfflineCount 计数器。handler 曾在响应 map 里用累计计数器播种该键，
// 但紧接着的历史统计合并会无条件覆写（history.Stats 恒返回
// online_count/offline_count 两键），播种从未存活过——死代码已删除；
// 本测试在删除前后两侧锁定行为不变。
func TestStatsAgentsOfflineCountIsWindowScoped(t *testing.T) {
	hm, err := history.NewManager(filepath.Join(t.TempDir(), "history.json"))
	if err != nil {
		t.Fatalf("history.NewManager: %v", err)
	}
	hm.Record(&history.Event{AgentID: "lab-host", Kind: "online", LatencyMs: 4})
	hm.Record(&history.Event{AgentID: "lab-host", Kind: "offline"})
	hm.Record(&history.Event{AgentID: "lab-host", Kind: "offline"})
	if err := hm.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	st := store.New(t.TempDir())
	// store 累计离线 7 次，但 24h 窗口内只有 2 次离线事件
	st.Register(&store.Agent{
		AgentID:      "lab-host",
		Hostname:     "lab",
		IP:           "10.0.0.2",
		Approval:     "approved",
		Online:       true,
		OfflineCount: 7,
		LatencyMs:    4,
		LastMetric:   &proto.MetricsPayload{CPUPercent: 11.5, MemPercent: 22.5, DiskPercent: 33.5},
	})
	// 待审批主机必须被排除（approved 过滤）
	st.Register(&store.Agent{AgentID: "ghost", Hostname: "ghost", IP: "10.0.0.3", Approval: "pending"})

	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("boss", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{hist: hm, st: st, auth: authMgr, perms: permsMgr}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}

	req := httptest.NewRequest(http.MethodGet, "/api/stats/agents?hours=24", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleStatsAgents(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin 查主机统计应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data []struct {
			AgentID      string  `json:"agent_id"`
			OnlineCount  int     `json:"online_count"`
			OfflineCount int     `json:"offline_count"`
			CPU          float64 `json:"cpu"`
			Mem          float64 `json:"mem"`
			Disk         float64 `json:"disk"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("待审批主机必须被排除，应只返回 1 台，实际 %d", len(resp.Data))
	}
	row := resp.Data[0]
	if row.AgentID != "lab-host" {
		t.Fatalf("应返回 lab-host，实际 %s", row.AgentID)
	}
	// 窗口语义：窗口内 1 次上线 + 2 次离线；store 的累计计数器（7）不得泄入
	if row.OnlineCount != 1 || row.OfflineCount != 2 {
		t.Fatalf("offline_count 必须是窗口内历史计数（online=1 offline=2），实际 online=%d offline=%d（store 累计计数器 7 泄入）",
			row.OnlineCount, row.OfflineCount)
	}
	// LastMetric 富集键在历史合并后必须存活
	if row.CPU != 11.5 || row.Mem != 22.5 || row.Disk != 33.5 {
		t.Fatalf("LastMetric 富集键必须存活（cpu=11.5 mem=22.5 disk=33.5），实际 cpu=%v mem=%v disk=%v",
			row.CPU, row.Mem, row.Disk)
	}
}
