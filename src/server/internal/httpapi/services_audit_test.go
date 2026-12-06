package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// TestServiceActionAuditReflectsOutcome 服务动作审计必须反映真实结果。
// agent 侧 systemctl 失败（run_cmd 失败/超时）回 {"ok":false,"message":...}
// （MsgAck 形态，非 MsgError），服务端此前把审计结果硬编码成 true——
// 用户在面板上看到失败，审计页却记一条成功，取证时误导排障与追责。
// 与 docker/upgrade/passwd 等动作端点一致：审计结果取应答的 ok 字段。
func TestServiceActionAuditReflectsOutcome(t *testing.T) {
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	ag := agentconn.NewServer(st, "")
	ag.SetIdentity("srv-svc", "test", "127.0.0.1", 9000)
	ag.SetSettings(store.NewSettings(""))

	// Register 路径要求预先批准（同 agentconn 测试约定）
	st.Register(&store.Agent{
		AgentID: "svc-1", MachineID: "mid-svc",
		Approval: "approved", BoundServerID: "srv-svc",
	})

	client, server := net.Pipe()
	defer client.Close()
	go func() {
		ag.Handle(server)
		server.Close()
	}()

	// 注册会话（模拟 agent 上线）
	reg := &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(proto.RegisterPayload{AgentID: "svc-1", Hostname: "h1", IP: "10.0.0.1"})}
	if err := proto.Encode(client, reg); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if ack, err := proto.Decode(client); err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("register 未确认: %v %v", ack, err)
	}

	// 假 agent：应答 MsgServiceAction，systemctl 失败形态
	// （{"ok":false}，MsgAck 携带业务失败——不走 MsgError）
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			m, err := proto.Decode(client)
			if err != nil {
				return
			}
			if m.Type != proto.MsgServiceAction {
				continue
			}
			reply := &proto.Message{ID: m.ID, Type: proto.MsgAck,
				Payload: proto.MustPayload(proto.AckPayload{OK: false, Message: "command failed"})}
			_ = proto.Encode(client, reply)
		}
	}()

	// perms 为 nil 时按角色兜底放行（hasPerm 语义）
	s := &Server{st: st, agent: ag, auth: authMgr}
	req := httptest.NewRequest(http.MethodPost, "/api/agents/svc-1/services",
		strings.NewReader(`{"name":"nginx","action":"restart"}`))
	req = req.WithContext(context.WithValue(req.Context(), ctxSession,
		&auth.Session{Username: "admin", Role: auth.RoleAdmin}))
	rec := httptest.NewRecorder()
	s.handleServices(rec, req, "svc-1")

	// 应答本身 200（业务失败在 ok 字段里，不是传输失败）
	if rec.Code != http.StatusOK {
		t.Fatalf("service action 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	// 审计条目必须记失败
	entries := authMgr.Audit(10)
	if len(entries) == 0 {
		t.Fatal("service_action 未记审计")
	}
	e := entries[0]
	if e.Action != "service_restart" {
		t.Fatalf("审计动作应为 service_restart，实际 %q", e.Action)
	}
	if e.OK {
		t.Fatal("agent 回报 ok:false 时审计不得记成功")
	}
}
