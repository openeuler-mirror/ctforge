package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// TestNetTrafficKeepsStoredConns 流量面板刷新不得清零存量 TCP 连接数。
// handleNet 的 traffic 分支此前以 conns=0 调 RecordNet，把 conn 面板
// 写入的 NetConns 覆盖为 0——主机列表摘要、终端监控面板与 net_spike
// 告警详情都读这个字段：只要有人打开过流量图，这些展示位就会变成 0
// 直到下一次 conn 轮询。流量刷新只更新速率与接口清单，连接数归 conn
// 面板更新（conn 分支同样刻意保留速率与接口清单，两侧对称）。
func TestNetTrafficKeepsStoredConns(t *testing.T) {
	st := store.New(t.TempDir())
	ag := agentconn.NewServer(st, "")
	ag.SetIdentity("srv-net", "test", "127.0.0.1", 9000)
	ag.SetSettings(store.NewSettings(""))

	// Register 路径要求预先批准（同 agentconn 测试约定）
	st.Register(&store.Agent{
		AgentID: "net-1", MachineID: "mid-net",
		Approval: "approved", BoundServerID: "srv-net",
	})

	client, server := net.Pipe()
	defer client.Close()
	go func() {
		ag.Handle(server)
		server.Close()
	}()

	// 注册会话（模拟 agent 上线）
	reg := &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(proto.RegisterPayload{AgentID: "net-1", Hostname: "h1", IP: "10.0.0.1"})}
	if err := proto.Encode(client, reg); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if ack, err := proto.Decode(client); err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("register 未确认: %v %v", ack, err)
	}

	// 预置存量 TCP 连接数 42：必须在注册完成之后——Register 的合并
	// 保留清单不含 Net* 字段，注册本身会重置网络统计（符合预期行为）
	st.RecordNet("net-1", 10*1024*1024, 5*1024*1024, 42, nil)

	// 假 agent：应答 MsgNetTraffic（按请求 ID 回包）
	go func() {
		for {
			m, err := proto.Decode(client)
			if err != nil {
				return
			}
			if m.Type != proto.MsgNetTraffic {
				continue
			}
			// 应答须为 MsgAck 才会唤醒 Request 的 pending 等待
			// （dispatch 只路由 MsgAck/MsgError/MsgTaskResult）
			reply := &proto.Message{ID: m.ID, Type: proto.MsgAck,
				Payload: proto.MustPayload(proto.NetTrafficResult{
					Timestamp:  time.Now().Unix(),
					Interfaces: []proto.NetInterfaceIO{{Name: "eth0", RxBytes: 2048, TxBytes: 1024, Up: true}},
				})}
			_ = proto.Encode(client, reply)
		}
	}()

	s := &Server{st: st, agent: ag}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/agents/net-1/net/traffic", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession,
		&auth.Session{Username: "admin", Role: auth.RoleAdmin}))
	s.handleNet(rec, req, "net-1")

	if rec.Code != http.StatusOK {
		t.Fatalf("traffic 请求应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	a, ok := st.GetAgent("net-1")
	if !ok {
		t.Fatal("agent 记录丢失")
	}
	if a.NetConns != 42 {
		t.Fatalf("流量页刷新不得清零存量 TCP 连接数：期望 42，实际 %d", a.NetConns)
	}
	// 速率照常刷新（本次 prev 与 now 间隔不足 0.5s，速率为 0 也算刷新路径走通）
	if a.NetIfaces == nil {
		t.Fatal("接口清单应照常写入")
	}
}
