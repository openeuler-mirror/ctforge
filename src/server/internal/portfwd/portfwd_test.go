package portfwd

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// pfTestEnv portfwd 测试环境：agentconn 服务端 + 管道上的假 agent
// （握手准入 + 注册长连接，Create 的 agent 请求走这条管道）。
// 读帧循环由各测试自带——在途竞态用例需要定制 pf_open 的应答时机。
func pfTestEnv(t *testing.T) (*Manager, net.Conn) {
	t.Helper()
	st := store.New(t.TempDir())
	srv := agentconn.NewServer(st, "")
	srv.SetIdentity("srv-pf-test", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	// 握手准入（auto-approve 在握手阶段物化批准）
	hsC, hsS := net.Pipe()
	go func() {
		srv.Handle(hsS)
		hsS.Close()
	}()
	if err := proto.Encode(hsC, &proto.Message{ID: "hs", Type: proto.MsgHandshakeReq,
		Payload: proto.MustPayload(map[string]any{"agent_id": "pf-agent", "hostname": "h-pf", "ip": "10.1.2.3"})}); err != nil {
		t.Fatalf("encode handshake: %v", err)
	}
	ack, err := proto.Decode(hsC)
	if err != nil {
		t.Fatalf("decode handshake ack: %v", err)
	}
	var hp proto.HandshakeAckPayload
	if err := json.Unmarshal(ack.Payload, &hp); err != nil {
		t.Fatalf("unmarshal handshake ack: %v", err)
	}
	if !hp.Approved {
		t.Fatalf("auto-approve 下握手应准入: %q", hp.Message)
	}
	hsC.Close()

	// 注册长连接
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		srv.Handle(server)
		server.Close()
	}()
	if err := proto.Encode(client, &proto.Message{ID: "reg", Type: proto.MsgRegister,
		Payload: proto.MustPayload(map[string]any{"agent_id": "pf-agent", "hostname": "h-pf"})}); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	regAck, err := proto.Decode(client)
	if err != nil || regAck.Type != proto.MsgAck {
		t.Fatalf("register ack 异常: %v type=%s", err, regAck.Type)
	}
	return NewManager(srv), client
}

// pfAgentLoop 假 agent 读帧循环：pf_open 一律立即 ack OK，其余帧忽略。
// proto.Encode 是头+体两次 Write，多 goroutine 并发回帧必须串行化。
func pfAgentLoop(client net.Conn) {
	var wmu sync.Mutex
	go func() {
		for {
			frame, err := proto.Decode(client)
			if err != nil {
				return
			}
			if frame.Type != proto.MsgPortForwardOpen {
				continue // pf_close / pf_accept / pf_data 等忽略
			}
			wmu.Lock()
			_ = proto.Encode(client, &proto.Message{ID: frame.ID, Type: proto.MsgAck,
				Payload: proto.MustPayload(proto.AckPayload{OK: true})})
			wmu.Unlock()
		}
	}()
}

// TestCreateRejectsDuplicateID 顺序同 ID 二次创建必须拒绝：注册会覆盖
// map 槽位，先者成幽灵（listener 永活、List/Close 不可见，且事后回滚
// pf_close 会连原转发一起关掉）。
func TestCreateRejectsDuplicateID(t *testing.T) {
	m, client := pfTestEnv(t)
	pfAgentLoop(client)

	if err := m.Create(context.Background(), &Forward{ID: "pf-a", AgentID: "pf-agent", TargetPort: 38401, LocalPort: 22}); err != nil {
		t.Fatalf("首个创建应成功: %v", err)
	}
	if err := m.Create(context.Background(), &Forward{ID: "pf-a", AgentID: "pf-agent", TargetPort: 38402, LocalPort: 22}); err == nil {
		t.Fatal("同 ID 二次创建必须拒绝（放行会覆盖先者成幽灵转发）")
	}
	if list := m.List(); len(list) != 1 || list[0].TargetPort != 38401 {
		t.Fatalf("列表应保持首个转发: %+v", list)
	}
	if err := m.Close("pf-a"); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestCreateDuplicateIDInFlightRejected 同 ID 创建在途时必须拒绝。
// dup 检查与注册之间隔着 agent 请求（最长 15s）与 listen：第一个创建
// 停在请求阶段的窗口里，第二个同 ID 创建在旧实现下能通过检查、完成
// 注册并覆盖先者——先者的 listener 成幽灵。修复以在途集合原子预占，
// 窗口内的同 ID 创建直接拒绝。
func TestCreateDuplicateIDInFlightRejected(t *testing.T) {
	m, client := pfTestEnv(t)

	// 定制读帧循环：第一个 pf_open 的应答扣住不放（Create#1 停在
	// agent 请求阶段），循环继续读后续帧——否则 #2 会死锁在 Request 上
	var wmu sync.Mutex
	firstOpen := make(chan string, 1)
	release := make(chan struct{})
	go func() {
		held := false
		for {
			frame, err := proto.Decode(client)
			if err != nil {
				return
			}
			if frame.Type != proto.MsgPortForwardOpen {
				continue
			}
			if !held {
				held = true
				firstOpen <- frame.ID
				go func(id string) {
					<-release
					wmu.Lock()
					_ = proto.Encode(client, &proto.Message{ID: id, Type: proto.MsgAck,
						Payload: proto.MustPayload(proto.AckPayload{OK: true})})
					wmu.Unlock()
				}(frame.ID)
				continue
			}
			wmu.Lock()
			_ = proto.Encode(client, &proto.Message{ID: frame.ID, Type: proto.MsgAck,
				Payload: proto.MustPayload(proto.AckPayload{OK: true})})
			wmu.Unlock()
		}
	}()

	done1 := make(chan error, 1)
	go func() {
		done1 <- m.Create(context.Background(), &Forward{ID: "pf-b", AgentID: "pf-agent", TargetPort: 38411, LocalPort: 22})
	}()
	<-firstOpen // #1 已扣在 agent 请求阶段（注册前的全部窗口）

	// 同 ID、不同端口：在途窗口内必须拒绝
	if err := m.Create(context.Background(), &Forward{ID: "pf-b", AgentID: "pf-agent", TargetPort: 38412, LocalPort: 22}); err == nil {
		t.Fatal("同 ID 创建在途时必须拒绝：dup 检查与注册之间的窗口放行会覆盖先者成幽灵转发") // RED on HEAD
	}

	// 放行 #1：正常完成注册，列表恰一条
	close(release)
	if err := <-done1; err != nil {
		t.Fatalf("放行后首个创建应成功: %v", err)
	}
	if list := m.List(); len(list) != 1 || list[0].TargetPort != 38411 {
		t.Fatalf("列表应恰有首个转发: %+v", list)
	}
	if err := m.Close("pf-b"); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestCreateAbortsOnContextCancel 请求域取消必须即时打断 pf_open。
// RED on HEAD（r384/r389 ctx 传播家族）：Create 用 context.Background()
// 发 agent 请求，浏览器断连后 handler goroutine 要挂满 15s 超时。
// 假 agent 只读不答，ctx 在 150ms 取消，Create 必须在 2s 内带错返回。
func TestCreateAbortsOnContextCancel(t *testing.T) {
	m, client := pfTestEnv(t)

	// 假 agent 只读不答（r389 net.Pipe 教训：必须排空请求帧，
	// 否则写超时会污染计时断言）。
	go func() {
		for {
			if _, err := proto.Decode(client); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &Forward{AgentID: "pf-agent", TargetPort: 38421, LocalPort: 22}
	started := time.Now()
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	err := m.Create(ctx, f)
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("agent 不应答，Create 必须失败")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ctx 取消后 Create 应立即返回，实际耗时 %v", elapsed)
	}
}
