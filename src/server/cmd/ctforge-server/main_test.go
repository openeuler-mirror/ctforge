package main

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"testing"
	"time"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tlscfg"
)

func newTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	cfg, _, err := tlscfg.EnsureCert(t.TempDir()+"/cert.pem", t.TempDir()+"/key.pem", []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("生成测试证书失败: %v", err)
	}
	return cfg
}

func newSniffListener(t *testing.T) (*sniffListener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return &sniffListener{ln, newTestTLSConfig(t)}, ln.Addr().String()
}

// acceptOne 带看门狗的 Accept：嗅探必须是懒判定——Accept 在客户端首字节
// 到达前就应返回，否则静默连接会卡死整个 accept 循环。
func acceptOne(t *testing.T, sl *sniffListener) net.Conn {
	t.Helper()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := sl.Accept()
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("accept: %v", r.err)
		}
		return r.c
	case <-time.After(3 * time.Second):
		t.Fatal("Accept 阻塞在等待客户端首字节（嗅探应在连接 goroutine 内懒判定）")
		return nil
	}
}

func TestSniffAcceptReturnsForSilentClient(t *testing.T) {
	sl, addr := newSniffListener(t)
	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer silent.Close()

	// 旧实现：Accept 内 Peek 阻塞等首字节 → 此处看门狗超时
	conn := acceptOne(t, sl)
	defer conn.Close()
}

func TestSniffPlaintextEcho(t *testing.T) {
	sl, addr := newSniffListener(t)
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("hello-plain")); err != nil {
		t.Fatalf("client write: %v", err)
	}

	conn := acceptOne(t, sl)
	defer conn.Close()
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(buf[:n]) != "hello-plain" {
		t.Fatalf("server read %q, want hello-plain", buf[:n])
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatalf("server write: %v", err)
	}
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "pong" {
		t.Fatalf("client read %q, want pong", buf[:n])
	}
}

func TestSniffTLSEcho(t *testing.T) {
	sl, addr := newSniffListener(t)
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	client := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})

	// 客户端先说话：首字节 0x16（ClientHello），随后是应用数据
	writeDone := make(chan error, 1)
	go func() {
		_, werr := client.Write([]byte("ping"))
		writeDone <- werr
	}()

	conn := acceptOne(t, sl)
	defer conn.Close()
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("server read (TLS): %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("server read %q, want ping", buf[:n])
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatalf("server write (TLS): %v", err)
	}
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "pong" {
		t.Fatalf("client read %q, want pong", buf[:n])
	}
	if werr := <-writeDone; werr != nil {
		t.Fatalf("client write: %v", werr)
	}
}

// TestEnvOrAllowEmpty 显式空值语义。文档（README/USAGE/src/README/compose 注释，
// 共 5 处）承诺 CTF_SSH="" 关闭跳板机，但 envOr 把「设了但为空」当未设回退
// 默认值——环境变量路径永远无法表达关闭，LookupEnv 才能区分两种状态。
func TestEnvOrAllowEmpty(t *testing.T) {
	const def = ":2222"
	t.Setenv("CTF_TEST_ALLOW_EMPTY", "") // 设了但为空：开关 = 关闭
	if got := envOrAllowEmpty("CTF_TEST_ALLOW_EMPTY", def); got != "" {
		t.Fatalf("set-but-empty: want \"\", got %q", got)
	}
	if got := envOrAllowEmpty("CTF_TEST_UNSET_612", def); got != def {
		t.Fatalf("unset: want %q, got %q", def, got)
	}
	t.Setenv("CTF_TEST_SET_612", "127.0.0.1:2222")
	if got := envOrAllowEmpty("CTF_TEST_SET_612", def); got != "127.0.0.1:2222" {
		t.Fatalf("set-value: want %q, got %q", "127.0.0.1:2222", got)
	}
}

// TestAdhocWildcardSurfacesPartialFailure 通配（"*"）adhoc 任务部分失败
// 必须把失败原因带回：ran==0 路径保留 lastErr，部分失败路径此前裸回
// 「exit 1」且丢弃 lastErr——管理员无从知道哪台失败、为何失败（单机
// 路径与 ran==0 路径都如实带回错误，唯部分失败路径不对称丢弃）。
// 缺陷树：err==nil → RED。
func TestAdhocWildcardSurfacesPartialFailure(t *testing.T) {
	st := store.New(t.TempDir())
	srv := agentconn.NewServer(st, "")
	srv.SetIdentity("srv-id-wild", "test", "127.0.0.1", 9000)
	srv.SetSettings(store.NewSettings(""))

	// 握手准入（auto-approve 默认开，批准在握手阶段物化）
	hsClient, hsServer := net.Pipe()
	go func() {
		srv.Handle(hsServer)
		hsServer.Close()
	}()
	if err := proto.Encode(hsClient, &proto.Message{ID: "hs-1", Type: proto.MsgHandshakeReq,
		Payload: proto.MustPayload(map[string]any{"agent_id": "wild-1", "hostname": "host-wild-1", "ip": "10.9.8.7"})}); err != nil {
		t.Fatalf("encode handshake_req: %v", err)
	}
	ack, err := proto.Decode(hsClient)
	if err != nil {
		t.Fatalf("decode handshake_ack: %v", err)
	}
	hsClient.Close()
	var hp proto.HandshakeAckPayload
	if err := json.Unmarshal(ack.Payload, &hp); err != nil || !hp.Approved {
		t.Fatalf("握手应自动准入: %v %+v", err, hp)
	}

	// register 建立活会话（SetOnline 点亮 + sessions 落位）
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		srv.Handle(server)
		server.Close()
	}()
	if err := proto.Encode(client, &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(map[string]any{"agent_id": "wild-1", "hostname": "host-wild-1"})}); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if regAck, err := proto.Decode(client); err != nil || regAck.Type != proto.MsgAck {
		t.Fatalf("register 应答异常: %v type=%s", err, regAck.Type)
	}
	if a, ok := st.GetAgent("wild-1"); !ok || !a.Online || a.Approval != "approved" {
		t.Fatalf("register 后应在线且已批准: %+v ok=%v", a, ok)
	}

	// agent 侧脚本：读到 task_run 请求帧后回一条失败结果（exit 42）
	go func() {
		frame, ferr := proto.Decode(client)
		if ferr != nil {
			return
		}
		_ = proto.Encode(client, &proto.Message{ID: frame.ID, Type: proto.MsgTaskResult,
			Payload: proto.MustPayload(map[string]any{"task_id": "adhoc", "ok": false, "exit_code": 42, "stdout": "", "stderr": "boom", "duration_ms": 1, "timed_out": false})})
	}()

	ok, exitCode, _, _, _, _, err := runAdhocOnAll(st, srv, "cmd", 5)
	if err == nil {
		t.Fatalf("部分失败必须带回失败原因（最后失败主机的错误），不得裸回 exit %d", exitCode) // RED on HEAD
	}
	if ok || exitCode == 0 {
		t.Fatalf("部分失败应为 ok=false 且 exit!=0: ok=%v exit=%d", ok, exitCode)
	}
}
