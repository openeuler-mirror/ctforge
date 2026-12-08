package httpapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/portfwd"
	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// newPortfwdTestServer 端口转发越权测试的最小构造：真实 agentconn +
// 真实 portfwd 管理器（假 agent 脚本应答 pf_open），perms 授权 op1 仅
// h1、op2 仅 h2。
func newPortfwdTestServer(t *testing.T) (*Server, *auth.Session, *auth.Session, net.Conn) {
	t.Helper()
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "pf-h1", MachineID: "mid-1",
		Approval: "approved", BoundServerID: "srv-pf", Hostname: "h1"})
	st.Register(&store.Agent{AgentID: "pf-h2", MachineID: "mid-2",
		Approval: "approved", BoundServerID: "srv-pf", Hostname: "h2"})
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "op1",
		Permissions: []string{perms.PermPortForward},
		Scope:       perms.MachineScope{Agents: []string{"pf-h1"}},
	}); err != nil {
		t.Fatalf("UpsertGrant op1: %v", err)
	}
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "op2",
		Permissions: []string{perms.PermPortForward},
		Scope:       perms.MachineScope{Agents: []string{"pf-h2"}},
	}); err != nil {
		t.Fatalf("UpsertGrant op2: %v", err)
	}

	ag := agentconn.NewServer(st, "")
	ag.SetIdentity("srv-pf", "test", "127.0.0.1", 9000)
	ag.SetSettings(store.NewSettings(""))
	s := &Server{st: st, auth: authMgr, perms: permsMgr,
		agent: ag, pf: portfwd.NewManager(ag)}

	// 假 agent pf-h1 上线：应答 pf_open（按请求 ID 回 ack）
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		ag.Handle(server)
		server.Close()
	}()
	reg := &proto.Message{ID: "reg-1", Type: proto.MsgRegister,
		Payload: proto.MustPayload(proto.RegisterPayload{AgentID: "pf-h1", Hostname: "h1", IP: "10.0.0.1"})}
	if err := proto.Encode(client, reg); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if ack, err := proto.Decode(client); err != nil || ack.Type != proto.MsgAck {
		t.Fatalf("register 未确认: %v %v", ack, err)
	}
	go func() {
		for {
			m, err := proto.Decode(client)
			if err != nil {
				return
			}
			if m.Type != proto.MsgPortForwardOpen {
				continue
			}
			reply := &proto.Message{ID: m.ID, Type: proto.MsgAck,
				Payload: proto.MustPayload(proto.AckPayload{OK: true, Message: "ok"})}
			_ = proto.Encode(client, reply)
		}
	}()

	return s,
		&auth.Session{Username: "op1", Role: auth.RoleOperator},
		&auth.Session{Username: "op2", Role: auth.RoleOperator},
		client
}

func doPortfwdPost(s *Server, sess *auth.Session, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/portforwards", strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handlePortForwards(rec, req)
	return rec
}

func doPortfwdDelete(s *Server, sess *auth.Session, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodDelete, "/api/portforwards/"+id, nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handlePortForwardByID(rec, req)
	return rec
}

// TestPortfwdBindsMachineScope 端口转发按机器范围绑定授权：
// create 的空目标 hasPerm（任意 scope 有授权即过）曾被当作全部校验，
// 仅被授权 h1 的用户可对 h2 建转发（打通到越权主机的网络服务）；
// delete 同样只查空目标，任何持权用户可删除他人在别的主机上的转发。
func TestPortfwdBindsMachineScope(t *testing.T) {
	s, op1, op2, _ := newPortfwdTestServer(t)

	// op1 越权对 h2 建转发：必须 403，不得触碰 agent
	rec := doPortfwdPost(s, op1, `{"agent_id":"pf-h2","local_port":3306,"target_port":13306}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("范围外主机建转发应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op1 对范围内 h1 建转发：放行（真实创建成功）
	rec = doPortfwdPost(s, op1, `{"agent_id":"pf-h1","local_port":3306,"target_port":13307}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("范围内主机建转发应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data portfwd.Forward `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析创建响应: %v", err)
	}
	fwd := resp.Data
	if fwd.ID == "" {
		t.Fatalf("创建响应缺少转发 ID: %s", rec.Body.String())
	}
	t.Cleanup(func() { _ = s.pf.Close(fwd.ID) })

	// op2（授权范围仅 h2）删除 op1 在 h1 上的转发：必须 403
	rec = doPortfwdDelete(s, op2, fwd.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("范围外主机删转发应 403，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// op1 删除自己的转发：放行
	rec = doPortfwdDelete(s, op1, fwd.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("范围内主机删转发应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// TestPortfwdDuplicateIDRejected 自带重复 id 的创建必须被拒绝：
// Create 此前对已存在 id 直接覆盖 map 槽位——旧转发成幽灵（listener
// 永不关闭、acceptLoop 永活），而 List/Close/CloseByAgent 全只看 map，
// 覆盖后旧条目不可见不可达，进程重启前无法清理。持权用户可借管理员
// "关闭"可见转发之机保留一条仍在转发的幽灵隧道。
func TestPortfwdDuplicateIDRejected(t *testing.T) {
	s, op1, _, _ := newPortfwdTestServer(t)

	// 首建：固定 id
	rec := doPortfwdPost(s, op1, `{"id":"pf-dup-1","agent_id":"pf-h1","local_port":3306,"target_port":13310}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("首次创建应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	t.Cleanup(func() { _ = s.pf.Close("pf-dup-1") })

	// 复用同 id 二建（不同端口）：必须拒绝，不得覆盖
	rec = doPortfwdPost(s, op1, `{"id":"pf-dup-1","agent_id":"pf-h1","local_port":3306,"target_port":13311}`)
	if rec.Code == http.StatusOK {
		t.Fatal("重复 id 的创建被放行——原转发已被覆盖成幽灵")
	}

	// 原转发必须原样健在：List 里的 target_port 仍是 13310
	found := false
	for _, fw := range s.pf.List() {
		if fw.ID != "pf-dup-1" {
			continue
		}
		found = true
		if fw.TargetPort != 13310 {
			t.Fatalf("原转发被二建覆盖: %+v", fw)
		}
	}
	if !found {
		t.Fatal("原转发在 List 中消失")
	}
}
