package sshgateway

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/httpapi"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
)

func newTestReader(buf int) (*inputReader, chan<- []byte) {
	ch := make(chan []byte, buf)
	return &inputReader{ch: ch}, ch
}

// 逐字节读必须按序吐出泵投递的所有内容，跨多个投递段也不乱序
func TestInputReaderReadByteWiseKeepsOrder(t *testing.T) {
	r, ch := newTestReader(8)
	ch <- []byte("ab")
	ch <- []byte("cd")

	got := make([]byte, 0, 4)
	one := make([]byte, 1)
	for i := 0; i < 4; i++ {
		n, err := r.Read(one)
		if err != nil || n != 1 {
			t.Fatalf("read #%d: n=%d err=%v", i, n, err)
		}
		got = append(got, one[0])
	}
	if string(got) != "abcd" {
		t.Fatalf("got %q, want %q", got, "abcd")
	}
}

// 菜单→终端交接：readLine 逐字节消费到行尾后，剩余按键必须整段交给转发侧（TakeOr），
// 不能丢（对应缺陷：粘贴 "1\rfoo\r" 时 "foo\r" 必须进终端）
func TestInputReaderHandoffKeepsPending(t *testing.T) {
	r, ch := newTestReader(8)
	ch <- []byte("1\rfoo\r")

	one := make([]byte, 1)
	for _, want := range []byte{'1', '\r'} {
		if _, err := r.Read(one); err != nil {
			t.Fatalf("read: %v", err)
		}
		if one[0] != want {
			t.Fatalf("read %q, want %q", one[0], want)
		}
	}

	never := make(chan struct{})
	data, ok := r.TakeOr(never)
	if !ok || string(data) != "foo\r" {
		t.Fatalf("TakeOr = %q,%v want %q,true", data, ok, "foo\r")
	}
}

// done 已关时 TakeOr 必须让位于退出且不消费数据：
// 滞留的按键由菜单侧 Read 继续消费——这是“回到菜单第一个按键被吞”缺陷的修复语义
func TestInputReaderTakeOrPrefersDoneAndKeepsData(t *testing.T) {
	r, ch := newTestReader(8)
	ch <- []byte("q\r")

	done := make(chan struct{})
	close(done)

	if data, ok := r.TakeOr(done); ok {
		t.Fatalf("TakeOr consumed %q after done closed", data)
	}

	// 数据必须仍在：菜单 readLine 能读到
	one := make([]byte, 1)
	if _, err := r.Read(one); err != nil || one[0] != 'q' {
		t.Fatalf("menu read = %q,%v want 'q',nil", one[0], err)
	}
}

// done 未关时 TakeOr 正常取数据转发；随后 done 关闭则退出
func TestInputReaderTakeOrDeliversThenStops(t *testing.T) {
	r, ch := newTestReader(8)
	done := make(chan struct{})

	ch <- []byte("ls\r")
	data, ok := r.TakeOr(done)
	if !ok || string(data) != "ls\r" {
		t.Fatalf("TakeOr = %q,%v want %q,true", data, ok, "ls\r")
	}

	close(done)
	if _, ok := r.TakeOr(done); ok {
		t.Fatal("TakeOr should stop after done closed")
	}
}

// 泵关闭（SSH 断开）：Read 返回 EOF，TakeOr 退出，Closed 置位
func TestInputReaderClosedAfterPumpExit(t *testing.T) {
	r, ch := newTestReader(8)
	close(ch)

	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read err = %v, want io.EOF", err)
	}
	never := make(chan struct{})
	if _, ok := r.TakeOr(never); ok {
		t.Fatal("TakeOr should report closed")
	}
	if !r.Closed() {
		t.Fatal("Closed() should be true")
	}
}

// Read 阻塞期间转发侧还回按键（还回的更早，应先于新投递返回）——
// 覆盖 Read 收到新数据后复查 pending 的排序路径
func TestInputReaderReadServesPushedBackFirst(t *testing.T) {
	r, ch := newTestReader(8)

	// Read 先阻塞（pending 空、通道无数据），随后“还回段”先到、泵投递后到：
	// Read 收到投递后必须复查 pending，先返回还回的旧按键
	got := make(chan byte, 2)
	go func() {
		one := make([]byte, 1)
		for i := 0; i < 2; i++ {
			if _, err := r.Read(one); err != nil {
				t.Errorf("read #%d: %v", i, err)
				return
			}
			got <- one[0]
		}
	}()
	time.Sleep(50 * time.Millisecond) // 等 Read 阻塞在 <-r.ch
	r.mu.Lock()
	r.pending = append(r.pending, 'x') // 模拟转发退出还回的更早按键
	r.mu.Unlock()
	ch <- []byte("y")

	if b := <-got; b != 'x' {
		t.Fatalf("first read = %q, want 'x'", b)
	}
	if b := <-got; b != 'y' {
		t.Fatalf("second read = %q, want 'y'", b)
	}
}

// 混合并发喂入+消费的冒烟：-race 下无数据竞争，总量不丢
func TestInputReaderConcurrentFeedConsume(t *testing.T) {
	r, ch := newTestReader(256)
	done := make(chan struct{})
	defer close(done)

	const total = 200
	go func() {
		for i := 0; i < total; i++ {
			ch <- []byte{byte('a' + i%26)}
		}
	}()

	got := 0
	for got < total {
		if got%2 == 0 {
			one := make([]byte, 1)
			n, err := r.Read(one)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			got += n
			continue
		}
		data, ok := r.TakeOr(done)
		if !ok {
			t.Fatal("TakeOr stopped early")
		}
		got += len(data)
	}
	_ = got
}

// 阻塞读在泵关闭后必须及时返回，不能卡死菜单
func TestInputReaderBlockedReadUnblocksOnClose(t *testing.T) {
	r, ch := newTestReader(8)
	errC := make(chan error, 1)
	go func() {
		_, err := r.Read(make([]byte, 1))
		errC <- err
	}()
	close(ch)
	select {
	case err := <-errC:
		if err != io.EOF {
			t.Fatalf("err = %v, want io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked Read did not return after pump close")
	}
}

// TestPaginateAgentsFallsBackOnExactBoundary 分页越界回退：
// 21 台翻到第 2 页（page=1）后主机缩到恰好 20 台，起点 start==len(agents)，
// 旧判定 `start > len` 不重置——菜单卡在"第 2/1 页"的空白页且按 l 刷新不恢复；
// 回退判定必须是 >=。
func TestPaginateAgentsFallsBackOnExactBoundary(t *testing.T) {
	mk := func(n int) []*store.Agent {
		out := make([]*store.Agent, n)
		for i := range out {
			out[i] = &store.Agent{AgentID: string(rune('a' + i))}
		}
		return out
	}

	// 核心回归：start == len(agents) 恰好越界（21 台第 2 页 → 缩到 20 台）
	got, page, totalPages := paginateAgents(mk(20), 1, 20)
	if page != 0 || totalPages != 1 || len(got) != 20 {
		t.Fatalf("恰好越界未回退第 0 页: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 常规翻页不受影响：21 台第 2 页 → 1 台
	got, page, totalPages = paginateAgents(mk(21), 1, 20)
	if page != 1 || totalPages != 2 || len(got) != 1 {
		t.Fatalf("常规第 2 页错误: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 深越界（page 远超总页数）
	got, page, totalPages = paginateAgents(mk(5), 3, 20)
	if page != 0 || totalPages != 1 || len(got) != 5 {
		t.Fatalf("深越界未回退: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 空列表 & 第 0 页
	got, page, totalPages = paginateAgents(nil, 0, 20)
	if page != 0 || totalPages != 1 || len(got) != 0 {
		t.Fatalf("空列表错误: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 45 台第 3 页 → 5 台
	got, page, totalPages = paginateAgents(mk(45), 2, 20)
	if page != 2 || totalPages != 3 || len(got) != 5 {
		t.Fatalf("45 台第 3 页错误: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}
}

// TestSSHGatewayHostListScopedToGrants 跳板机主机列表必须按机器级授权过滤。
// 此前网关认证通过即列出全部在线主机且连接不做任何权限校验——无任何授权
// 的账户经 :2222 也能看到并打开所有主机终端，而网页终端入口按
// requirePerm(PermTerminal, agentID) 机器级校验。列表必须与网页同口径。
func TestSSHGatewayHostListScopedToGrants(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	// auth.NewManager 自动创建 admin（RoleAdmin），无需显式建
	if err := authMgr.CreateAccount("scoped-op", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	// 仅授权 hostA 的终端权限
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "scoped-op",
		Permissions: []string{perms.PermTerminal},
		Scope:       perms.MachineScope{Agents: []string{"hostA"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	st := store.New(t.TempDir())
	st.Register(&store.Agent{AgentID: "hostA", Hostname: "hostA", IP: "10.0.0.1", Online: true, Approval: "approved"})
	st.Register(&store.Agent{AgentID: "hostB", Hostname: "hostB", IP: "10.0.0.2", Online: true, Approval: "approved"})

	ids := func(agents []*store.Agent) []string {
		var out []string
		for _, a := range agents {
			out = append(out, a.AgentID)
		}
		return out
	}

	// 受限用户：主机列表只含授权主机（越权主机不可见）
	gw := New(st, authMgr, nil, permsMgr)
	got := ids(gw.onlineAgentsFor("scoped-op", auth.RoleOperator))
	if len(got) != 1 || got[0] != "hostA" {
		t.Fatalf("scoped-op 的主机列表应只含授权主机 hostA，实际: %v", got)
	}
	// admin：不受限
	got = ids(gw.onlineAgentsFor("admin", auth.RoleAdmin))
	if len(got) != 2 {
		t.Fatalf("admin 的主机列表应含全部在线主机，实际: %v", got)
	}
	// perms 未接入（nil）：保持旧的全放行行为
	gwNoPerms := New(st, authMgr, nil, nil)
	if got = ids(gwNoPerms.onlineAgentsFor("scoped-op", auth.RoleOperator)); len(got) != 2 {
		t.Fatalf("未接入权限系统时应保持全放行，实际: %v", got)
	}
}

// TestSSHGatewayCanTerminalMatrix canTerminal 与网页 hasPerm(PermTerminal)
// 同口径：admin 全权；显式授权用户严格机器级；无授权用户 L2 默认拒绝。
func TestSSHGatewayCanTerminalMatrix(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("nogrants", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	// scoped-op 必须有真实账户：canTerminal 逐次复核账户状态（r634），
	// 生产不变量是跳板机用户必为已认证的真实账户
	if err := authMgr.CreateAccount("scoped-op", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount(scoped-op): %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "scoped-op",
		Permissions: []string{perms.PermTerminal},
		Scope:       perms.MachineScope{Agents: []string{"hostA"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	st := store.New(t.TempDir())
	gw := New(st, authMgr, nil, permsMgr)

	if !gw.canTerminal("scoped-op", auth.RoleOperator, "hostA") {
		t.Fatal("授权范围内主机 canTerminal 应为 true")
	}
	if gw.canTerminal("scoped-op", auth.RoleOperator, "hostB") {
		t.Fatal("授权范围外主机 canTerminal 应为 false")
	}
	if !gw.canTerminal("admin", auth.RoleAdmin, "hostB") {
		t.Fatal("admin canTerminal 应为 true")
	}
	if gw.canTerminal("nogrants", auth.RoleOperator, "hostA") {
		t.Fatal("无授权用户的 PermTerminal 应默认拒绝（L2）")
	}
	gwNoPerms := New(st, authMgr, nil, nil)
	if !gwNoPerms.canTerminal("nogrants", auth.RoleOperator, "hostA") {
		t.Fatal("未接入权限系统时应保持全放行")
	}
}

// fakeTermConn 满足 httpapi.agentTermConn 接口的最小替身（不触网）。
type fakeTermConn struct{ id string }

func (f *fakeTermConn) SendNoWait(msgType, sessionID string, payload any) error { return nil }
func (f *fakeTermConn) CloseTerm(sessionID string)                              {}
func (f *fakeTermConn) AgentID() string                                         { return f.id }

// TestResumeSuspendedExactOwnerMatch 恢复挂起会话的 owner 匹配必须精确：
// 此前的"后缀==用户名"+EqualFold 匹配——用户名允许含冒号（CreateAccount
// 只校验长度）且大小写敏感（accounts map key）——用户 bob 能匹配
// ssh:alice:bob / sess:BOB 的挂起会话，直接接管他人存活终端。
// 同文件 listSuspendedUnified / deleteSuspended 一直是精确匹配。
func TestResumeSuspendedExactOwnerMatch(t *testing.T) {
	reg := httpapi.GetTermRegistry()

	add := func(id, owner string) {
		reg.Add(httpapi.NewTermSessionForSuspend(id, "a1", owner, "", &fakeTermConn{id: "a1"}, nil))
	}
	remove := func(id string) { reg.Remove(id) }

	// 冒号用户与大小写变体的挂起会话（受害者的会话）
	add("t-ssh-alicebob", "ssh:alice:bob")
	add("t-sess-BOB", "sess:BOB")
	defer func() {
		remove("t-ssh-alicebob")
		remove("t-sess-BOB")
	}()

	s := &Server{}
	// 攻击者 bob：两种受害会话都不得命中
	sess := &Session{user: "bob"}
	if got := s.resumeSuspended(sess, "t-ssh-alicebob", ""); got != "" {
		t.Fatalf("bob 不应能恢复 ssh:alice:bob 的会话（后缀匹配越权），命中 %q", got)
	}
	if got := s.resumeSuspended(sess, "t-sess-BOB", ""); got != "" {
		t.Fatalf("bob 不应能恢复 sess:BOB 的会话（大小写越权），命中 %q", got)
	}

	// 真正的属主：精确三形态可恢复
	ownerSess := &Session{user: "alice:bob"}
	if got := s.resumeSuspended(ownerSess, "t-ssh-alicebob", ""); got != "t-ssh-alicebob" {
		t.Fatalf("属主 alice:bob 应能恢复自己的会话，实际 %q", got)
	}
	bobUpper := &Session{user: "BOB"}
	if got := s.resumeSuspended(bobUpper, "t-sess-BOB", ""); got != "t-sess-BOB" {
		t.Fatalf("属主 BOB 应能恢复自己的网页会话，实际 %q", got)
	}
}

// TestResumeSuspendedOnlySuspendedNewest resume <agent_id> 必须只在挂起会话中
// 挑选，且取创建时间最新的一条（与 listSuspendedUnified 菜单倒序一致）：
// 此前首个 owner 命中即返回——不滤 suspended（可接管同 owner 的活动终端，
// 菜单里根本看不到它），同 agent 多条挂起时命中的是 map 遍历次序靠前的
// 一条（随机），与菜单序号恢复指向的会话不一致。
func TestResumeSuspendedOnlySuspendedNewest(t *testing.T) {
	reg := httpapi.GetTermRegistry()
	add := func(id string, created time.Time, suspended bool) {
		ts := httpapi.NewTermSessionForSuspend(id, "a2", "ssh:dave", "rmk-"+id, &fakeTermConn{id: "a2"}, nil)
		ts.CreatedAt = created
		if !suspended {
			ts.SetSuspended(false)
		}
		reg.Add(ts)
	}
	remove := func(id string) { reg.Remove(id) }

	base := time.Now().Add(-3 * time.Hour)
	add("t-live", base.Add(3*time.Hour), false) // 最新的活动终端：不是 resume 的对象
	defer remove("t-live")
	add("t-old", base, true)
	defer remove("t-old")
	add("t-new", base.Add(1*time.Hour), true) // 最新挂起
	defer remove("t-new")

	s := &Server{}
	sess := &Session{user: "dave"}
	got := s.resumeSuspended(sess, "a2", "")
	if got != "t-new" {
		t.Fatalf("resume <agent_id> 应取最新挂起会话 t-new（活动终端 t-live 不得命中），实际 %q", got)
	}
	if sess.termSess != "t-new" || sess.agentID != "a2" || sess.remark != "rmk-t-new" {
		t.Fatalf("接管后会话状态错误: termSess=%q agentID=%q remark=%q", sess.termSess, sess.agentID, sess.remark)
	}
	// 指定活动会话 id 也不得接管（与菜单 resume <序号> 同口径：只恢复挂起）
	got = s.resumeSuspended(sess, "t-live", "")
	if got != "" {
		t.Fatalf("resume 指定活动会话 id 也不得接管，命中 %q", got)
	}
}

// TestDeleteSuspendedExactOwnerMatch 删除挂起会话的 owner 匹配必须精确：
// 用户名允许含冒号（CreateAccount 只校验长度）——此前 ListByOwner("ssh:dave")
// 的前缀匹配同样命中 "ssh:dave:evil" 的会话，dave 凭 session_id 即可删除
// 他人挂起会话；裸 user 形态的会话则两轮前缀循环都漏删（菜单列出、
// 序号删除报「无该挂起会话」）。与 listSuspendedUnified / resumeSuspended
// 同口径：三形态精确匹配。
func TestDeleteSuspendedExactOwnerMatch(t *testing.T) {
	reg := httpapi.GetTermRegistry()
	add := func(id, owner string) {
		reg.Add(httpapi.NewTermSessionForSuspend(id, "", owner, "", nil, nil))
	}
	remove := func(id string) { reg.Remove(id) }

	// 冒号用户名的受害会话：dave 不得命中（agentID 留空——不触达 agentSrv）
	add("t-v-ssh", "ssh:dave:evil")
	defer remove("t-v-ssh")
	add("t-v-sess", "sess:dave:evil")
	defer remove("t-v-sess")

	s := &Server{}
	if s.deleteSuspended("dave", "t-v-ssh") {
		t.Fatal("dave 不应能删除 ssh:dave:evil 的会话（前缀匹配越权）")
	}
	if reg.Session("t-v-ssh") == nil {
		t.Fatal("越权删除不得真的移除会话")
	}
	if s.deleteSuspended("dave", "t-v-sess") {
		t.Fatal("dave 不应能删除 sess:dave:evil 的会话（前缀匹配越权）")
	}

	// 属主三形态均可删
	add("t-o-bare", "dave")
	if !s.deleteSuspended("dave", "t-o-bare") {
		t.Fatal("属主应能删除裸 user 形态的会话（此前两轮前缀循环都漏删）")
	}
	add("t-o-ssh", "ssh:dave")
	if !s.deleteSuspended("dave", "t-o-ssh") {
		t.Fatal("属主应能删除 ssh: 形态的会话")
	}
	add("t-o-sess", "sess:dave")
	if !s.deleteSuspended("dave", "t-o-sess") {
		t.Fatal("属主应能删除 sess: 形态的会话")
	}
}

// TestSuspendedMenuMarksWebSource 挂起会话菜单的来源标记：
// 网页创建的会话 owner 是裸用户名（usernameOf），SSH 网关注册的带
// ssh: 前缀。此前来源按 sess: 前缀判定「网页」——没有任何流程会注册
// sess: owner，该分支永不触发，网页挂起会话一律错标成「SSH」来源。
func TestSuspendedMenuMarksWebSource(t *testing.T) {
	reg := httpapi.GetTermRegistry()
	reg.Add(httpapi.NewTermSessionForSuspend("t-menu-web", "a1", "dave", "web-remark", nil, nil))
	defer reg.Remove("t-menu-web")
	reg.Add(httpapi.NewTermSessionForSuspend("t-menu-ssh", "a2", "ssh:dave", "ssh-remark", nil, nil))
	defer reg.Remove("t-menu-ssh")

	s := &Server{agentSrv: agentconn.NewServer(nil, "")}
	var buf bytes.Buffer
	s.showHostListPaged(&buf, "dave", nil, 0, 1, 0)
	out := buf.String()

	for _, line := range strings.Split(out, "\r\n") {
		if strings.Contains(line, "web-remark") && !strings.Contains(line, "网页") {
			t.Fatalf("网页创建的挂起会话应标记来源为「网页」，实际: %q", line)
		}
		if strings.Contains(line, "ssh-remark") && !strings.Contains(line, "SSH") {
			t.Fatalf("SSH 网关注册的挂起会话应标记来源为「SSH」，实际: %q", line)
		}
	}
	if !strings.Contains(out, "web-remark") || !strings.Contains(out, "ssh-remark") {
		t.Fatalf("两个种子会话都应出现在菜单输出中\n%s", out)
	}
}

// TestHandleConnClosesStalledPreAuthConn 预认证阶段必须有时限：未认证
// 连接连上后一字节不发，goroutine 与 fd 会被无限期钉死（循环拨号
// :2222 即可耗尽进程级 fd/内存——跳板机与 web 服务同进程）。与
// agentconn.Handle 在 Decode 前设 30s deadline 同纪律；本测试把
// preAuthDeadline 覆写到 100ms 加速。
func TestHandleConnClosesStalledPreAuthConn(t *testing.T) {
	old := preAuthDeadline
	preAuthDeadline = 100 * time.Millisecond
	defer func() { preAuthDeadline = old }()

	srv := New(nil, nil, nil, nil)
	keyPath := filepath.Join(t.TempDir(), "hostkey")
	if err := srv.Start("127.0.0.1:0", keyPath); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// 服务端握手先发版本行：读到即证明 handleConn 已接起本连接
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("读取服务端版本行失败: n=%d err=%v", n, err)
	}
	if !strings.HasPrefix(string(buf[:n]), "SSH-2.0-") {
		t.Fatalf("版本行异常: %q", buf[:n])
	}
	// 清除客户端读时限：停滞阶段只由服务端关闭或 3s 兜底判负
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		one := make([]byte, 16)
		_, rerr := conn.Read(one)
		errCh <- rerr
	}()
	select {
	case rerr := <-errCh:
		if rerr == nil {
			t.Fatal("预期服务端关闭停滞连接，实际仍在读")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("服务端未在时限内关闭停滞的预认证连接（goroutine/fd 被无限钉死）")
	}
}

// TestCanTerminalRechecksAccountStatus 既有 SSH 会话的终端授权必须逐次
// 复核账户状态与当前角色：SSH 会话的 role 是认证时刻的快照，而 auth 侧
// 踢会话（禁用/删除/降级/重置密码 kickSessionsLocked）只作用于 web 会话
// ——跳板机连接没有踢线通道。若 canTerminal 仍信快照，管理员在会话进行
// 中禁用账户或降级角色后，该 SSH 连接能继续开终端到自然断开（网页侧
// requirePerm 经 Verify 查踢是即时生效的，此处补齐同口径）。
// 缺陷树：快照 role=admin → admin 分支直接放行 → 两处 RED。
func TestCanTerminalRechecksAccountStatus(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("victim", "passwd123", auth.RoleAdmin, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	// 降级后的合法授权：viewer + hostA 终端授权（降级腿用）
	if err := permsMgr.UpsertGrant(&perms.Grant{
		Username:    "victim",
		Permissions: []string{perms.PermTerminal},
		Scope:       perms.MachineScope{Agents: []string{"hostA"}},
	}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	gw := New(nil, authMgr, nil, permsMgr)

	// 基线：启用中的 admin 会话（认证快照=当前角色）→ 放行
	if !gw.canTerminal("victim", auth.RoleAdmin, "hostA") {
		t.Fatalf("启用 admin 的既有会话应可开终端")
	}

	// 会话进行中管理员禁用账户：web 会话被踢，SSH 侧无踢线通道——
	// 授权判定必须即时拒绝
	disabled := true
	if err := authMgr.UpdateAccount("victim", nil, &disabled, "", "test"); err != nil {
		t.Fatalf("禁用账户失败: %v", err)
	}
	if gw.canTerminal("victim", auth.RoleAdmin, "hostA") {
		t.Fatalf("被禁用账户的既有 SSH 会话不得再开终端") // RED on HEAD
	}

	// 重新启用并降级为 viewer（会话快照仍是 admin）：admin 身份不再
	// 成立，按授权判定——hostA 在授权范围内 → 放行；hostB 范围外 → 拒绝
	enabled := false
	viewer := auth.RoleViewer
	if err := authMgr.UpdateAccount("victim", &viewer, &enabled, "", "test"); err != nil {
		t.Fatalf("降级启用失败: %v", err)
	}
	if !gw.canTerminal("victim", auth.RoleAdmin, "hostA") {
		t.Fatalf("降级后按 viewer 授权判定，hostA 在范围内应放行")
	}
	if gw.canTerminal("victim", auth.RoleAdmin, "hostB") {
		t.Fatalf("降级后 hostB 在授权范围外，认证时的 admin 快照不得再放行") // RED on HEAD
	}
}
