package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/agentconn"
	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

// TestCtforgeSubValidation 验证 ctforge 子命令校验逻辑
func TestCtforgeSubValidation(t *testing.T) {
	validSubs := []string{"lsmod", "status", "insmod", "rmmod", "mod", "show", "events", "ttl", "logs", "eventlog"}
	for _, sub := range validSubs {
		if !isValidCtforgeSub(sub) {
			t.Errorf("expected %s to be valid", sub)
		}
	}
	invalidSubs := []string{"", "exec", "shell", "eval", "lsmod; rm -rf /"}
	for _, sub := range invalidSubs {
		if isValidCtforgeSub(sub) {
			t.Errorf("expected %s to be invalid", sub)
		}
	}
}

// isValidCtforgeSub 与 ctforge.go 中的 switch case 保持同步
func isValidCtforgeSub(sub string) bool {
	switch sub {
	case "lsmod", "status", "insmod", "rmmod", "mod", "show", "events", "ttl", "logs", "eventlog":
		return true
	default:
		return false
	}
}

// TestCtforgeRequestParsing 验证请求体解析
func TestCtforgeRequestParsing(t *testing.T) {
	// 空请求
	req := ctforgeRequest{}
	if req.Module != "" {
		t.Errorf("expected empty module, got %s", req.Module)
	}

	// 有 module
	req = ctforgeRequest{Module: "firewall", Subcmd: "stats"}
	if req.Module != "firewall" {
		t.Errorf("expected module=firewall, got %s", req.Module)
	}
	if req.Subcmd != "stats" {
		t.Errorf("expected subcmd=stats, got %s", req.Subcmd)
	}
}

// TestCtforgeEventRecordParsing 验证事件 JSONL 三类记录的解析：
// eBPF v1 结构化（ev）、elf 子进程事件（elf）、legacy 字符串（msg）。
// eventlog 把整行作为 RawMessage 透传，这里的解析只服务 module 过滤
// 与 ts 健全性检查，任何一类记录不得让另一类消失。
func TestCtforgeEventRecordParsing(t *testing.T) {
	lines := []string{
		`{"ts":"2026-12-02T10:00:00","module":"auditfile","ev":{"ver":1,"type":3,"action":"deny"}}`,
		`{"ts":"2026-12-02T10:00:01","module":"gosample","elf":{"kind":"data","remote":"10.0.0.1:1234","line":"hello"}}`,
		`{"ts":"2026-12-02T10:00:02","module":"legacymod","msg":"denied open /etc/shadow"}`,
	}
	var elfSeen, evSeen, msgSeen bool
	for _, line := range lines {
		var rec ctforgeEventRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("record does not parse: %v (%s)", err, line)
		}
		if rec.Ts == "" || rec.Module == "" {
			t.Fatalf("ts/module missing: %s", line)
		}
		switch rec.Module {
		case "gosample":
			elfSeen = len(rec.Elf) > 0
			if len(rec.Ev) > 0 {
				t.Error("elf record carries an ev field")
			}
		case "auditfile":
			evSeen = len(rec.Ev) > 0
		case "legacymod":
			msgSeen = rec.Msg != ""
		}
	}
	if !elfSeen || !evSeen || !msgSeen {
		t.Fatalf("record classes lost: elf=%v ev=%v msg=%v", elfSeen, evSeen, msgSeen)
	}
}

// TestCtforgeModuleIdent 验证 eventlog 模块名标识符校验
func TestCtforgeModuleIdent(t *testing.T) {
	valid := []string{"auditfile", "ban_open", "Ban0", "antiko", "my-mod", "a-b_c9"}
	for _, m := range valid {
		if !isCtforgeModuleIdent(m) {
			t.Errorf("expected %s to be valid", m)
		}
	}
	invalid := []string{"", "a b", "a;b", "a/b", "../../etc", "a$(x)", "a\nb",
		strings.Repeat("a", 65)} // daemon 名字可长，服务端 64 封顶（同口径注释）
	for _, m := range invalid {
		if isCtforgeModuleIdent(m) {
			t.Errorf("expected %q to be invalid", m)
		}
	}
}

// TestCtforgeRejectsDirtyModuleNamesServerSide insmod/rmmod/mod 的模块名在
// 服务端就要过 daemon 同口径白名单（[A-Za-z0-9_-]）：daemon 侧签名门是最终
// 边界，但垃圾名（路径穿越/超长/特殊字符）不应烧一次 20s 超时的 agent RPC
// 往返。可观测差异＝对一台离线 agent 发脏模块名的响应码——HEAD 上请求被
// 放行到在线探测（code=50201 agent offline），修复树在服务端拒绝
// （code=40005 invalid module name）。mod 的 subcmd 同理：agent 侧是 512
// 缓冲区静默截断（util.c ctc_json_get_string 的 n+1<buflen），服务端显式
// 拒绝比静默截断可预期。连字符用例钉字符集对齐：daemon 允许连字符模块名
// （payload.c do_one_insmod_impl 白名单 [A-Za-z0-9_-]），服务端旧
// isCtforgeModuleIdent 漏了 '-'，连字符模块名的 eventlog 过滤被 40004 误拒。
func TestCtforgeRejectsDirtyModuleNamesServerSide(t *testing.T) {
	dir := t.TempDir()
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(dir, "perms.json"))
	if err != nil {
		t.Fatalf("perms: %v", err)
	}
	rm, err := rules.NewManager(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	st := store.New(dir)
	s := New(Deps{
		Store:   st,
		Agent:   agentconn.NewServer(st, "test-token"),
		Auth:    authMgr,
		Perms:   permsMgr,
		Rules:   rm,
		DataDir: dir,
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	if err := authMgr.CreateAccount("tadmin", "pw-admin", auth.RoleAdmin, "", "test"); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	sess, err := authMgr.Login("tadmin", "pw-admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	post := func(path, body string) int {
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+sess.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		defer resp.Body.Close()
		var out struct {
			Code int `json:"code"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode response for %s: %v", path, err)
		}
		return out.Code
	}

	// insmod 脏模块名（路径穿越）：服务端拒绝，不烧 agent RPC 往返
	if c := post("/api/agents/offline-1/ctforge/insmod", `{"module":"../evil"}`); c != 40005 {
		t.Fatalf("insmod 脏模块名应在服务端拒绝（40005），实际 code=%d——旧树该请求被放行到 agent 在线探测（50201），垃圾名白烧一次 20s 超时的 RPC 往返", c) // RED on HEAD
	}
	// rmmod 脏模块名（shell 元字符）同门
	if c := post("/api/agents/offline-1/ctforge/rmmod", `{"module":"a;b"}`); c != 40005 {
		t.Fatalf("rmmod 脏模块名应在服务端拒绝（40005），实际 code=%d", c) // RED on HEAD
	}
	// mod 超长 subcmd：agent 侧 512 缓冲区静默截断，服务端必须显式拒绝
	if c := post("/api/agents/offline-1/ctforge/mod",
		`{"module":"auditproc","subcmd":"`+strings.Repeat("u", 600)+`"}`); c != 40005 {
		t.Fatalf("mod 超长 subcmd 应在服务端拒绝（40005），实际 code=%d——旧树上被静默截断后发往 agent（50201）", c) // RED on HEAD
	}
	// 超长模块名（>64）同门
	if c := post("/api/agents/offline-1/ctforge/insmod",
		`{"module":"`+strings.Repeat("m", 65)+`"}`); c != 40005 {
		t.Fatalf("超长模块名应在服务端拒绝（40005），实际 code=%d", c) // RED on HEAD
	}

	// 非回归：合法标识符模块照常走到 agent 在线探测（两树同 50201）
	if c := post("/api/agents/offline-1/ctforge/insmod", `{"module":"auditproc"}`); c != 50201 {
		t.Fatalf("合法模块名应照常走到 agent 在线探测（50201），实际 code=%d", c) // both trees
	}
	// 非回归＋字符集对齐：daemon 允许连字符模块名，修复树的门不得过拒
	// （HEAD 无门照常 50201；若门用了旧漏 '-' 的 isCtforgeModuleIdent 会 40005）
	if c := post("/api/agents/offline-1/ctforge/insmod", `{"module":"my-mod"}`); c != 50201 {
		t.Fatalf("连字符模块名（daemon 白名单允许）应照常走到 agent 在线探测（50201），实际 code=%d", c) // both trees on HEAD, pins the fixed gate
	}
	// 字符集对齐：eventlog 过滤参数带连字符不再被 40004 误拒
	if c := post("/api/agents/offline-1/ctforge/eventlog", `{"module":"my-mod"}`); c != 50201 {
		t.Fatalf("eventlog 连字符模块名应照常走到 agent 在线探测（50201），实际 code=%d——旧 isCtforgeModuleIdent 漏 '-'，与 daemon 白名单口径不一致", c) // RED on HEAD
	}
}
