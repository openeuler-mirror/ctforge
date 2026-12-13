package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/rules"
	"ctforge/server/internal/store"
)

// TestHandlerCapsRequestBody /api 请求体必须有统一上限。handler 层 46 处
// json.Decoder 只有 4 处自带 MaxBytesReader，其余（含未认证的登录接口）
// 对请求体无限制：匿名客户端用一个超过上限的 JSON 字符串值即可让
// Decode 无界分配内存。可观测差异＝登录接口对 9MB 体的响应——HEAD 完整
// 吞掉 9MB 走到验证码一步（code=40103 验证码错误），修复树在 8MB 处拒收
// （code=40001 invalid body）。
func TestHandlerCapsRequestBody(t *testing.T) {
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
	s := New(Deps{
		Store:   store.New(dir),
		Auth:    authMgr,
		Perms:   permsMgr,
		Rules:   rm,
		DataDir: dir,
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// 9MB 的 username：值在 8MB 限内不可能完成，Decode 必然中途失败
	body := fmt.Sprintf(`{"username":%q,"password":"x"}`, strings.Repeat("a", 9<<20))
	resp, err := http.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Code int `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Code != 40001 {
		t.Fatalf("9MB 请求体被完整解码放行（响应 code=%d，走到验证码一步）：匿名客户端即可用超大 JSON 无界分配内存", out.Code) // RED on HEAD
	}

	// 非回归：上限内的正常登录请求照常走到验证码校验
	small, err := http.Post(ts.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"u","password":"p"}`))
	if err != nil {
		t.Fatalf("post small: %v", err)
	}
	defer small.Body.Close()
	var out2 struct {
		Code int `json:"code"`
	}
	if err := json.NewDecoder(small.Body).Decode(&out2); err != nil {
		t.Fatalf("decode small response: %v", err)
	}
	if out2.Code != 40103 {
		t.Fatalf("上限内的正常登录请求应照常走到验证码校验（40103），实际 code=%d", out2.Code) // both trees
	}
}
