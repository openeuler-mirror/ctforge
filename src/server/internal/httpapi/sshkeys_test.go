package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
)

// 真实生成的公钥样本（ssh-keygen 产物）
const (
	ecdsaPubKey   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHqpJ062DbTjylLmR7G1CeQLFf2NBFRrmLA13+8EWKsIvbOKW+/ZvNhGJ0vbQvaBcgkNYUcgHLnO7tTDMsweDEo= ops1@host"
	ed25519PubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA145p7oQLdw3U7PLrRotFmE7E7GoUUfuLI0RrTiItVR ops1@host"
)

// TestMySSHKeysAcceptsAllKeyTypes 公钥上传校验不得拒绝合法钥类型。
// 此前只查 "ssh-" 前缀：ecdsa-sha2-* 与 sk-*（FIDO2）公钥被拒之门外
// （注释却声称接受 ecdsa），而 sshgateway 的 PublicKeyCallback 按密钥
// blob 匹配、x/crypto/ssh 全类型支持——上传侧卡死了网关本身支持的
// 合法钥。用 ssh.ParseAuthorizedKey 解析校验：合法钥放行，垃圾钥
// （"ssh-rsa 随便什么"——旧校验反而放行的废钥）拒绝。
func TestMySSHKeysAcceptsAllKeyTypes(t *testing.T) {
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("ops1", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	s := &Server{auth: authMgr}
	sess := &auth.Session{Username: "ops1", Role: auth.RoleOperator}
	newReq := func(keys ...string) *http.Request {
		body, _ := json.Marshal(map[string]any{"keys": keys})
		req := httptest.NewRequest(http.MethodPut, "/api/me/ssh-keys", strings.NewReader(string(body)))
		return req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	}

	// 合法钥：ed25519 + ecdsa（旧校验拒绝 ecdsa——缺陷所在；
	// sk-*/其他 authorized_keys 标准类型由 ParseAuthorizedKey 同一解析路径接受）
	rec := httptest.NewRecorder()
	s.handleMySSHKeys(rec, newReq(
		ed25519PubKey,
		ecdsaPubKey,
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("合法公钥（ed25519/ecdsa）应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	got := s.auth.GetSSHPublicKeys("ops1")
	if len(got) != 2 {
		t.Fatalf("应保存 2 把合法钥，实际 %d: %v", len(got), got)
	}
	// GET 回读一致
	getReq := httptest.NewRequest(http.MethodGet, "/api/me/ssh-keys", nil)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), ctxSession, sess))
	rec = httptest.NewRecorder()
	s.handleMySSHKeys(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，实际 %d", rec.Code)
	}

	// 垃圾钥："ssh-rsa 随便什么"——旧前缀校验放行的废钥
	rec = httptest.NewRecorder()
	s.handleMySSHKeys(rec, newReq("ssh-rsa definitely-not-base64!!! ops1@host"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("垃圾公钥应 400 拒绝，实际 %d", rec.Code)
	}
	// 保存失败不得落库（上一步成功的 2 把仍在）
	if n := len(s.auth.GetSSHPublicKeys("ops1")); n != 2 {
		t.Fatalf("失败上传不得改变已保存的钥匙数，实际 %d", n)
	}
}

// TestMySSHKeysSavedKeyAuthenticatesInGateway 端到端语义：上传的公钥
// 必须真的能被 sshgateway 的 PublicKeyCallback 认出来——按密钥 blob
// 匹配（FindAccountByPublicKey），与网关认证口径闭环。
func TestMySSHKeysSavedKeyAuthenticatesInGateway(t *testing.T) {
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := authMgr.CreateAccount("ops2", "passwd123", auth.RoleOperator, "", ""); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	s := &Server{auth: authMgr}
	sess := &auth.Session{Username: "ops2", Role: auth.RoleOperator}
	body, _ := json.Marshal(map[string]any{"keys": []string{ecdsaPubKey}})
	req := httptest.NewRequest(http.MethodPut, "/api/me/ssh-keys", strings.NewReader(string(body)))
	req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
	rec := httptest.NewRecorder()
	s.handleMySSHKeys(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ecdsa 公钥应能保存，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 与 sshgateway PublicKeyCallback 同口径：客户端呈现的钥经
	// key.Marshal() 后 base64 即公钥行里的第二列，按 blob 匹配账户
	blob := strings.Fields(ecdsaPubKey)[1]
	acct, ok := authMgr.FindAccountByPublicKey(blob)
	if !ok || acct.Username != "ops2" {
		t.Fatalf("保存的 ecdsa 公钥应能按 blob 匹配到 ops2（网关登录口径），实际 %v ok=%v", acct, ok)
	}
}
