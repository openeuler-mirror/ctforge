package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ctforge/server/internal/deploy"
)

// TestDeployScriptRawMirrorsServerTLS 一键安装脚本必须如实反映服务端的 TLS 模式：
// 服务端 agent 通道开启 TLS 时脚本应下发 use_tls=1 + 证书指纹（agent 才会走 TLS 并
// pinning）；关闭时保持 use_tls=0。此前 UseTLS 在脚本渲染处写死 false，TLS 部署下
// 装出的 agent 永远明文连接，嵌入的指纹成为死数据。
func TestDeployScriptRawMirrorsServerTLS(t *testing.T) {
	t.Setenv("CTF_TOKEN", "reg-key-1")
	for _, tc := range []struct {
		name    string
		useTLS  bool
		wantTLS string
	}{
		{"tls-on", true, `"use_tls": 1`},
		{"tls-off", false, `"use_tls": 0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{deploy: &deploy.ScriptParams{
				ServerHost: "192.0.2.10", ServerPort: 9000,
				RegKey: "unused", UseTLS: tc.useTLS,
				Fingerprint: "aa:bb:cc", ServerID: "srv-1",
			}}
			rec := httptest.NewRecorder()
			s.handleDeployScriptRaw(rec, httptest.NewRequest(http.MethodGet, "/api/deploy/script.sh", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tc.wantTLS) {
				t.Fatalf("脚本未反映服务端 TLS 模式：未找到 %s", tc.wantTLS)
			}
			if !strings.Contains(body, `"aa:bb:cc"`) {
				t.Fatal("脚本缺少证书指纹（pinning 依赖）")
			}
			if !strings.Contains(body, "reg-key-1") {
				t.Fatal("脚本缺少注册令牌")
			}
		})
	}
}

// TestDeployScriptRawTokenWithoutDeploy 注册令牌注入不得依赖 deploy 配置初始化：
// 鉴权版（/api/deploy/script）在参数字面量中无条件注入，公开 curl|sh 版此前只在
// deploy 非 nil 时注入——两版行为应一致。
func TestDeployScriptRawTokenWithoutDeploy(t *testing.T) {
	t.Setenv("CTF_TOKEN", "reg-key-2")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleDeployScriptRaw(rec, httptest.NewRequest(http.MethodGet, "/api/deploy/script.sh", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "reg-key-2") {
		t.Fatal("deploy 未初始化时脚本缺少注册令牌（与鉴权版行为不一致）")
	}
	if !strings.Contains(body, `"use_tls": 0`) {
		t.Fatal("无 deploy 配置时 TLS 默认应为关闭")
	}
}
