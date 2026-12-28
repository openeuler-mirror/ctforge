package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/rules"
)

// TestNotifyConfigMasksSMTPPassword GET /api/notify/config 对 email 渠道
// 必须掩码 SMTP 密码（与 /api/ai/config 的 "configured" 哨兵同纪律）：
// 此前 rules.Get() 把真值密码原样序列化下发，任何带 PermNotify 的用户
// 都能在浏览器/网络面板读到 SMTP 凭据明文。掩码后编辑与开关路径需
// 靠哨兵回传保留原值（回传 "configured" 时服务端取存储中的真值）。
func TestNotifyConfigMasksSMTPPassword(t *testing.T) {
	dir := t.TempDir()
	authMgr, err := auth.NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	rm, err := rules.NewManager(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatalf("rules.NewManager: %v", err)
	}
	s := &Server{auth: authMgr, rules: rm}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}

	drive := func(method, path, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		rec := httptest.NewRecorder()
		s.handleNotifyConfig(rec, req)
		return rec
	}

	// 造一个带密码的 email 渠道（PUT 全量配置路径）
	rec := drive(http.MethodPut, "/api/notify/config",
		`{"channels":[{"id":"ch-mail","name":"ops-mail","type":"email","enabled":true,`+
			`"smtp_host":"smtp.example.com","smtp_port":587,"username":"ops",`+
			`"password":"s3cret-password","from":"alerts@example.com","to":["oncall@example.com"]}],`+
			`"rules":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存配置应成功，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 缺陷树：GET 把真值密码原样下发
	rec = drive(http.MethodGet, "/api/notify/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("读取配置应成功，实际 %d", rec.Code)
	}
	var cfg struct {
		Data rules.Config `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("响应解析: %v", err)
	}
	if len(cfg.Data.Channels) != 1 {
		t.Fatalf("应有 1 个渠道，实际 %d", len(cfg.Data.Channels))
	}
	got := cfg.Data.Channels[0]
	if got.Password == "s3cret-password" {
		t.Fatal("GET /api/notify/config 把 SMTP 密码明文下发（应掩码为 configured 哨兵）")
	}

	// 哨兵回传保留：前端编辑路径回传 configured → 密码不变
	rec = drive(http.MethodPut, "/api/notify/config",
		`{"channels":[{"id":"ch-mail","name":"ops-mail","type":"email","enabled":false,`+
			`"smtp_host":"smtp.example.com","smtp_port":587,"username":"ops",`+
			`"password":"configured","from":"alerts@example.com","to":["oncall@example.com"]}],`+
			`"rules":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("哨兵回传保存应成功，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	// 存储侧真值必须仍是原密码（经 GET 再看一次掩码形态即可证明非空；
	// 真值断言走 rules.Get()）
	stored := rm.Get()
	if len(stored.Channels) != 1 || stored.Channels[0].Password != "s3cret-password" {
		t.Fatalf("哨兵回传后存储侧密码应保持原值，实际 %+v", stored.Channels)
	}
}
