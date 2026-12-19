package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/deploy"
)

// TestDeployConfigSaveFailureVisible 锁定部署配置落盘的失败可见性。
// 此前 saveDeployConfig 把 marshal/写 tmp/rename 三个错误全部吞掉：
// 磁盘写失败时管理员仍拿到 ok:true、审计记成功，自定义下载地址只存在
// 于内存——重启后所有安装脚本回落自动检测，而管理员以为早已保存。
// 修复后：先落盘后改内存，保存失败即整体失败（500/50022 + 失败审计，
// 内存保持旧值）；成功路径配置确实落盘且无 .tmp 残留，重载可恢复。
func TestDeployConfigSaveFailureVisible(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	s := &Server{
		auth:    authMgr,
		deploy:  &deploy.ScriptParams{},
		dataDir: filepath.Join(t.TempDir(), "no-such-dir"), // 父目录不存在 → 落盘必败
	}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/deploy/config", strings.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleDeployConfig(rec, req)
		return rec
	}

	// 落盘失败必须当场可见：HTTP 500 + 业务码 50022，不得回 ok:true
	rec := put(`{"server_host":"192.168.9.108"}`)
	var resp struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("应返回 JSON 错误帧，实际 HTTP %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Code != http.StatusInternalServerError || resp.Code != 50022 {
		t.Fatalf("落盘失败必须 500/50022，实际 HTTP %d/code %d body=%s", rec.Code, resp.Code, rec.Body.String())
	}
	// 内存态不得被失败落盘污染（安装脚本继续用旧地址）
	if got := s.deploy.ServerHost; got != "" {
		t.Fatalf("落盘失败时内存配置不得更新，实际 %q", got)
	}

	// 成功路径：可写目录 → 200 + 文件落盘 + 内存更新 + 无 .tmp 残留
	s.dataDir = t.TempDir()
	rec = put(`{"server_host":"deploy.example.com"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("可写路径下 PUT 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.deploy.ServerHost; got != "deploy.example.com" {
		t.Fatalf("成功落盘后内存配置应更新，实际 %q", got)
	}
	data, err := os.ReadFile(filepath.Join(s.dataDir, "deploy_config.json"))
	if err != nil || !strings.Contains(string(data), "deploy.example.com") {
		t.Fatalf("配置应落盘（读回失败: %v）", err)
	}
	if _, serr := os.Stat(filepath.Join(s.dataDir, "deploy_config.json.tmp")); !os.IsNotExist(serr) {
		t.Fatalf("原子写不得残留 .tmp 文件")
	}

	// 重载恢复：新 Server 从磁盘读回自定义地址（持久化的全部意义）
	s2 := &Server{auth: authMgr, deploy: &deploy.ScriptParams{}, dataDir: s.dataDir}
	s2.loadDeployConfig()
	if got := s2.deploy.ServerHost; got != "deploy.example.com" {
		t.Fatalf("重载应恢复自定义地址，实际 %q", got)
	}
}
