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

	"ctforge/server/internal/ai"
	"ctforge/server/internal/auth"
)

// TestAIConfigSaveFailureVisible 锁定 AI 配置落盘的失败可见性与原子性。
// 此前 PUT /api/ai/config 把 os.WriteFile 的错误整体丢弃：磁盘写失败时
// 管理员仍拿到 ok:true、审计也记成功，「已保存」的假象要维持到重启才
// 穿帮；且原地 WriteFile 非原子（崩溃截断），与本库其余 store 的
// tmp+rename 保存纪律不一致。修复后：tmp+rename 原子写；写失败当场
// 500/50020 并记失败审计；内存态与成功审计只在落盘成功后更新。
func TestAIConfigSaveFailureVisible(t *testing.T) {
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	s := &Server{
		ai:        ai.NewAnalyzer(&ai.Config{}),
		auth:      authMgr,
		aiCfgPath: filepath.Join(t.TempDir(), "no-such-dir", "ai.json"), // 父目录不存在 → 落盘必败
	}
	sess := &auth.Session{Username: "boss", Role: auth.RoleAdmin}

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/ai/config", strings.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), ctxSession, sess))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleAIConfig(rec, req)
		return rec
	}

	// 落盘失败必须当场可见：HTTP 500 + 业务码 50020，不得回 ok:true
	rec := put(`{"enabled":true,"base_url":"https://x/","api_key":"sk","model":"m"}`)
	var resp struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("应返回 JSON 错误帧，实际 HTTP %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Code != http.StatusInternalServerError || resp.Code != 50020 {
		t.Fatalf("落盘失败必须 500/50020，实际 HTTP %d/code %d body=%s", rec.Code, resp.Code, rec.Body.String())
	}
	// 内存态不得被失败落盘污染（配置仍是零值）
	if got := s.ai.Config(); got.Enabled || got.APIKey != "" {
		t.Fatalf("落盘失败时内存配置不得更新，实际 %+v", got)
	}

	// 成功路径：可写目录 → 200 + 文件落盘 + 内存更新 + 无 .tmp 残留
	s.aiCfgPath = filepath.Join(t.TempDir(), "ai.json")
	rec = put(`{"enabled":true,"base_url":"https://x/","api_key":"sk2","model":"m2"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("可写路径下 PUT 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.ai.Config(); !got.Enabled || got.APIKey != "sk2" {
		t.Fatalf("成功落盘后内存配置应更新，实际 %+v", got)
	}
	data, err := os.ReadFile(s.aiCfgPath)
	if err != nil || !strings.Contains(string(data), "sk2") {
		t.Fatalf("配置应落盘（读回失败: %v）", err)
	}
	if _, serr := os.Stat(s.aiCfgPath + ".tmp"); !os.IsNotExist(serr) {
		t.Fatalf("原子写不得残留 .tmp 文件")
	}
}
