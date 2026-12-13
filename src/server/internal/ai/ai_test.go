package ai

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAnalyzeStripsMarkdownFence 端到端：模型把合同 JSON 包进 ```json 围栏
// （人设明令禁止，但这是实践中最常见的违约形态）。围栏剥掉后必须仍能
// 解析出 summary/issues/suggests——旧实现直接落进非 JSON 回退，把整段
// 围栏原文塞进 summary，issues/suggests 全空。
func TestAnalyzeStripsMarkdownFence(t *testing.T) {
	fenced := "```json\n" +
		`{"summary":"disk nearly full","issues":[{"title":"disk","level":"warning","detail":"92% on /data","metric":"92%"}],"suggests":["clean /data"]}` +
		"\n```"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": fenced}},
			},
		})
	}))
	defer srv.Close()

	a := NewAnalyzer(&Config{Enabled: true, APIKey: "k", BaseURL: srv.URL, Model: "m"})
	out, err := a.Analyze("metrics")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if out.Summary != "disk nearly full" {
		t.Fatalf("围栏 JSON 应被解析出 summary，实际整段原文进了 summary: %q", out.Summary) // RED on HEAD
	}
	if len(out.Issues) != 1 || out.Issues[0].Title != "disk" {
		t.Fatalf("围栏 JSON 应被解析出 issues，实际: %+v", out.Issues) // RED on HEAD
	}
	if len(out.Suggests) != 1 || out.Suggests[0] != "clean /data" {
		t.Fatalf("围栏 JSON 应被解析出 suggests，实际: %+v", out.Suggests) // RED on HEAD
	}
}

// TestAnalysisNeverSpeaksFromCache Analysis 的线上 JSON 契约不含 from_cache。
// FromCache 是从未落地的缓存设计的残留：采集→分析链路上没有任何缓存层
// （全仓审计确认），该字段从未被赋值/读取，唯一作用是在 API 表面误导
// 消费方"响应可能来自缓存"。即便对端把这个键塞进输入 JSON，Analysis
// 也不得复述它。
func TestAnalysisNeverSpeaksFromCache(t *testing.T) {
	var a Analysis
	in := []byte(`{"ok":true,"summary":"s","analyzed_at":1,"from_cache":true}`)
	if err := json.Unmarshal(in, &a); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(out, []byte("from_cache")) {
		t.Fatalf("Analysis 不得复述 from_cache 键（链路上不存在任何缓存层）: %s", out) // RED on HEAD
	}
}
