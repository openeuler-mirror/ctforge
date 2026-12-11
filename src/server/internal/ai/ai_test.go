package ai

import (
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
