package ai

import "testing"

// TestStripJSONFence 围栏剥离的形态覆盖：带标签换行、裸围栏、单行无换行、
// 纯 JSON 原样、纯文本原样。
func TestStripJSONFence(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"tagged fence", "```json\n{\"a\":1}\n```", `{"a":1}`},
		{"bare fence", "```\n{\"a\":1}\n```", `{"a":1}`},
		{"single line", "```json{\"a\":1}```", `{"a":1}`},
		{"no fence", `{"a":1}`, `{"a":1}`},
		{"plain text", "looks fine", "looks fine"},
	}
	for _, c := range cases {
		if got := stripJSONFence(c.in); got != c.want {
			t.Fatalf("%s: stripJSONFence(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}
