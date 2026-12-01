package notify

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// TestEncodeHeaderStripsCRLF 邮件头注入：Subject 含 agent 上报的 hostname
// （经告警 title 流入），带回车的"主机名"可走私任意邮件头（Bcc 等）。
// CR/LF 必须被展平为空格，注入文本只能留在同一行内。
func TestEncodeHeaderStripsCRLF(t *testing.T) {
	injected := "host-01\r\nBcc: victim@example.com"
	out := encodeHeader(injected)
	if strings.ContainsAny(out, "\r\n") {
		t.Fatalf("encodeHeader 放行了 CRLF（头注入）: %q", out)
	}
	if !strings.Contains(out, "host-01 Bcc") {
		t.Fatalf("注入文本未按预期展平: %q", out)
	}

	// 非 ASCII 分支（RFC2047）同样不允许回车——先展平再编码
	nonASCII := "中文主机\r\nBcc: victim@example.com"
	out = encodeHeader(nonASCII)
	if strings.ContainsAny(out, "\r\n") {
		t.Fatalf("RFC2047 分支放行了 CRLF: %q", out)
	}

	// 正常内容不受影响
	if want := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("CPU 使用率过高")) + "?="; encodeHeader("CPU 使用率过高") != want {
		t.Fatalf("正常非 ASCII 标题的编码改变")
	}
}

// TestHTMLBodyEscapesAgentData 邮件正文注入：msg.Title/Content/AgentID 含
// agent 可控数据（hostname、告警详情），未转义直接进 HTML 邮件即 XSS/
// 钓鱼向量（img onerror、script、伪造排版）。
func TestHTMLBodyEscapesAgentData(t *testing.T) {
	msg := &Message{
		Title:   `host<img src=x onerror=alert(1)>`,
		Content: "<script>alert(1)</script>\n第二行",
		AgentID: `a"<b`,
		Level:   "critical",
		At:      time.Now(),
	}
	body := htmlBody(msg)
	// 未转义的原始标签/引号必须消失
	for _, marker := range []string{"<img", "<script>", `a"`} {
		if strings.Contains(body, marker) {
			t.Fatalf("htmlBody 未转义 %q: %s", marker, body)
		}
	}
	// 转义输出与正文保留
	for _, want := range []string{"&lt;img", "&lt;script&gt;", "第二行"} {
		if !strings.Contains(body, want) {
			t.Fatalf("htmlBody 缺少 %q: %s", want, body)
		}
	}
}
