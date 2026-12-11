package notify

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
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

// TestSendEmailSessionTimeout email 路径的会话预算：对"收下连接后不再
// 说话"的服务器（tcp tarpit——真实世界对应防火墙 DROP 或僵死的 SMTP
// 网关），发送必须在预算内报错返回。旧实现 tls.Dial 与 smtp.SendMail
// 均无 deadline：monitor 每次告警通知泄漏一个永久阻塞的 goroutine，
// notify/test 端点同步发送则永久挂起。
func TestSendEmailSessionTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("无法建立本地监听: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c // 沉默服务器：连接保持打开、既不 greeting 也不读
		}
	}()
	s := NewSender()
	s.timeout = 300 * time.Millisecond // 测试用短预算
	ch := &Channel{
		Type: "email", Enabled: true,
		SMTPHost: "127.0.0.1", SMTPPort: ln.Addr().(*net.TCPAddr).Port,
		From: "ctforge@example.com", To: []string{"ops@example.com"},
	}
	done := make(chan error, 1)
	go func() {
		done <- s.Send(ch, &Message{Title: "probe", Content: "body", Level: "warning", At: time.Now()})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("对沉默服务器的发送不应成功")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("sendEmail 对沉默服务器阻塞超过 5s：会话无 deadline")
	}
}

// TestSendWebhookHonorsMethod Channel.Method 自创建起就声明「POST（默认）」，
// 但发送端从未读过它：配置 method=PUT 的渠道保存成功、界面显示已启用，
// 随后每条通知都被当成 POST 发出，接收方可以随意 405。发送端必须尊重
// 配置的方法（大小写归一化），空值回落 POST。
func TestSendWebhookHonorsMethod(t *testing.T) {
	methods := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods <- r.Method
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := NewSender()
	msg := &Message{Title: "probe", Content: "body", Level: "info", AgentID: "agent-1", At: time.Now()}

	ch := &Channel{Type: "webhook", Enabled: true, URL: srv.URL, Method: "put"}
	if err := s.Send(ch, msg); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := <-methods; got != "PUT" {
		t.Fatalf("服务器收到 %q，期望配置的 PUT（发送端未尊重 method）", got) // RED on HEAD: "POST"
	}

	// 空 method 回落默认 POST
	ch = &Channel{Type: "webhook", Enabled: true, URL: srv.URL}
	if err := s.Send(ch, msg); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := <-methods; got != "POST" {
		t.Fatalf("空 method 应回落 POST，实际 %q", got)
	}
}
