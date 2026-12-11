// Package notify 提供告警通知分发：邮件（SMTP）与企业微信/任意 Webhook。
// 通知规则（何时发、发什么、发到哪）由 rules 包管理，本包只负责"送出去"。
package notify

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Channel 通知渠道配置
type Channel struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"` // email | webhook
	Enabled bool   `json:"enabled"`

	// email
	SMTPHost string   `json:"smtp_host,omitempty"`
	SMTPPort int      `json:"smtp_port,omitempty"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	UseTLS   bool     `json:"use_tls,omitempty"`

	// webhook（企业微信机器人 / 钉钉 / 飞书 / 自定义）
	URL     string            `json:"url,omitempty"`
	Method  string            `json:"method,omitempty"` // HTTP 方法；缺省 POST，发送端归一化大小写
	Headers map[string]string `json:"headers,omitempty"`
	// 模板类型：wecom=企业微信 markdown，json=原样 JSON
	Format string `json:"format,omitempty"`
}

// Message 待发送消息
type Message struct {
	Title   string
	Content string // markdown
	Level   string
	AgentID string
	At      time.Time
}

// Sender 分发器
type Sender struct {
	client  *http.Client
	timeout time.Duration // SMTP 会话预算（拨号+握手+greeting+收发）；<=0 用默认
}

// smtpDefaultTimeout SMTP 全程预算。webhook 走 15s client 超时，email
// 路径此前却全程无 deadline——tls.Dial 与 smtp.SendMail 都不带超时，
// 连上黑洞主机（防火墙 DROP）或"收下连接后不再说话"的服务器后：
// monitor 每次告警通知泄漏一个永不回收的 goroutine，notify/test 端点
// 同步发送更是永久挂起。两条通道同一失败域，预算对齐量级。
const smtpDefaultTimeout = 30 * time.Second

func NewSender() *Sender {
	return &Sender{client: &http.Client{Timeout: 15 * time.Second}, timeout: smtpDefaultTimeout}
}

// Send 向单个渠道发送
func (s *Sender) Send(ch *Channel, msg *Message) error {
	if ch == nil || !ch.Enabled {
		return fmt.Errorf("channel disabled")
	}
	switch ch.Type {
	case "email":
		return s.sendEmail(ch, msg)
	case "webhook":
		return s.sendWebhook(ch, msg)
	default:
		return fmt.Errorf("unknown channel type: %s", ch.Type)
	}
}

func (s *Sender) sendEmail(ch *Channel, msg *Message) error {
	if ch.SMTPHost == "" || len(ch.To) == 0 {
		return fmt.Errorf("email channel missing smtp_host or to")
	}
	port := ch.SMTPPort
	if port == 0 {
		port = 587
	}
	from := ch.From
	if from == "" {
		from = ch.Username
	}
	subject := fmt.Sprintf("[CTForge][%s] %s", strings.ToUpper(msg.Level), msg.Title)
	body := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n"+
		"Content-Type: text/html; charset=UTF-8\r\n\r\n%s",
		from, strings.Join(ch.To, ","), encodeHeader(subject), htmlBody(msg))

	addr := net.JoinHostPort(ch.SMTPHost, strconv.Itoa(port))
	var auth smtp.Auth
	if ch.Username != "" {
		auth = smtp.PlainAuth("", ch.Username, ch.Password, ch.SMTPHost)
	}

	c, conn, err := s.dialSMTP(ch, addr, port)
	if err != nil {
		return err
	}
	defer conn.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, to := range ch.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(body)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// QUIT 是收尾礼节：Data Close 成功即邮件已被服务器接收，QUIT 阶段的
	// 连接问题不应把一次成功的发送误报成失败。
	_ = c.Quit()
	return nil
}

// dialSMTP 建立带超时预算的 SMTP 连接：465/UseTLS 走隐式 TLS，其余
// 明文连接并在服务器支持时升级 STARTTLS（语义对齐 net/smtp.SendMail）。
// 拨号与整个会话（握手、greeting、AUTH、收发）共用同一 deadline，
// 对抗黑洞主机与收下连接后沉默的服务器。
func (s *Sender) dialSMTP(ch *Channel, addr string, port int) (*smtp.Client, net.Conn, error) {
	timeout := s.timeout
	if timeout <= 0 {
		timeout = smtpDefaultTimeout
	}
	var conn net.Conn
	var err error
	if port == 465 || ch.UseTLS {
		d := net.Dialer{Timeout: timeout}
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: ch.SMTPHost})
		if err != nil {
			return nil, nil, err
		}
	} else {
		conn, err = net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, nil, err
		}
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	c, err := smtp.NewClient(conn, ch.SMTPHost)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if port != 465 && !ch.UseTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: ch.SMTPHost}); err != nil {
				c.Close()
				return nil, nil, err
			}
		}
	}
	return c, conn, nil
}

func encodeHeader(s string) string {
	// 防头注入：CR/LF 绝不进邮件头。Subject 含 agent 上报的 hostname
	// （经告警 title 流入），一个带回车的"主机名"即可走私任意邮件头。
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	// 简化：非 ASCII 用 RFC2047
	ascii := true
	for _, r := range s {
		if r > 127 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	return "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

func htmlBody(msg *Message) string {
	color := "#0594fa"
	switch msg.Level {
	case "critical":
		color = "#e34d59"
	case "warning":
		color = "#ed7b2f"
	}
	return fmt.Sprintf(`<div style="font-family:sans-serif;max-width:640px">
<h2 style="color:%s;margin:0 0 8px">%s</h2>
<div style="color:#666;font-size:12px;margin-bottom:12px">%s · 主机 %s</div>
<pre style="background:#f5f5f5;padding:12px;border-radius:6px;white-space:pre-wrap">%s</pre>
</div>`, color, html.EscapeString(msg.Title), msg.At.Format("2006-01-02 15:04:05"),
		html.EscapeString(msg.AgentID), html.EscapeString(msg.Content))
}

func (s *Sender) sendWebhook(ch *Channel, msg *Message) error {
	if ch.URL == "" {
		return fmt.Errorf("webhook channel missing url")
	}
	var payload []byte
	var err error
	switch ch.Format {
	case "wecom", "":
		// 企业微信机器人 markdown
		md := fmt.Sprintf("## %s\n> 级别：**%s**\n> 主机：%s\n> 时间：%s\n\n%s",
			msg.Title, msg.Level, msg.AgentID, msg.At.Format("2006-01-02 15:04:05"), msg.Content)
		payload, err = json.Marshal(map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]string{"content": md},
		})
	case "json":
		payload, err = json.Marshal(map[string]any{
			"title":   msg.Title,
			"level":   msg.Level,
			"agent":   msg.AgentID,
			"content": msg.Content,
			"at":      msg.At.UnixMilli(),
		})
	default:
		return fmt.Errorf("unknown webhook format: %s", ch.Format)
	}
	if err != nil {
		return err
	}
	// method 缺省 POST；大小写/空白归一化，与 rules.validateChannel 同口径
	method := strings.ToUpper(strings.TrimSpace(ch.Method))
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, ch.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range ch.Headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}
