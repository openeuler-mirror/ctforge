package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/rules"
)

// TestNotifyChannelChangeAudited 通知渠道增删必须记审计。
// 此前 handleNotifyChannel 的 upsert 与删除都不留审计：通知渠道决定
// 告警发往哪里（改渠道＝重配告警投递，删渠道＝告警静默），零留痕时
// 管理员无法从审计页回答「谁动过告警投递」。兄弟端点 notify_config
// 有审计，唯独渠道增删隐身。修复后 upsert 记 notify_channel_upsert
// （target=渠道 ID，detail=名称），删除记 notify_channel_delete。
func TestNotifyChannelChangeAudited(t *testing.T) {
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
		s.handleNotifyChannel(rec, req)
		return rec
	}

	// 新增渠道：webhook 最小合法形态
	rec := drive(http.MethodPut, "/api/notify/channels/ch-audit",
		`{"name":"audit-hook","type":"webhook","url":"https://example.com/hook"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("渠道 upsert 应成功，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var upserted *auth.AuditEntry
	for _, e := range authMgr.Audit(20) {
		if e.Action == "notify_channel_upsert" {
			upserted = &e
			break
		}
	}
	if upserted == nil {
		t.Fatal("渠道 upsert 必须记审计（notify_channel_upsert）")
	}
	if upserted.Target != "ch-audit" || upserted.User != "boss" || !upserted.OK || upserted.Detail != "audit-hook" {
		t.Fatalf("upsert 审计应为 boss 的 ch-audit 成功条目，实际 %+v", upserted)
	}

	// 删除渠道
	rec2 := drive(http.MethodDelete, "/api/notify/channels/ch-audit", "")
	if rec2.Code != http.StatusOK {
		t.Fatalf("渠道删除应成功，实际 %d body=%s", rec2.Code, rec2.Body.String())
	}
	var deleted *auth.AuditEntry
	for _, e := range authMgr.Audit(20) {
		if e.Action == "notify_channel_delete" {
			deleted = &e
			break
		}
	}
	if deleted == nil {
		t.Fatal("渠道删除必须记审计（notify_channel_delete）")
	}
	if deleted.Target != "ch-audit" || !deleted.OK {
		t.Fatalf("删除审计应为 ch-audit 成功条目，实际 %+v", deleted)
	}
}
