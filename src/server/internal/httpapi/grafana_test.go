package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"ctforge/server/internal/auth"
)

func TestGrafanaHandlerDisabled(t *testing.T) {
	if h := NewGrafanaHandler("", nil); h != nil {
		t.Error("empty upstream should disable the handler")
	}
	if h := NewGrafanaHandler("::::not a url", nil); h != nil {
		t.Error("invalid upstream should disable the handler")
	}
}

func TestGrafanaProxyAuthGate(t *testing.T) {
	// 上游 Grafana 替身：校验前缀不被剥掉
	var hit int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/grafana/api/health" {
			t.Errorf("upstream path = %s, want /grafana/api/health (prefix must be kept)", r.URL.Path)
		}
		hit++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()

	am, err := auth.NewManager(t.TempDir() + "/accounts.json")
	if err != nil {
		t.Fatalf("auth manager: %v", err)
	}
	h := NewGrafanaHandler(up.URL, am)

	// 1) 未带凭证：重定向回 SPA 首页（登录后再来）
	r := httptest.NewRequest(http.MethodGet, "/grafana/api/health", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTemporaryRedirect {
		t.Errorf("no-credential status = %d, want 307", w.Code)
	}
	if hit != 0 {
		t.Errorf("upstream hit = %d, want 0 (unauthorized must not reach grafana)", hit)
	}

	// 2) 无效 cookie：仍拒绝
	r = httptest.NewRequest(http.MethodGet, "/grafana/api/health", nil)
	r.AddCookie(&http.Cookie{Name: grafanaCookieName, Value: "bogus-token"})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTemporaryRedirect {
		t.Errorf("bogus-cookie status = %d, want 307", w.Code)
	}
	if hit != 0 {
		t.Errorf("upstream hit = %d after bogus cookie, want 0", hit)
	}

	// 3) 合法会话 cookie（iframe 路径）：放行
	sess, err := am.Login("admin", "admin123", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	r = httptest.NewRequest(http.MethodGet, "/grafana/api/health", nil)
	r.AddCookie(&http.Cookie{Name: grafanaCookieName, Value: sess.Token})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("valid-cookie status = %d, want 200", w.Code)
	}
	if hit != 1 {
		t.Errorf("upstream hit = %d, want 1", hit)
	}

	// 4) Bearer 头（顶层直开标签页路径）：同源放行
	r = httptest.NewRequest(http.MethodGet, "/grafana/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+sess.Token)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("bearer status = %d, want 200", w.Code)
	}
	if hit != 2 {
		t.Errorf("upstream hit = %d, want 2", hit)
	}
}

func TestGrafanaProxyNoAuthMode(t *testing.T) {
	// auth=nil（服务端关鉴权部署）一律放行
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	h := NewGrafanaHandler(up.URL, nil)
	r := httptest.NewRequest(http.MethodGet, "/grafana/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("no-auth-mode status = %d, want 200", w.Code)
	}
}
