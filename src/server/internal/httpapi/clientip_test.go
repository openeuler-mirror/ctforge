// r362 red-light test — clientIP must not honor the client-forgeable
// X-Forwarded-For header by default.
//
// Defect: clientIP fed every audit record and the login/logout audit
// from X-Forwarded-For, which any client can set freely. In the
// shipped direct-listen deployment no proxy sets that header, so any
// caller could forge the source IP of the whole audit trail,
// including failed-login forensics.
//
// Fix under test: XFF is honored only when CTF_TRUST_XFF=1/true/yes
// opts in; in trusted mode the RIGHTMOST entry wins (the hop appended
// by the nearest proxy), with RemoteAddr fallback on empty segments.
//
// RED on HEAD: the first assertion fails (forged XFF honored).
package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func xffRequest(remote, xff string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func TestClientIPIgnoresForgedXFFByDefault(t *testing.T) {
	req := xffRequest("203.0.113.7:4444", "8.8.8.8, 10.0.0.1")
	if got := clientIP(req); got != "203.0.113.7" {
		t.Fatalf("RED-LIGHT: forged XFF honored without CTF_TRUST_XFF: got %q want %q", got, "203.0.113.7")
	}

	t.Setenv("CTF_TRUST_XFF", "1")
	// trusted mode: rightmost hop wins; client-forged left entries ignored
	if got := clientIP(req); got != "10.0.0.1" {
		t.Fatalf("CTF_TRUST_XFF=1 must return the rightmost XFF hop: got %q want %q", got, "10.0.0.1")
	}
	single := xffRequest("10.9.9.9:1", "198.51.100.23")
	if got := clientIP(single); got != "198.51.100.23" {
		t.Fatalf("CTF_TRUST_XFF=1 single-entry XFF: got %q want %q", got, "198.51.100.23")
	}
	// trailing-comma corner: empty rightmost segment falls back to RemoteAddr
	empty := xffRequest("203.0.113.7:4444", "8.8.8.8, ")
	if got := clientIP(empty); got != "203.0.113.7" {
		t.Fatalf("empty rightmost XFF segment must fall back to RemoteAddr: got %q want %q", got, "203.0.113.7")
	}

	t.Setenv("CTF_TRUST_XFF", "false")
	if got := clientIP(req); got != "203.0.113.7" {
		t.Fatalf("CTF_TRUST_XFF=false must fall back to RemoteAddr: got %q", got)
	}
}
