package captcha

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"
	"time"
)

func TestNewIssuesUniqueIDAndPNG(t *testing.T) {
	m := NewManager()
	id1, uri1, err := m.New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	id2, uri2, _ := m.New()
	if id1 == id2 {
		t.Fatal("two issues must not share an id")
	}
	for _, uri := range []string{uri1, uri2} {
		if !strings.HasPrefix(uri, "data:image/png;base64,") {
			t.Fatalf("uri = %q, want data uri prefix", uri)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, "data:image/png;base64,"))
		if err != nil {
			t.Fatalf("base64: %v", err)
		}
		im, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("png decode: %v", err)
		}
		if im.Bounds().Dx() != imgW || im.Bounds().Dy() != imgH {
			t.Fatalf("bounds = %v, want %dx%d", im.Bounds(), imgW, imgH)
		}
	}
}

func TestVerifyRoundTripAndSingleUse(t *testing.T) {
	m := NewManager()
	m.entries["fixed"] = entry{code: "AB3C", expire: time.Now().Add(time.Minute)}
	if !m.Verify("fixed", " ab3c ") {
		t.Error("verify should be case-insensitive and trim whitespace")
	}
	if m.Verify("fixed", "AB3C") {
		t.Error("a verified captcha must be consumed (single use)")
	}
	if _, ok := m.entries["fixed"]; ok {
		t.Error("consumed entry must be deleted from the store")
	}
}

func TestVerifyRejectsWrongCodeAndUnknownID(t *testing.T) {
	m := NewManager()
	m.entries["e1"] = entry{code: "ABCD", expire: time.Now().Add(time.Minute)}
	if m.Verify("e1", "WXYZ") {
		t.Error("wrong code must fail")
	}
	if m.Verify("missing", "ABCD") {
		t.Error("unknown id must fail")
	}
	// 失败尝试也必须烧掉该码：防拿到正确码前反复试探
	if m.Verify("e1", "ABCD") {
		t.Error("entry must be consumed by the failed attempt")
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	m := NewManager()
	m.entries["old"] = entry{code: "ABCD", expire: time.Now().Add(-time.Second)}
	if m.Verify("old", "ABCD") {
		t.Error("expired captcha must fail")
	}
}

func TestNewPrunesExpiredAndEnforcesCap(t *testing.T) {
	m := NewManager()
	m.entries["stale"] = entry{code: "AAAA", expire: time.Now().Add(-time.Hour)}
	if _, _, err := m.New(); err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := m.entries["stale"]; ok {
		t.Error("New should lazily prune expired entries")
	}
	m.max = 1
	if _, _, err := m.New(); err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := m.New(); err != nil { // 第二次触发触顶重置
		t.Fatalf("New: %v", err)
	}
	if len(m.entries) > m.max {
		t.Errorf("entries = %d, want <= %d after cap reset", len(m.entries), m.max)
	}
}

func TestRandCodeCharsetAndLength(t *testing.T) {
	for range 50 {
		c := randCode(codeLen)
		if len(c) != codeLen {
			t.Fatalf("code %q: want %d chars", c, codeLen)
		}
		for i := 0; i < len(c); i++ {
			if !strings.ContainsRune(charset, rune(c[i])) {
				t.Fatalf("code %q contains %q outside charset", c, c[i])
			}
		}
	}
}
