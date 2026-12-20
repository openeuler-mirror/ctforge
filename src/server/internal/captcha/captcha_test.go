package captcha

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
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

// TestGlyphTableComplete 钉渲染数据表完整性：charset 每个字符必须有字模
// （drawCode 对缺字模的字符静默 continue，该位渲染成空白，含该字符的
// 验证码就不可解——用户间歇性登不进），字模每行只用低 5 bit，且易混淆
// 字符（I/O/0/1）不得混回 charset。
func TestGlyphTableComplete(t *testing.T) {
	for i := 0; i < len(charset); i++ {
		c := charset[i]
		switch c {
		case 'I', 'O', '0', '1':
			t.Fatalf("charset 包含易混淆字符 %q", c)
		}
		g, ok := glyphs[c]
		if !ok {
			t.Fatalf("charset 字符 %q 缺少字模（渲染为空白，验证码不可解）", c)
		}
		for r, row := range g {
			if row > 0x1F {
				t.Fatalf("字模 %q 第 %d 行 %#x 超出 5 bit 字模范围", c, r, row)
			}
		}
	}
}

// TestDrawCodeExactStrokeCounts 钉字模落墨与 renderPNG 接线。drawCode
// 直接画到空白画布上可做确定性断言（噪点/游走线会随机覆盖笔画像素，
// 整图计数不确定）。固定码 "AB3C" 按字符位 x 带全高统计深冷色像素
// （字形是画面中唯一 R<150 且 B>100 的颜色源）：A=18 格×9、B=20 格×9、
// 3=14 格×9、C=13 格×9——缺字模、位测试反相、x0/缩放改动都会打破精确
// 计数。接线用整图下界：renderPNG 必须经 drawCode 落墨，四字符全画远超
// 300（噪线覆盖有界），画 0 字符则为 0。
func TestDrawCodeExactStrokeCounts(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, imgW, imgH))
	fill(img, color.RGBA{R: 243, G: 246, B: 251, A: 255})
	drawCode(img, "AB3C")
	want := []int{162, 180, 126, 117}
	for i := 0; i < codeLen; i++ {
		n := 0
		for x := 11 + i*26; x < 11+i*26+15; x++ {
			for y := 0; y < imgH; y++ {
				r, _, b, _ := img.At(x, y).RGBA()
				if r < 150<<8 && b > 100<<8 {
					n++
				}
			}
		}
		if n != want[i] {
			t.Errorf("字符位 %d 笔画像素 %d，期望 %d（缺字模/位反相/缩放改动）", i, n, want[i])
		}
	}
	raw, err := renderPNG("AB3C")
	if err != nil {
		t.Fatalf("renderPNG: %v", err)
	}
	im, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("png decode: %v", err)
	}
	total := 0
	for x := 0; x < imgW; x++ {
		for y := 0; y < imgH; y++ {
			r, _, b, _ := im.At(x, y).RGBA()
			if r < 150<<8 && b > 100<<8 {
				total++
			}
		}
	}
	if total < 300 {
		t.Errorf("renderPNG 整图字形像素 %d，期望 ≥300（drawCode 未接线）", total)
	}
}
