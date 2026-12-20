// Package captcha 实现登录页图形校验码：随机四位码、内存存储、
// 五分钟有效、用后即焚（无论对错），配合登录接口阻断脚本爆破。
// 图片为零依赖手绘 PNG：内置 5×7 点阵字模（排除易混淆的 I/O/0/1），
// 三倍放大逐字符随机深色与位置抖动，叠加噪点与游走噪线干扰 OCR。
package captcha

import (
	"bytes"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

const (
	codeLen = 4    // 校验码位数
	imgW    = 120  // 图片宽（px）
	imgH    = 40   // 图片高（px）：与登录页 large 输入框同高
	scale   = 3    // 字模放大倍数（5×7 → 15×21）
	maxHold = 4096 // 在途条目上限（防无脑刷接口占内存）
)

// charset 排除易混淆的 I/O/0/1；长度 32 恰整除 256，取模采样无偏。
const charset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// glyphs 5×7 点阵字模：每行 5 bit（高位在左），仅覆盖 charset。
var glyphs = map[byte][7]byte{
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B': {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D': {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G': {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'J': {0x07, 0x04, 0x04, 0x04, 0x04, 0x14, 0x0C},
	'K': {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L': {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N': {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q': {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S': {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T': {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V': {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W': {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X': {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y': {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'2': {0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F},
	'3': {0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
}

type entry struct {
	code   string
	expire time.Time
}

// Manager 校验码管理器：id → 待验证条目的内存表。
// 无需持久化：重启后旧码全失效，登录页重新取码即可。
type Manager struct {
	mu      sync.Mutex
	entries map[string]entry
	ttl     time.Duration
	max     int
}

func NewManager() *Manager {
	return &Manager{
		entries: make(map[string]entry),
		ttl:     5 * time.Minute,
		max:     maxHold,
	}
}

// New 签发一枚校验码，返回一次性 id 与 PNG data URI（可直接放 <img src>）。
func (m *Manager) New() (id, dataURI string, err error) {
	code := randCode(codeLen)
	id = randID()
	img, err := renderPNG(code)
	if err != nil {
		return "", "", err
	}
	m.mu.Lock()
	m.gcLocked()
	if len(m.entries) >= m.max {
		// 触顶保护：整表重置。登录页取码低频，正常远达不到上限；
		// 真触顶说明被脚本刷，重置比逐条淘汰更能掐断异常流量
		m.entries = make(map[string]entry)
	}
	m.entries[id] = entry{code: code, expire: time.Now().Add(m.ttl)}
	m.mu.Unlock()
	return id, "data:image/png;base64," + base64.StdEncoding.EncodeToString(img), nil
}

// Verify 校验并消耗该码：无论对错、过期与否，id 立即作废（防重放）。
// 大小写不敏感，忽略首尾空白。
func (m *Manager) Verify(id, code string) bool {
	m.mu.Lock()
	e, ok := m.entries[id]
	if ok {
		delete(m.entries, id)
	}
	m.mu.Unlock()
	if !ok || time.Now().After(e.expire) {
		return false
	}
	got := strings.ToUpper(strings.TrimSpace(code))
	return subtle.ConstantTimeCompare([]byte(got), []byte(e.code)) == 1
}

// gcLocked 惰性清理过期条目（须持锁）。
func (m *Manager) gcLocked() {
	now := time.Now()
	for k, e := range m.entries {
		if now.After(e.expire) {
			delete(m.entries, k)
		}
	}
}

// randCode 生成指定位数的随机码（crypto/rand；charset 整除 256，取模无偏）。
func randCode(n int) string {
	raw := make([]byte, n)
	_, _ = cryptorand.Read(raw) // Go 1.24+ 保证不失败
	out := make([]byte, n)
	for i, v := range raw {
		out[i] = charset[int(v)%len(charset)]
	}
	return string(out)
}

func randID() string {
	b := make([]byte, 16)
	_, _ = cryptorand.Read(b)
	return hex.EncodeToString(b)
}

// drawCode 把校验码的字符画到画布上：逐字符取字模、三倍放大、随机
// 深色与 y 抖动（renderPNG 在噪点与游走噪线之前调用它）。独立成函数
// 便于测试对字模落墨做确定性断言——噪线/噪点会随机覆盖少量笔画像素，
// 整图计数不确定；单测直接画到空白画布上可得到精确笔画数。
func drawCode(img *image.RGBA, code string) {
	for i := 0; i < len(code) && i < codeLen; i++ { // 字符
		g, ok := glyphs[code[i]]
		if !ok {
			continue
		}
		x0 := 11 + i*26
		y0 := 6 + rand.IntN(9)
		c := charColor()
		for r := 0; r < 7; r++ {
			for b := 0; b < 5; b++ {
				if g[r]&(1<<(4-b)) == 0 {
					continue
				}
				for dy := 0; dy < scale; dy++ {
					for dx := 0; dx < scale; dx++ {
						img.Set(x0+b*scale+dx, y0+r*scale+dy, c)
					}
				}
			}
		}
	}
}

// renderPNG 把校验码画成 PNG：浅底 + 噪点 + 逐字符深色抖动 + 游走噪线。
func renderPNG(code string) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, imgW, imgH))
	fill(img, color.RGBA{R: 243, G: 246, B: 251, A: 255})
	for range 100 { // 噪点
		img.Set(rand.IntN(imgW), rand.IntN(imgH), grayish())
	}
	drawCode(img, code)
	for range 3 { // 游走噪线：随机起笔，逐像素上下抖动横穿
		y := 3 + rand.IntN(imgH-6)
		c := grayish()
		for x := 0; x < imgW; x++ {
			img.Set(x, y, c)
			if rand.IntN(3) == 0 {
				y += rand.IntN(3) - 1
				if y < 2 {
					y = 2
				}
				if y > imgH-3 {
					y = imgH - 3
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func fill(img *image.RGBA, c color.Color) {
	for y := 0; y < imgH; y++ {
		for x := 0; x < imgW; x++ {
			img.Set(x, y, c)
		}
	}
}

// charColor 深冷色系：保证与浅底的高对比度
func charColor() color.RGBA {
	return color.RGBA{
		R: uint8(20 + rand.IntN(70)),
		G: uint8(45 + rand.IntN(70)),
		B: uint8(105 + rand.IntN(80)),
		A: 255,
	}
}

func grayish() color.RGBA {
	v := uint8(190 + rand.IntN(60))
	return color.RGBA{R: v, G: v, B: v, A: 255}
}
