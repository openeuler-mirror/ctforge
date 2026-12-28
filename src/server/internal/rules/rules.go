// Package rules 管理告警规则与通知渠道配置（持久化到 JSON）。
// 规则定义：什么事件（kind）→ 什么级别 → 发到哪些渠道 → 什么时间段允许发送。
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ctforge/server/internal/notify"
)

// Rule 单条告警规则
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Kinds    []string `json:"kinds"`     // offline / high_cpu / high_mem / high_swap / high_disk / ssh_brute / net_spike / *
	MinLevel string   `json:"min_level"` // info / warning / critical
	Channels []string `json:"channels"`  // 渠道 ID 列表
	// 发送时间段：如 ["09:00-22:00"]，空=全天
	TimeWindows []string `json:"time_windows,omitempty"`
	// 静默期（秒）：同一 agent 同 kind 在此时段内不重复发送
	CooldownSec int `json:"cooldown_sec"`
}

// Config 整体配置
type Config struct {
	Channels []*notify.Channel `json:"channels"`
	Rules    []*Rule           `json:"rules"`
}

type Manager struct {
	mu       sync.RWMutex
	path     string
	cfg      *Config
	lastSent map[string]time.Time // key: agentID|kind|ruleID（静默期按规则独立计时）
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{path: path, lastSent: make(map[string]time.Time)}
	if err := m.load(); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		m.cfg = &Config{Rules: []*Rule{}}
		if err := m.save(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		// 路由配置坏一个字节不该拦住整个监控栈启动——main 对
		// NewManager 失败是 log.Fatalf。Unmarshal 失败＝内容确定不可用，
		// 先挪 .corrupt 留最近一代供人工抢救（重命名覆盖式，一代足够定位），
		// 降级空配置继续跑；备份自身失败则原样上抛根因、不动原文件。
		if rerr := os.Rename(m.path, m.path+".corrupt"); rerr == nil {
			log.Printf("[rules] 配置文件损坏，已备份为 %s.corrupt，从空配置继续: %v", m.path, err)
			m.cfg = &Config{Rules: []*Rule{}}
			return nil
		}
		return err
	}
	m.cfg = &cfg
	return nil
}

func (m *Manager) save() error {
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// Get 返回配置的深拷贝。调用方（HTTP 序列化/测试通知）持有返回值期间，
// Upsert* 仍可能并发就地修改内部 cfg——返回内部指针会读到撕裂状态。
func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneConfig(m.cfg)
}

func cloneConfig(c *Config) *Config {
	if c == nil {
		return nil
	}
	out := &Config{
		Channels: make([]*notify.Channel, len(c.Channels)),
		Rules:    make([]*Rule, len(c.Rules)),
	}
	for i, ch := range c.Channels {
		out.Channels[i] = cloneChannel(ch)
	}
	for i, r := range c.Rules {
		out.Rules[i] = cloneRule(r)
	}
	return out
}

func cloneChannel(c *notify.Channel) *notify.Channel {
	if c == nil {
		return nil
	}
	cp := *c
	cp.To = append([]string(nil), c.To...)
	if c.Headers != nil {
		cp.Headers = make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			cp.Headers[k] = v
		}
	}
	return &cp
}

func cloneRule(r *Rule) *Rule {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Kinds = append([]string(nil), r.Kinds...)
	cp.Channels = append([]string(nil), r.Channels...)
	cp.TimeWindows = append([]string(nil), r.TimeWindows...)
	return &cp
}

// ErrInvalidConfig 配置校验失败：调用方应向客户端回 400 而非 500。
var ErrInvalidConfig = errors.New("invalid config")

// levelRanks 告警级别 → 排序（MinLevel 的合法值域）。
// Match 对未知 MinLevel 取映射缺省 0（等同 info）——静默放行会让
// 「warning 起报」的笔误规则变成「全都报」，必须在配置入口拒绝。
var levelRanks = map[string]int{"info": 0, "warning": 1, "critical": 2}

// validateRule 拒绝语义上会被引擎静默曲解的规则字段。
func validateRule(r *Rule) error {
	if _, ok := levelRanks[r.MinLevel]; !ok {
		return fmt.Errorf("%w: 规则 %q 的 min_level %q 无效（合法值 info/warning/critical）", ErrInvalidConfig, r.ID, r.MinLevel)
	}
	// 时段格式校验：畸形窗口此前静默入库，inWindows 解析失败即跳过——
	// 全部畸形时规则在配置时段内静默哑火，配置界面无从察觉。
	// 校验与匹配共用 parseWindow，接受集单一权威（单双位小时、跨零点）。
	for _, w := range r.TimeWindows {
		if _, _, ok := parseWindow(w); !ok {
			return fmt.Errorf("%w: 规则 %q 的时段 %q 无效（格式 HH:MM-HH:MM，如 09:00-22:00）", ErrInvalidConfig, r.ID, w)
		}
	}
	return nil
}

// validateChannel 拒绝发送器根本无法投递的渠道配置。渠道此前不校验
// 直接入库：缺 SMTP 主机/收件人、缺 URL 或非 http(s)、端口越界、
// 未知类型/格式的渠道保存成功、界面显示已启用，随后每条匹配告警都
// 在投递时静默失败——运维只能靠「通知怎么一直没来」倒推。校验集
// 镜像 Sender 的发送要求，并保留发送器同一约定：SMTPPort 0 表示
// 默认端口（587），From 缺省回落 Username，webhook 格式缺省 wecom、
// method 缺省 POST（大小写不敏感）。
func validateChannel(c *notify.Channel) error {
	switch c.Type {
	case "email":
		if c.SMTPHost == "" || len(c.To) == 0 {
			return fmt.Errorf("%w: email 渠道 %q 缺少 smtp_host 或收件人", ErrInvalidConfig, c.ID)
		}
		if c.SMTPPort < 0 || c.SMTPPort > 65535 {
			return fmt.Errorf("%w: email 渠道 %q 的 smtp_port %d 越界（0 表示默认端口，1-65535）", ErrInvalidConfig, c.ID, c.SMTPPort)
		}
	case "webhook":
		u, err := url.Parse(c.URL)
		if c.URL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: webhook 渠道 %q 的 url %q 无效（需 http(s) 地址）", ErrInvalidConfig, c.ID, c.URL)
		}
		switch c.Format {
		case "", "wecom", "json":
		default:
			return fmt.Errorf("%w: webhook 渠道 %q 的 format %q 无效（合法值 wecom/json，缺省 wecom）", ErrInvalidConfig, c.ID, c.Format)
		}
		// method 与发送端同口径：归一化大小写后校验，空值＝缺省 POST。
		switch strings.ToUpper(strings.TrimSpace(c.Method)) {
		case "", "GET", "POST", "PUT", "PATCH", "DELETE":
		default:
			return fmt.Errorf("%w: webhook 渠道 %q 的 method %q 无效（合法值 GET/POST/PUT/PATCH/DELETE，缺省 POST）", ErrInvalidConfig, c.ID, c.Method)
		}
	default:
		return fmt.Errorf("%w: 渠道 %q 的 type %q 无效（合法值 email/webhook）", ErrInvalidConfig, c.ID, c.Type)
	}
	return nil
}

// parseWindow 解析 "H:M-H:M" 时段为起止分钟数；ok=false 表示
// 格式或范围无效。inWindows 与配置校验共用：接受集保持一致。
func parseWindow(w string) (start, end int, ok bool) {
	var sh, sm, eh, em int
	if _, err := fmt.Sscanf(w, "%d:%d-%d:%d", &sh, &sm, &eh, &em); err != nil {
		return 0, 0, false
	}
	// 越界时段（"25:00-23:00"、"09:70-18:00"、负数小时）经 Sscanf
	// 照样解析成功：大起点会退化成跨零点窗口，cur<=end 几乎全天命中，
	// 想限时段的规则被静默蜕化成全天放行。越界视为无效。
	if sh < 0 || sh > 23 || sm < 0 || sm > 59 || eh < 0 || eh > 23 || em < 0 || em > 59 {
		return 0, 0, false
	}
	return sh*60 + sm, eh*60 + em, true
}

func (m *Manager) SetCfg(cfg *Config) error {
	if cfg != nil {
		for _, r := range cfg.Rules {
			if err := validateRule(r); err != nil {
				return err
			}
		}
		for _, c := range cfg.Channels {
			if err := validateChannel(c); err != nil {
				return err
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	// 整表替换是规则集变更的唯一生产入口（PUT /api/notify/config）：
	// 新配置里没有的规则，其冷却键从此永不再命中，一并清掉
	if cfg != nil {
		m.pruneCooldown(func(k string) bool {
			for _, r := range cfg.Rules {
				if strings.HasSuffix(k, "|"+r.ID) {
					return true
				}
			}
			return false
		})
	}
	return m.save()
}

// ChannelByID 按 ID 取渠道（密码掩码的哨兵回传路径用；不存在返回 nil）。
func (m *Manager) ChannelByID(id string) *notify.Channel {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.cfg.Channels {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (m *Manager) UpsertChannel(c *notify.Channel) error {
	if err := validateChannel(c); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.cfg.Channels {
		if e.ID == c.ID {
			m.cfg.Channels[i] = c
			return m.save()
		}
	}
	m.cfg.Channels = append(m.cfg.Channels, c)
	return m.save()
}

func (m *Manager) DeleteChannel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.cfg.Channels[:0]
	for _, c := range m.cfg.Channels {
		if c.ID != id {
			out = append(out, c)
		}
	}
	m.cfg.Channels = out
	// 同步清掉规则里的死引用：留着的话 Match 静默跳过，配置界面上
	// 渠道列表里全是幽灵 ID，无从判断规则是否还有效。
	for _, r := range m.cfg.Rules {
		kept := r.Channels[:0]
		for _, cid := range r.Channels {
			if cid != id {
				kept = append(kept, cid)
			}
		}
		r.Channels = kept
	}
	return m.save()
}

func (m *Manager) UpsertRule(r *Rule) error {
	if err := validateRule(r); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.cfg.Rules {
		if e.ID == r.ID {
			m.cfg.Rules[i] = r
			return m.save()
		}
	}
	m.cfg.Rules = append(m.cfg.Rules, r)
	return m.save()
}

func (m *Manager) DeleteRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.cfg.Rules[:0]
	for _, r := range m.cfg.Rules {
		if r.ID != id {
			out = append(out, r)
		}
	}
	m.cfg.Rules = out
	// 被删规则的静默时钟键一并清理（pruneCooldown 注释）
	m.pruneCooldown(func(k string) bool { return !strings.HasSuffix(k, "|"+id) })
	return m.save()
}

// pruneCooldown 清理永不再命中的静默时钟键（调用方须持 m.mu）。键形如
// agent|kind|ruleID：规则离开配置后，它的键就成了纯占内存的孤儿——
// 每个曾命中的 agent×kind 组合各留一条，服务常驻无界累积；同 ID 规则
// 删后重建还会继承前世时钟，被早已过期的旧静默期错误压制（新规则应
// 从零起算）。keep=false 的键被删。判断用 "|"+ruleID 后缀匹配而非按
// 最后一段切割：键由 agent+"|"+kind+"|"+ruleID 拼接，含 "|" 的 ruleID
// 会让切割解析错位，后缀匹配对拼接构造式精确成立。
func (m *Manager) pruneCooldown(keep func(key string) bool) {
	for k := range m.lastSent {
		if !keep(k) {
			delete(m.lastSent, k)
		}
	}
}

// Match 判断某事件应发往哪些渠道；返回 nil 表示不发送。
// 静默期按规则独立计时：每条规则的时钟只被它自己命中渠道的发送推进。
func (m *Manager) Match(agentID, kind, level string, now time.Time) []*notify.Channel {
	m.mu.Lock()
	defer m.mu.Unlock()

	rank := levelRanks[level]

	seen := map[string]bool{}
	var out []*notify.Channel

	for _, r := range m.cfg.Rules {
		if !r.Enabled {
			continue
		}
		// kind 匹配
		matchKind := false
		for _, k := range r.Kinds {
			if k == "*" || k == kind {
				matchKind = true
				break
			}
		}
		if !matchKind {
			continue
		}
		// 级别匹配
		if levelRanks[r.MinLevel] > rank {
			continue
		}
		// 时间段
		if !inWindows(r.TimeWindows, now) {
			continue
		}
		// 静默期：时钟按规则独立记（agent|kind|ruleID）。共享时钟会被
		// 无冷却规则的每次命中持续刷新，带冷却规则的窗口永不到期。
		key := agentID + "|" + kind + "|" + r.ID
		if r.CooldownSec > 0 {
			if last, ok := m.lastSent[key]; ok && now.Sub(last).Seconds() < float64(r.CooldownSec) {
				continue
			}
		}
		// 收集渠道
		sent := false
		for _, cid := range r.Channels {
			if seen[cid] {
				continue
			}
			for _, ch := range m.cfg.Channels {
				if ch.ID == cid && ch.Enabled {
					// 返回拷贝：调用方（monitor 的发送 goroutine）持有期间，
					// UpsertChannel 仍可能并发改写该渠道
					out = append(out, cloneChannel(ch))
					seen[cid] = true
					sent = true
				}
			}
		}
		// 本条规则确有渠道命中才推进它自己的静默时钟
		if sent {
			m.lastSent[key] = now
		}
	}
	return out
}

func inWindows(windows []string, now time.Time) bool {
	if len(windows) == 0 {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	for _, w := range windows {
		start, end, ok := parseWindow(w)
		if !ok {
			continue
		}
		if start <= end {
			if cur >= start && cur <= end {
				return true
			}
		} else { // 跨零点，如 22:00-06:00
			if cur >= start || cur <= end {
				return true
			}
		}
	}
	return false
}
