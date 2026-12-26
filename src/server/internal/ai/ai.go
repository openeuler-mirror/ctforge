// Package ai 提供 OpenAI 兼容 API 调用：采集指标后自动分析并给出建议。
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config AI 配置
type Config struct {
	Enabled   bool   `json:"enabled"`
	BaseURL   string `json:"base_url"` // 如 https://api.openai.com/v1 或自建兼容端点
	APIKey    string `json:"api_key"`
	Model     string `json:"model"` // 如 gpt-4o-mini
	MaxTokens int    `json:"max_tokens"`
}

// Analysis 分析结果
type Analysis struct {
	OK         bool     `json:"ok"`
	Summary    string   `json:"summary"`       // 一句话结论
	Issues     []Issue  `json:"issues"`        // 异常项列表
	Suggests   []string `json:"suggests"`      // 建议列表
	Raw        string   `json:"raw,omitempty"` // 原始回复（调试用）
	AnalyzedAt int64    `json:"analyzed_at"`
}

type Issue struct {
	Title  string `json:"title"`
	Level  string `json:"level"` // info / warning / critical
	Detail string `json:"detail"`
	Metric string `json:"metric"` // 相关指标
}

// aiBudgetPerMin 全局 AI 调用预算：滑动窗口内最多 6 次真实出站调用。
// 四个 AI 端点（单机指标分析、崩溃日志研判、威胁研判、值班摘要）共用
// 配置里的同一把 API Key——预算属于钥匙而非用户：按用户分桶时 N 个
// 用户各打满 N 倍预算，账单还是同一张。此前全链零缓存零限流，任何
// 持有 system.ai 的用户连点刷新或脚本循环即可把计费 API 打穿；6 次/分
// 取「小团队并行使用不误伤」与「失控循环有界（最坏 360 次/小时）」
// 之间的量级。
const aiBudgetPerMin = 6

// aiBudgetWindow 预算滑动窗口宽度。var 供测试收窄（tsdbQueryBudget
// 同款纪律）。
var aiBudgetWindow = time.Minute

// ErrRateLimited 滑动窗口内的全局调用预算已耗尽。httpapi 据此回 429
// 而非 502——限流是客户端「稍后再试」，不是上游故障。
var ErrRateLimited = errors.New("ai rate limited")

type Analyzer struct {
	mu     sync.RWMutex
	cfg    *Config
	client *http.Client
	called []time.Time // 窗口内出站调用时刻（charge 维护，mu 写锁保护）
}

func NewAnalyzer(cfg *Config) *Analyzer {
	return &Analyzer{
		cfg:    cfg,
		client: &http.Client{Timeout: 60 * time.Second},
	}
}

// Config 返回当前配置的快照副本（并发安全：配置可被 UpdateCfg 热更新）
func (a *Analyzer) Config() Config {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.cfg == nil {
		return Config{}
	}
	return *a.cfg
}

// UpdateCfg 原子替换配置（httpapi 保存 AI 配置时调用）
func (a *Analyzer) UpdateCfg(cfg Config) {
	a.mu.Lock()
	a.cfg = &cfg
	a.mu.Unlock()
}

func (a *Analyzer) Enabled() bool {
	cfg := a.Config()
	return cfg.Enabled && cfg.APIKey != ""
}

// Analyze 调用 OpenAI 兼容端点分析指标
func (a *Analyzer) Analyze(ctx context.Context, prompt string) (*Analysis, error) {
	return a.analyze(ctx, sysPrompt(), prompt)
}

// AnalyzeAs 用自定义人设分析（威胁研判/值班摘要等全局 AI 能力复用同一条链路）。
func (a *Analyzer) AnalyzeAs(ctx context.Context, sys, prompt string) (*Analysis, error) {
	if sys == "" {
		sys = sysPrompt()
	}
	return a.analyze(ctx, sys, prompt)
}

// charge 记账一次全局调用预算，窗口内已满则拒绝。预算只计真实出站
// 调用：未启用/未配置在记账之前就被拒，被限流的调用也不占窗口
// （否则一次风暴后预算被拒绝本身锁死）。
func (a *Analyzer) charge() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	kept := a.called[:0]
	for _, t := range a.called {
		if now.Sub(t) < aiBudgetWindow {
			kept = append(kept, t)
		}
	}
	a.called = kept
	if len(a.called) >= aiBudgetPerMin {
		return fmt.Errorf("%w: 全局预算每分钟 %d 次（四个 AI 端点共享）", ErrRateLimited, aiBudgetPerMin)
	}
	a.called = append(a.called, now)
	return nil
}

func (a *Analyzer) analyze(ctx context.Context, sys, prompt string) (*Analysis, error) {
	cfg := a.Config()
	if !cfg.Enabled || cfg.APIKey == "" {
		return nil, fmt.Errorf("AI 分析未启用（请先在配置里填 API Key）")
	}
	// 全局预算记账：计费钥匙唯一，预算先于出站（见 aiBudgetPerMin）
	if err := a.charge(); err != nil {
		return nil, err
	}

	payload := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": sys},
			{"role": "user", "content": prompt},
		},
		"max_tokens":  cfg.MaxTokens,
		"temperature": 0.2,
	}
	if cfg.MaxTokens <= 0 {
		payload["max_tokens"] = 2000
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	url := cfg.BaseURL
	if url == "" {
		url = "https://api.openai.com/v1"
	}
	url = url + "/chat/completions"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("AI 调用失败: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AI 返回 %d: %s", resp.StatusCode, string(data[:min(200, len(data))]))
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	if len(result.Choices) == 0 {
		return nil, fmt.Errorf("AI 返回空结果")
	}
	content := result.Choices[0].Message.Content

	out := &Analysis{
		OK:         true,
		Raw:        content,
		AnalyzedAt: time.Now().UnixMilli(),
	}

	// 尝试解析 JSON 格式的结构化结果（让 AI 按指定 JSON 格式输出）
	var parsed struct {
		Summary  string   `json:"summary"`
		Issues   []Issue  `json:"issues"`
		Suggests []string `json:"suggests"`
	}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		// 常见违约：模型把 JSON 包进 ```json 围栏（人设明令禁止但时常发生）。
		// 剥掉围栏再试一次，否则整段围栏原文会作为 summary 展示成原始文本。
		json.Unmarshal([]byte(stripJSONFence(content)), &parsed)
	}
	if parsed.Summary != "" {
		out.Summary = parsed.Summary
		out.Issues = parsed.Issues
		out.Suggests = parsed.Suggests
	} else {
		// 非 JSON：整段作为 summary
		out.Summary = content
	}
	return out, nil
}

// stripJSONFence 剥掉模型常见的 markdown 代码围栏（```json ... ``` 一类）。
// 人设要求不要加 markdown 标记，但模型时常违反；围栏会让 Unmarshal 直接
// 失败，结构化结果退化成整段原始文本。
func stripJSONFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	// 剥起始围栏行（```json / ``` 等，到行尾）
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	} else {
		s = strings.TrimPrefix(strings.TrimPrefix(s, "```json"), "```")
	}
	// 剥收尾围栏
	if j := strings.LastIndex(s, "```"); j >= 0 {
		s = s[:j]
	}
	return strings.TrimSpace(s)
}

func sysPrompt() string {
	return `你是一位资深 Linux 运维专家。用户会给你一台 Linux 主机的实时指标数据（JSON 格式），你需要：
1. 用一句话总结系统健康状况（summary 字段）
2. 列出发现的所有异常项（issues 数组，每项含 title/level/detail/metric）
3. 给出可执行的优化建议（suggests 数组，每项一句话）

请严格按以下 JSON 格式输出（不要加任何 markdown 标记）：
{"summary":"...","issues":[{"title":"...","level":"info|warning|critical","detail":"...","metric":"..."}],"suggests":["...","..."]}`
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// BuildPrompt 组装分析 prompt（由调用方组装指标数据）
func BuildPrompt(hostname, osVersion, kernel string, metrics map[string]any, hardware map[string]any) string {
	mJSON, _ := json.Marshal(metrics)
	hJSON, _ := json.Marshal(hardware)
	return fmt.Sprintf(`主机：%s
系统：%s
内核：%s

实时指标：
%s

硬件信息：
%s

请分析该主机的健康状况，找出异常指标并给出优化建议。`, hostname, osVersion, kernel, mJSON, hJSON)
}
