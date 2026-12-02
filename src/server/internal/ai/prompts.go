package ai

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ==================== 安全中心 / AI 安全 / AI 运营 prompt ====================
//
// 与单主机 AI 分析（BuildPrompt + sysPrompt）同一条技术路径：
// 组装 JSON 数据 → OpenAI 兼容端点 → 约定 JSON 输出（summary/issues/suggests）。
// 差别只在系统人设：威胁研判用安全分析师、值班摘要用值班工程师。

// jsonContract Analyze 约定的 JSON 输出格式说明（各人设 prompt 通用）。
const jsonContract = `请严格按以下 JSON 格式输出（不要加任何 markdown 标记）：
{"summary":"...","issues":[{"title":"...","level":"info|warning|critical","detail":"...","metric":"..."}],"suggests":["...","..."]}`

// ThreatSysPrompt 威胁研判人设：整体安全态势研判。
func ThreatSysPrompt() string {
	return `你是一位资深主机安全分析师，负责一批 Linux 服务器的整体安全态势。用户会给你近一段时间的安全数据（JSON 格式）：客户端上报的安全异常告警（如 SSH 暴力破解、网络流量异常）与每台主机的安全审计摘要（合规检查通过/警告/失败计数、防火墙与 SSH 配置、ctforged 入侵检测守护状态）。你需要：
1. summary：2-3 句话研判整体安全态势——是否有攻击迹象、薄弱环节、整体风险评级（低/中/高）
2. issues：逐条列出风险（每条含 title/level/detail/metric；detail 里点明依据的告警与主机，metric 填相关数量或状态）
3. suggests：给出可执行的处置建议（每条一句话，按优先级排序）

` + jsonContract
}

// DutySysPrompt 值班摘要人设：平台运行情况日报。
func DutySysPrompt() string {
	return `你是一位资深 Linux 运维值班工程师，为一批服务器写值班交接摘要。用户会给你近 24 小时的平台运行数据（JSON 格式）：主机规模与在线率、上下线事件、告警（含已恢复）、定时任务执行结果。你需要：
1. summary：3-4 句话概括值班期内的整体运行情况（规模、稳定性、告警与任务执行概况）
2. issues：逐条列出需要接班人关注的异常（每条含 title/level/detail/metric；detail 点明主机与时间，metric 填相关数值）
3. suggests：给出建议的跟进动作（每条一句话）

` + jsonContract
}

// AlertBrief 告警摘要（喂给 prompt 的精简形态）
type AlertBrief struct {
	Host     string `json:"host"`
	Kind     string `json:"kind"`
	Level    string `json:"level"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	At       string `json:"at"` // 人读时间
	Resolved bool   `json:"resolved"`
}

// HostSecBrief 单主机安全摘要
type HostSecBrief struct {
	Host           string `json:"host"`
	Online         bool   `json:"online"`
	CtforgeState   string `json:"ctforge_state"`
	Audited        bool   `json:"audited"`
	Pass           int    `json:"pass"`
	Warn           int    `json:"warn"`
	Fail           int    `json:"fail"`
	FirewallActive bool   `json:"firewall_active"`
	SSHRootLogin   bool   `json:"ssh_root_login"`
	SSHPassword    bool   `json:"ssh_password_auth"`
}

// ThreatData 威胁研判输入
type ThreatData struct {
	Window     string         `json:"window"` // 如 "24h"
	Alerts     []AlertBrief   `json:"anomaly_alerts"`
	HostStates []HostSecBrief `json:"hosts"`
}

// BuildThreatPrompt 组装威胁研判 prompt。
func BuildThreatPrompt(d ThreatData) string {
	j, _ := json.Marshal(d)
	return fmt.Sprintf(`统计窗口：近 %s

安全数据：
%s

请研判当前整体安全态势。`, d.Window, j)
}

// HostBrief 值班摘要用主机简况
type HostBrief struct {
	Host   string  `json:"host"`
	Online bool    `json:"online"`
	CPU    float64 `json:"cpu_percent,omitempty"`
	Mem    float64 `json:"mem_percent,omitempty"`
	Disk   float64 `json:"disk_percent,omitempty"`
}

// EventBrief 上下线事件摘要
type EventBrief struct {
	Host  string `json:"host"`
	Kind  string `json:"kind"` // online / offline
	At    string `json:"at"`
	Note  string `json:"note,omitempty"` // 如 离线 12 分钟
	Count int64  `json:"count,omitempty"`
}

// TaskBrief 定时任务执行摘要
type TaskBrief struct {
	Task   string `json:"task"`
	Host   string `json:"host"`
	OK     bool   `json:"ok"`
	At     string `json:"at"`
	Note   string `json:"note,omitempty"` // 失败原因 / 超时
}

// DutyData 值班摘要输入
type DutyData struct {
	Window     string       `json:"window"`
	Hosts      []HostBrief  `json:"hosts"`
	OnlineRate float64      `json:"online_rate"`
	Events     []EventBrief `json:"events"`
	Alerts     []AlertBrief `json:"alerts"`
	Tasks      []TaskBrief  `json:"tasks"`
	TaskTotal  int          `json:"task_total"`
	TaskOK     int          `json:"task_ok"`
	TaskFail   int          `json:"task_fail"`
}

// BuildDutyPrompt 组装值班摘要 prompt。
func BuildDutyPrompt(d DutyData) string {
	j, _ := json.Marshal(d)
	return fmt.Sprintf(`统计窗口：近 %s

平台运行数据：
%s

请生成值班交接摘要。`, d.Window, j)
}

// FmtTime 毫秒时间戳 → 本地可读时间（prompt 用；零值返回空串）。
func FmtTime(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).Format("2006-01-02 15:04")
}

// TrimDetail 截断过长的 detail（告警 detail 可能带大段输出，喂模型前收敛）。
func TrimDetail(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 {
		n = 200
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
