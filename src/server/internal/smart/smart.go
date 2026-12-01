// Package smart 解析 agent 上报的磁盘 SMART 原始数据。
//
// agent（C 侧）不依赖 smartctl，只通过 NVMe admin 命令 / SG_IO ATA
// PASS-THROUGH 取回 512 字节原始日志（base64 上报）。本包在服务端完成
// 字段解析与健康判定，目标机器无需安装任何工具。
package smart

// ---- 通用结构（对 NVMe 与 ATA 统一） ----

// Attr 单条 SMART 属性（ATA）或单项指标（NVMe 折算）。
type Attr struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Value int    `json:"value"`
	Worst int    `json:"worst"`
	Thresh int   `json:"thresh,omitempty"`
	Raw   uint64 `json:"raw"`
	// RawText 展示用文本（温度 ℃、时长小时等已折算）。
	RawText string `json:"raw_text,omitempty"`
	Warn    bool   `json:"warn,omitempty"`
}

// Health 单盘健康结论：ok / warn / fail / unknown / unsupported。
type Health string

const (
	HealthOK          Health = "ok"
	HealthWarn        Health = "warn"
	HealthFail        Health = "fail"
	HealthUnknown     Health = "unknown"
	HealthUnsupported Health = "unsupported"
)
