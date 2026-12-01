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

// NVMeHealth NVMe SMART/Health Log(0x02) 解析结果。
// 字段偏移按 NVMe 1.x 规范（06-1Fh 为 26 字节保留区，
// Data Units Read 起始于 0x20），已在真实硬件上与 smartctl 对照验证。
type NVMeHealth struct {
	CriticalWarning uint8  `json:"critical_warning"`       // 00
	TemperatureC    int    `json:"temperature_c"`          // 01-02 复合温度(K)-273
	AvailableSpare  uint8  `json:"available_spare"`        // 03 %
	SpareThreshold  uint8  `json:"spare_threshold"`        // 04 %
	PercentageUsed  uint8  `json:"percentage_used"`        // 05 %
	DataUnitsRead   uint64 `json:"data_units_read"`        // 20-2F ×512000B
	DataUnitsWritten uint64 `json:"data_units_written"`    // 30-3F
	HostReadCmds    uint64 `json:"host_read_cmds"`         // 40-4F
	HostWriteCmds   uint64 `json:"host_write_cmds"`        // 50-5F
	ControllerBusyMin uint64 `json:"controller_busy_min"`  // 60-6F 分钟
	PowerCycles     uint64 `json:"power_cycles"`           // 70-7F
	PowerOnHours    uint64 `json:"power_on_hours"`         // 80-8F
	UnsafeShutdowns uint64 `json:"unsafe_shutdowns"`       // 90-9F
	MediaErrors     uint64 `json:"media_errors"`           // A0-AF
	ErrLogEntries   uint64 `json:"err_log_entries"`        // B0-BF
	BytesRead       uint64 `json:"bytes_read,omitempty"`
	BytesWritten    uint64 `json:"bytes_written,omitempty"`
}

// ATAIdentify IDENTIFY DEVICE(0xEC) 512B 解析结果（字符串为字反转义）。
type ATAIdentify struct {
	Model    string `json:"model,omitempty"`    // words 27-46
	Serial   string `json:"serial,omitempty"`   // words 10-19
	Firmware string `json:"firmware,omitempty"` // words 23-26
	RotRate  int    `json:"rot_rate,omitempty"` // word 217 介质转速(0/1=非旋转)
	// word 217=0（或 1）表示非旋转介质；word 219 为其扩展
	IsSSD bool `json:"is_ssd,omitempty"`
}

// Detail 结构化健康详情（按通道二选一填充）。
type Detail struct {
	// NVMe SMART/Health Log
	NVMe *NVMeHealth `json:"nvme,omitempty"`
	// ATA IDENTIFY DEVICE
	ATAIdentify *ATAIdentify `json:"ata_identify,omitempty"`
	// ATA SMART 属性表
	ATAAttrs []Attr `json:"ata_attrs,omitempty"`
	// ATA SMART RETURN STATUS 判定（阈值是否越过）
	AtaThreshold string `json:"ata_threshold,omitempty"` // passed / exceeded / ""
	// 整体健康结论与依据说明
	Health  Health `json:"health"`
	Reasons []string `json:"reasons,omitempty"`
}
