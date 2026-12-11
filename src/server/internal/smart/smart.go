// Package smart 解析 agent 上报的磁盘 SMART 原始数据。
//
// agent（C 侧）不依赖 smartctl，只通过 NVMe admin 命令 / SG_IO ATA
// PASS-THROUGH 取回 512 字节原始日志（base64 上报）。本包在服务端完成
// 字段解析与健康判定，目标机器无需安装任何工具。
package smart

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

// ---- 通用结构（对 NVMe 与 ATA 统一） ----

// Attr 单条 SMART 属性（ATA）或单项指标（NVMe 折算）。
type Attr struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Value  int    `json:"value"`
	Worst  int    `json:"worst"`
	Thresh int    `json:"thresh,omitempty"`
	Raw    uint64 `json:"raw"`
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
	CriticalWarning   uint8  `json:"critical_warning"`    // 00
	TemperatureC      int    `json:"temperature_c"`       // 01-02 复合温度(K)-273
	AvailableSpare    uint8  `json:"available_spare"`     // 03 %
	SpareThreshold    uint8  `json:"spare_threshold"`     // 04 %
	PercentageUsed    uint8  `json:"percentage_used"`     // 05 %
	DataUnitsRead     uint64 `json:"data_units_read"`     // 20-2F ×512000B
	DataUnitsWritten  uint64 `json:"data_units_written"`  // 30-3F
	HostReadCmds      uint64 `json:"host_read_cmds"`      // 40-4F
	HostWriteCmds     uint64 `json:"host_write_cmds"`     // 50-5F
	ControllerBusyMin uint64 `json:"controller_busy_min"` // 60-6F 分钟
	PowerCycles       uint64 `json:"power_cycles"`        // 70-7F
	PowerOnHours      uint64 `json:"power_on_hours"`      // 80-8F
	UnsafeShutdowns   uint64 `json:"unsafe_shutdowns"`    // 90-9F
	MediaErrors       uint64 `json:"media_errors"`        // A0-AF
	ErrLogEntries     uint64 `json:"err_log_entries"`     // B0-BF
	BytesRead         uint64 `json:"bytes_read,omitempty"`
	BytesWritten      uint64 `json:"bytes_written,omitempty"`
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
	Health  Health   `json:"health"`
	Reasons []string `json:"reasons,omitempty"`
}

// ---- 内部工具 ----

func checkedMul(v uint64, m uint64) uint64 {
	if v == 0 || m == 0 {
		return 0
	}
	if v > math.MaxUint64/m {
		return math.MaxUint64
	}
	return v * m
}

// padRight 6 字节 raw 补齐 8 字节（LE uint64 读取）。
func padRight(b []byte) []byte {
	out := make([]byte, 8)
	copy(out, b)
	return out
}

// trimAtaString IDENTIFY 字符串按字反转（每 2 字节互换）后修剪：
// 去零字节与空白（padding 两类都可能出现）。
func trimAtaString(b []byte) string {
	// 大端字对：每个 word 内字节序与主机相反
	out := make([]byte, 0, len(b))
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, b[i+1], b[i])
	}
	return strings.Trim(string(out), "\x00 \t")
}

// ParseNVMeHealth 解析 NVMe SMART/Health Log 512 字节。
func ParseNVMeHealth(b []byte) (*NVMeHealth, error) {
	// 最高读到 ErrLogEntries（0xB0-0xB7，b[176:184]）：截断日志必须在此
	// 拒绝——此前 128 字节的门会放行 128..183 字节输入，解析读到开机
	// 小时数及之后字段时直接 slice bounds panic，agent 截断上报即打崩
	// 磁盘页的解析路径（httpapi Enrich 调用链）。
	if len(b) < 184 {
		return nil, fmt.Errorf("nvme health log too short: %d", len(b))
	}
	le := binary.LittleEndian
	h := &NVMeHealth{
		CriticalWarning:   b[0],
		TemperatureC:      int(le.Uint16(b[1:3])) - 273,
		AvailableSpare:    b[3],
		SpareThreshold:    b[4],
		PercentageUsed:    b[5],
		DataUnitsRead:     le.Uint64(b[32:40]),
		DataUnitsWritten:  le.Uint64(b[48:56]),
		HostReadCmds:      le.Uint64(b[64:72]),
		HostWriteCmds:     le.Uint64(b[80:88]),
		ControllerBusyMin: le.Uint64(b[96:104]),
		PowerCycles:       le.Uint64(b[112:120]),
		PowerOnHours:      le.Uint64(b[128:136]),
		UnsafeShutdowns:   le.Uint64(b[144:152]),
		MediaErrors:       le.Uint64(b[160:168]),
		ErrLogEntries:     le.Uint64(b[176:184]),
	}
	h.BytesRead = checkedMul(h.DataUnitsRead, 512000)
	h.BytesWritten = checkedMul(h.DataUnitsWritten, 512000)
	return h, nil
}

// DecodeBase64 agent 上报的原始数据解码。
func DecodeBase64(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty payload")
	}
	return base64.StdEncoding.DecodeString(s)
}

// ParseATAIdentify 解析 IDENTIFY DEVICE 512 字节。
func ParseATAIdentify(b []byte) (*ATAIdentify, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("identify data too short: %d", len(b))
	}
	id := &ATAIdentify{
		Model:    trimAtaString(b[54:94]),                            // words 27-46
		Serial:   trimAtaString(b[20:40]),                            // words 10-19
		Firmware: trimAtaString(b[46:54]),                            // words 23-26
		RotRate:  int(int16(binary.LittleEndian.Uint16(b[434:436]))), // word 217
	}
	// word 217=0（或 1）表示非旋转介质；word 219 为其扩展
	id.IsSSD = id.RotRate == 0 || id.RotRate == 1
	return id, nil
}

// knownAtaName 常见 SMART 属性 id → 名称（未收录返回 Unknown_Attribute_N）。
func knownAtaName(id int) string {
	if n, ok := knownAtaAttrs[id]; ok {
		return n
	}
	return fmt.Sprintf("Unknown_Attribute_%d", id)
}

var knownAtaAttrs = map[int]string{
	1:   "Raw_Read_Error_Rate",
	2:   "Throughput_Performance",
	3:   "Spin_Up_Time",
	4:   "Start_Stop_Count",
	5:   "Reallocated_Sector_Ct",
	6:   "Read_Channel_Margin",
	7:   "Seek_Error_Rate",
	8:   "Seek_Time_Performance",
	9:   "Power_On_Hours",
	10:  "Spin_Retry_Count",
	11:  "Calibration_Retry_Count",
	12:  "Power_Cycle_Count",
	13:  "Read_Soft_Error_Rate",
	22:  "Helium_Level",
	100: "Unknown_Attribute_100",
	170: "Available_Reserved_Space",
	171: "Program_Fail_Count",
	172: "Erase_Fail_Count",
	173: "Wear_Leveling_Count",
	174: "Unexpected_Power_Loss",
	175: "Power_Loss_Protection_Failure",
	176: "Erase_Fail_Count_Chip",
	177: "Wear_Range_Delta",
	181: "Program_Fail_Count_Total",
	182: "Erase_Fail_Count_Total",
	183: "Runtime_Bad_Block",
	184: "End_to_End_Error",
	187: "Reported_Uncorrect",
	188: "Command_Timeout",
	189: "High_Fly_Writes",
	190: "Airflow_Temperature_Celsius",
	191: "G_Sense_Error_Rate",
	192: "Power_Off_Retract_Count",
	193: "Load_Cycle_Count",
	194: "Temperature_Celsius",
	195: "Hardware_ECC_Recovered",
	196: "Reallocated_Event_Count",
	197: "Current_Pending_Sector",
	198: "Offline_Uncorrectable",
	199: "UDMA_CRC_Error_Count",
	200: "Multi_Zone_Error_Rate",
	201: "Soft_Read_Error_Rate",
	202: "Data_Address_Mark_Error",
	206: "Flying_Height",
	231: "SSD_Life_Left",
	232: "Endurance_Remaining",
	233: "Media_Wearout_Indicator",
	234: "Thermal_Throttle",
	241: "Total_LBAs_Written",
	242: "Total_LBAs_Read",
	249: "NAND_Writes_1GiB",
}

// warnAtaAttrs 关键告警属性：raw > 0 即标 Warn。
var warnAtaAttrs = map[int]bool{
	5:   true, // Reallocated_Sector_Ct
	187: true, // Reported_Uncorrect
	196: true, // Reallocated_Event_Count
	197: true, // Current_Pending_Sector
	198: true, // Offline_Uncorrectable
}

// ataRawText 个别属性 raw 值折算为可读文本。
func ataRawText(id int, raw uint64) string {
	switch id {
	case 9: // 小时
		return fmt.Sprintf("%d h", raw)
	case 194, 190: // 温度：低字节
		if t := raw & 0xFF; t > 0 && t < 128 {
			return fmt.Sprintf("%d °C", t)
		}
		if t := (raw >> 24) & 0xFF; t > 0 && t < 128 {
			return fmt.Sprintf("%d °C", t)
		}
		return ""
	case 12, 4, 3, 193, 192: // 计数
		return fmt.Sprintf("%d", raw)
	default:
		return ""
	}
}

// ParseATASmart 解析 ATA SMART READ DATA 512 字节：
// 偏移 2 起共 30 条 12 字节属性记录（id/flags/value/worst/raw6/res1）。
func ParseATASmart(b []byte) ([]Attr, error) {
	if len(b) < 362 {
		return nil, fmt.Errorf("smart data too short: %d", len(b))
	}
	attrs := make([]Attr, 0, 12)
	for i := 0; i < 30; i++ {
		rec := b[2+i*12 : 14+i*12]
		id := int(rec[0])
		if id == 0 {
			continue
		}
		a := Attr{
			ID:    id,
			Value: int(rec[3]),
			Worst: int(rec[4]),
			Raw:   binary.LittleEndian.Uint64(padRight(rec[5:11])),
		}
		a.Name = knownAtaName(id)
		a.Warn = warnAtaAttrs[id] && a.Raw > 0
		a.RawText = ataRawText(id, a.Raw)
		attrs = append(attrs, a)
	}
	return attrs, nil
}

// AtaThresholdStatus 由 SMART RETURN STATUS 的 LBA_MID/HIGH 原始字节判定。
// 约定（ATA8-ACS）：0xC2/0x4F=未越过阈值（PASSED），0x2C/0xF4=已越过
// 阈值（FAILED）。已与 smartctl -H 在真实 SATA 盘上对照验证：
// PASSED ↔ LM=0x4F / LH=0xC2。
func AtaThresholdStatus(mid, high int) string {
	switch {
	case high == 0x2C && mid == 0xF4:
		return "exceeded"
	case high == 0xC2 && mid == 0x4F:
		return "passed"
	default:
		return ""
	}
}
