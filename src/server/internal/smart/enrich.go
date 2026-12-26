// enrich.go 把 agent 上报的磁盘原始数据（proto.DiskSmartRaw）组合为
// 面向前端的统一健康视图：sysfs 基础信息 + SMART 解析 + 健康结论。
package smart

import (
	"fmt"

	"ctforge/server/internal/proto"
)

// DiskView 单盘健康视图（API 响应结构）。
type DiskView struct {
	Name       string `json:"name"`
	Device     string `json:"device"`
	Model      string `json:"model,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Firmware   string `json:"firmware,omitempty"`
	SizeBytes  uint64 `json:"size_bytes"`
	Rotational int    `json:"rotational"`
	Transport  string `json:"transport"`
	MountOn    string `json:"mount_on,omitempty"`

	// 解析后的 SMART 详情（按通道二选一）
	NVMe         *NVMeHealth  `json:"nvme,omitempty"`
	ATAIdentify  *ATAIdentify `json:"ata_identify,omitempty"`
	ATAAttrs     []Attr       `json:"ata_attrs,omitempty"`
	AtaThreshold string       `json:"ata_threshold,omitempty"` // passed / exceeded / ""

	Health  Health   `json:"health"` // ok / warn / fail / unknown / unsupported
	Reasons []string `json:"reasons,omitempty"`
	Error   string   `json:"error,omitempty"` // 采集失败原因
}

// Enrich 逐盘解析：基础信息来自 sysfs；ATA 型号/序列号优先取 IDENTIFY
// （sysfs 常缺失或截断）；健康结论由各通道规则判定。
func Enrich(d proto.DiskSmartRaw) DiskView {
	v := DiskView{
		Name:       d.Name,
		Device:     d.Device,
		Model:      d.Model,
		Serial:     d.Serial,
		Firmware:   d.Firmware,
		SizeBytes:  d.SizeBytes,
		Rotational: d.Rotational,
		Transport:  d.Transport,
		MountOn:    d.MountOn,
		Health:     HealthUnknown,
		Error:      d.SmartError,
	}
	switch d.SmartFormat {
	case "nvme_health":
		enrichNVMe(&v, d)
	case "ata_smart":
		enrichATA(&v, d)
	default:
		// 无 SMART 通道：virtio/usb 等虚拟或桥接传输
		if d.SmartError == "" {
			v.Health = HealthUnsupported
			v.Reasons = append(v.Reasons, unsupportedReason(d.Transport))
		} else {
			v.Health = HealthUnknown
			v.Reasons = append(v.Reasons, fmt.Sprintf("SMART 读取失败: %s", d.SmartError))
		}
	}
	return v
}

func enrichNVMe(v *DiskView, d proto.DiskSmartRaw) {
	raw, err := DecodeBase64(d.SmartRaw)
	if err != nil {
		v.Health = HealthUnknown
		v.Reasons = append(v.Reasons, "SMART 数据解码失败")
		return
	}
	h, err := ParseNVMeHealth(raw)
	if err != nil {
		v.Health = HealthUnknown
		v.Reasons = append(v.Reasons, err.Error())
		return
	}
	v.NVMe = h
	v.Health = HealthOK

	// 严重警告位（NVMe 1.x）：任一位置位即 fail
	if h.CriticalWarning != 0 {
		v.Health = HealthFail
		if h.CriticalWarning&0x01 != 0 {
			v.Reasons = append(v.Reasons, "可用备用空间已低于阈值")
		}
		if h.CriticalWarning&0x02 != 0 {
			v.Reasons = append(v.Reasons, "复合温度超过临界值")
		}
		if h.CriticalWarning&0x04 != 0 {
			v.Reasons = append(v.Reasons, "可靠性已降级（NVM 子系统）")
		}
		if h.CriticalWarning&0x08 != 0 {
			v.Reasons = append(v.Reasons, "介质已置只读")
		}
		if h.CriticalWarning&0x10 != 0 {
			v.Reasons = append(v.Reasons, "易失性内存备份设备失效")
		}
	}
	if h.AvailableSpare > 0 && h.SpareThreshold > 0 && h.AvailableSpare < h.SpareThreshold {
		v.Health = HealthFail
		v.Reasons = append(v.Reasons, fmt.Sprintf("备用空间 %d%% 低于阈值 %d%%", h.AvailableSpare, h.SpareThreshold))
	}
	if h.MediaErrors > 0 || h.ErrLogEntries > 0 {
		v.Health = downgrade(v.Health, HealthWarn)
		v.Reasons = append(v.Reasons, fmt.Sprintf("介质错误 %d 次 / 错误日志 %d 条", h.MediaErrors, h.ErrLogEntries))
	}
	if h.PercentageUsed >= 90 {
		v.Health = downgrade(v.Health, HealthWarn)
		v.Reasons = append(v.Reasons, fmt.Sprintf("寿命已用 %d%%", h.PercentageUsed))
	}
	if len(v.Reasons) == 0 {
		v.Reasons = append(v.Reasons, fmt.Sprintf("温度 %d°C，寿命已用 %d%%，备用空间 %d%%",
			h.TemperatureC, h.PercentageUsed, h.AvailableSpare))
	}
}

func enrichATA(v *DiskView, d proto.DiskSmartRaw) {
	// IDENTIFY：补全 sysfs 缺失的型号/序列号/固件
	if idRaw, err := DecodeBase64(d.IdentifyRaw); err == nil {
		if id, err := ParseATAIdentify(idRaw); err == nil {
			v.ATAIdentify = id
			if id.Model != "" {
				v.Model = id.Model
			}
			if id.Serial != "" {
				v.Serial = id.Serial
			}
			if id.Firmware != "" {
				v.Firmware = id.Firmware
			}
		}
	}

	raw, err := DecodeBase64(d.SmartRaw)
	if err != nil {
		v.Health = HealthUnknown
		v.Reasons = append(v.Reasons, "SMART 数据解码失败")
		return
	}
	attrs, err := ParseATASmart(raw)
	if err != nil {
		v.Health = HealthUnknown
		v.Reasons = append(v.Reasons, err.Error())
		return
	}
	v.ATAAttrs = attrs

	// 整体阈值状态（SMART RETURN STATUS 原始字节判定）
	v.AtaThreshold = AtaThresholdStatus(d.AtaStatusMid, d.AtaStatusHigh)
	v.Health = HealthOK

	// 关键属性告警：重分配 / 待定 / 离线不可纠正 / 未纠正错误上报等
	for _, a := range attrs {
		if !a.Warn || a.Raw == 0 {
			continue
		}
		v.Health = downgrade(v.Health, HealthWarn)
		v.Reasons = append(v.Reasons, fmt.Sprintf("%s (ID %d) = %d", a.Name, a.ID, a.Raw))
	}
	// 接口 CRC 错误单独提示（多为线缆/接触问题）
	for _, a := range attrs {
		if a.ID == 199 && a.Raw > 100 {
			v.Health = downgrade(v.Health, HealthWarn)
			v.Reasons = append(v.Reasons, fmt.Sprintf("UDMA_CRC_Error_Count = %d（检查数据线/接口）", a.Raw))
		}
	}

	switch v.AtaThreshold {
	case "exceeded":
		v.Health = HealthFail
		// exceeded 签名是 LH=0x2C/LM=0xF4（AtaThresholdStatus）；
		// C2/4F 是 PASSED 签名，不得混引。
		v.Reasons = append(v.Reasons, "SMART 整体阈值已超出（RETURN STATUS 2C/F4）")
	case "passed":
		if len(v.Reasons) == 0 {
			v.Reasons = append(v.Reasons, "SMART 自检通过，阈值未超出")
		}
	default:
		// RETURN STATUS 不可用时仅按属性判定
		if len(v.Reasons) == 0 {
			v.Reasons = append(v.Reasons, "整体阈值状态不可用，按关键属性判定")
		} else {
			v.Reasons = append(v.Reasons, "整体阈值状态不可用")
		}
	}
}

func unsupportedReason(transport string) string {
	switch transport {
	case "virtio":
		return "virtio 虚拟磁盘不支持 SMART 直读"
	case "usb":
		return "USB 桥接通道暂不支持 SMART 直读"
	default:
		return "该传输通道不支持 SMART 直读"
	}
}

// downgrade 健康等级只降不升：unknown < ok，warn 覆盖 ok，fail 最高。
func downgrade(cur, next Health) Health {
	order := map[Health]int{HealthUnsupported: 0, HealthUnknown: 0, HealthOK: 1, HealthWarn: 2, HealthFail: 3}
	if order[next] > order[cur] {
		return next
	}
	return cur
}
