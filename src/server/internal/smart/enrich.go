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
	NVMe         *NVMeHealth `json:"nvme,omitempty"`
	ATAIdentify  *ATAIdentify `json:"ata_identify,omitempty"`
	ATAAttrs     []Attr      `json:"ata_attrs,omitempty"`
	AtaThreshold string      `json:"ata_threshold,omitempty"` // passed / exceeded / ""

	Health  Health  `json:"health"` // ok / warn / fail / unknown / unsupported
	Reasons []string `json:"reasons,omitempty"`
	Error   string   `json:"error,omitempty"` // 采集失败原因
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
