// enrich.go 把 agent 上报的磁盘原始数据（proto.DiskSmartRaw）组合为
// 面向前端的统一健康视图：sysfs 基础信息 + SMART 解析 + 健康结论。
package smart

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
