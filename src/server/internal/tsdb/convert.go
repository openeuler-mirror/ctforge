// 指标转换：MetricsPayload → 时序行。
//
// 命名规范（Prometheus 惯例：基础单位 + 后缀）：
//   ctforge_cpu_usage_percent / ctforge_cpu_steal_percent
//   ctforge_mem_{total,used,available,cached,buffers}_bytes / ctforge_mem_usage_percent
//   ctforge_swap_usage_percent
//   ctforge_disk_{total,used}_bytes / ctforge_disk_usage_percent
//   ctforge_load{1,5,15} / ctforge_uptime_seconds / ctforge_procs
//   ctforge_net_{rx,tx}_bytes_per_sec{iface}
//   ctforge_disk_{read,write}_bytes_per_sec{device} / ctforge_disk_{read,write}_iops{device}
//   ctforge_disk_util_percent{device}
//   ctforge_tcp_connections{state}
//   ctforge_temperature_celsius{chip,sensor}
//
// 公共标签：agent_id（主机唯一键）+ host（可读名，来自服务端登记信息）。
// 容量字段 kb→bytes 直乘 1024（agent 上报即 KB）。
package tsdb

import (
	"fmt"
	"math"

	"ctforge/server/internal/proto"
)

const (
	lblAgent  = "agent_id"
	lblHost   = "host"
	lblIface  = "iface"
	lblDevice = "device"
	lblState  = "state"
	lblChip   = "chip"
	lblSensor = "sensor"
)

// Convert 把一份周期指标报文转为时序行。hostname 可为空。
func Convert(agentID, hostname string, m *proto.MetricsPayload) []Line {
	if m == nil || agentID == "" {
		return nil
	}
	ts := normalizeTS(m.Timestamp)

	var lines []Line
	add := func(name string, v float64, extra ...string) {
		if !isFinite(v) {
			return
		}
		labels := make(map[string]string, 2+len(extra)/2)
		labels[lblAgent] = agentID
		if hostname != "" {
			labels[lblHost] = hostname
		}
		for i := 0; i+1 < len(extra); i += 2 {
			labels[extra[i]] = extra[i+1]
		}
		lines = append(lines, Line{Name: name, Labels: labels, Value: v, TS: ts})
	}
	kb := func(v uint64) float64 { return float64(v) * 1024 }

	// 分级上报：temp/disk/host 级报文只输出本级族，直接短路返回。
	switch m.Class {
	case proto.MetricsClassTemp:
		for _, s := range m.Temps {
			sensor := s.Label
			if sensor == "" {
				sensor = fmt.Sprintf("temp%d", s.TempIndex)
			}
			add("ctforge_temperature_celsius", s.Celsius, lblChip, s.Name, lblSensor, sensor)
		}
		return lines
	case proto.MetricsClassDisk:
		add("ctforge_disk_total_bytes", kb(m.DiskTotalKB))
		add("ctforge_disk_used_bytes", kb(m.DiskUsedKB))
		add("ctforge_disk_usage_percent", m.DiskPercent)
		return lines
	case proto.MetricsClassHost:
		add("ctforge_load1", m.Load1)
		add("ctforge_load5", m.Load5)
		add("ctforge_load15", m.Load15)
		add("ctforge_uptime_seconds", float64(m.UptimeSec))
		add("ctforge_procs", float64(m.Procs))
		return lines
	}

	/* fast 级与旧版全量共用主体：cpu/mem/swap + net/disk_io/tcp。
	 * fast 报文不含 host/disk 字段（零值），族输出由下方 class 门拦下。 */
	add("ctforge_cpu_usage_percent", m.CPUPercent)
	add("ctforge_cpu_steal_percent", m.CPUStealPct)
	if m.Class == "" { // 旧版全量才带 load/uptime/procs（fast 不含）
		add("ctforge_load1", m.Load1)
		add("ctforge_load5", m.Load5)
		add("ctforge_load15", m.Load15)
		add("ctforge_uptime_seconds", float64(m.UptimeSec))
		add("ctforge_procs", float64(m.Procs))
	}

	add("ctforge_mem_total_bytes", kb(m.MemTotalKB))
	add("ctforge_mem_used_bytes", kb(m.MemUsedKB))
	add("ctforge_mem_available_bytes", kb(m.MemAvailableKB))
	add("ctforge_mem_cached_bytes", kb(m.MemCachedKB))
	add("ctforge_mem_buffers_bytes", kb(m.MemBuffersKB))
	add("ctforge_mem_usage_percent", m.MemPercent)

	add("ctforge_swap_usage_percent", m.SwapPercent)

	if m.Class == "" { // 旧版全量才带磁盘容量族（fast 不含）
		add("ctforge_disk_total_bytes", kb(m.DiskTotalKB))
		add("ctforge_disk_used_bytes", kb(m.DiskUsedKB))
		add("ctforge_disk_usage_percent", m.DiskPercent)
	}

	for _, n := range m.Net {
		add("ctforge_net_rx_bytes_per_sec", n.RxBps, lblIface, n.Name)
		add("ctforge_net_tx_bytes_per_sec", n.TxBps, lblIface, n.Name)
	}
	for _, d := range m.DiskIO {
		add("ctforge_disk_read_bytes_per_sec", d.ReadKbps*1024, lblDevice, d.Name)
		add("ctforge_disk_write_bytes_per_sec", d.WriteKbps*1024, lblDevice, d.Name)
		add("ctforge_disk_read_iops", d.ReadIops, lblDevice, d.Name)
		add("ctforge_disk_write_iops", d.WriteIops, lblDevice, d.Name)
		add("ctforge_disk_util_percent", d.UtilPct, lblDevice, d.Name)
	}
	if t := m.TCP; t != nil {
		add("ctforge_tcp_connections", float64(t.Total), lblState, "total")
		add("ctforge_tcp_connections", float64(t.Established), lblState, "established")
		add("ctforge_tcp_connections", float64(t.TimeWait), lblState, "time_wait")
		add("ctforge_tcp_connections", float64(t.CloseWait), lblState, "close_wait")
		add("ctforge_tcp_connections", float64(t.Listen), lblState, "listen")
		add("ctforge_tcp_connections", float64(t.SynRecv), lblState, "syn_recv")
		add("ctforge_tcp_connections", float64(t.SynSent), lblState, "syn_sent")
	}
	for _, s := range m.Temps {
		sensor := s.Label
		if sensor == "" {
			sensor = fmt.Sprintf("temp%d", s.TempIndex)
		}
		add("ctforge_temperature_celsius", s.Celsius, lblChip, s.Name, lblSensor, sensor)
	}
	return lines
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}
