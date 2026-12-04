// 实时序列：内存全量快照环 → 家族序列矩阵。
//
// 与 handleTSDb 的 VictoriaMetrics 路径同 schema（map[family][]Series），
// 但数据源是 store.SeriesSince 的秒级快照——agent 上报即写入，零落库
// 延迟。VM 的摄入缓冲对查询有几秒不可见（官方行为，force_flush 仅限
// 调试），实时曲线等不起，故 live 档由此直出。
//
// 家族键与 tsdbFamilies 白名单一致（cpu/mem/net_rx/tcp/temp…），字段
// 映射镜像 convert.go：kb→bytes 直乘 1024，tcp 按状态拆序列，温度按
// chip/sensor 拆序列。快照里的 temp/disk/host 字段更新节奏慢于 fast
// （5s/30s/60s），1s 采样点间重复上次值（阶梯），实时视图可接受。
package tsdb

import (
	"fmt"
	"time"

	"ctforge/server/internal/proto"
)

// liveTS 快照时间戳（毫秒墙钟）→ SeriesPoint.T；异常值回退当前时间。
func liveTS(ms int64) int64 {
	if ms <= 0 {
		return time.Now().UnixMilli()
	}
	return ms
}

// liveTCPStates tcp 族拆组：与 convert.go 的状态清单一致。
var liveTCPStates = []struct {
	name string
	get  func(*proto.TCPStates) float64
}{
	{"total", func(t *proto.TCPStates) float64 { return float64(t.Total) }},
	{"established", func(t *proto.TCPStates) float64 { return float64(t.Established) }},
	{"time_wait", func(t *proto.TCPStates) float64 { return float64(t.TimeWait) }},
	{"close_wait", func(t *proto.TCPStates) float64 { return float64(t.CloseWait) }},
	{"listen", func(t *proto.TCPStates) float64 { return float64(t.Listen) }},
	{"syn_recv", func(t *proto.TCPStates) float64 { return float64(t.SynRecv) }},
	{"syn_sent", func(t *proto.TCPStates) float64 { return float64(t.SynSent) }},
}

// tempSensorName 温度序列名：chip/sensor（sensor 缺省回退 tempN），
// 与 query.go labelName 的展示拼接一致。
func tempSensorName(s proto.TempItem) string {
	sensor := s.Label
	if sensor == "" {
		sensor = fmt.Sprintf("temp%d", s.TempIndex)
	}
	if s.Name == "" {
		return sensor
	}
	return s.Name + "/" + sensor
}

// liveRowBuilder 按序列名聚合点，保持首现顺序（前端图例稳定）。
type liveRowBuilder struct {
	index map[string]int
	rows  []Series
}

func (b *liveRowBuilder) add(name string, t int64, v float64) {
	if !isFinite(v) {
		return
	}
	i, ok := b.index[name]
	if !ok {
		b.rows = append(b.rows, Series{Name: name})
		i = len(b.rows) - 1
		b.index[name] = i
	}
	b.rows[i].Points = append(b.rows[i].Points, SeriesPoint{T: t, V: v})
}

// LiveConvert 把窗口内的秒级全量快照转为家族序列矩阵。
// 标量族零值照常输出（与 VM 写入路径一致：convert 只拦 NaN/Inf，
// 0% CPU / 0 iops 也是有效状态）；切片族（net/disk_io/tcp/temp）只在
// 快照携带时产出，空窗口返回空矩阵——前端 hasSeries 对缺键容错。
func LiveConvert(payloads []*proto.MetricsPayload) map[string][]Series {
	out := make(map[string][]Series)
	if len(payloads) == 0 {
		return out
	}

	scalar := func(family string, get func(*proto.MetricsPayload) float64) {
		b := &liveRowBuilder{index: map[string]int{}}
		for _, p := range payloads {
			b.add("", liveTS(p.Timestamp), get(p))
		}
		if len(b.rows) > 0 {
			out[family] = b.rows
		}
	}

	scalar("cpu", func(p *proto.MetricsPayload) float64 { return p.CPUPercent })
	scalar("steal", func(p *proto.MetricsPayload) float64 { return p.CPUStealPct })
	scalar("load1", func(p *proto.MetricsPayload) float64 { return p.Load1 })
	scalar("mem", func(p *proto.MetricsPayload) float64 { return p.MemPercent })
	scalar("mem_avail", func(p *proto.MetricsPayload) float64 { return float64(p.MemAvailableKB) * 1024 })
	scalar("swap", func(p *proto.MetricsPayload) float64 { return p.SwapPercent })
	scalar("disk", func(p *proto.MetricsPayload) float64 { return p.DiskPercent })
	scalar("procs", func(p *proto.MetricsPayload) float64 { return float64(p.Procs) })

	netRx := &liveRowBuilder{index: map[string]int{}}
	netTx := &liveRowBuilder{index: map[string]int{}}
	diskR := &liveRowBuilder{index: map[string]int{}}
	diskW := &liveRowBuilder{index: map[string]int{}}
	diskUtil := &liveRowBuilder{index: map[string]int{}}
	tcp := &liveRowBuilder{index: map[string]int{}}
	temp := &liveRowBuilder{index: map[string]int{}}

	for _, p := range payloads {
		t := liveTS(p.Timestamp)
		for _, n := range p.Net {
			netRx.add(n.Name, t, n.RxBps)
			netTx.add(n.Name, t, n.TxBps)
		}
		for _, d := range p.DiskIO {
			diskR.add(d.Name, t, d.ReadKbps*1024)
			diskW.add(d.Name, t, d.WriteKbps*1024)
			diskUtil.add(d.Name, t, d.UtilPct)
		}
		if tc := p.TCP; tc != nil {
			for _, st := range liveTCPStates {
				tcp.add(st.name, t, st.get(tc))
			}
		}
		for _, s := range p.Temps {
			temp.add(tempSensorName(s), t, s.Celsius)
		}
	}

	for family, b := range map[string]*liveRowBuilder{
		"net_rx": netRx, "net_tx": netTx,
		"disk_r": diskR, "disk_w": diskW, "disk_util": diskUtil,
		"tcp": tcp, "temp": temp,
	} {
		if len(b.rows) > 0 {
			out[family] = b.rows
		}
	}
	return out
}
