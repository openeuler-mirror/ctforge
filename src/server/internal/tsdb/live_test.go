package tsdb

import (
	"testing"

	"ctforge/server/internal/proto"
)

// TestLiveConvertFamilies 快照 → 家族序列矩阵：族键/序列名/点值与
// convert.go 的写入命名一致（kb→bytes、tcp 按状态、temp 按 chip/sensor），
// 切片族无数据不产出键，快照时间戳毫秒直通。
func TestLiveConvertFamilies(t *testing.T) {
	payloads := []*proto.MetricsPayload{
		{
			Timestamp: 100_000, CPUPercent: 10, MemPercent: 40, MemAvailableKB: 1024,
			Net:    []proto.NetRateItem{{Name: "eth0", RxBps: 1024, TxBps: 512}},
			DiskIO: []proto.DiskIOItem{{Name: "sda", ReadKbps: 10, WriteKbps: 20, UtilPct: 3}},
			TCP:    &proto.TCPStates{Total: 9, Established: 7, TimeWait: 2},
			Temps:  []proto.TempItem{{Name: "k10temp", Label: "Tctl", Celsius: 45}},
		},
		{
			Timestamp: 101_000, CPUPercent: 11, MemPercent: 41,
			Net: []proto.NetRateItem{{Name: "eth0", RxBps: 2048, TxBps: 256}},
			TCP: &proto.TCPStates{Total: 9, Established: 6, TimeWait: 3},
		},
	}
	out := LiveConvert(payloads)

	// 标量族：每快照一点，t 为毫秒
	cpu := out["cpu"]
	if len(cpu) != 1 || cpu[0].Name != "" || len(cpu[0].Points) != 2 {
		t.Fatalf("cpu rows = %+v", cpu)
	}
	if p := cpu[0].Points[1]; p.T != 101_000 || p.V != 11 {
		t.Errorf("cpu[1] = %+v", p)
	}
	// kb→bytes 直乘 1024（与 convert.go 对齐）
	if p := out["mem_avail"][0].Points[0]; p.V != 1024*1024 {
		t.Errorf("mem_avail = %+v", p)
	}
	// 网卡族按 iface 拆组，第二快照只更新值
	netRx := out["net_rx"]
	if len(netRx) != 1 || netRx[0].Name != "eth0" || len(netRx[0].Points) != 2 {
		t.Fatalf("net_rx = %+v", netRx)
	}
	if netRx[0].Points[1].V != 2048 {
		t.Errorf("net_rx[1] = %+v", netRx[0].Points[1])
	}
	// 磁盘 IO：kbps→bytes/s
	if p := out["disk_r"][0].Points[0]; p.V != 10*1024 {
		t.Errorf("disk_r = %+v", p)
	}
	// 第二快照无 DiskIO：disk 族序列保留（值不新增）
	if len(out["disk_r"][0].Points) != 1 {
		t.Errorf("disk_r points = %d, want 1（快照缺 IO 时不补点）", len(out["disk_r"][0].Points))
	}
	// tcp 按状态拆组，零值状态照常输出
	tcp := out["tcp"]
	if len(tcp) != 7 {
		t.Fatalf("tcp rows = %d, want 7", len(tcp))
	}
	if tcp[0].Name != "total" || tcp[0].Points[0].V != 9 {
		t.Errorf("tcp total = %+v", tcp[0])
	}
	// 温度按 chip/sensor 命名
	if rows := out["temp"]; len(rows) != 1 || rows[0].Name != "k10temp/Tctl" || rows[0].Points[0].V != 45 {
		t.Errorf("temp = %+v", out["temp"])
	}
	// 零值标量族照常输出（与 VM 写入路径一致：0 也是有效样本）
	if rows := out["steal"]; len(rows) != 1 || rows[0].Points[0].V != 0 {
		t.Errorf("steal zero row = %+v", out["steal"])
	}
}

// TestLiveConvertEmpty 空窗口（agent 离线/无 fast 上报）返回空矩阵。
// 全零快照：标量族仍输出 0 点位；切片族（tcp/net/temp）不产出。
func TestLiveConvertEmpty(t *testing.T) {
	out := LiveConvert(nil)
	if len(out) != 0 {
		t.Errorf("empty payloads → %d families, want 0", len(out))
	}
	out = LiveConvert([]*proto.MetricsPayload{{Timestamp: 100_000}})
	if rows := out["cpu"]; len(rows) != 1 || len(rows[0].Points) != 1 || rows[0].Points[0].V != 0 {
		t.Errorf("zero payload cpu = %+v, want one 0 point", out["cpu"])
	}
	if _, ok := out["tcp"]; ok {
		t.Errorf("nil TCP should not yield tcp family")
	}
	if _, ok := out["net_rx"]; ok {
		t.Errorf("empty Net should not yield net family")
	}
}
