package smart

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"ctforge/server/internal/proto"
)

// mkNVMe 构造 NVMe SMART/Health Log 512B（字段偏移按 NVMe 1.x，已在
// 真实硬件上与 smartctl 对照验证）。
func mkNVMe() []byte {
	b := make([]byte, 512)
	b[0] = 0x00                                       // critical warning
	binary.LittleEndian.PutUint16(b[1:3], 313)        // 40°C
	b[3] = 100                                        // spare
	b[4] = 10                                         // threshold
	b[5] = 7                                          // used
	binary.LittleEndian.PutUint64(b[32:40], 2001151)  // units read
	binary.LittleEndian.PutUint64(b[48:56], 31327508) // units written
	binary.LittleEndian.PutUint64(b[64:72], 50000)    // host read cmds
	binary.LittleEndian.PutUint64(b[80:88], 60000)    // host write cmds
	binary.LittleEndian.PutUint64(b[96:104], 233)     // busy min
	binary.LittleEndian.PutUint64(b[112:120], 191)    // power cycles
	binary.LittleEndian.PutUint64(b[128:136], 702)    // POH
	binary.LittleEndian.PutUint64(b[144:152], 109)    // unsafe
	binary.LittleEndian.PutUint64(b[160:168], 0)      // media errors
	binary.LittleEndian.PutUint64(b[176:184], 0)      // err log entries
	return b
}

func TestParseNVMeHealth(t *testing.T) {
	h, err := ParseNVMeHealth(mkNVMe())
	if err != nil {
		t.Fatal(err)
	}
	if h.TemperatureC != 40 || h.AvailableSpare != 100 || h.PercentageUsed != 7 {
		t.Fatalf("basic fields mismatch: %+v", h)
	}
	if h.DataUnitsRead != 2001151 || h.DataUnitsWritten != 31327508 {
		t.Fatalf("data units mismatch: read=%d written=%d", h.DataUnitsRead, h.DataUnitsWritten)
	}
	if h.PowerCycles != 191 || h.PowerOnHours != 702 || h.UnsafeShutdowns != 109 {
		t.Fatalf("counters mismatch: cycles=%d poh=%d unsafe=%d", h.PowerCycles, h.PowerOnHours, h.UnsafeShutdowns)
	}
	if h.BytesRead != 2001151*512000 {
		t.Fatalf("bytes read mismatch: %d", h.BytesRead)
	}
}

// mkATA 构造 SMART READ DATA 512B：30 条 12B 属性记录（偏移 2 起）。
func mkATA() []byte {
	b := make([]byte, 512)
	// 属性 5 Reallocated_Sector_Ct raw=0、属性 9 POH=8870、
	// 属性 197 Pending raw=3（应告警）、属性 199 CRC raw=0
	put := func(idx, id int, val, worst byte, raw uint64) {
		rec := b[2+idx*12 : 14+idx*12]
		rec[0] = byte(id)
		rec[1] = 0x33
		rec[3] = val
		rec[4] = worst
		copy(rec[5:11], []byte{byte(raw), byte(raw >> 8), byte(raw >> 16), byte(raw >> 24), 0, 0})
	}
	put(0, 5, 100, 100, 0)
	put(1, 9, 90, 90, 8870)
	put(2, 197, 100, 100, 3)
	put(3, 199, 200, 200, 0)
	put(4, 194, 206, 206, 29)
	return b
}

func TestParseATASmart(t *testing.T) {
	attrs, err := ParseATASmart(mkATA())
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int]Attr{}
	for _, a := range attrs {
		byID[a.ID] = a
	}
	if a := byID[9]; a.Raw != 8870 || a.RawText != "8870 h" {
		t.Fatalf("POH attr mismatch: %+v", a)
	}
	if a := byID[197]; !a.Warn || a.Raw != 3 {
		t.Fatalf("pending sector should warn: %+v", a)
	}
	if a := byID[5]; a.Warn {
		t.Fatalf("realloc 0 should not warn: %+v", a)
	}
	if a := byID[194]; a.RawText != "29 °C" {
		t.Fatalf("temperature mismatch: %+v", a)
	}
}

// mkIdentify 构造 IDENTIFY DEVICE 512B（字内字节反转的 ASCII）。
func mkIdentify() []byte {
	b := make([]byte, 512)
	putWord := func(word int, s string) {
		off := word * 2
		for i := 0; i < len(s) && off+1 < 512; i += 2 {
			b[off] = s[i+1]
			b[off+1] = s[i]
			off += 2
		}
	}
	putWord(10, "S3F4NY0R      ")
	putWord(23, "SN04")
	putWord(27, "ST8000NM017B-2TJ")
	// word 217 转速 = 7200
	binary.LittleEndian.PutUint16(b[434:436], 7200)
	return b
}

func TestParseATAIdentify(t *testing.T) {
	id, err := ParseATAIdentify(mkIdentify())
	if err != nil {
		t.Fatal(err)
	}
	if id.Serial != "S3F4NY0R" || id.Firmware != "SN04" || id.Model != "ST8000NM017B-2TJ" {
		t.Fatalf("identify strings mismatch: %+v", id)
	}
	if id.RotRate != 7200 || id.IsSSD {
		t.Fatalf("rotation mismatch: %+v", id)
	}
}

func TestAtaThresholdStatus(t *testing.T) {
	if AtaThresholdStatus(0x4F, 0xC2) != "passed" {
		t.Fatal("LM=0x4F/LH=0xC2 should pass")
	}
	if AtaThresholdStatus(0xF4, 0x2C) != "exceeded" {
		t.Fatal("LM=0xF4/LH=0x2C should exceed")
	}
	if AtaThresholdStatus(0x00, 0xC2) != "" {
		t.Fatal("partial signature should be empty")
	}
	if AtaThresholdStatus(0, 0) != "" {
		t.Fatal("unknown bytes should be empty")
	}
}

func TestEnrichVirtioUnsupported(t *testing.T) {
	v := Enrich(proto.DiskSmartRaw{
		Name: "vda", Device: "/dev/vda", Transport: "virtio",
		SizeBytes: 10 << 30, Rotational: 1,
	})
	if v.Health != HealthUnsupported {
		t.Fatalf("virtio should be unsupported: %s", v.Health)
	}
	if len(v.Reasons) == 0 || v.Reasons[0] == "" {
		t.Fatal("reason should explain virtio")
	}
}

func TestEnrichNVMeOK(t *testing.T) {
	v := Enrich(proto.DiskSmartRaw{
		Name: "nvme1n1", Device: "/dev/nvme1n1", Transport: "nvme",
		SmartFormat: "nvme_health",
		SmartRaw:    base64.StdEncoding.EncodeToString(mkNVMe()),
	})
	if v.Health != HealthOK {
		t.Fatalf("health should be ok: %s %v", v.Health, v.Reasons)
	}
	if v.NVMe == nil || v.NVMe.PowerOnHours != 702 {
		t.Fatalf("nvme detail missing: %+v", v.NVMe)
	}
}

func TestEnrichATAWarn(t *testing.T) {
	v := Enrich(proto.DiskSmartRaw{
		Name: "sda", Device: "/dev/sda", Transport: "sata",
		SmartFormat:   "ata_smart",
		SmartRaw:      base64.StdEncoding.EncodeToString(mkATA()),
		IdentifyRaw:   base64.StdEncoding.EncodeToString(mkIdentify()),
		AtaStatusMid:  0x4F,
		AtaStatusHigh: 0xC2,
	})
	// 属性 197 raw=3 → warn；RETURN STATUS passed
	if v.Health != HealthWarn {
		t.Fatalf("health should be warn: %s %v", v.Health, v.Reasons)
	}
	if v.AtaThreshold != "passed" {
		t.Fatalf("threshold should pass: %s", v.AtaThreshold)
	}
	if v.Model != "ST8000NM017B-2TJ" || v.Serial != "S3F4NY0R" {
		t.Fatalf("identify should fill model/serial: %s / %s", v.Model, v.Serial)
	}
}

func TestEnrichATAExceeded(t *testing.T) {
	v := Enrich(proto.DiskSmartRaw{
		Name: "sdb", Device: "/dev/sdb", Transport: "sata",
		SmartFormat:   "ata_smart",
		SmartRaw:      base64.StdEncoding.EncodeToString(mkATA()),
		AtaStatusMid:  0xF4,
		AtaStatusHigh: 0x2C,
	})
	if v.Health != HealthFail {
		t.Fatalf("health should be fail: %s %v", v.Health, v.Reasons)
	}
	// 阈值已超出的理由必须引用 exceeded 签名（LH=0x2C/LM=0xF4，
	// 见 AtaThresholdStatus），而非 PASSED 签名（C2/4F）——此前文案
	// 写反，用户按理由里的签名去查 ATA8-ACS 规范会对不上（内容准确
	// 性缺陷，r609 文档审计族）。
	for _, r := range v.Reasons {
		if strings.Contains(r, "C2/4F") {
			t.Fatalf("exceeded 理由引用了 PASSED 签名 C2/4F: %q", r) // RED on HEAD
		}
	}
	found := false
	for _, r := range v.Reasons {
		if strings.Contains(r, "2C/F4") {
			found = true
		}
	}
	if !found {
		t.Fatalf("exceeded 理由应引用 exceeded 签名 2C/F4: %v", v.Reasons)
	}
}

// TestParseNVMeHealthRejectsTruncatedLog 截断的 NVMe 日志（128..183 字节）
// 必须返回错误而不是 panic：长度门此前只查 128，但解析一直读到
// ErrLogEntries（b[176:184]）——落在这个区间的输入直接 slice bounds
// panic；agent 截断上报即打崩磁盘页的解析路径（httpapi Enrich 调用链）。
func TestParseNVMeHealthRejectsTruncatedLog(t *testing.T) {
	for _, n := range []int{6, 127, 128, 150, 183} {
		buf := make([]byte, n)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("截断的 NVMe 日志（%d 字节）不应 panic（应返回错误）: %v", n, r) // RED on HEAD
				}
			}()
			if _, err := ParseNVMeHealth(buf); err == nil {
				t.Fatalf("截断的 NVMe 日志（%d 字节）应返回错误", n)
			}
		}()
	}
	// 完整 512 字节照常解析（回归护栏：字段读位不因门收紧而漂移）
	h, err := ParseNVMeHealth(mkNVMe())
	if err != nil {
		t.Fatalf("完整 512 字节日志应解析成功: %v", err)
	}
	if h.PowerOnHours != 702 {
		t.Fatalf("PowerOnHours = %d, want 702", h.PowerOnHours)
	}
}
