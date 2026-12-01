package smart

import (
	"encoding/binary"
	"testing"
)

// mkNVMe 构造 NVMe SMART/Health Log 512B（字段偏移按 NVMe 1.x，已在
// 真实硬件上与 smartctl 对照验证）。
func mkNVMe() []byte {
	b := make([]byte, 512)
	b[0] = 0x00                                          // critical warning
	binary.LittleEndian.PutUint16(b[1:3], 313)           // 40°C
	b[3] = 100                                           // spare
	b[4] = 10                                            // threshold
	b[5] = 7                                             // used
	binary.LittleEndian.PutUint64(b[32:40], 2001151)     // units read
	binary.LittleEndian.PutUint64(b[48:56], 31327508)    // units written
	binary.LittleEndian.PutUint64(b[64:72], 50000)       // host read cmds
	binary.LittleEndian.PutUint64(b[80:88], 60000)       // host write cmds
	binary.LittleEndian.PutUint64(b[96:104], 233)        // busy min
	binary.LittleEndian.PutUint64(b[112:120], 191)       // power cycles
	binary.LittleEndian.PutUint64(b[128:136], 702)       // POH
	binary.LittleEndian.PutUint64(b[144:152], 109)       // unsafe
	binary.LittleEndian.PutUint64(b[160:168], 0)         // media errors
	binary.LittleEndian.PutUint64(b[176:184], 0)         // err log entries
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
