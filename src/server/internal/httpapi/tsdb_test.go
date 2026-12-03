package httpapi

import (
	"strings"
	"testing"
	"time"
)

// TestTSDBRangeLadder 区间阶梯不变量：预设齐全（含秒级 10m）、步长随区间
// 单调不降、点数有上限（防止大区间把响应撑爆）。
func TestTSDBRangeLadder(t *testing.T) {
	want := []string{"10m", "1h", "6h", "12h", "24h", "7d", "30d"}
	if len(tsdbRanges) != len(want) {
		t.Fatalf("ranges = %d keys, want %d", len(tsdbRanges), len(want))
	}
	var prevStep time.Duration
	for _, key := range want {
		rg, ok := tsdbRanges[key]
		if !ok {
			t.Fatalf("range %s missing", key)
		}
		if rg.step < prevStep {
			t.Errorf("%s step %s < previous %s (must be non-decreasing)", key, rg.step, prevStep)
		}
		prevStep = rg.step
		if pts := rg.dur / rg.step; pts > 800 {
			t.Errorf("%s yields %d points (cap 800)", key, pts)
		}
	}
	// 秒级粒度入口：10m→1s、1h→5s
	if s := tsdbRanges["10m"].step; s != time.Second {
		t.Errorf("10m step = %s, want 1s", s)
	}
	if s := tsdbRanges["1h"].step; s != 5*time.Second {
		t.Errorf("1h step = %s, want 5s", s)
	}
}

// TestTSDBStepFor 家族步长下限：区间步长低于采集节奏时取下限，
// 高于下限时维持区间步长；未登记的家族原样返回。
func TestTSDBStepFor(t *testing.T) {
	// 10m 区间（base 1s）：各族取自身采集节奏
	if s := tsdbStepFor("cpu", time.Second); s != time.Second {
		t.Errorf("cpu = %s, want 1s", s)
	}
	if s := tsdbStepFor("temp", time.Second); s != 5*time.Second {
		t.Errorf("temp = %s, want 5s", s)
	}
	if s := tsdbStepFor("disk", time.Second); s != 30*time.Second {
		t.Errorf("disk = %s, want 30s", s)
	}
	if s := tsdbStepFor("load1", time.Second); s != time.Minute {
		t.Errorf("load1 = %s, want 60s", s)
	}
	// 24h 区间（base 2m）：全部高于下限，维持区间步长
	if s := tsdbStepFor("disk", 2*time.Minute); s != 2*time.Minute {
		t.Errorf("disk@24h = %s, want 2m", s)
	}
	// 12h 区间（base 1m）：host 族下限恰与 base 相等
	if s := tsdbStepFor("procs", time.Minute); s != time.Minute {
		t.Errorf("procs@12h = %s, want 1m", s)
	}
	// 未登记家族：原样返回
	if s := tsdbStepFor("unknown", 7*time.Second); s != 7*time.Second {
		t.Errorf("unknown = %s, want 7s", s)
	}
}

// TestTSDBFamilyFloorRegistry 白名单里的每个家族都必须登记步长下限：
// 新增家族忘登记时本测试兜底（未登记族会以区间裸步长查询）。
func TestTSDBFamilyFloorRegistry(t *testing.T) {
	for key := range tsdbFamilies {
		if _, ok := tsdbFamilyStep[key]; !ok {
			t.Errorf("family %s has no step floor in tsdbFamilyStep", key)
		}
	}
	// formatStep 产物必须带时间单位（直接拼进 promql，裸数字是语法错误）
	for _, d := range []time.Duration{time.Second, 5 * time.Second, time.Minute, time.Hour} {
		if s := formatStep(d); !strings.ContainsAny(s, "smh") {
			t.Errorf("formatStep(%s) = %q, missing unit", d, s)
		}
	}
}
