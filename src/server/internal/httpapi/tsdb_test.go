package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
	"ctforge/server/internal/store"
	"ctforge/server/internal/tsdb"
)

// TestTSDBRangeLadder 区间阶梯不变量：预设齐全（含秒级 1m/3m/5m/10m）、步长随区间
// 单调不降、点数有上限（防止大区间把响应撑爆）。
func TestTSDBRangeLadder(t *testing.T) {
	want := []string{"1m", "3m", "5m", "10m", "1h", "6h", "12h", "24h", "7d", "30d"}
	if len(tsdbRanges) != len(want) {
		t.Fatalf("ranges = %d keys, want %d", len(tsdbRanges), len(want))
	}
	if len(tsdbRangeKeys) != len(want) {
		t.Fatalf("range keys = %d, want %d", len(tsdbRangeKeys), len(want))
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
	// 秒级粒度入口：1m/3m/5m/10m→1s、1h→5s
	for _, k := range []string{"1m", "3m", "5m", "10m"} {
		if s := tsdbRanges[k].step; s != time.Second {
			t.Errorf("%s step = %s, want 1s", k, s)
		}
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

// TestTSDBBaseStep 自定义跨度的基础步长：归入最小能覆盖的预设档取其步长
// （跨度恰在档上取本档、略超一秒进下一档），超出最大档用 1h。
func TestTSDBBaseStep(t *testing.T) {
	cases := []struct {
		span time.Duration
		want time.Duration
	}{
		{time.Minute, time.Second},                      // 恰在 1m 档
		{90 * time.Second, time.Second},                 // →3m 档（同为 1s）
		{3 * time.Minute, time.Second},                  // 恰在 3m 档
		{3*time.Minute + time.Second, time.Second},      // →5m 档（同为 1s）
		{5 * time.Minute, time.Second},                  // 恰在 5m 档
		{10 * time.Minute, time.Second},                 // →10m 档
		{10*time.Minute + time.Second, 5 * time.Second}, // →1h 档
		{45 * time.Minute, 5 * time.Second},
		{time.Hour, 5 * time.Second},
		{time.Hour + time.Minute, 30 * time.Second}, // →6h 档
		{6 * time.Hour, 30 * time.Second},
		{6*time.Hour + time.Second, time.Minute}, // →12h 档
		{12 * time.Hour, time.Minute},
		{12*time.Hour + time.Second, 2 * time.Minute}, // →24h 档
		{24 * time.Hour, 2 * time.Minute},
		{24*time.Hour + time.Second, 15 * time.Minute}, // →7d 档
		{7 * 24 * time.Hour, 15 * time.Minute},
		{7*24*time.Hour + time.Second, time.Hour}, // →30d 档
		{31 * 24 * time.Hour, time.Hour},          // 超出最大档
	}
	for _, c := range cases {
		if got := tsdbBaseStep(c.span); got != c.want {
			t.Errorf("span %s base step = %s, want %s", c.span, got, c.want)
		}
	}
	// 自定义窗口点数上限：最大跨度 / 归档步长不超 800（与预设同水位）
	if pts := tsdbCustomMaxSpan / tsdbBaseStep(tsdbCustomMaxSpan); pts > 800 {
		t.Errorf("custom max span yields %d points (cap 800)", pts)
	}
}

// TestTSDBResolveWindow 窗口解析：预设路径行为不变；自定义路径按跨度归档
// 步长并回显 custom 标签；参数不合法时给出 400 文案。
func TestTSDBResolveWindow(t *testing.T) {
	now := time.Unix(1796000000, 0)
	q := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	// 预设：1h → 窗口 [now-1h, now]，基础步长 5s
	start, end, base, label, errMsg := tsdbResolveWindow(q("range", "1h"), now)
	if errMsg != "" || label != "1h" || base != 5*time.Second {
		t.Fatalf("preset: label=%q base=%s err=%q", label, base, errMsg)
	}
	if !start.Equal(now.Add(-time.Hour)) || !end.Equal(now) {
		t.Errorf("preset window = [%s, %s]", start, end)
	}

	// 实时档：固定 60s 滑动窗口 + 1s 步长（内存环直出，不经 VM）
	start, end, base, label, errMsg = tsdbResolveWindow(q("range", "live"), now)
	if errMsg != "" || label != "live" || base != time.Second {
		t.Fatalf("live: label=%q base=%s err=%q", label, base, errMsg)
	}
	if !start.Equal(now.Add(-time.Minute)) || !end.Equal(now) {
		t.Errorf("live window = [%s, %s]", start, end)
	}
	// live 与 start/end 同时出现：自定义区间优先（回看语义优先于实时）
	sStart, sEnd := now.Add(-2*time.Hour).Unix(), now.Unix()
	_, _, base, label, errMsg = tsdbResolveWindow(q("range", "live", "start", fmt.Sprintf("%d", sStart), "end", fmt.Sprintf("%d", sEnd)), now)
	if errMsg != "" || label != "custom" || base != 30*time.Second {
		t.Fatalf("live+custom: label=%q base=%s err=%q", label, base, errMsg)
	}

	// 最短预设 1m → 1s 步长、窗口 1 分钟
	start, end, base, label, errMsg = tsdbResolveWindow(q("range", "1m"), now)
	if errMsg != "" || label != "1m" || base != time.Second {
		t.Fatalf("preset 1m: label=%q base=%s err=%q", label, base, errMsg)
	}
	if !start.Equal(now.Add(-time.Minute)) {
		t.Errorf("1m window start = %s", start)
	}

	// 预设 3m → 1s 步长、窗口 3 分钟
	start, end, base, label, errMsg = tsdbResolveWindow(q("range", "3m"), now)
	if errMsg != "" || label != "3m" || base != time.Second {
		t.Fatalf("preset 3m: label=%q base=%s err=%q", label, base, errMsg)
	}
	if !start.Equal(now.Add(-3 * time.Minute)) {
		t.Errorf("3m window start = %s", start)
	}

	// 自定义 3h 事件窗口 → 归入 6h 档，基础步长 30s
	start, end, base, label, errMsg = tsdbResolveWindow(q("start", "1000", "end", "11800"), now)
	if errMsg != "" || label != "custom" || base != 30*time.Second {
		t.Fatalf("custom: label=%q base=%s err=%q", label, base, errMsg)
	}
	if start.Unix() != 1000 || end.Unix() != 11800 {
		t.Errorf("custom window = [%d, %d]", start.Unix(), end.Unix())
	}

	// 跨度恰为下限 1 分钟：合法
	_, _, base, _, errMsg = tsdbResolveWindow(q("start", "1000", "end", "1060"), now)
	if errMsg != "" || base != time.Second {
		t.Errorf("1m span: base=%s err=%q", base, errMsg)
	}

	// start+end 与 range 同时出现：自定义优先
	_, _, _, label, errMsg = tsdbResolveWindow(q("range", "30d", "start", "1000", "end", "11800"), now)
	if errMsg != "" || label != "custom" {
		t.Errorf("custom precedence: label=%q err=%q", label, errMsg)
	}

	// 非法参数族：逐一给出 400 文案
	bad := []url.Values{
		q("start", "1000"),                   // 缺 end
		q("end", "2000"),                     // 缺 start
		q("start", "abc", "end", "2000"),     // 非数字
		q("start", "2000", "end", "1000"),    // end ≤ start
		q("start", "1000", "end", "1030"),    // 跨度 30s < 1 分钟
		q("start", "0", "end", "9999999999"), // 跨度 > 31 天
		q(),                                  // 无任何参数
		q("range", "3h"),                     // 未知预设
	}
	for i, bv := range bad {
		if _, _, _, _, errMsg := tsdbResolveWindow(bv, now); errMsg == "" {
			t.Errorf("case %d: expected error, got none", i)
		}
	}
}

// TestTSDBBatchBudgetStopsHungVM VM 黑洞型不可达（挂起不回包）时面板
// 查询必须有整批预算：此前 15 族串行、每族各自干等满 5s 客户端超时，
// 单次轮询挂死 75s 且每轮重来；浏览器断开后服务端也无视请求取消
// 继续白打满。预算（测试收窄到 200ms）到点：在途中止、余族速断，
// 按既有语义交出降级矩阵（200 + 失败家族留空，不整体 500/503）。
func TestTSDBBatchBudgetStopsHungVM(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // 黑洞上游：收下请求，永不回应
	}))
	defer up.Close()

	st := store.New(t.TempDir())
	authMgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.json"))
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	permsMgr, err := perms.NewManager(filepath.Join(t.TempDir(), "perms.json"))
	if err != nil {
		t.Fatalf("perms.NewManager: %v", err)
	}
	s := &Server{st: st, auth: authMgr, perms: permsMgr, tsdb: tsdb.NewWriter(up.URL)}

	oldBudget := tsdbQueryBudget
	tsdbQueryBudget = 200 * time.Millisecond
	defer func() { tsdbQueryBudget = oldBudget }()

	req := httptest.NewRequest(http.MethodGet, "/api/agents/a1/tsdb?range=1h", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxSession,
		&auth.Session{Username: "admin", Role: auth.RoleAdmin}))
	rec := httptest.NewRecorder()

	start := time.Now()
	s.handleTSDb(rec, req, "a1")
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("预算到点应交出降级矩阵（200），实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if elapsed > 3*time.Second {
		t.Fatalf("VM 黑洞 + 整批预算应在预算量级返回，实际 %v（HEAD 上 15 族 × 5s 客户端超时挂死 75s）", elapsed)
	}
	var resp struct {
		Data struct {
			Series map[string]json.RawMessage `json:"series"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败: %v body=%s", err, rec.Body.String())
	}
	if len(resp.Data.Series) != 0 {
		t.Fatalf("黑洞上游时各族应留空，实际 %d 族", len(resp.Data.Series))
	}
}
