package crash

import (
	"sort"
	"strings"

	"ctforge/server/internal/proto"
)

// 匹配语义：
//   - 关键词线索：pattern.Keywords 任一子串（大小写折叠）出现在崩溃原因、
//     伴生事件行或原文尾巴上 → 命中；
//   - 堆栈线索：pattern.Funcs 任一函数名与 Call Trace 帧精确相等 → 命中；
//   - 两组线索都配置的模式要求双命中（置信度 0.95），单线索模式单命中
//     （置信度 0.75）；两组都为空的模式不参与匹配。

var severityRank = map[string]int{"info": 0, "warning": 1, "critical": 2}

// MatchHit 是一条模式对单个崩溃现场的命中结果（打平形态，前端直接渲染）。
type MatchHit struct {
	PatternID   string   `json:"pattern_id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Advice      string   `json:"advice,omitempty"`
	Confidence  float64  `json:"confidence"`
	Reason      string   `json:"reason"`
	KeywordsHit []string `json:"keywords_hit,omitempty"`
	FuncsHit    []string `json:"funcs_hit,omitempty"`
}

// subjectView 是一个崩溃现场的匹配视图：全部可做子串匹配的文本拼成一份
// 小写 haystack，Call Trace 帧函数名做成集合。
type subjectView struct {
	haystack string
	funcSet  map[string]struct{}
}

func newSubjectView(e *proto.CrashLogEntry) subjectView {
	var sb strings.Builder
	sb.WriteString(strings.ToLower(e.Panic))
	sb.WriteString("\n")
	sb.WriteString(strings.ToLower(e.RawTail))
	for _, ev := range e.Events {
		sb.WriteString("\n")
		sb.WriteString(strings.ToLower(ev.Line))
	}
	fs := make(map[string]struct{}, len(e.Frames))
	for _, f := range e.Frames {
		fs[f.Func] = struct{}{}
	}
	return subjectView{haystack: sb.String(), funcSet: fs}
}

func matchPattern(p Pattern, subj subjectView) (MatchHit, bool) {
	if !p.Enabled {
		return MatchHit{}, false
	}
	hasKw, hasFn := len(p.Keywords) > 0, len(p.Funcs) > 0
	if !hasKw && !hasFn {
		return MatchHit{}, false
	}
	var kwHit, fnHit []string
	if hasKw {
		for _, kw := range p.Keywords {
			if kw != "" && strings.Contains(subj.haystack, strings.ToLower(kw)) {
				kwHit = append(kwHit, kw)
			}
		}
	}
	if hasFn {
		for _, fn := range p.Funcs {
			if _, ok := subj.funcSet[fn]; ok {
				fnHit = append(fnHit, fn)
			}
		}
	}
	if (hasKw && len(kwHit) == 0) || (hasFn && len(fnHit) == 0) {
		return MatchHit{}, false
	}
	h := MatchHit{
		PatternID:   p.ID,
		Name:        p.Name,
		Severity:    p.Severity,
		Advice:      p.Advice,
		KeywordsHit: kwHit,
		FuncsHit:    fnHit,
	}
	switch {
	case hasKw && hasFn:
		h.Confidence = 0.95
		h.Reason = "关键词与堆栈签名同时命中"
	case hasFn:
		h.Confidence = 0.75
		h.Reason = "堆栈函数签名命中"
	default:
		h.Confidence = 0.75
		h.Reason = "消息关键词命中"
	}
	return h, true
}

// MatchEntry 对单个崩溃现场执行全库匹配；命中按置信度降序、同级按严重度降序。
func MatchEntry(patterns []Pattern, e *proto.CrashLogEntry) []MatchHit {
	if e == nil {
		return nil
	}
	subj := newSubjectView(e)
	var hits []MatchHit
	for _, p := range patterns {
		if h, ok := matchPattern(p, subj); ok {
			hits = append(hits, h)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Confidence != hits[j].Confidence {
			return hits[i].Confidence > hits[j].Confidence
		}
		return severityRank[hits[i].Severity] > severityRank[hits[j].Severity]
	})
	return hits
}

// MatchReport 是对整包采集结果的匹配汇总（供 API 返回）。
type EntryReport struct {
	Source     string               `json:"source"`
	CrashTime  int64                `json:"crash_time"`
	Panic      string               `json:"panic,omitempty"`
	FrameCount int                  `json:"frame_count"`
	Entry      *proto.CrashLogEntry `json:"entry,omitempty"` // 完整现场（前端展示堆栈用）
	Hits       []MatchHit           `json:"hits"`
}

type MatchReport struct {
	AgentID     string        `json:"agent_id"`
	Kernel      string        `json:"kernel,omitempty"`
	CollectedAt int64         `json:"collected_at"`
	Stale       bool          `json:"stale,omitempty"` // 基于离线缓存匹配
	Reports     []EntryReport `json:"reports"`
	Matched     int           `json:"matched"` // 命中至少一条模式的现场数
}

// MatchAll 对整包采集结果的每个现场执行匹配。
func MatchAll(patterns []Pattern, agentID string, res *proto.CrashLogResult) *MatchReport {
	rep := &MatchReport{AgentID: agentID}
	if res == nil {
		return rep
	}
	rep.Kernel = res.Kernel
	rep.CollectedAt = res.CollectedAt
	rep.Stale = res.Stale
	rep.Reports = make([]EntryReport, 0, len(res.Entries))
	for i := range res.Entries {
		e := &res.Entries[i]
		hits := MatchEntry(patterns, e)
		if len(hits) > 0 {
			rep.Matched++
		}
		rep.Reports = append(rep.Reports, EntryReport{
			Source:     e.Source,
			CrashTime:  e.CrashTime,
			Panic:      e.Panic,
			FrameCount: len(e.Frames),
			Entry:      e,
			Hits:       hits,
		})
	}
	return rep
}
