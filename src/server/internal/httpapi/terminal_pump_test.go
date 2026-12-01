package httpapi

import (
	"testing"
	"time"
)

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func pumpState(ts *TermSession) (closed, pumping bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.closed, ts.pumping
}

func TestStartPumpAppendsBuffer(t *testing.T) {
	ch := make(chan []byte, 4)
	ts := &TermSession{ID: "p1", sshOut: ch}
	ts.StartPump()
	ch <- []byte("hello")
	waitFor(t, time.Second, func() bool { return len(ts.GetBuffer()) == 5 })
	ts.StopPump()
}

func TestStopPumpHaltsConsumptionAndRestarts(t *testing.T) {
	ch := make(chan []byte, 4)
	ts := &TermSession{ID: "p2", sshOut: ch}
	ts.StartPump()
	ch <- []byte("a")
	waitFor(t, time.Second, func() bool {
		_, pumping := pumpState(ts)
		return pumping && len(ts.GetBuffer()) == 1
	})

	// 接管停泵：滞留投递不被消费（留在通道里，不进缓冲）
	ts.StopPump()
	if _, pumping := pumpState(ts); pumping {
		t.Fatal("pump should stop")
	}
	ch <- []byte("b")
	time.Sleep(50 * time.Millisecond)
	if got := string(ts.GetBuffer()); got != "a" {
		t.Fatalf("buffer = %q, want %q", got, "a")
	}
	// 接管结束后重新开泵：连滞留的一起消费
	ts.StartPump()
	waitFor(t, time.Second, func() bool { return string(ts.GetBuffer()) == "ab" })
	ts.StopPump()
}

func TestPumpChannelCloseMarksClosed(t *testing.T) {
	ch := make(chan []byte, 4)
	ts := &TermSession{ID: "p3", sshOut: ch}
	ts.StartPump()
	close(ch)
	waitFor(t, time.Second, func() bool {
		closed, pumping := pumpState(ts)
		return closed && !pumping
	})
}

func TestStartPumpNoopWithoutChannel(t *testing.T) {
	ts := &TermSession{ID: "p4"}
	ts.StartPump()
	if ts.HasPump() {
		t.Fatal("pump must not start without a channel")
	}
	ts.StopPump() // 幂等：不 panic、不改状态
}

func TestRegistrySessionLookup(t *testing.T) {
	reg := &termRegistry{sessions: map[string]*TermSession{}}
	ts := &TermSession{ID: "s1"}
	reg.Add(ts)
	if got := reg.Session("s1"); got != ts {
		t.Fatalf("Session(s1) = %v, want ts", got)
	}
	if got := reg.Session("missing"); got != nil {
		t.Fatalf("Session(missing) = %v, want nil", got)
	}
}
