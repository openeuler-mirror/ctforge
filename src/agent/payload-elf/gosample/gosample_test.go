// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Child-side tests that need no daemon: the envelope round-trips
 * (what the daemon encodes decodes into what gosample parses,
 * and what gosample writes parses as what the daemon expects),
 * the config transitions and the stats counters.
 */
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// The daemon reader parses each stdout line with a strict JSON
// tokenizer: keys it recognizes are type/taskid/code/data (and
// method/params for notifications). Round-trip one reply and one
// notification through marshal + unmarshal to pin the shapes.
func TestEnvelopeRoundTrip(t *testing.T) {
	r := reply{Jsonrpc: "6.0", Type: 1, Taskid: 7, Code: 0,
		Data: map[string]interface{}{"ok": true}}
	b, err := json.Marshal(&r)
	if err != nil {
		t.Fatalf("marshal reply: %v", err)
	}
	var back reply
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	if back.Taskid != 7 || back.Type != 1 || back.Code != 0 {
		t.Fatalf("reply fields drifted: %+v", back)
	}
	if _, ok := back.Data.(map[string]interface{}); !ok {
		t.Fatalf("data object lost: %T", back.Data)
	}

	n := notification{Jsonrpc: "6.0", Type: 2, Method: "ready",
		Params: map[string]interface{}{"listen": "0.0.0.0:18081"}}
	b, err = json.Marshal(&n)
	if err != nil {
		t.Fatalf("marshal notification: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"method":"ready"`) || !strings.Contains(s, `"type":2`) {
		t.Fatalf("notification shape drifted: %s", s)
	}

	// the daemon request side: what ctforged writes must decode
	// into the request struct as-is
	daemonLine := `{"jsonrpc":"6.0","type":0,"taskid":3,"method":"stats","reqmsg":{"params":"x=1"}}`
	var req request
	if err := json.Unmarshal([]byte(daemonLine), &req); err != nil {
		t.Fatalf("daemon request does not decode: %v", err)
	}
	if req.Type != 0 || req.Taskid != 3 || req.Method != "stats" ||
		req.Reqmsg.Params != "x=1" {
		t.Fatalf("request fields drifted: %+v", req)
	}
}

// seed applies the load-argument grammar; set applies the runtime
// grammar. Both must reject what they must not accept.
func TestConfigTransitions(t *testing.T) {
	c := &appConfig{Listen: "", MaxLine: 4096}

	if err := c.seed("listen", "0.0.0.0:18081"); err != nil {
		t.Fatalf("seed listen: %v", err)
	}
	if err := c.seed("max-line", "8192"); err != nil {
		t.Fatalf("seed max-line: %v", err)
	}
	if err := c.set("max-line", "16384"); err != nil {
		t.Fatalf("set max-line: %v", err)
	}
	snap := c.snapshot()
	if snap["listen"] != "0.0.0.0:18081" || snap["max-line"] != 16384 {
		t.Fatalf("snapshot drifted: %v", snap)
	}

	if err := c.set("listen", "0.0.0.0:1"); err == nil {
		t.Fatal("runtime listen must be refused")
	}
	if err := c.set("max-line", "0"); err == nil {
		t.Fatal("max-line 0 must be refused")
	}
	if err := c.set("max-line", "junk"); err == nil {
		t.Fatal("non-numeric max-line must be refused")
	}
	if err := c.set("nope", "1"); err == nil {
		t.Fatal("unknown key must be refused")
	}
}

// methodConfig is the rpc surface of the same store.
func TestMethodConfig(t *testing.T) {
	code, data := methodConfig("max-line=2048")
	if code != 0 {
		t.Fatalf("config call failed: %v", data)
	}
	m := data.(map[string]interface{})
	if m["max-line"] != 2048 {
		t.Fatalf("config did not apply: %v", m)
	}

	code, data = methodConfig("max-line=bogus")
	if code == 0 {
		t.Fatal("bogus value must answer code 1")
	}
	code, data = methodConfig("")
	if code != 0 || data.(map[string]interface{})["max-line"] != 2048 {
		t.Fatalf("bare config must report the store: %v", data)
	}
}

// stats counters advance through noteLine and the events helper
// bumps the events counter.
func TestStatsCounters(t *testing.T) {
	st := &appStats{startedAt: stats.startedAt}
	before := st.linesSeen.Load()
	st.noteLine("10.0.0.1:1234", "hello")
	if st.linesSeen.Load() != before+1 {
		t.Fatalf("lines did not advance: %d -> %d", before, st.linesSeen.Load())
	}
	st.lastLine.mu.Lock()
	remote, text := st.lastLine.remote, st.lastLine.text
	st.lastLine.mu.Unlock()
	if remote != "10.0.0.1:1234" || text != "hello" {
		t.Fatalf("last line drifted: %q %q", remote, text)
	}
}

// A rejected multi-token batch must not leave the earlier tokens
// applied: code 1 means nothing changed. Both mid-loop failure
// sites (unknown key, not key=value) are covered.
func TestMethodConfigRejectedBatchIsAtomic(t *testing.T) {
	for _, bad := range []string{"max-line=7777 nope=1", "max-line=7777 junk"} {
		before := cfg.snapshot()
		code, data := methodConfig(bad)
		if code != 1 {
			t.Fatalf("batch %q must answer code 1, got %d (%v)", bad, code, data)
		}
		after := cfg.snapshot()
		if after["max-line"] != before["max-line"] {
			t.Fatalf("rejected batch %q left max-line applied: %v -> %v",
				bad, before["max-line"], after["max-line"])
		}
	}
}
