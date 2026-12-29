// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The listener, end to end and in-process: dial the listener,
 * push a line, and assert the event notification that should
 * reach the daemon reader. The stdout sink is intercepted so
 * the test reads what the daemon would read.
 */
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestListenerEndToEnd(t *testing.T) {
	// intercept the notification stream with a pipe: reads block
	// until a line is written, so the assertions cannot race the
	// handler goroutines
	pr, pw := io.Pipe()
	stdoutMu.Lock()
	old := stdoutW
	stdoutW = pw
	stdoutMu.Unlock()
	defer func() {
		stdoutMu.Lock()
		stdoutW = old
		stdoutMu.Unlock()
		pr.Close()
	}()

	// bind on a free loopback port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	setListener(ln)

	// run the accept loop exactly as startListener does, minus
	// the process-global effects (stderr line, listen event)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConn(conn)
		}
	}()

	// one peer, one line
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := c.Write([]byte("hello gosample\n")); err != nil {
		t.Fatalf("send: %v", err)
	}
	c.Close()

	// the conn and data events must land as complete JSON lines
	sc := bufio.NewScanner(pr)
	events := map[string]bool{}
	for len(events) < 2 && sc.Scan() {
		var n notification
		if err := json.Unmarshal(sc.Bytes(), &n); err != nil {
			t.Fatalf("bad notification line %q: %v", sc.Text(), err)
		}
		if n.Method != "event" {
			t.Fatalf("unexpected notification %q", n.Method)
		}
		params, ok := n.Params.(map[string]interface{})
		if !ok {
			t.Fatalf("event without params object: %q", sc.Text())
		}
		switch params["kind"] {
		case "conn", "data":
			events[params["kind"].(string)] = true
			if params["kind"] == "data" && params["line"] != "hello gosample" {
				t.Fatalf("data event lost the line: %v", params)
			}
		default:
			t.Fatalf("unexpected event kind %v", params["kind"])
		}
	}
	if !events["conn"] || !events["data"] {
		t.Fatalf("missing events: %v", events)
	}

	// stats observed the same line
	s := stats.linesSeen.Load()
	if s == 0 {
		t.Fatal("listener line was not counted")
	}

	// teardown closes the listener cleanly
	listenerStopping.Store(true)
	ln.Close()
}

// A byte cap landing mid-rune must drop the straddling rune whole:
// cutting at the raw cap would ship an orphan tail that JSON
// marshaling turns into U+FFFD in the event stream.
func TestListenerTruncationKeepsRunesWhole(t *testing.T) {
	if err := cfg.set("max-line", "6"); err != nil {
		t.Fatalf("set max-line: %v", err)
	}
	defer func() {
		if err := cfg.set("max-line", "4096"); err != nil {
			t.Fatalf("restore max-line: %v", err)
		}
	}()

	pr, pw := io.Pipe()
	stdoutMu.Lock()
	old := stdoutW
	stdoutW = pw
	stdoutMu.Unlock()
	defer func() {
		stdoutMu.Lock()
		stdoutW = old
		stdoutMu.Unlock()
		pr.Close()
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	setListener(ln)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConn(conn)
		}
	}()

	// "aaaa" plus two 3-byte runes: a 6-byte cap lands inside the
	// first one, so the cut must back up to byte 4
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := io.WriteString(c, "aaaa你好\n"); err != nil {
		t.Fatalf("send: %v", err)
	}
	c.Close()

	sc := bufio.NewScanner(pr)
	for sc.Scan() {
		var n notification
		if err := json.Unmarshal(sc.Bytes(), &n); err != nil {
			t.Fatalf("bad notification line %q: %v", sc.Text(), err)
		}
		params, ok := n.Params.(map[string]interface{})
		if !ok || params["kind"] != "data" {
			continue
		}
		line, _ := params["line"].(string)
		if strings.ContainsRune(line, 0xFFFD) {
			t.Fatalf("truncation shipped a replacement rune: %q", line)
		}
		if line != "aaaa" {
			t.Fatalf("truncated line = %q, want %q", line, "aaaa")
		}
		listenerStopping.Store(true)
		ln.Close()
		return
	}
	t.Fatal("data event never arrived")
}

// A line past the scanner's hard cap (1 MiB, the ceiling of
// max-line) ends the read through the error path: without a
// report the connection just dies and the events stream gives
// the operator no hint that a line was dropped or why.
func TestListenerOversizeLineReportsDrop(t *testing.T) {
	pr, pw := io.Pipe()
	stdoutMu.Lock()
	old := stdoutW
	stdoutW = pw
	stdoutMu.Unlock()
	defer func() {
		stdoutMu.Lock()
		stdoutW = old
		stdoutMu.Unlock()
		pr.Close()
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	setListener(ln)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConn(conn)
		}
	}()

	// one line past the hard cap
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := io.WriteString(c, strings.Repeat("a", 1024*1024+16)+"\n"); err != nil {
		t.Fatalf("send: %v", err)
	}
	c.Close()

	events := make(chan map[string]interface{}, 4)
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			var n notification
			if err := json.Unmarshal(sc.Bytes(), &n); err != nil {
				continue
			}
			if n.Method != "event" {
				continue
			}
			if params, ok := n.Params.(map[string]interface{}); ok {
				events <- params
			}
		}
	}()

	deadline := time.After(5 * time.Second)
	for {
		select {
		case params, ok := <-events:
			if !ok {
				t.Fatal("event stream closed before the drop report")
			}
			if params["kind"] == "readerr" {
				if params["remote"] == "" || params["remote"] == nil {
					t.Fatalf("readerr event lacks the remote: %v", params)
				}
				if params["error"] == "" || params["error"] == nil {
					t.Fatalf("readerr event lacks the error: %v", params)
				}
				listenerStopping.Store(true)
				ln.Close()
				return
			}
			// the conn event (and any data events) pass by first
		case <-deadline:
			listenerStopping.Store(true)
			ln.Close()
			t.Fatal("oversized line was dropped without a readerr event")
		}
	}
}
