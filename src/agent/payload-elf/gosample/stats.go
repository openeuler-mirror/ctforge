// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Statistics and event notifications.
 *
 * stats is the read side of the "basic listening + data return"
 * demonstration: what the listener has seen since load. Events
 * are the push side: every accepted line becomes a type 2
 * notification that ctforged routes into the platform events
 * file under the module name.
 */
package main

import (
	"sync"
	"sync/atomic"
	"time"
)

type appStats struct {
	startedAt  time.Time
	linesSeen  atomic.Int64
	eventsSent atomic.Int64
	lastLine   struct {
		mu     sync.Mutex
		remote string
		text   string
	}
}

var stats = &appStats{startedAt: time.Now()}

func (s *appStats) noteLine(remote, text string) {
	s.linesSeen.Add(1)
	s.lastLine.mu.Lock()
	s.lastLine.remote = remote
	s.lastLine.text = text
	s.lastLine.mu.Unlock()
}

// methodStats reports the runtime counters: uptime, lines seen by
// the listener, events pushed, and the last observed line (remote
// and text) so an operator can see the demonstration data without
// reading the events stream.
func methodStats(args string) (int, interface{}) {
	s := stats
	s.lastLine.mu.Lock()
	last := map[string]interface{}{
		"remote": s.lastLine.remote,
		"text":   s.lastLine.text,
	}
	s.lastLine.mu.Unlock()

	return 0, map[string]interface{}{
		"uptime_sec": int64(time.Since(s.startedAt).Seconds()),
		"lines":      s.linesSeen.Load(),
		"events":     s.eventsSent.Load(),
		"conns":      activeConns.Load(),
		"last":       last,
	}
}

// notifyEvent pushes one listener observation: ctforged appends
// it to the day's events JSONL as an "elf" record under the
// gosample module name, where the eventlog API passes it through
// to the frontend verbatim.
func notifyEvent(kind string, fields map[string]interface{}) {
	stats.eventsSent.Add(1)
	ev := map[string]interface{}{"kind": kind}
	for k, v := range fields {
		ev[k] = v
	}
	writeNotify("event", ev)
}
