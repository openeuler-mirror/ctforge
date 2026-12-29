// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The TCP listener: the part of gosample that actually observes
 * something. Whatever a peer sends is counted, remembered as the
 * last line, and pushed as an event notification - the "basic
 * listening + data return" demonstration the platform drives
 * end to end:
 *
 *	insmod gosample listen=0.0.0.0:18081
 *	nc host 18081 <<< "hello"
 *	-> eventlog shows module gosample, elf.kind=data
 *	-> "mod gosample stats" shows the line
 */
package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

var listenerRunning atomic.Bool

// startListener binds the configured address in the background
// and returns; an empty listen config means no listener. The
// accept loop runs until the process exits (shutdown closes the
// listener to unblock it).
func startListener() error {
	addr := func() string {
		cfg.mu.Lock()
		defer cfg.mu.Unlock()
		return cfg.Listen
	}()
	if addr == "" {
		return nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	setListener(ln)
	listenerRunning.Store(true)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				// shutdown closes the listener: stop
				// accepting quietly; anything else is
				// worth a stderr line in the daemon log
				if !listenerStopping.Load() {
					fmt.Fprintf(os.Stderr,
						"gosample: accept: %v\n", err)
				}
				return
			}
			go handleConn(conn)
		}
	}()

	fmt.Fprintf(os.Stderr, "gosample: listening on %s\n", addr)
	notifyEvent("listen", map[string]interface{}{"addr": addr})
	return nil
}

// activeConns counts handlers in flight; stats reports it.
var activeConns atomic.Int64

// handleConn reads newline-terminated lines from one peer and
// turns each into an event; the cap comes from the live config.
// The connection itself is an event too - the operator sees a
// peer arrive in the events stream before it says anything.
func handleConn(conn net.Conn) {
	defer func() {
		conn.Close()
		activeConns.Add(-1)
	}()
	remote := conn.RemoteAddr().String()
	activeConns.Add(1)
	notifyEvent("conn", map[string]interface{}{"remote": remote})

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	for sc.Scan() {
		text := sc.Text()
		maxLine := func() int {
			cfg.mu.Lock()
			defer cfg.mu.Unlock()
			return cfg.MaxLine
		}()
		if len(text) > maxLine {
			// a byte cap can land mid-rune: cutting there
			// would ship an orphan tail that JSON marshaling
			// turns into U+FFFD, so back up to the rune
			// boundary and drop the straddling rune whole
			cut := maxLine
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
			text = text[:cut]
		}
		stats.noteLine(remote, text)
		notifyEvent("data", map[string]interface{}{
			"remote": remote,
			"line":   strings.TrimRight(text, "\r"),
		})
	}
	if err := sc.Err(); err != nil {
		// a line past the scanner's hard cap (1 MiB, the ceiling
		// of max-line) ends the read through the error path; the
		// drop must show up in the events stream, not leave the
		// operator with an unexplained EOF
		notifyEvent("readerr", map[string]interface{}{
			"remote": remote,
			"error":  err.Error(),
		})
	}
}

// listenerStopping marks a deliberate shutdown so the accept
// loop does not report its own teardown as an error.
var listenerStopping atomic.Bool
