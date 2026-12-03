// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * gosample: reference elf payload.
 *
 * Demonstrates the whole child side of the elf payload protocol
 * with three moving parts:
 *
 *   - the "ready" handshake that ctforged's load waits for
 *   - request/reply round-trips for "mod gosample <sub>" calls
 *   - unrequested "event" notifications streamed to the events
 *     file (a TCP listener that reports what it observes)
 *
 * Command line: gosample [--listen ADDR] [--max-line SIZE]
 * (key=value form is also accepted, matching the kmod-style
 * argument convention of the insmod grammar).
 *
 * The child speaks line-based JSON on stdout, the same shape
 * ctforged's own JSON-RPC uses:
 *
 *	{"jsonrpc":"6.0","type":0,"taskid":N,"method":"<sub>",
 *	 "reqmsg":{"params":"<args>"}}
 *		request from ctforged, one per line on stdin
 *
 *	{"jsonrpc":"6.0","type":1,"taskid":N,"code":0,
 *	 "data":{...}}
 *		reply on stdout; taskid echoes the request
 *
 *	{"jsonrpc":"6.0","type":2,"method":"ready","params":{}}
 *	{"jsonrpc":"6.0","type":2,"method":"event","params":{...}}
 *		unrequested notifications on stdout
 *
 * stderr carries plain text diagnostics, mirrored into the
 * daemon log by ctforged.
 */
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	listen := flag.String("listen", "", "TCP listen address (host:port)")
	maxLine := flag.Int("max-line", 4096, "listener line cap in bytes")
	flag.Parse()

	// flags are defaults; key=value load arguments override them
	cfg.Listen = *listen
	cfg.MaxLine = *maxLine

	fmt.Fprintf(os.Stderr, "gosample: starting (listen=%q max-line=%d args=%v)\n",
		cfg.Listen, cfg.MaxLine, flag.Args())

	// kmod-style key=value load arguments, as assembled by the
	// insmod grammar; flag-style options above are the ergonomic
	// form and act as defaults the key=value form overrides
	for _, a := range flag.Args() {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			fmt.Fprintf(os.Stderr, "gosample: load argument %q ignored (want key=value)\n", a)
			continue
		}
		if err := cfg.seed(k, v); err != nil {
			fmt.Fprintf(os.Stderr, "gosample: load argument %q rejected: %v\n", a, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "gosample: config %s=%s\n", k, v)
	}

	// ready handshake: ctforged holds the insmod until this line
	// arrives (or the load times out), so send it once the flags
	// and load arguments are parsed and the startup diagnostics
	// are out; the methods and the listener are lazy - readiness
	// means the stdin loop below is about to run, not that every
	// subsystem is hot
	writeNotify("ready", cfg.snapshot())

	// signal parity with the daemon escalation: a child that
	// missed (or ignored) the shutdown rpc gets SIGTERM next and
	// SIGKILL after; treat SIGTERM/SIGINT as the same graceful
	// exit so the escalation never needs its last step for us
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		fmt.Fprintf(os.Stderr, "gosample: received %v, shutting down\n", sig)
		gracefulExit()
	}()

	// the listener observes the world: bind the configured
	// address in the background; a bind failure is fatal - the
	// insmod asked for a listener that cannot exist, and
	// exiting here (after ready, so the load has succeeded and
	// the child is registered) leaves a clean exited module the
	// operator can read with lsmod/rmmod rather than a hung one
	if err := startListener(); err != nil {
		fmt.Fprintf(os.Stderr, "gosample: listen failed: %v\n", err)
		os.Exit(1)
	}

	// stdin: one request per line; a type 0 envelope asks for a
	// method, anything else is logged and skipped (the daemon
	// only ever sends type 0)
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			fmt.Fprintf(os.Stderr, "gosample: undecodable stdin line: %v\n", err)
			continue
		}
		if req.Type != 0 {
			fmt.Fprintf(os.Stderr, "gosample: non-request type %d ignored\n", req.Type)
			continue
		}
		dispatch(&req)
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "gosample: stdin read failed: %v\n", err)
	}
	fmt.Fprintf(os.Stderr, "gosample: stdin closed, exiting\n")
}
