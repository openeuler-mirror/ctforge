// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Method dispatch: the "mod gosample <sub>" surface.
 *
 * Every method takes the raw argument string from reqmsg.params
 * (the daemon re-joins the subcommand tokens with spaces) and
 * returns (replyCode, data) - the caller wraps it in the reply
 * envelope. Methods are registered in a map so the help listing
 * and the dispatch itself stay in sync.
 */
package main

import (
	"fmt"
	"sort"
	"strings"
)

type methodFunc func(args string) (int, interface{})

// methods is the registry; it is filled in init() so a method
// implementation may reference the registry itself (help lists
// the methods) without an initialization cycle.
var methods map[string]methodFunc

func init() {
	methods = map[string]methodFunc{
		"help":     methodHelp,
		"config":   methodConfig,
		"stats":    methodStats,
		"shutdown": methodShutdown,
	}
}

// methodHelp lists the available methods with their argument
// grammar; it is also the default for a bare "mod gosample".
func methodHelp(args string) (int, interface{}) {
	names := make([]string, 0, len(methods))
	for name := range methods {
		names = append(names, name)
	}
	sort.Strings(names)

	lines := make([]string, 0, len(names))
	for _, name := range names {
		if doc, ok := methodDocs[name]; ok {
			lines = append(lines, fmt.Sprintf("%s %s", name, doc))
		} else {
			lines = append(lines, name)
		}
	}
	return 0, map[string]interface{}{
		"methods": lines,
		"hint":    "run 'mod gosample <method> [args]'",
	}
}

// methodDocs holds one-line usage hints for the help listing.
var methodDocs = map[string]string{
	"help":     "- list the available methods",
	"config":   "[key=value] - report or change runtime settings",
	"stats":    "- listener counters and the last observed line",
	"shutdown": "- acknowledge and exit (used by rmmod)",
}

// dispatch runs one decoded request; unknown methods answer with
// a code 1 error naming what was asked for. A shutdown reply is
// followed by the exit itself - the write is synchronous, so the
// acknowledgment is on the wire before the child is gone.
func dispatch(req *request) {
	fn, ok := methods[req.Method]
	if !ok {
		writeReply(req, 1, map[string]interface{}{
			"error": fmt.Sprintf("unknown method %q", req.Method),
		})
		return
	}
	code, data := fn(strings.TrimSpace(req.Reqmsg.Params))
	writeReply(req, code, data)
	if shutdownRequested.Load() {
		gracefulExit()
	}
}
