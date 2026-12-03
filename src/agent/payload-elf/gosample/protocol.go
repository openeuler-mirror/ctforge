// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Protocol types and the stdout writer.
 *
 * One JSON object per line, the same envelope shape ctforged's
 * own JSON-RPC uses (see main.go for the wire shapes). stdout is
 * a pipe read by the daemon's reader thread, so every write must
 * be a complete line and writes from different goroutines (the
 * stdin dispatch loop, the listener) must not interleave - one
 * mutex serializes the stream.
 */
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
)

// request is one line from ctforged on stdin.
type request struct {
	Jsonrpc string `json:"jsonrpc"`
	Type    int    `json:"type"`
	Taskid  int    `json:"taskid"`
	Method  string `json:"method"`
	Reqmsg  struct {
		Params string `json:"params"`
	} `json:"reqmsg"`
}

// reply is one line back on stdout; Taskid echoes the request.
type reply struct {
	Jsonrpc string      `json:"jsonrpc"`
	Type    int         `json:"type"` // 1
	Taskid  int         `json:"taskid"`
	Code    int         `json:"code"`
	Data    interface{} `json:"data,omitempty"`
}

// notification is an unrequested line on stdout ("ready", "event").
type notification struct {
	Jsonrpc string      `json:"jsonrpc"`
	Type    int         `json:"type"` // 2
	Method  string      `json:"method"`
	Params  interface{} `json:"params,omitempty"`
}

var stdoutMu sync.Mutex

// stdoutW is the notification/reply sink; production always uses
// the real stdout pipe, tests intercept the stream here.
var stdoutW io.Writer = os.Stdout

// writeLine marshals v and appends the newline the daemon's line
// reader needs; a broken pipe means the daemon is gone and the
// child should exit rather than spin on failed writes.
func writeLine(v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	_, err = fmt.Fprintf(stdoutW, "%s\n", b)
	return err
}

// writeReply answers a request; data may be nil for bare acks.
func writeReply(req *request, code int, data interface{}) {
	r := reply{
		Jsonrpc: "6.0",
		Type:    1,
		Taskid:  req.Taskid,
		Code:    code,
		Data:    data,
	}
	if err := writeLine(&r); err != nil {
		fmt.Fprintf(os.Stderr, "gosample: reply for %q failed: %v\n", req.Method, err)
		deadPipeExit()
	}
}

// writeNotify emits an unrequested notification.
func writeNotify(method string, params interface{}) {
	n := notification{
		Jsonrpc: "6.0",
		Type:    2,
		Method:  method,
		Params:  params,
	}
	if err := writeLine(&n); err != nil {
		fmt.Fprintf(os.Stderr, "gosample: notification %q failed: %v\n", method, err)
		deadPipeExit()
	}
}

// deadPipeExit: stdout only breaks when the daemon closed the
// pipe - the child is being torn down and cannot report anything
// anymore; leave quietly.
func deadPipeExit() {
	os.Exit(0)
}
