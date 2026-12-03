// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lifecycle: the shutdown method and the graceful exit path.
 *
 * rmmod on the daemon side asks the child to leave with a
 * "shutdown" rpc before the SIGTERM/SIGKILL escalation starts;
 * answering it and exiting promptly is what keeps a well-behaved
 * child from ever seeing a signal.
 */
package main

import (
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
)

// shutdownRequested marks a shutdown in flight; dispatch runs the
// exit after the reply line is out (the reply write is
// synchronous, so the daemon has the ack before the child is
// gone).
var shutdownRequested atomic.Bool

// methodShutdown acknowledges the request; the exit itself runs
// in dispatch once this reply is flushed.
func methodShutdown(args string) (int, interface{}) {
	shutdownRequested.Store(true)
	return 0, map[string]interface{}{
		"bye":   true,
		"lines": stats.linesSeen.Load(),
	}
}

// the bound listener, if any; guarded because shutdown closes it
// from the dispatch goroutine while startListener assigns it.
var (
	listenerMu  sync.Mutex
	theListener net.Listener
)

func setListener(ln net.Listener) {
	listenerMu.Lock()
	theListener = ln
	listenerMu.Unlock()
}

// gracefulExit closes the listener (the accept loop checks
// listenerStopping and leaves quietly) and exits; connection
// handlers end with the process, the daemon reader sees stdout
// EOF and publishes the exit state for lsmod.
func gracefulExit() {
	listenerStopping.Store(true)
	listenerMu.Lock()
	if theListener != nil {
		theListener.Close()
	}
	listenerMu.Unlock()
	fmt.Fprintf(os.Stderr, "gosample: shutting down\n")
	os.Exit(0)
}
