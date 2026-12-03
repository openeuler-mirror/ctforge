// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Runtime configuration: the knobs an operator can change with
 * "mod gosample config" and the startup arguments.
 *
 * Load arguments arrive as key=value tokens (the kmod-style insmod
 * grammar); flags (--listen, --max-line) are the ergonomic form
 * and act as defaults that key=value arguments override.
 */
package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

type appConfig struct {
	mu      sync.Mutex
	Listen  string
	MaxLine int
}

// cfg defaults match the flag defaults in main.go.
var cfg = &appConfig{Listen: "", MaxLine: 4096}

// set applies one runtime key=value pair. max-line is hot (the
// listener reads it per line); listen is not - rebinding a live
// listener is a restart, not a tweak, and the error says so.
func (c *appConfig) set(key, val string) error {
	switch key {
	case "max-line":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 1<<20 {
			return fmt.Errorf("max-line wants bytes 1..1048576, got %q", val)
		}
		c.mu.Lock()
		c.MaxLine = n
		c.mu.Unlock()
		return nil
	case "listen":
		return errors.New("listen is startup-only (rmmod + insmod to change)")
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
}

// seed applies a startup argument before the ready handshake;
// only here may listen be set. Validation is shared with set().
func (c *appConfig) seed(key, val string) error {
	if key == "listen" {
		if val == "" || !strings.ContainsRune(val, ':') {
			return errors.New("listen wants host:port")
		}
		c.mu.Lock()
		c.Listen = val
		c.mu.Unlock()
		return nil
	}
	return c.set(key, val)
}

// snapshot returns the effective configuration for replies.
func (c *appConfig) snapshot() map[string]interface{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]interface{}{
		"listen":   c.Listen,
		"max-line": c.MaxLine,
	}
}

// methodConfig: bare "config" reports the effective values;
// "config key=value ..." applies them and reports the result.
func methodConfig(args string) (int, interface{}) {
	args = strings.TrimSpace(args)
	if args == "" {
		return 0, cfg.snapshot()
	}
	for _, tok := range strings.Fields(args) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			return 1, map[string]interface{}{
				"error": fmt.Sprintf("want key=value, got %q", tok),
			}
		}
		if err := cfg.set(k, v); err != nil {
			return 1, map[string]interface{}{"error": err.Error()}
		}
	}
	return 0, cfg.snapshot()
}
