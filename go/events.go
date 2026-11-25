// Copyright 2026, Dario Casalinuovo.
// SPDX-License-Identifier: LGPL-2.1-or-later

package junogo

import (
	"context"
	"encoding/json"
	"time"
)

// Event is one frame of the event stream. Type is "started", "exited", "oom",
// "restarted", "log" or "policy_denied"; the first event of every stream is a
// synthetic "subscribed" carrying the cell's current State, Pid and Restarts.
type Event struct {
	Type     string          `json:"event"`
	TS       time.Time       `json:"-"`
	Pid      int             `json:"pid"`
	Status   int             `json:"status"`  // exited: exit code (128+N for a signal)
	Restart  bool            `json:"restart"` // exited: the supervisor will restart the cell
	Restarts int             `json:"restarts"`
	Count    int             `json:"count"`   // oom: oom_kill total so far
	Data     string          `json:"data"`    // log: output text
	Dropped  uint64          `json:"dropped"` // frames the supervisor dropped before this one
	State    string          `json:"state"`
	Raw      json.RawMessage `json:"-"`
}

// SubOption tunes Subscribe.
type SubOption func(map[string]any)

// WithLog also delivers "log" events.
func WithLog() SubOption { return func(m map[string]any) { m["log"] = true } }

// Subscribe streams the cell's events until the supervisor ends or ctx is cancelled; the channel is
// then closed. A reader that is too slow makes the supervisor drop frames (see Event.Dropped).
func (c *Client) Subscribe(ctx context.Context, opts ...SubOption) (<-chan Event, error) {
	req := map[string]any{"op": "subscribe"}
	for _, o := range opts {
		o(req)
	}
	var first struct {
		State    string `json:"state"`
		Pid      int    `json:"pid"`
		Restarts int    `json:"restarts"`
	}
	cn, files, err := c.call(ctx, req, nil, &first)
	if err != nil {
		return nil, err
	}
	closeAll(files)
	out := make(chan Event, 64)
	send := func(e Event) bool {
		select {
		case out <- e:
			return true
		case <-ctx.Done():
			return false
		}
	}
	go func() {
		defer close(out)
		defer cn.Close()
		if !send(Event{Type: "subscribed", State: first.State, Pid: first.Pid, Restarts: first.Restarts, TS: time.Now()}) {
			return
		}
		for {
			body, files, err := cn.readFrame()
			if err != nil {
				return
			}
			closeAll(files)
			var e Event
			var ts struct {
				TS int64 `json:"ts"`
			}
			if json.Unmarshal(body, &e) != nil {
				continue
			}
			json.Unmarshal(body, &ts)
			e.TS = time.UnixMilli(ts.TS)
			e.Raw = body
			if !send(e) {
				return
			}
		}
	}()
	return out, nil
}
