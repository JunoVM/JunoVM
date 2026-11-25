// Copyright 2026, Dario Casalinuovo.
// SPDX-License-Identifier: LGPL-2.1-or-later

package junogo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
)

// Juno runs the juno binary for the global operations (no daemon is involved).
type Juno struct {
	// Bin is the path of the juno binary; empty means $JUNO_BIN, then "juno" from PATH.
	Bin string
	// Env, when set, replaces the environment of the child (default: ours).
	Env []string
}

func (j *Juno) bin() string {
	if j != nil && j.Bin != "" {
		return j.Bin
	}
	if b := os.Getenv("JUNO_BIN"); b != "" {
		return b
	}
	return "juno"
}

// run executes juno with args and returns the JSON object it printed; an {"ok":false} object
// becomes an *Error.
func (j *Juno) run(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, j.bin(), args...)
	if j != nil && j.Env != nil {
		cmd.Env = j.Env
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var r reply
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("junogo: %s: %v: %s", j.bin(), runErr, bytes.TrimSpace(errb.Bytes()))
		}
		return nil, fmt.Errorf("junogo: bad output from %s: %v", j.bin(), err)
	}
	if err := r.check(); err != nil {
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

// Spec describes a detached named cell.
type Spec struct {
	Name    string
	Options []string // juno run options, e.g. "--mem", "1073741824", "--restart", "always"
	Command []string // payload argv
}

// Started is the result of Start.
type Started struct {
	Name       string `json:"name"`
	Pid        int    `json:"pid"`
	Supervisor int    `json:"supervisor"`
}

// Start runs `juno run -d --name N OPTIONS --json -- COMMAND`.
func (j *Juno) Start(ctx context.Context, s Spec) (Started, error) {
	var st Started
	if !ValidName(s.Name) {
		return st, fmt.Errorf("junogo: bad cell name %q", s.Name)
	}
	if len(s.Command) == 0 {
		return st, fmt.Errorf("junogo: Spec.Command is empty")
	}
	args := append([]string{"run", "-d", "--name", s.Name}, s.Options...)
	args = append(args, "--json", "--")
	args = append(args, s.Command...)
	out, err := j.run(ctx, args...)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(out, &st)
}

// CellInfo is one row of List.
type CellInfo struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Pid      int    `json:"pid"`
	Uptime   int64  `json:"uptime"`
	Restarts int    `json:"restarts"`
}

// List is `juno ps --json`.
func (j *Juno) List(ctx context.Context) ([]CellInfo, error) {
	out, err := j.run(ctx, "ps", "--json")
	if err != nil {
		return nil, err
	}
	var r struct {
		Cells []CellInfo `json:"cells"`
	}
	return r.Cells, json.Unmarshal(out, &r)
}

// Remove is `juno rm [-f] NAME --json`.
func (j *Juno) Remove(ctx context.Context, name string, force bool) error {
	if !ValidName(name) {
		return fmt.Errorf("junogo: bad cell name %q", name)
	}
	args := []string{"rm"}
	if force {
		args = append(args, "-f")
	}
	_, err := j.run(ctx, append(args, name, "--json")...)
	return err
}

// CellResult is one cell's outcome of Up or Down: started, already_running, removed, absent or failed.
type CellResult struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Msg    string `json:"msg"`
}

func (j *Juno) updown(ctx context.Context, verb, dir string) ([]CellResult, error) {
	out, err := j.run(ctx, verb, dir, "--json")
	var r struct {
		Cells []CellResult `json:"cells"`
	}
	// a partial failure is {"ok":false,"cells":[...]}: return the cells with an error
	if jerr := json.Unmarshal(out, &r); jerr != nil && err == nil {
		err = jerr
	}
	if err != nil && len(r.Cells) > 0 {
		err = fmt.Errorf("junogo: juno %s: some cells failed", verb)
	}
	return r.Cells, err
}

// Up is `juno up DIR --json`.
func (j *Juno) Up(ctx context.Context, dir string) ([]CellResult, error) {
	return j.updown(ctx, "up", dir)
}

// Down is `juno down DIR --json`.
func (j *Juno) Down(ctx context.Context, dir string) ([]CellResult, error) {
	return j.updown(ctx, "down", dir)
}

// SnapshotInfo describes one snapshot of a named cell. Snapshot fills only Tag and Size.
type SnapshotInfo struct {
	Tag      string   `json:"tag"`
	Created  int64    `json:"created"`   // unix time
	Size     uint64   `json:"size"`      // bytes of regular files captured
	SpecHash string   `json:"spec_hash"` // hash of the cell's spec when it was taken
	Include  []string `json:"include"`   // cell paths of the included binds
}

func checkTag(name, tag string) error {
	if !ValidName(name) {
		return fmt.Errorf("junogo: bad cell name %q", name)
	}
	if tag == "" {
		return fmt.Errorf("junogo: empty snapshot tag")
	}
	return nil
}

// Snapshot is `juno snapshot NAME TAG --json`: the overlay upper (and the included binds) of the
// cell, frozen through its cgroup when it runs, else the cell must be stopped (code NOT_STOPPED).
func (j *Juno) Snapshot(ctx context.Context, name, tag string) (SnapshotInfo, error) {
	var si SnapshotInfo
	if err := checkTag(name, tag); err != nil {
		return si, err
	}
	out, err := j.run(ctx, "snapshot", name, tag, "--json")
	if err != nil {
		return si, err
	}
	return si, json.Unmarshal(out, &si)
}

// Snapshots is `juno snapshots NAME --json`, oldest first.
func (j *Juno) Snapshots(ctx context.Context, name string) ([]SnapshotInfo, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("junogo: bad cell name %q", name)
	}
	out, err := j.run(ctx, "snapshots", name, "--json")
	if err != nil {
		return nil, err
	}
	var r struct {
		Snapshots []SnapshotInfo `json:"snapshots"`
	}
	return r.Snapshots, json.Unmarshal(out, &r)
}

// SnapshotRemove is `juno snapshot-rm NAME TAG --json`.
func (j *Juno) SnapshotRemove(ctx context.Context, name, tag string) error {
	if err := checkTag(name, tag); err != nil {
		return err
	}
	_, err := j.run(ctx, "snapshot-rm", name, tag, "--json")
	return err
}

// Fork is `juno fork NAME TAG NEW -d OPTIONS --json [-- COMMAND]`: a new detached cell s.Name whose
// root is NAME's with snapshot TAG as an extra read-only lower layer and an empty upper. The parent's
// policy applies and counts towards max-cells. s.Command may be empty (NAME's command is kept).
func (j *Juno) Fork(ctx context.Context, name, tag string, s Spec) (Started, error) {
	var st Started
	if err := checkTag(name, tag); err != nil {
		return st, err
	}
	if !ValidName(s.Name) {
		return st, fmt.Errorf("junogo: bad cell name %q", s.Name)
	}
	args := append([]string{"fork", name, tag, s.Name, "-d"}, s.Options...)
	args = append(args, "--json")
	if len(s.Command) > 0 {
		args = append(args, "--")
		args = append(args, s.Command...)
	}
	out, err := j.run(ctx, args...)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(out, &st)
}

// Restore is `juno restore NAME TAG --json`: the stopped cell goes back to the snapshot.
func (j *Juno) Restore(ctx context.Context, name, tag string) error {
	if err := checkTag(name, tag); err != nil {
		return err
	}
	_, err := j.run(ctx, "restore", name, tag, "--json")
	return err
}
