// Copyright 2026, Dario Casalinuovo.
// SPDX-License-Identifier: LGPL-2.1-or-later

package junogo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var jbin string

// TestMain gives the whole run a private runtime and data tree.
func TestMain(m *testing.M) {
	jbin = os.Getenv("JUNO_BIN")
	if jbin == "" {
		jbin, _ = filepath.Abs("../build/juno")
		os.Setenv("JUNO_BIN", jbin)
	}
	root, err := os.MkdirTemp("", "jg")
	if err != nil {
		panic(err)
	}
	os.Setenv("JUNO_RUNTIME_DIR", filepath.Join(root, "rt"))
	os.Setenv("JUNO_DATA_DIR", filepath.Join(root, "dt"))
	os.Setenv("TMPDIR", filepath.Join(root, "tmp"))
	for _, d := range []string{"rt", "dt", "tmp"} {
		os.Mkdir(filepath.Join(root, d), 0o700)
	}
	code := m.Run()
	exec.Command(jbin, "rmtree", root).Run()
	os.RemoveAll(root)
	os.Exit(code)
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func needCells(t *testing.T) {
	t.Helper()
	if out, err := exec.Command(jbin, "run", "--", "true").CombinedOutput(); err != nil {
		t.Skipf("cells cannot start on this host: %v %s", err, bytes.TrimSpace(out))
	}
}

// startCell starts a detached cell or skips the test when cells cannot run here.
func startCell(t *testing.T, name string, opts []string, cmd ...string) *Client {
	t.Helper()
	needCells(t)
	j := &Juno{}
	if _, err := j.Start(ctxT(t, 30*time.Second), Spec{Name: name, Options: opts, Command: cmd}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		exec.Command(jbin, "stop", name, "--time", "1").Run()
		exec.Command(jbin, "rm", "-f", name).Run()
	})
	c, err := Dial(name)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	return c
}

func TestStatusAndExecWithPipes(t *testing.T) {
	c := startCell(t, "g1", nil, "sleep", "120")
	ctx := ctxT(t, 30*time.Second)
	st, err := c.Status(ctx)
	if err != nil || st.State != "running" || st.Pid <= 0 {
		t.Fatalf("Status = %+v, %v", st, err)
	}

	// stdout into a pipe we read
	pr, pw, _ := os.Pipe()
	defer pr.Close()
	ws, err := c.Exec(ctx, []string{"echo", "hello-pipe"}, nil, pw, nil)
	pw.Close()
	if err != nil || ws.ExitStatus() != 0 {
		t.Fatalf("Exec = %v, %v", ws, err)
	}
	got, _ := io.ReadAll(pr)
	if string(got) != "hello-pipe\n" {
		t.Fatalf("pipe got %q", got)
	}

	// stdin from a pipe we write, stdout to another
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	inW.WriteString("through the cell\n")
	inW.Close()
	ws, err = c.Exec(ctx, []string{"cat"}, inR, outW, nil)
	inR.Close()
	outW.Close()
	if err != nil || ws.ExitStatus() != 0 {
		t.Fatalf("cat = %v, %v", ws, err)
	}
	got, _ = io.ReadAll(outR)
	outR.Close()
	if string(got) != "through the cell\n" {
		t.Fatalf("cat output %q", got)
	}

	// a non-zero status comes back as such
	ws, err = c.Exec(ctx, []string{"sh", "-c", "exit 5"})
	if err != nil || ws.ExitStatus() != 5 {
		t.Fatalf("exit 5 = %v, %v", ws, err)
	}
}

func TestExecTTY(t *testing.T) {
	c := startCell(t, "g2", nil, "sleep", "120")
	ctx := ctxT(t, 30*time.Second)
	tty, err := c.ExecTTY(ctx, []string{"echo", "tty-ok"})
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	var buf bytes.Buffer
	tmp := make([]byte, 256)
	tty.Master.SetReadDeadline(time.Now().Add(10 * time.Second))
	for !strings.Contains(buf.String(), "tty-ok") {
		n, err := tty.Master.Read(tmp)
		buf.Write(tmp[:n])
		if err != nil {
			break
		}
	}
	if !strings.Contains(buf.String(), "tty-ok") {
		t.Fatalf("pty output %q", buf.String())
	}
	ws, err := tty.Wait()
	if err != nil || ws.ExitStatus() != 0 {
		t.Fatalf("Wait = %v, %v", ws, err)
	}
}

func TestSubscribeEvents(t *testing.T) {
	c := startCell(t, "g3", []string{"--restart", "always"}, "sh", "-c", "echo up-and-running; sleep 120")
	ctx, cancel := context.WithCancel(ctxT(t, 30*time.Second))
	events, err := c.Subscribe(ctx, WithLog())
	if err != nil {
		t.Fatal(err)
	}
	first := <-events
	if first.Type != "subscribed" || first.State != "running" {
		t.Fatalf("first event %+v", first)
	}
	if err := c.Kill(ctx, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	var seen []string
	var exited Event
	for e := range events {
		seen = append(seen, e.Type)
		if e.Type == "exited" {
			exited = e
		}
		if e.Type == "restarted" {
			break
		}
	}
	if exited.Status != 137 || !exited.Restart {
		t.Fatalf("exited = %+v", exited)
	}
	if strings.Join(seen, ",") != "exited,started,restarted" {
		t.Fatalf("order %v", seen)
	}
	// the restarted payload logs again; log events are on for this subscriber
	var logged bool
	for e := range events {
		if e.Type == "log" && strings.Contains(e.Data, "up-and-running") {
			logged = true
			break
		}
	}
	if !logged {
		t.Fatal("no log event")
	}
	cancel()
	select {
	case _, ok := <-events:
		for ok {
			_, ok = <-events
		}
	case <-time.After(5 * time.Second):
		t.Fatal("channel not closed after cancel")
	}
}

func TestStopEndsStreamAndLogs(t *testing.T) {
	c := startCell(t, "g4", nil, "sh", "-c", "echo logged-line; sleep 120")
	ctx := ctxT(t, 30*time.Second)
	events, err := c.Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Logs(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if !strings.Contains(string(b), "logged-line") {
		t.Fatalf("logs %q", b)
	}
	if err := c.Stop(ctx, time.Second); err != nil {
		t.Fatal(err)
	}
	var last Event
	for e := range events { // closes when the supervisor ends
		last = e
	}
	if last.Type != "exited" || last.Restart {
		t.Fatalf("last event %+v", last)
	}
	if _, err := c.Status(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Status after stop: %v", err)
	}
}

func TestGlobalOps(t *testing.T) {
	startCell(t, "g5", nil, "sleep", "120")
	j := &Juno{}
	ctx := ctxT(t, 30*time.Second)
	list, err := j.List(ctx)
	found := false
	for _, ci := range list {
		found = found || ci.Name == "g5" && ci.State == "running"
	}
	if err != nil || !found {
		t.Fatalf("List = %+v, %v", list, err)
	}
	err = j.Remove(ctx, "g5", false)
	var je *Error
	if !errors.As(err, &je) || je.Code != "EBUSY" {
		t.Fatalf("Remove of a running cell: %v", err)
	}
	if err := j.Remove(ctx, "g5", true); err != nil {
		t.Fatal(err)
	}
	err = j.Remove(ctx, "g5", false)
	if !errors.As(err, &je) || je.Code != "ENOENT" {
		t.Fatalf("Remove of a missing cell: %v", err)
	}
}

func TestUpDown(t *testing.T) {
	needCells(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "g6a.cell"), []byte("argv = sleep 120\n"), 0o600)
	j := &Juno{}
	ctx := ctxT(t, 30*time.Second)
	res, err := j.Up(ctx, dir)
	if err != nil || len(res) != 1 || res[0].Name != "g6a" || res[0].Result != "started" {
		t.Fatalf("Up = %+v, %v", res, err)
	}
	res, err = j.Down(ctx, dir)
	if err != nil || len(res) != 1 || res[0].Result != "removed" {
		t.Fatalf("Down = %+v, %v", res, err)
	}
	if _, err := j.Up(ctx, filepath.Join(dir, "nodir")); err == nil {
		t.Fatal("Up of a missing directory succeeded")
	}
}

func TestCancelAndNegative(t *testing.T) {
	c := startCell(t, "g7", nil, "sleep", "120")
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := c.Exec(ctx, []string{"sleep", "30"})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) > 5*time.Second {
		t.Fatalf("cancelled Exec: %v after %v", err, time.Since(t0))
	}
	if _, err := Dial("no-such-cell"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Dial of a missing cell: %v", err)
	}
	if _, err := Dial("../escape"); err == nil {
		t.Fatal("bad name accepted")
	}
	var je *Error
	if err := c.Kill(ctxT(t, 10*time.Second), syscall.Signal(0)); !errors.As(err, &je) || je.Code != "EINVAL" {
		t.Fatalf("Kill(0): %v", err)
	}
	if _, err := c.Exec(ctxT(t, 10*time.Second), nil); !errors.As(err, &je) || je.Code != "EINVAL" {
		t.Fatalf("Exec with no argv: %v", err)
	}
}

func TestDirResolution(t *testing.T) {
	t.Setenv("JUNO_RUNTIME_DIR", "/x/rt")
	t.Setenv("JUNO_DATA_DIR", "/x/dt")
	if d, _ := RuntimeDir("a"); d != "/x/rt/a" {
		t.Fatal(d)
	}
	if d, _ := DataDir("a"); d != "/x/dt/a" {
		t.Fatal(d)
	}
	t.Setenv("JUNO_RUNTIME_DIR", "")
	t.Setenv("XDG_RUNTIME_DIR", "/run/u")
	if d, _ := RuntimeDir("a"); d != "/run/u/juno/a" {
		t.Fatal(d)
	}
	t.Setenv("JUNO_DATA_DIR", "")
	t.Setenv("XDG_DATA_HOME", "/xdg")
	if d, _ := DataDir("a"); d != "/xdg/juno/a" {
		t.Fatal(d)
	}
	if _, err := RuntimeDir(".hidden"); err == nil {
		t.Fatal("bad name")
	}
}

// overlayCell starts a detached cell on an overlay root with an empty lower layer and the static
// test helper at /helper, so it needs nothing from the host.
func overlayCell(t *testing.T, name string, layer string, cmd ...string) *Client {
	t.Helper()
	helper, _ := filepath.Abs("../build/juno_helper")
	if _, err := os.Stat(helper); err != nil {
		t.Skip("no static helper built")
	}
	return startCell(t, name, []string{"--root", "overlay", "--layer", layer, "--bind-ro", helper + ":/helper"}, cmd...)
}

func execOut(t *testing.T, c *Client, argv ...string) string {
	t.Helper()
	pr, pw, _ := os.Pipe()
	defer pr.Close()
	_, err := c.Exec(ctxT(t, 20*time.Second), argv, nil, pw, nil)
	pw.Close()
	if err != nil {
		t.Fatalf("Exec %v: %v", argv, err)
	}
	b, _ := io.ReadAll(pr)
	return string(b)
}

func TestSnapshotFork(t *testing.T) {
	layer := t.TempDir()
	a := overlayCell(t, "gs1", layer, "/helper", "listen", "45873")
	ctx := ctxT(t, 60*time.Second)
	if out := execOut(t, a, "/helper", "writefile", "/f"); !strings.Contains(out, "write ok") {
		t.Skipf("helper writefile: %q", out)
	}
	j := &Juno{}

	// a running cell without a cgroup cannot be snapshotted
	var je *Error
	if _, err := j.Snapshot(ctx, "gs1", "t1"); !errors.As(err, &je) || (je.Code != "NOT_STOPPED" && je.Code != "EBUSY") {
		// with a delegated cgroup it would be frozen and succeed; remove the snapshot then
		if err != nil {
			t.Fatalf("Snapshot of a running cell: %v", err)
		}
		if err := j.SnapshotRemove(ctx, "gs1", "t1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Stop(ctx, time.Second); err != nil {
		t.Fatal(err)
	}
	si, err := j.Snapshot(ctx, "gs1", "t1")
	if err != nil || si.Tag != "t1" || si.Size != 1 {
		t.Fatalf("Snapshot = %+v, %v", si, err)
	}
	if _, err := j.Snapshot(ctx, "gs1", "t1"); !errors.As(err, &je) || je.Code != "EEXIST" {
		t.Fatalf("duplicate tag: %v", err)
	}
	if _, err := j.Snapshot(ctx, "gs1", "bad/tag"); !errors.As(err, &je) || je.Code != "EINVAL" {
		t.Fatalf("bad tag: %v", err)
	}
	list, err := j.Snapshots(ctx, "gs1")
	if err != nil || len(list) != 1 || list[0].Tag != "t1" || list[0].Size != 1 || list[0].Created == 0 {
		t.Fatalf("Snapshots = %+v, %v", list, err)
	}

	st, err := j.Fork(ctx, "gs1", "t1", Spec{Name: "gs2", Command: []string{"/helper", "listen", "45874"}})
	if err != nil || st.Name != "gs2" || st.Pid <= 0 {
		t.Fatalf("Fork = %+v, %v", st, err)
	}
	t.Cleanup(func() {
		exec.Command(jbin, "stop", "gs2", "--time", "1").Run()
		exec.Command(jbin, "rm", "-f", "gs2").Run()
	})
	b, err := Dial("gs2")
	if err != nil {
		t.Fatal(err)
	}
	if out := execOut(t, b, "/helper", "readfile", "/f"); !strings.Contains(out, "read ok") {
		t.Fatalf("the fork does not see the snapshot's file: %q", out)
	}
	if out := execOut(t, b, "/helper", "writefile", "/g"); !strings.Contains(out, "write ok") {
		t.Fatalf("the fork cannot write: %q", out)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("JUNO_DATA_DIR"), "gs1", "upper", "g")); err == nil {
		t.Fatal("the fork's write reached the parent's upper")
	}
	if _, err := j.Fork(ctx, "gs1", "t1", Spec{Name: "gs2"}); !errors.As(err, &je) || je.Code != "EEXIST" {
		t.Fatalf("fork onto an existing cell: %v", err)
	}
	if err := j.SnapshotRemove(ctx, "gs1", "t1"); !errors.As(err, &je) || je.Code != "EBUSY" {
		t.Fatalf("removing a snapshot a fork uses: %v", err)
	}
	if err := j.Remove(ctx, "gs2", true); err != nil {
		t.Fatal(err)
	}
	if err := j.Restore(ctx, "gs1", "t1"); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if err := j.SnapshotRemove(ctx, "gs1", "t1"); err != nil {
		t.Fatal(err)
	}
	if err := j.SnapshotRemove(ctx, "gs1", "t1"); !errors.As(err, &je) || je.Code != "ENOENT" {
		t.Fatalf("removing a missing snapshot: %v", err)
	}
}
