// Copyright 2026, Dario Casalinuovo.
// SPDX-License-Identifier: LGPL-2.1-or-later

package junogo

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

const (
	maxFrame   = 1 << 20
	maxFDs     = 4
	protoMajor = 1
)

// Error is an error reply of the supervisor ({"code":...,"msg":...}).
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return "juno: " + e.Code + ": " + e.Msg }

// ErrNotRunning is returned when the cell has no live supervisor.
var ErrNotRunning = errors.New("junogo: cell is not running")

// Client talks to one named cell. Every call opens its own connection, as the
// protocol carries one request per connection.
type Client struct {
	name string
	sock string
}

// Dial resolves the cell's socket and checks that a supervisor answers.
func Dial(name string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return DialContext(ctx, name)
}

// DialContext is Dial with a context.
func DialContext(ctx context.Context, name string) (*Client, error) {
	dir, err := RuntimeDir(name)
	if err != nil {
		return nil, err
	}
	c := &Client{name: name, sock: filepath.Join(dir, "sock")}
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	conn.Close()
	return c, nil
}

// Name is the cell name.
func (c *Client) Name() string { return c.name }

type conn struct {
	*net.UnixConn
	stop func() bool
}

func (c *conn) Close() error {
	c.stop()
	return c.UnixConn.Close()
}

// connect dials and negotiates; cancelling ctx later aborts any blocked read or write.
func (c *Client) connect(ctx context.Context) (*conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", c.sock)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%w: %s", ErrNotRunning, c.name)
		}
		return nil, err
	}
	uc := nc.(*net.UnixConn)
	cn := &conn{UnixConn: uc}
	cn.stop = context.AfterFunc(ctx, func() { uc.SetDeadline(time.Unix(1, 0)) })
	if err := cn.writeFrame([]byte(`{"v":1,"caps":["fd_passing"]}`), nil); err != nil {
		cn.Close()
		return nil, ctxErr(ctx, err)
	}
	var h struct {
		OK  bool   `json:"ok"`
		V   int    `json:"v"`
		Err *Error `json:"err"`
	}
	if err := cn.readJSON(&h, nil); err != nil {
		cn.Close()
		return nil, ctxErr(ctx, err)
	}
	if h.Err != nil {
		cn.Close()
		return nil, h.Err
	}
	if !h.OK || h.V != protoMajor {
		cn.Close()
		return nil, fmt.Errorf("junogo: unsupported protocol version %d", h.V)
	}
	return cn, nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c *conn) writeFrame(body []byte, fds []int) error {
	buf := make([]byte, 4+len(body))
	binary.NativeEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	var oob []byte
	if len(fds) > 0 {
		oob = syscall.UnixRights(fds...)
	}
	n, _, err := c.WriteMsgUnix(buf, oob, nil)
	if err != nil {
		return err
	}
	for n < len(buf) {
		m, err := c.Write(buf[n:])
		if err != nil {
			return err
		}
		n += m
	}
	return nil
}

// readFrame reads one frame; descriptors that arrive with it are returned.
func (c *conn) readFrame() ([]byte, []*os.File, error) {
	var hdr [4]byte
	var files []*os.File
	oob := make([]byte, syscall.CmsgSpace(4*maxFDs))
	got := 0
	for got < 4 {
		n, oobn, _, _, err := c.ReadMsgUnix(hdr[got:], oob)
		if oobn > 0 {
			files = append(files, parseFDs(oob[:oobn])...)
		}
		got += n
		if err != nil {
			closeAll(files)
			return nil, nil, err
		}
		if n == 0 && oobn == 0 {
			closeAll(files)
			return nil, nil, io.EOF
		}
	}
	length := binary.NativeEndian.Uint32(hdr[:])
	if length < 2 || length > maxFrame {
		closeAll(files)
		return nil, nil, fmt.Errorf("junogo: bad frame length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(c.UnixConn, body); err != nil {
		closeAll(files)
		return nil, nil, err
	}
	return body, files, nil
}

func parseFDs(oob []byte) []*os.File {
	var out []*os.File
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			syscall.CloseOnExec(fd)
			out = append(out, os.NewFile(uintptr(fd), "juno-fd"))
		}
	}
	return out
}

func closeAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

// readJSON decodes the next frame into v; passed descriptors go to *fds when asked, else are closed.
func (c *conn) readJSON(v any, fds *[]*os.File) error {
	body, files, err := c.readFrame()
	if err != nil {
		return err
	}
	if fds != nil {
		*fds = files
	} else {
		closeAll(files)
	}
	return json.Unmarshal(body, v)
}

type reply struct {
	OK  bool   `json:"ok"`
	Err *Error `json:"err"`
}

func (r *reply) check() error {
	if r.Err != nil {
		return r.Err
	}
	if !r.OK {
		return errors.New("junogo: malformed reply")
	}
	return nil
}

// call sends one request and decodes the reply into out (a struct embedding reply fields).
func (c *Client) call(ctx context.Context, req map[string]any, fds []int, out any) (*conn, []*os.File, error) {
	cn, err := c.connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	req["id"] = 1
	body, _ := json.Marshal(req)
	if err := cn.writeFrame(body, fds); err != nil {
		cn.Close()
		return nil, nil, ctxErr(ctx, err)
	}
	var got []*os.File
	raw := json.RawMessage{}
	if err := cn.readJSON(&raw, &got); err != nil {
		cn.Close()
		return nil, nil, ctxErr(ctx, err)
	}
	var r reply
	if err := json.Unmarshal(raw, &r); err != nil {
		cn.Close()
		closeAll(got)
		return nil, nil, err
	}
	if err := r.check(); err != nil {
		cn.Close()
		closeAll(got)
		return nil, nil, err
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			cn.Close()
			closeAll(got)
			return nil, nil, err
		}
	}
	return cn, got, nil
}

func (c *Client) simple(ctx context.Context, req map[string]any, out any) error {
	cn, files, err := c.call(ctx, req, nil, out)
	if err != nil {
		return err
	}
	closeAll(files)
	return cn.Close()
}

// Status is the supervisor's view of the cell.
type Status struct {
	State      string `json:"state"`
	Pid        int    `json:"pid"`
	Supervisor int    `json:"supervisor"`
	Started    int64  `json:"started"`
	Restarts   int    `json:"restarts"`
	Exit       int    `json:"exit"`
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	err := c.simple(ctx, map[string]any{"op": "status"}, &s)
	return s, err
}

// Stop sends SIGTERM, then SIGKILL after grace, and waits until the supervisor is gone.
func (c *Client) Stop(ctx context.Context, grace time.Duration) error {
	if err := c.simple(ctx, map[string]any{"op": "stop", "grace_ms": grace.Milliseconds()}, nil); err != nil {
		return err
	}
	deadline := time.Now().Add(grace + 5*time.Second)
	for {
		if _, err := os.Lstat(c.sock); err != nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("junogo: cell %s did not stop in time", c.name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Kill signals the cell's init.
func (c *Client) Kill(ctx context.Context, sig syscall.Signal) error {
	return c.simple(ctx, map[string]any{"op": "kill", "sig": int(sig)}, nil)
}

func rawFD(f *os.File) (int, error) {
	sc, err := f.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	if err := sc.Control(func(x uintptr) { fd = int(x) }); err != nil {
		return -1, err
	}
	return fd, nil
}

// Exec runs argv inside the cell with the given stdin, stdout, stderr (missing ones are /dev/null)
// and returns the wait status. Cancelling ctx abandons the wait; the process keeps running.
func (c *Client) Exec(ctx context.Context, argv []string, stdio ...*os.File) (syscall.WaitStatus, error) {
	if len(stdio) > 3 {
		return 0, errors.New("junogo: at most stdin, stdout, stderr")
	}
	fds := make([]int, 3)
	for i := range fds {
		f := (*os.File)(nil)
		if i < len(stdio) {
			f = stdio[i]
		}
		if f == nil {
			nul, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err != nil {
				return 0, err
			}
			defer nul.Close()
			f = nul
		}
		fd, err := rawFD(f)
		if err != nil {
			return 0, err
		}
		fds[i] = fd
	}
	req := map[string]any{"op": "exec", "argv": argv, "fds": map[string]int{"stdin": 0, "stdout": 1, "stderr": 2}}
	var st struct {
		Status int `json:"status"`
	}
	cn, files, err := c.call(ctx, req, fds, &st)
	runtime.KeepAlive(stdio) // the descriptors must outlive the frame write
	if err != nil {
		return 0, err
	}
	closeAll(files)
	cn.Close()
	return syscall.WaitStatus(st.Status), nil
}

// TTY is an exec with a pty: read and write Master, then Wait.
type TTY struct {
	Master *os.File
	cn     *conn
	ctx    context.Context
}

// ExecTTY runs argv with a pty; the pty master arrives as a passed descriptor.
func (c *Client) ExecTTY(ctx context.Context, argv []string) (*TTY, error) {
	cn, files, err := c.call(ctx, map[string]any{"op": "exec_tty", "argv": argv}, nil, nil)
	if err != nil {
		return nil, err
	}
	if len(files) != 1 {
		closeAll(files)
		cn.Close()
		return nil, errors.New("junogo: exec_tty reply carried no descriptor")
	}
	return &TTY{Master: files[0], cn: cn, ctx: ctx}, nil
}

// Wait returns the wait status once the process is done.
func (t *TTY) Wait() (syscall.WaitStatus, error) {
	var r struct {
		reply
		Status int `json:"status"`
	}
	if err := t.cn.readJSON(&r, nil); err != nil {
		return 0, ctxErr(t.ctx, err)
	}
	if err := r.check(); err != nil {
		return 0, err
	}
	return syscall.WaitStatus(r.Status), nil
}

// Close releases the master and the connection.
func (t *TTY) Close() error {
	t.cn.Close()
	return t.Master.Close()
}

type chunkReader struct {
	cn  *conn
	ctx context.Context
	n   uint32
	eof bool
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.eof {
		return 0, io.EOF
	}
	if r.n == 0 {
		var h [4]byte
		if _, err := io.ReadFull(r.cn.UnixConn, h[:]); err != nil {
			r.eof = true
			if r.ctx.Err() != nil {
				return 0, r.ctx.Err()
			}
			return 0, io.EOF
		}
		r.n = binary.NativeEndian.Uint32(h[:])
		if r.n == 0 {
			r.eof = true
			return 0, io.EOF
		}
	}
	if uint32(len(p)) > r.n {
		p = p[:r.n]
	}
	n, err := r.cn.UnixConn.Read(p)
	r.n -= uint32(n)
	if err != nil {
		r.eof = true
		if r.ctx.Err() != nil {
			return n, r.ctx.Err()
		}
		if err != io.EOF {
			return n, err
		}
	}
	return n, nil
}

func (r *chunkReader) Close() error { return r.cn.Close() }

// Logs streams the cell's log; with follow it continues until the cell ends or ctx is cancelled.
func (c *Client) Logs(ctx context.Context, follow bool) (io.ReadCloser, error) {
	cn, files, err := c.call(ctx, map[string]any{"op": "logs", "follow": follow}, nil, nil)
	if err != nil {
		return nil, err
	}
	closeAll(files)
	return &chunkReader{cn: cn, ctx: ctx}, nil
}
