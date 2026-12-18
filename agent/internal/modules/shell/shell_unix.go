//go:build !windows

package shell

import (
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

type ptySession struct {
	f   *os.File
	cmd *exec.Cmd
}

func openSession(cols, rows int) (session, bool, error) {
	sh := "/bin/sh"
	for _, c := range []string{"/bin/bash", "/usr/bin/bash", "/bin/ksh", "/usr/bin/ksh"} {
		if _, err := os.Stat(c); err == nil {
			sh = c
			break
		}
	}
	cmd := exec.Command(sh, "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "HISTFILE=/dev/null")
	cmd.Dir = "/"
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, false, err
	}
	return &ptySession{f: f, cmd: cmd}, false, nil
}

func (p *ptySession) Write(b []byte) (int, error) { return p.f.Write(b) }
func (p *ptySession) Output() io.Reader           { return p.f }
func (p *ptySession) Resize(c, r int) {
	_ = pty.Setsize(p.f, &pty.Winsize{Cols: uint16(c), Rows: uint16(r)})
}
func (p *ptySession) Close() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGHUP)
		_ = p.cmd.Process.Kill()
	}
	_ = p.f.Close()
}
func (p *ptySession) Wait() { _ = p.cmd.Wait() }

func decodeOutput(b []byte) string { return string(b) }
func encodeInput(s string) []byte  { return []byte(s) }
