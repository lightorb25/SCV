//go:build windows

package shell

import (
	"io"
	"os/exec"
	"syscall"

	"hsagent/internal/platform"
)

// Windows Server 2012 R2/2016 은 ConPTY 미지원 → cmd.exe 파이프 방식(줄 단위 입력)으로 통일
type pipeSession struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.Reader
}

func openSession(cols, rows int) (session, bool, error) {
	cmd := exec.Command("cmd.exe", "/Q")
	cmd.Dir = `C:\`
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, true, err
	}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		return nil, true, err
	}
	go func() { _ = cmd.Wait(); _ = pw.Close() }()
	return &pipeSession{cmd: cmd, in: in, out: pr}, true, nil
}

func (p *pipeSession) Write(b []byte) (int, error) { return p.in.Write(b) }
func (p *pipeSession) Output() io.Reader           { return p.out }
func (p *pipeSession) Resize(int, int)             {}
func (p *pipeSession) Close() {
	_ = p.in.Close()
	platform.KillTree(p.cmd)
}
func (p *pipeSession) Wait() {}

func decodeOutput(b []byte) string { return platform.FromOEM(b) }
func encodeInput(s string) []byte  { return platform.ToANSI(s) }
