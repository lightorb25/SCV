// Package exec: 점검 스크립트 실행 모듈.
package exec

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"time"

	"hsagent/internal/core"
	"hsagent/internal/platform"
)

const maxOutput = 128 << 20

type Module struct{}

func (Module) Name() string { return "exec" }

type runArgs struct {
	Shell    string `json:"shell"`    // sh | cmd | powershell
	Encoding string `json:"encoding"` // utf8 | ansi
	Timeout  int    `json:"timeout"`
	Script   string `json:"script"` // base64(UTF-8)
}

type limitedBuf struct {
	bytes.Buffer
	cut bool
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	if l.Len()+len(p) > maxOutput {
		l.cut = true
		return len(p), nil
	}
	return l.Buffer.Write(p)
}

func (Module) Handle(ctx context.Context, req core.Request) (interface{}, error) {
	if req.Op != "run" {
		return nil, fmt.Errorf("알 수 없는 동작: %s", req.Op)
	}
	var a runArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return nil, err
	}
	src, err := base64.StdEncoding.DecodeString(a.Script)
	if err != nil {
		return nil, err
	}
	if a.Timeout <= 0 {
		a.Timeout = 1800
	}
	dir, err := os.MkdirTemp("", "hs-exec-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	var name string
	var data []byte
	var args []string
	decode := func(b []byte) string { return string(b) }
	switch a.Shell {
	case "sh":
		if runtime.GOOS == "windows" {
			return nil, errors.New("Windows 에서는 sh 스크립트를 실행할 수 없습니다")
		}
		name, data = "check.sh", src
		args = []string{"/bin/sh", filepath.Join(dir, name)}
	case "cmd":
		if runtime.GOOS != "windows" {
			return nil, errors.New("cmd 스크립트는 Windows 전용입니다")
		}
		name = "check.bat"
		text := normalizeCRLF(string(src))
		if a.Encoding == "ansi" {
			data = platform.ToANSI(text)
			decode = platform.FromOEM
		} else {
			data = []byte(text)
		}
		args = []string{"cmd.exe", "/d", "/c", filepath.Join(dir, name), "/q"}
	case "powershell":
		if runtime.GOOS != "windows" {
			return nil, errors.New("PowerShell 스크립트는 Windows 전용입니다")
		}
		name = "check.ps1"
		data = append([]byte{0xEF, 0xBB, 0xBF}, []byte("try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}\r\n"+normalizeCRLF(string(src)))...)
		args = []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(dir, name)}
	default:
		return nil, fmt.Errorf("지원하지 않는 셸: %s", a.Shell)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o700); err != nil {
		return nil, err
	}
	cmd := osexec.Command(args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Stdin = nil
	var out, errb limitedBuf
	cmd.Stdout, cmd.Stderr = &out, &errb
	platform.SetProcGroup(cmd)
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timedOut := false
	select {
	case <-done:
	case <-time.After(time.Duration(a.Timeout) * time.Second):
		timedOut = true
		platform.KillTree(cmd)
		<-done
	case <-ctx.Done():
		platform.KillTree(cmd)
		<-done
		return nil, errors.New("연결 종료로 실행 중단")
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	stderr := decode(errb.Bytes())
	if out.cut {
		stderr += "\n[hs-agent] 출력이 너무 커서 잘렸습니다"
	}
	return map[string]interface{}{"stdout": decode(out.Bytes()), "stderr": stderr, "exit_code": code,
		"duration_ms": time.Since(start).Milliseconds(), "timed_out": timedOut}, nil
}

func normalizeCRLF(s string) string {
	b := bytes.ReplaceAll([]byte(s), []byte("\r\n"), []byte("\n"))
	return string(bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")))
}
