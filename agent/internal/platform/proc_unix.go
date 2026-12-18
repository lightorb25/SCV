//go:build !windows

package platform

import (
	"os/exec"
	"syscall"
)

// 프로세스 그룹 단위로 실행해 타임아웃 시 하위 프로세스까지 종료
func SetProcGroup(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func KillTree(c *exec.Cmd) {
	if c.Process != nil {
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
}
