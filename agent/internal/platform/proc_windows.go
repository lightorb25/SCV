//go:build windows

package platform

import (
	"os/exec"
	"strconv"
	"syscall"
)

func SetProcGroup(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000200} // CREATE_NEW_PROCESS_GROUP
}

func KillTree(c *exec.Cmd) {
	if c.Process != nil {
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid)).Run()
	}
}
