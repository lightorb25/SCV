//go:build windows

package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func startUninstall(exe, cfgDir string) error {
	dir := filepath.Dir(exe)
	var b strings.Builder
	b.WriteString("@echo off\r\nping -n 4 127.0.0.1 >nul\r\n")
	b.WriteString("sc stop HsAgent >nul 2>&1\r\nping -n 4 127.0.0.1 >nul\r\n")
	b.WriteString("sc delete HsAgent >nul 2>&1\r\n")
	b.WriteString("taskkill /f /im " + filepath.Base(exe) + " >nul 2>&1\r\nping -n 2 127.0.0.1 >nul\r\n")
	// HsAgent 전용 폴더일 때만 폴더째 삭제
	if strings.EqualFold(filepath.Base(dir), "HsAgent") {
		b.WriteString(`rmdir /s /q "` + dir + "\"\r\n")
	} else {
		b.WriteString(`del /f /q "` + exe + "\"\r\n")
	}
	if strings.EqualFold(filepath.Base(cfgDir), "HsAgent") {
		b.WriteString(`rmdir /s /q "` + cfgDir + "\"\r\n")
	}
	b.WriteString("del \"%~f0\"\r\n")
	f := filepath.Join(os.TempDir(), "hs-agent-uninstall-"+strconv.FormatInt(time.Now().Unix(), 10)+".bat")
	if err := os.WriteFile(f, []byte(b.String()), 0600); err != nil {
		return err
	}
	c := exec.Command("cmd.exe", "/c", f)
	const detached = 0x00000008 // DETACHED_PROCESS
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: detached | syscall.CREATE_NEW_PROCESS_GROUP}
	return c.Start()
}
