//go:build !windows

package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// 설치 방식(rpm / deb / 설치 스크립트)에 맞춰 삭제. 경로가 hs-agent 전용 폴더일 때만 폴더째 지운다.
const uninstallScript = `#!/bin/sh
BIN="$1"; CFGDIR="$2"; DIR=` + "`dirname \"$BIN\"`" + `
sleep 2
if command -v rpm >/dev/null 2>&1 && rpm -qf "$BIN" >/dev/null 2>&1; then
  rpm -e ` + "`rpm -qf --qf '%{NAME}' \"$BIN\"`" + ` >/dev/null 2>&1
elif command -v dpkg >/dev/null 2>&1 && dpkg -S "$BIN" >/dev/null 2>&1; then
  dpkg -P hs-agent >/dev/null 2>&1
fi
if [ -d /run/systemd/system ]; then
  systemctl disable --now hs-agent >/dev/null 2>&1
  rm -f /etc/systemd/system/hs-agent.service; systemctl daemon-reload >/dev/null 2>&1
fi
if [ -f /etc/init.d/hs-agent ]; then
  /etc/init.d/hs-agent stop >/dev/null 2>&1
  (chkconfig --del hs-agent || update-rc.d -f hs-agent remove) >/dev/null 2>&1
  rm -f /etc/init.d/hs-agent
fi
pkill -f "$BIN run" >/dev/null 2>&1
case "$DIR" in */hs-agent) rm -rf "$DIR" ;; *) rm -f "$BIN" "$BIN.old" ;; esac
case "$CFGDIR" in */hs-agent) rm -rf "$CFGDIR" ;; *) rm -f "$CFGDIR/agent.json" "$CFGDIR/enroll.conf" ;; esac
rm -f "$0"
`

func startUninstall(exe, cfgDir string) error {
	f := filepath.Join(os.TempDir(), "hs-agent-uninstall-"+strconv.FormatInt(time.Now().Unix(), 10)+".sh")
	if err := os.WriteFile(f, []byte(uninstallScript), 0700); err != nil {
		return err
	}
	var c *exec.Cmd
	// systemd: 서비스 중지 시 같은 cgroup 의 자식까지 종료되므로 별도 유닛으로 실행
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if p, err := exec.LookPath("systemd-run"); err == nil {
			c = exec.Command(p, "--unit=hs-agent-uninstall-"+strconv.FormatInt(time.Now().Unix(), 10), "/bin/sh", f, exe, cfgDir)
			return c.Run()
		}
	}
	c = exec.Command("/bin/sh", f, exe, cfgDir)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	c.Stdin, c.Stdout, c.Stderr = nil, nil, nil
	if err := c.Start(); err != nil {
		return err
	}
	go func() { _ = c.Wait() }()
	return nil
}
