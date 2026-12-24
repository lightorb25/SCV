//go:build windows

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"hsagent/internal/core"
)

const svcName = "HsAgent"

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct{ cfgPath string }

func (h handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	logDir := filepath.Dir(h.cfgPath)
	_ = os.MkdirAll(logDir, 0o700)
	if f, err := os.OpenFile(filepath.Join(logDir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		cfg, err := core.LoadOrEnroll(ctx, h.cfgPath, func(c *core.Config) *core.Agent { return buildAgent(h.cfgPath, c) })
		if err != nil {
			log.Printf("%v", err)
			return
		}
		buildAgent(h.cfgPath, cfg).Run(ctx)
	}()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			s <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
			}
			return false, 0
		}
	}
	return false, 0
}

func runService(cfgPath string) {
	if err := svc.Run(svcName, handler{cfgPath: cfgPath}); err != nil {
		if el, e := eventlog.Open(svcName); e == nil {
			el.Error(1, err.Error())
			el.Close()
		}
	}
}

// agentLabel: 서비스 표시 이름. 매니저가 설치파일에 넣어 준 제품 이름을 쓰고, 없으면 기본값.
func agentLabel(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\"\r\n") {
		return "SCV Agent"
	}
	return name
}

func installService(cfgPath, display string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(svcName); err == nil {
		s.Close()
		return fmt.Errorf("서비스 %s 가 이미 있습니다", svcName)
	}
	s, err := m.CreateService(svcName, exe, mgr.Config{DisplayName: agentLabel(display), StartType: mgr.StartAutomatic,
		Description: "서버 보안 취약점 점검 에이전트"}, "run", "-config", cfgPath)
	if err != nil {
		return err
	}
	defer s.Close()
	// 비정상 종료/업데이트(exit 3) 시 자동 재시작
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}}, 86400)
	_ = eventlog.InstallAsEventCreate(svcName, eventlog.Error|eventlog.Warning|eventlog.Info)
	return s.Start()
}

// setup: 등록 정보가 포함된 설치파일 실행 시 → Program Files 로 복사, enroll.conf 작성, 서비스 등록/시작
func setup(bs *core.Bootstrap, silent bool) error {
	if !isAdmin() {
		return fmt.Errorf("관리자 권한으로 실행하세요 (마우스 오른쪽 > 관리자 권한으로 실행)")
	}
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Join(os.Getenv("ProgramFiles"), "HsAgent")
	dst := filepath.Join(dir, "hs-agent.exe")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	cfgPath := core.DefaultConfigPath()
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	existing, err := m.OpenService(svcName)
	if err == nil {
		_, _ = existing.Control(svc.Stop)
		time.Sleep(3 * time.Second)
	}
	m.Disconnect()
	if err := copyFile(src, dst); err != nil {
		return fmt.Errorf("실행파일 복사 실패: %v", err)
	}
	if _, err := core.LoadConfig(cfgPath); err != nil { // 미등록 서버만 등록 정보 기록
		if err := core.WriteBootstrapFile(core.EnrollPath(cfgPath), bs); err != nil {
			return err
		}
	}
	if existing != nil {
		existing.Close()
		m2, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m2.Disconnect()
		s2, err := m2.OpenService(svcName)
		if err != nil {
			return err
		}
		defer s2.Close()
		if bs.Brand != "" { // 다시 설치할 때 표시 이름도 맞춤
			if c, err := s2.Config(); err == nil {
				c.DisplayName = agentLabel(bs.Brand + " Agent")
				_ = s2.UpdateConfig(c)
			}
		}
		if err := s2.Start(); err != nil {
			return err
		}
	} else {
		args := []string{"install", "-config", cfgPath}
		if bs.Brand != "" {
			args = append(args, "-name", bs.Brand+" Agent")
		}
		cmd := exec.Command(dst, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("서비스 등록 실패: %v %s", err, out)
		}
	}
	fmt.Printf("설치 완료: %s (서비스 %s, 자동 시작)\n매니저: %s - 웹 UI 에서 승인하세요.\n", dst, svcName, bs.ManagerURL)
	return nil
}

func copyFile(src, dst string) error {
	if strings.EqualFold(src, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	_ = os.Remove(dst + ".old")
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, dst+".old"); err != nil {
			return err
		}
	}
	return os.Rename(tmp, dst)
}

func isAdmin() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func pauseIfInteractive() {
	fmt.Print("\n엔터를 누르면 창이 닫힙니다...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	_ = eventlog.Remove(svcName)
	return s.Delete()
}
