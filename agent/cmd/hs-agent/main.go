// hs-agent: 서버 보안 취약점 점검 에이전트
//
//	hs-agent enroll -url https://manager:8443 -token <등록토큰> [-pin <인증서SHA256>]
//	hs-agent run                 (포그라운드 실행 / Windows 서비스로 실행 시 자동 감지)
//	hs-agent install | uninstall (Windows 서비스 등록/삭제, Linux 는 install.sh 사용)
//	hs-agent version
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"hsagent/internal/core"
	execmod "hsagent/internal/modules/exec"
	"hsagent/internal/modules/shell"
	"hsagent/internal/modules/sysinfo"
	"hsagent/internal/modules/update"
)

var Version = "dev" // 빌드 시 -ldflags "-X main.Version=..."

func buildAgent(cfgPath string, cfg *core.Config) *core.Agent {
	reg := core.NewRegistry()
	si := sysinfo.Module{ManagerURL: func() string { return cfg.ManagerURL }}
	// 모듈 등록: 기능 추가 시 여기에 모듈만 추가하면 된다
	reg.Register(si)
	reg.Register(execmod.Module{})
	reg.Register(shell.New())
	reg.Register(update.Module{Cfg: cfg, CfgPath: cfgPath})
	return &core.Agent{Version: Version, CfgPath: cfgPath, Cfg: cfg, Reg: reg, SysInfo: si.Collect}
}

func main() {
	if len(os.Args) < 2 {
		if isWindowsService() {
			runService(core.DefaultConfigPath())
			return
		}
		// 등록 정보가 포함된 Windows 설치파일을 더블클릭한 경우
		if exe, err := os.Executable(); err == nil {
			if bs, err := core.ReadEmbedded(exe); err == nil {
				if err := setup(bs, false); err != nil {
					fmt.Println("설치 실패:", err)
				}
				pauseIfInteractive()
				return
			}
		}
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", core.DefaultConfigPath(), "설정 파일 경로")
	url := fs.String("url", "", "매니저 주소 (enroll)")
	token := fs.String("token", "", "등록 토큰 (enroll)")
	pin := fs.String("pin", "", "매니저 인증서 SHA-256 지문 (생략 시 최초 접속 인증서 고정)")
	noShell := fs.Bool("disable-shell", false, "이 서버에서 원격 쉘 모듈을 로컬로 차단 (enroll)")
	display := fs.String("name", "", "Windows 서비스 표시 이름 (install, 기본 SCV Agent)")
	_ = fs.Parse(os.Args[2:])

	switch cmd {
	case "version":
		fmt.Println(Version)
	case "enroll":
		if *url == "" || *token == "" {
			log.Fatal("-url 과 -token 이 필요합니다")
		}
		cfg := &core.Config{ManagerURL: *url, CertPin: *pin}
		if *noShell {
			cfg.DisabledModules = []string{"shell"}
		}
		if err := buildAgent(*cfgPath, cfg).Enroll(*token); err != nil {
			log.Fatalf("등록 실패: %v", err)
		}
		fmt.Printf("등록 완료 (매니저 인증서 SHA-256: %s). 매니저 웹 UI 에서 승인하세요.\n", cfg.CertPin)
	case "run":
		if isWindowsService() {
			runService(*cfgPath)
			return
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		cfg, err := core.LoadOrEnroll(ctx, *cfgPath, func(c *core.Config) *core.Agent { return buildAgent(*cfgPath, c) })
		if err != nil {
			log.Fatalf("%v", err)
		}
		log.Printf("hs-agent %s 시작 → %s", Version, cfg.ManagerURL)
		buildAgent(*cfgPath, cfg).Run(ctx)
	case "setup": // Windows 설치파일: setup [/S]
		exe, _ := os.Executable()
		bs, err := core.ReadEmbedded(exe)
		if err != nil {
			log.Fatal("이 실행파일에는 등록 정보가 없습니다. 매니저 웹 UI 에서 설치파일을 받으세요")
		}
		if err := setup(bs, true); err != nil {
			log.Fatal(err)
		}
	case "install":
		if err := installService(*cfgPath, *display); err != nil {
			log.Fatal(err)
		}
	case "uninstall":
		if err := uninstallService(); err != nil {
			log.Fatal(err)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "사용법: hs-agent enroll -url URL -token TOKEN | run | setup | install | uninstall | version")
	os.Exit(2)
}
