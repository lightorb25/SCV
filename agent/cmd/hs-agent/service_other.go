//go:build !windows

package main

import (
	"errors"

	"hsagent/internal/core"
)

func isWindowsService() bool { return false }
func runService(string)      {}
func installService(string, string) error {
	return errors.New("Linux/UNIX 는 install.sh 로 서비스를 등록합니다")
}
func uninstallService() error { return errors.New("install.sh uninstall 을 사용하세요") }

func setup(*core.Bootstrap, bool) error {
	return errors.New("Linux/UNIX 는 rpm/deb 패키지 또는 install.sh 를 사용하세요")
}
func pauseIfInteractive() {}
