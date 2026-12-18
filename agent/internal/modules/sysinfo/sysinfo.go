// Package sysinfo: OS/호스트 정보 수집 모듈.
package sysinfo

import (
	"context"
	"net"
	"net/url"
	"os"
	"runtime"

	"hsagent/internal/core"
)

type Module struct{ ManagerURL func() string }

func (Module) Name() string { return "sysinfo" }

func (m Module) Handle(_ context.Context, _ core.Request) (interface{}, error) {
	return m.Collect(), nil
}

// Collect: 매니저에 보고할 기본 정보
func (m Module) Collect() map[string]interface{} {
	h, _ := os.Hostname()
	info := map[string]interface{}{
		"hostname": h,
		"arch":     runtime.GOARCH,
		"ip":       outboundIP(m.ManagerURL()),
	}
	for k, v := range osInfo() {
		info[k] = v
	}
	return info
}

// outboundIP: 매니저로 나가는 경로의 출발 IP (대표 IP)
func outboundIP(manager string) string {
	host := "8.8.8.8:80"
	if u, err := url.Parse(manager); err == nil && u.Hostname() != "" {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	c, err := net.Dial("udp", host)
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}
