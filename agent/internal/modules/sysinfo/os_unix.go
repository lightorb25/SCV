//go:build !windows

package sysinfo

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func osInfo() map[string]string {
	out := map[string]string{"platform": "unix", "os_family": runtime.GOOS}
	switch runtime.GOOS {
	case "linux":
		out["os_family"] = "linux"
		if kv := readKV("/etc/os-release"); kv["NAME"] != "" {
			out["os_name"] = kv["NAME"]
			out["os_version"] = kv["VERSION_ID"]
			if out["os_version"] == "" {
				out["os_version"] = kv["VERSION"]
			}
		} else if b, err := os.ReadFile("/etc/redhat-release"); err == nil {
			// 예: "CentOS release 6.9 (Final)"
			s := strings.TrimSpace(string(b))
			out["os_name"], out["os_version"] = splitRelease(s)
		}
	case "aix":
		out["os_name"] = "AIX"
		if b, err := exec.Command("oslevel", "-s").Output(); err == nil {
			out["os_version"] = strings.TrimSpace(string(b))
		}
	case "solaris", "illumos":
		out["os_family"] = "solaris"
		out["os_name"] = "Solaris"
		if b, err := exec.Command("uname", "-v").Output(); err == nil {
			out["os_version"] = strings.TrimSpace(string(b))
		}
	}
	if b, err := exec.Command("uname", "-r").Output(); err == nil {
		out["kernel"] = strings.TrimSpace(string(b))
	}
	return out
}

func readKV(path string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "="); i > 0 {
			m[line[:i]] = strings.Trim(line[i+1:], `"'`)
		}
	}
	return m
}

func splitRelease(s string) (string, string) {
	fields := strings.Fields(s)
	for i, f := range fields {
		if len(f) > 0 && f[0] >= '0' && f[0] <= '9' {
			name := strings.Join(fields[:i], " ")
			name = strings.TrimSuffix(strings.TrimSuffix(name, " release"), " Linux Server")
			return strings.TrimSpace(strings.TrimSuffix(name, "release")), f
		}
	}
	return s, ""
}
