//go:build windows

package sysinfo

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

func osInfo() map[string]string {
	out := map[string]string{"platform": "windows", "os_family": "windows", "os_name": "Windows"}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer k.Close()
	if v, _, err := k.GetStringValue("ProductName"); err == nil {
		out["os_name"] = v // 예: Windows Server 2019 Datacenter
	}
	build, _, _ := k.GetStringValue("CurrentBuild")
	ubr, _, _ := k.GetIntegerValue("UBR")
	disp, _, _ := k.GetStringValue("DisplayVersion")
	if disp == "" {
		disp, _, _ = k.GetStringValue("CSDVersion")
	}
	out["os_version"] = fmt.Sprintf("%s (build %s.%d)", disp, build, ubr)
	out["build"] = build
	// Windows Server 2022 도 ProductName 이 2019 로 보이는 경우 보정
	var b int
	fmt.Sscanf(build, "%d", &b)
	if b >= 20348 && b < 22000 {
		out["os_name"] = replaceYear(out["os_name"], "2022")
	} else if b >= 26100 && len(out["os_name"]) > 14 && out["os_name"][:14] == "Windows Server" {
		out["os_name"] = replaceYear(out["os_name"], "2025")
	}
	return out
}

func replaceYear(name, year string) string {
	for _, y := range []string{"2016", "2019"} {
		for i := 0; i+4 <= len(name); i++ {
			if name[i:i+4] == y {
				return name[:i] + year + name[i+4:]
			}
		}
	}
	return name
}
