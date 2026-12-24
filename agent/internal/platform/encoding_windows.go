//go:build windows

package platform

import (
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procGetACP              = kernel32.NewProc("GetACP")
	procGetOEMCP            = kernel32.NewProc("GetOEMCP")
	procMultiByteToWideChar = kernel32.NewProc("MultiByteToWideChar")
	procWideCharToMultiByte = kernel32.NewProc("WideCharToMultiByte")
)

func cp(p *windows.LazyProc) uint32 {
	r, _, _ := p.Call()
	return uint32(r)
}

func toCP(s string, codepage uint32) []byte {
	if s == "" {
		return nil
	}
	w := utf16.Encode([]rune(s))
	n, _, _ := procWideCharToMultiByte.Call(uintptr(codepage), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)), 0, 0, 0, 0)
	if n == 0 {
		return []byte(s)
	}
	buf := make([]byte, n)
	procWideCharToMultiByte.Call(uintptr(codepage), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)), uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	return buf
}

func fromCP(b []byte, codepage uint32) string {
	if len(b) == 0 {
		return ""
	}
	n, _, _ := procMultiByteToWideChar.Call(uintptr(codepage), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, 0)
	if n == 0 {
		return string(b)
	}
	w := make([]uint16, n)
	procMultiByteToWideChar.Call(uintptr(codepage), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&w[0])), n)
	return syscall.UTF16ToString(w)
}

// ToANSI: UTF-8 → 시스템 ANSI 코드페이지 (한국어 Windows 는 CP949). .bat 파일 작성용
func ToANSI(s string) []byte { return toCP(s, cp(procGetACP)) }

// FromOEM: 콘솔(OEM) 코드페이지 출력 → UTF-8. cmd.exe 출력 해석용
func FromOEM(b []byte) string { return fromCP(b, cp(procGetOEMCP)) }

func FromANSI(b []byte) string { return fromCP(b, cp(procGetACP)) }
