//go:build !windows

package platform

// 유닉스 계열은 UTF-8 그대로 사용
func ToANSI(s string) []byte   { return []byte(s) }
func FromOEM(b []byte) string  { return string(b) }
func FromANSI(b []byte) string { return string(b) }
