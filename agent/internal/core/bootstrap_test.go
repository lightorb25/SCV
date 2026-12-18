package core

import (
	"os"
	"testing"
)

// 매니저(packaging/build.py)가 Windows 설치파일 끝에 붙인 설정을 읽을 수 있는지 확인
func TestReadEmbedded(t *testing.T) {
	exe := os.Getenv("HS_TEST_SETUP_EXE")
	if exe == "" {
		t.Skip("HS_TEST_SETUP_EXE 미지정")
	}
	bs, err := ReadEmbedded(exe)
	if err != nil {
		t.Fatal(err)
	}
	if bs == nil || bs.ManagerURL == "" || bs.Token == "" {
		t.Fatalf("설정 없음: %+v", bs)
	}
	t.Logf("%s token=%d자 pin=%q", bs.ManagerURL, len(bs.Token), bs.CertPin)
}
