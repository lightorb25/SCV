// Package update: 에이전트 자가 업데이트 모듈.
// 매니저가 Ed25519 로 서명한 바이너리만 받아들이며, 교체 후 프로세스를 종료해
// 서비스 관리자(systemd/SysV 래퍼/Windows 서비스 복구 정책)가 재시작하게 한다.
// 이전 바이너리는 <실행파일>.old 로 보관해 롤백에 사용한다.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"hsagent/internal/core"
)

type Module struct {
	Cfg     *core.Config
	CfgPath string
}

func (Module) Name() string { return "update" }

type applyArgs struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	Version   string `json:"version"`
}

func (m Module) Handle(_ context.Context, req core.Request) (interface{}, error) {
	if req.Op == "uninstall" {
		// 매니저의 원격 삭제 요청: 서비스·파일을 지우는 별도 프로세스를 띄우고 응답한다.
		// (그 프로세스가 서비스를 멈추면 이 에이전트도 종료된다)
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		if err := startUninstall(exe, filepath.Dir(m.CfgPath)); err != nil {
			return nil, fmt.Errorf("삭제 시작 실패: %v", err)
		}
		log.Printf("매니저 요청으로 에이전트 삭제 시작")
		return map[string]interface{}{"started": true}, nil
	}
	if req.Op != "apply" {
		return nil, fmt.Errorf("알 수 없는 동작: %s", req.Op)
	}
	var a applyArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return nil, err
	}
	pub, err := base64.StdEncoding.DecodeString(m.Cfg.UpdatePub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("업데이트 공개키 없음 (재등록 필요)")
	}
	if !strings.HasPrefix(a.URL, strings.TrimRight(m.Cfg.ManagerURL, "/")+"/") {
		return nil, errors.New("매니저 외 주소의 업데이트는 거부합니다")
	}
	resp, err := core.HTTPClient(m.Cfg.CertPin).Get(a.URL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("다운로드 실패: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), a.SHA256) {
		return nil, errors.New("SHA-256 불일치")
	}
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), data, sig) {
		return nil, errors.New("서명 검증 실패 - 업데이트 거부")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	newPath := exe + ".new"
	if err := os.WriteFile(newPath, data, 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(exe + ".old")
	if err := os.Rename(exe, exe+".old"); err != nil { // 실행 중 파일도 이름 변경은 가능 (Windows 포함)
		return nil, err
	}
	if err := os.Rename(newPath, exe); err != nil {
		_ = os.Rename(exe+".old", exe)
		return nil, err
	}
	log.Printf("업데이트 적용: %s → 재시작", a.Version)
	go func() {
		time.Sleep(2 * time.Second)
		os.Exit(3) // 서비스 관리자가 재시작
	}()
	return map[string]string{"status": "applied", "version": a.Version, "os": runtime.GOOS}, nil
}
