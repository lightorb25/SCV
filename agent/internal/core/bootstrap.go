package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Bootstrap 는 패키지/설치파일에 포함되는 최초 등록 정보.
// 리눅스 패키지는 /etc/hs-agent/enroll.conf 로, Windows 설치파일은 실행파일 끝에 덧붙여 전달된다.
type Bootstrap struct {
	ManagerURL   string `json:"manager_url"`
	Token        string `json:"token"`
	CertPin      string `json:"cert_pin"`
	DisableShell bool   `json:"disable_shell,omitempty"`
	Brand        string `json:"brand,omitempty"` // 제품 이름 (Windows 서비스 표시 이름에 사용)
}

var (
	embedStart = []byte("\n#HSCFG#")
	embedEnd   = []byte("#HSEND#")
)

func EnrollPath(cfgPath string) string { return filepath.Join(filepath.Dir(cfgPath), "enroll.conf") }

func ReadBootstrapFile(path string) (*Bootstrap, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bs Bootstrap
	if err := json.Unmarshal(b, &bs); err != nil {
		return nil, err
	}
	if bs.ManagerURL == "" || bs.Token == "" {
		return nil, errors.New("enroll.conf 에 manager_url/token 이 없습니다")
	}
	return &bs, nil
}

func WriteBootstrapFile(path string, bs *Bootstrap) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(bs, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// ReadEmbedded: 실행파일 끝에 덧붙은 등록 정보 (매니저가 설치파일 다운로드 시 추가)
func ReadEmbedded(exe string) (*Bootstrap, error) {
	f, err := os.Open(exe)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	n := int64(8192)
	if st.Size() < n {
		n = st.Size()
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, st.Size()-n); err != nil && err != io.EOF {
		return nil, err
	}
	i := bytes.LastIndex(buf, embedStart)
	j := bytes.LastIndex(buf, embedEnd)
	if i < 0 || j < i {
		return nil, errors.New("포함된 등록 정보 없음")
	}
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(buf[i+len(embedStart) : j])))
	if err != nil {
		return nil, err
	}
	var bs Bootstrap
	if err := json.Unmarshal(raw, &bs); err != nil {
		return nil, err
	}
	return &bs, nil
}

// LoadOrEnroll: 설정이 없으면 enroll.conf 로 자동 등록 (매니저에 닿을 때까지 재시도).
func LoadOrEnroll(ctx context.Context, cfgPath string, build func(*Config) *Agent) (*Config, error) {
	if c, err := LoadConfig(cfgPath); err == nil {
		_ = os.Remove(EnrollPath(cfgPath)) // 이미 등록됨: 패키지 업그레이드로 남은 토큰 파일 정리
		return c, nil
	}
	ep := EnrollPath(cfgPath)
	backoff := 5 * time.Second
	for {
		bs, err := ReadBootstrapFile(ep)
		if err != nil {
			return nil, errors.New("등록 정보가 없습니다 (agent.json / enroll.conf). 설치 패키지 또는 enroll 명령을 사용하세요")
		}
		cfg := &Config{ManagerURL: bs.ManagerURL, CertPin: bs.CertPin}
		if bs.DisableShell {
			cfg.DisabledModules = []string{"shell"}
		}
		err = build(cfg).Enroll(bs.Token)
		if err == nil {
			_ = os.Remove(ep) // 토큰 파일은 등록 후 삭제
			log.Printf("자동 등록 완료 → %s", cfg.ManagerURL)
			return cfg, nil
		}
		log.Printf("자동 등록 실패: %v (%s 후 재시도)", err, backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 5*time.Minute {
			backoff *= 2
		}
	}
}
