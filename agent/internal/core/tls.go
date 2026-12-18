package core

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

// PinnedTLS: 매니저 인증서를 SHA-256 지문으로 고정 (사설 인증서 환경 대응).
// pin 이 비어 있으면 최초 접속 시 지문을 기록(onSeen)한다 (TOFU).
func PinnedTLS(pin string, onSeen func(string)) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // 체인 검증 대신 아래 지문 고정으로 검증
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("서버 인증서 없음")
			}
			sum := sha256.Sum256(raw[0])
			fp := hex.EncodeToString(sum[:])
			if pin == "" {
				if onSeen != nil {
					onSeen(fp)
				}
				return nil
			}
			if !strings.EqualFold(strings.ReplaceAll(pin, ":", ""), fp) {
				return errors.New("매니저 인증서 지문 불일치 (cert_pin)")
			}
			return nil
		},
	}
}

func HTTPClient(pin string) *http.Client {
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{TLSClientConfig: PinnedTLS(pin, nil), Proxy: http.ProxyFromEnvironment}}
}
