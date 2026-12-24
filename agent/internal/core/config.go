package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

// Config 는 에이전트 로컬 상태 (등록 시 자동 생성, 사용자가 편집할 필요 없음).
type Config struct {
	ManagerURL string `json:"manager_url"`
	UID        string `json:"uid"`
	Key        string `json:"key"`
	CertPin    string `json:"cert_pin"`   // 매니저 TLS 인증서 SHA-256 (최초 등록 시 고정)
	UpdatePub  string `json:"update_pub"` // 업데이트 서명 검증용 Ed25519 공개키
	// 로컬 강제 차단: 매니저 설정과 무관하게 이 서버에서 끌 모듈 (예: ["shell"])
	DisabledModules []string `json:"disabled_modules,omitempty"`
}

func DefaultConfigPath() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "HsAgent", "agent.json")
	}
	return "/etc/hs-agent/agent.json"
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) LocallyDisabled(mod string) bool {
	for _, m := range c.DisabledModules {
		if m == mod {
			return true
		}
	}
	return false
}
