// Package shell: 원격 쉘 모듈. 유닉스는 PTY, Windows 는 파이프(줄 단위) 방식.
package shell

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"unicode/utf8"

	"hsagent/internal/core"
)

const maxSessions = 4

type session interface {
	Write(p []byte) (int, error)
	Resize(cols, rows int)
	Close()
	Output() io.Reader
	Wait()
}

type Module struct {
	mu       sync.Mutex
	sessions map[string]session
	emit     core.Emitter
}

func New() *Module { return &Module{sessions: map[string]session{}} }

func (*Module) Name() string { return "shell" }

func (m *Module) Start(e core.Emitter) {
	m.mu.Lock()
	m.emit = e
	m.mu.Unlock()
}

// Stop: 매니저 연결이 끊기면 모든 쉘 세션 종료
func (m *Module) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		s.Close()
		delete(m.sessions, id)
	}
}

type openArgs struct {
	SID  string `json:"sid"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

func (m *Module) Handle(_ context.Context, req core.Request) (interface{}, error) {
	if req.Op != "open" {
		return nil, fmt.Errorf("알 수 없는 동작: %s", req.Op)
	}
	var a openArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if len(m.sessions) >= maxSessions {
		m.mu.Unlock()
		return nil, fmt.Errorf("동시 쉘 세션 수 초과 (%d)", maxSessions)
	}
	m.mu.Unlock()
	if a.Cols <= 0 {
		a.Cols, a.Rows = 120, 32
	}
	s, lineMode, err := openSession(a.Cols, a.Rows)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.sessions[a.SID] = s
	emit := m.emit
	m.mu.Unlock()
	go m.pump(a.SID, s, emit)
	return map[string]interface{}{"line_mode": lineMode}, nil
}

// pump: 출력 → 매니저 (UTF-8 경계가 잘리지 않도록 보정)
func (m *Module) pump(sid string, s session, emit core.Emitter) {
	buf := make([]byte, 16*1024)
	var carry []byte
	r := s.Output()
	for {
		n, err := r.Read(buf)
		if n > 0 {
			data := append(carry, buf[:n]...)
			cut := len(data)
			for cut > 0 && cut > len(data)-4 && !utf8.Valid(data[:cut]) {
				cut--
			}
			if !utf8.Valid(data[:cut]) {
				cut = len(data)
			}
			carry = append([]byte(nil), data[cut:]...)
			if emit != nil {
				_ = emit.Emit("shell", "output", map[string]string{"sid": sid, "data": decodeOutput(data[:cut])})
			}
		}
		if err != nil {
			break
		}
	}
	s.Wait()
	m.mu.Lock()
	delete(m.sessions, sid)
	m.mu.Unlock()
	if emit != nil {
		_ = emit.Emit("shell", "closed", map[string]string{"sid": sid, "reason": "쉘 프로세스 종료"})
	}
}

type evtArgs struct {
	SID  string `json:"sid"`
	Data string `json:"data"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

func (m *Module) HandleEvent(op string, raw json.RawMessage) {
	var a evtArgs
	if json.Unmarshal(raw, &a) != nil {
		return
	}
	m.mu.Lock()
	s := m.sessions[a.SID]
	m.mu.Unlock()
	if s == nil {
		return
	}
	switch op {
	case "input":
		_, _ = s.Write(encodeInput(a.Data))
	case "resize":
		s.Resize(a.Cols, a.Rows)
	case "close":
		s.Close()
	}
}
