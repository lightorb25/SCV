package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const maxClockSkew = 300 // 초. 서명된 요청의 허용 시간차 (재전송 공격 완화)

type Agent struct {
	Version  string
	CfgPath  string
	Cfg      *Config
	Reg      *Registry
	SysInfo  func() map[string]interface{}
	conn     *websocket.Conn
	wmu      sync.Mutex
	enabled  map[string]bool
	emu      sync.RWMutex
	seen     map[string]time.Time // 처리한 요청 ID (재전송 차단)
	smu      sync.Mutex
	cancelFn context.CancelFunc
}

type inMsg struct {
	T      string          `json:"t"`
	ID     string          `json:"id"`
	Mod    string          `json:"mod"`
	Op     string          `json:"op"`
	Args   json.RawMessage `json:"args"`
	Ts     int64           `json:"ts"`
	Sig    string          `json:"sig"`
	UID    string          `json:"uid"`
	Key    string          `json:"key"`
	Pubkey string          `json:"pubkey"`
	Reason string          `json:"reason"`
	Config struct {
		Heartbeat int             `json:"heartbeat"`
		Modules   map[string]bool `json:"modules"`
	} `json:"config"`
}

func wsURL(base string) (string, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	u.Path += "/ws/agent"
	return u.String(), nil
}

func (a *Agent) dial() (*websocket.Conn, error) {
	target, err := wsURL(a.Cfg.ManagerURL)
	if err != nil {
		return nil, err
	}
	d := websocket.Dialer{
		HandshakeTimeout: 20 * time.Second,
		Proxy:            http.ProxyFromEnvironment,
		TLSClientConfig: PinnedTLS(a.Cfg.CertPin, func(fp string) {
			a.Cfg.CertPin = fp
		}),
		ReadBufferSize:  64 * 1024,
		WriteBufferSize: 64 * 1024,
	}
	c, _, err := d.Dial(target, nil)
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(256 << 20)
	return c, nil
}

func (a *Agent) send(v interface{}) error {
	a.wmu.Lock()
	defer a.wmu.Unlock()
	if a.conn == nil {
		return errors.New("연결 없음")
	}
	a.conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
	return a.conn.WriteJSON(v)
}

// Emit: 모듈 → 매니저 이벤트
func (a *Agent) Emit(mod, op string, args interface{}) error {
	return a.send(map[string]interface{}{"t": "evt", "mod": mod, "op": op, "args": args})
}

// Enroll: 등록 토큰으로 최초 등록하고 설정 파일을 저장한다.
func (a *Agent) Enroll(token string) error {
	c, err := a.dial()
	if err != nil {
		return fmt.Errorf("매니저 접속 실패: %v", err)
	}
	defer c.Close()
	if err := c.WriteJSON(map[string]interface{}{"t": "enroll", "token": token, "sysinfo": a.SysInfo(),
		"version": a.Version, "modules": a.Reg.Names()}); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	var m inMsg
	if err := c.ReadJSON(&m); err != nil {
		return err
	}
	if m.T != "enrolled" {
		return fmt.Errorf("등록 거부: %s", m.Reason)
	}
	a.Cfg.UID, a.Cfg.Key, a.Cfg.UpdatePub = m.UID, m.Key, m.Pubkey
	return a.Cfg.Save(a.CfgPath)
}

// Run: 연결 유지 루프 (끊기면 지수 백오프로 재접속).
func (a *Agent) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		wait := backoff + time.Duration(rand.Int63n(int64(backoff/2+1)))
		log.Printf("연결 종료: %v (%s 후 재접속)", err, wait.Round(time.Second))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if backoff < 2*time.Minute {
			backoff *= 2
		}
	}
}

func (a *Agent) session(parent context.Context) error {
	pinBefore := a.Cfg.CertPin
	c, err := a.dial()
	if err != nil {
		return err
	}
	if pinBefore == "" && a.Cfg.CertPin != "" {
		_ = a.Cfg.Save(a.CfgPath)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	a.wmu.Lock()
	a.conn = c
	a.wmu.Unlock()
	defer func() {
		a.wmu.Lock()
		a.conn = nil
		a.wmu.Unlock()
		c.Close()
		a.stopModules()
	}()
	if err := a.send(map[string]interface{}{"t": "hello", "uid": a.Cfg.UID, "key": a.Cfg.Key,
		"sysinfo": a.SysInfo(), "version": a.Version, "modules": a.Reg.Names()}); err != nil {
		return err
	}
	// 읽기 루프
	errc := make(chan error, 1)
	hb := make(chan int, 1)
	go func() {
		for {
			c.SetReadDeadline(time.Now().Add(10 * time.Minute))
			var m inMsg
			if err := c.ReadJSON(&m); err != nil {
				errc <- err
				return
			}
			switch m.T {
			case "welcome", "config":
				a.applyConfig(m.Config.Modules)
				if m.T == "welcome" {
					log.Printf("매니저 연결됨 (모듈: %v)", a.enabledList())
					a.startModules()
				}
				if m.Config.Heartbeat > 0 {
					select {
					case hb <- m.Config.Heartbeat:
					default:
					}
				}
			case "pending":
				log.Printf("매니저 승인 대기 중")
			case "reject":
				errc <- fmt.Errorf("매니저 거부: %s", m.Reason)
				return
			case "req":
				go a.handleReq(ctx, m)
			case "evt":
				if err := a.verify(m); err != nil {
					log.Printf("이벤트 서명 오류: %v", err)
					continue
				}
				if !a.isEnabled(m.Mod) {
					continue
				}
				if mod, ok := a.Reg.Get(m.Mod); ok {
					if eh, ok := mod.(EventHandler); ok {
						eh.HandleEvent(m.Op, m.Args)
					}
				}
			}
		}
	}()
	interval := 30 * time.Second
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return err
		case s := <-hb:
			t.Reset(time.Duration(s) * time.Second)
		case <-t.C:
			if err := a.send(map[string]string{"t": "ping"}); err != nil {
				return err
			}
		}
	}
}

func canonicalJSON(raw json.RawMessage) string {
	// 매니저: json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(',',':'))
	var v interface{}
	if len(raw) == 0 {
		return "{}"
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	var sb strings.Builder
	writeCanon(&sb, v)
	return sb.String()
}

func writeCanon(sb *strings.Builder, v interface{}) {
	switch x := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			writeStr(sb, k)
			sb.WriteByte(':')
			writeCanon(sb, x[k])
		}
		sb.WriteByte('}')
	case []interface{}:
		sb.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				sb.WriteByte(',')
			}
			writeCanon(sb, e)
		}
		sb.WriteByte(']')
	case string:
		writeStr(sb, x)
	case float64:
		if x == float64(int64(x)) {
			sb.WriteString(fmt.Sprintf("%d", int64(x)))
		} else {
			b, _ := json.Marshal(x)
			sb.Write(b)
		}
	case bool:
		if x {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case nil:
		sb.WriteString("null")
	}
}

// Python json.dumps(ensure_ascii=False) 와 동일한 문자열 이스케이프
func writeStr(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		default:
			if r < 0x20 {
				sb.WriteString(fmt.Sprintf(`\u%04x`, r))
			} else {
				sb.WriteRune(r)
			}
		}
	}
	sb.WriteByte('"')
}

// verify: 매니저 명령의 HMAC 서명 + 시간 + 재전송 검사
func (a *Agent) verify(m inMsg) error {
	now := time.Now().Unix()
	if m.Ts < now-maxClockSkew || m.Ts > now+maxClockSkew {
		return fmt.Errorf("요청 시각 오차 초과 (서버 시간 동기화 확인)")
	}
	msg := fmt.Sprintf("%s|%s|%s|%d|%s", m.ID, m.Mod, m.Op, m.Ts, canonicalJSON(m.Args))
	mac := hmac.New(sha256.New, []byte(a.Cfg.Key))
	mac.Write([]byte(msg))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(m.Sig)) {
		return errors.New("서명 불일치")
	}
	if m.ID != "" {
		a.smu.Lock()
		defer a.smu.Unlock()
		if a.seen == nil {
			a.seen = map[string]time.Time{}
		}
		if _, dup := a.seen[m.ID]; dup {
			return errors.New("중복 요청")
		}
		a.seen[m.ID] = time.Now()
		for k, t := range a.seen {
			if time.Since(t) > 2*maxClockSkew*time.Second {
				delete(a.seen, k)
			}
		}
	}
	return nil
}

func (a *Agent) handleReq(ctx context.Context, m inMsg) {
	reply := func(data interface{}, err error) {
		if err != nil {
			_ = a.send(map[string]interface{}{"t": "resp", "id": m.ID, "ok": false, "error": err.Error()})
			return
		}
		_ = a.send(map[string]interface{}{"t": "resp", "id": m.ID, "ok": true, "data": data})
	}
	if err := a.verify(m); err != nil {
		reply(nil, fmt.Errorf("요청 거부: %v", err))
		return
	}
	mod, ok := a.Reg.Get(m.Mod)
	if !ok {
		reply(nil, fmt.Errorf("모듈 없음: %s", m.Mod))
		return
	}
	if !a.isEnabled(m.Mod) {
		reply(nil, fmt.Errorf("모듈 비활성화됨: %s", m.Mod))
		return
	}
	defer func() {
		if r := recover(); r != nil {
			reply(nil, fmt.Errorf("모듈 오류: %v", r))
		}
	}()
	data, err := mod.Handle(ctx, Request{ID: m.ID, Op: m.Op, Args: m.Args})
	reply(data, err)
}

func (a *Agent) applyConfig(mods map[string]bool) {
	a.emu.Lock()
	defer a.emu.Unlock()
	a.enabled = map[string]bool{}
	for _, n := range a.Reg.Names() {
		on := true
		if v, ok := mods[n]; ok {
			on = v
		}
		if a.Cfg.LocallyDisabled(n) {
			on = false
		}
		a.enabled[n] = on
	}
}

func (a *Agent) isEnabled(mod string) bool {
	a.emu.RLock()
	defer a.emu.RUnlock()
	return a.enabled[mod]
}

func (a *Agent) enabledList() []string {
	var out []string
	for _, n := range a.Reg.Names() {
		if a.isEnabled(n) {
			out = append(out, n)
		}
	}
	return out
}

func (a *Agent) startModules() {
	for _, n := range a.Reg.Names() {
		m, _ := a.Reg.Get(n)
		if lc, ok := m.(Lifecycle); ok {
			lc.Start(a)
		}
	}
}

func (a *Agent) stopModules() {
	for _, n := range a.Reg.Names() {
		m, _ := a.Reg.Get(n)
		if lc, ok := m.(Lifecycle); ok {
			lc.Stop()
		}
	}
}
