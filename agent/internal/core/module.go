// Package core: 에이전트 코어. 연결/인증/하트비트/메시지 라우팅/모듈 레지스트리만 담당하고
// 실제 기능은 모듈(Module)로 분리한다. 새 기능은 모듈을 추가·등록하는 것으로 확장한다.
package core

import (
	"context"
	"encoding/json"
)

// Request 는 매니저가 보낸 요청(서명 검증 완료).
type Request struct {
	ID   string
	Op   string
	Args json.RawMessage
}

// Emitter 는 모듈이 매니저로 비동기 이벤트를 보낼 때 사용한다 (예: 쉘 출력).
type Emitter interface {
	Emit(mod, op string, args interface{}) error
}

// Module 은 모든 기능 모듈의 공통 인터페이스.
type Module interface {
	Name() string
	// Handle 은 요청/응답형 작업을 처리한다.
	Handle(ctx context.Context, req Request) (interface{}, error)
}

// EventHandler 는 응답 없는 스트림 이벤트(쉘 입력 등)를 받는 모듈이 구현한다.
type EventHandler interface {
	HandleEvent(op string, args json.RawMessage)
}

// Lifecycle 은 연결 시작/종료 시점에 정리가 필요한 모듈이 구현한다.
type Lifecycle interface {
	Start(e Emitter)
	Stop()
}

// Registry 는 등록된 모듈 목록.
type Registry struct {
	mods  map[string]Module
	order []string
}

func NewRegistry() *Registry { return &Registry{mods: map[string]Module{}} }

func (r *Registry) Register(m Module) {
	if _, ok := r.mods[m.Name()]; !ok {
		r.order = append(r.order, m.Name())
	}
	r.mods[m.Name()] = m
}

func (r *Registry) Get(name string) (Module, bool) {
	m, ok := r.mods[name]
	return m, ok
}

func (r *Registry) Names() []string { return append([]string(nil), r.order...) }
