package policy

import (
	"sync"
	"time"
)

// PauseState says whether protection is paused and until when.
type PauseState struct {
	Paused bool      `json:"paused"`
	Until  time.Time `json:"until,omitzero"` // zero while paused: until resumed by hand
}

type pauser struct {
	mu    sync.Mutex
	state PauseState
	timer *time.Timer
	subs  []func()
}

// Pause lets all traffic through for d (d <= 0: until Resume). Protection
// comes back by itself when d runs out, and always on a restart.
func (e *Engine) Pause(d time.Duration) {
	p := &e.pause
	p.mu.Lock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.state = PauseState{Paused: true}
	if d > 0 {
		p.state.Until = time.Now().Add(d)
		p.timer = time.AfterFunc(d, e.Resume)
	}
	until := p.state.Until
	p.mu.Unlock()
	if until.IsZero() {
		e.log.Warn("protection PAUSED until resumed: all traffic passes unchecked")
	} else {
		e.log.Warn("protection PAUSED: all traffic passes unchecked", "until", until.Format(time.TimeOnly))
	}
	e.notifyPause()
}

// Resume ends a pause.
func (e *Engine) Resume() {
	p := &e.pause
	p.mu.Lock()
	was := p.state.Paused
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.state = PauseState{}
	p.mu.Unlock()
	if was {
		e.log.Info("protection resumed")
		e.notifyPause()
	}
}

func (e *Engine) PauseState() PauseState {
	e.pause.mu.Lock()
	defer e.pause.mu.Unlock()
	return e.pause.state
}

// OnPauseChange registers fn to be called after every pause or resume
// (including the automatic resume), e.g. to reload firewall rules.
func (e *Engine) OnPauseChange(fn func()) {
	e.pause.mu.Lock()
	e.pause.subs = append(e.pause.subs, fn)
	e.pause.mu.Unlock()
}

func (e *Engine) notifyPause() {
	e.pause.mu.Lock()
	subs := append([]func(){}, e.pause.subs...)
	e.pause.mu.Unlock()
	for _, fn := range subs {
		fn()
	}
}
