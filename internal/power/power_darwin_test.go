package power

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPowerTransitions(t *testing.T) {
	var p powerTransition
	for _, step := range []struct {
		bits uint32
		want Event
	}{
		{0, Sleep},
		{0, 0},
		{1 | 8 | 16, DarkWake},
		{1, 0},
		{1 | 2 | 4 | 8 | 16, FullWake},
		{1 | 2, 0},
		{1, DarkWake},
		{0, Sleep},
		{1, DarkWake},
		{0, Sleep},
		{1 | 2, FullWake},
	} {
		if got := p.next(step.bits); got != step.want {
			t.Fatalf("capabilities %#x: got %v, want %v", step.bits, got, step.want)
		}
	}
}

func TestWakeTimestamp(t *testing.T) {
	now := unix.Timeval{Sec: 123, Usec: 5}
	var readErr error
	s := wakeStamp{read: func() (unix.Timeval, error) { return now, readErr }}
	check := func(want bool) {
		t.Helper()
		woke, err := s.changed()
		if woke != want || err != readErr {
			t.Fatalf("changed = %v, %v; want %v, %v", woke, err, want, readErr)
		}
	}
	check(false)
	check(false)
	now = unix.Timeval{} // kernel clears the wake stamp at sleep entry
	check(false)
	now = unix.Timeval{Sec: 123, Usec: 10}
	check(true)
	readErr = errors.New("temporarily unavailable")
	check(false)
	readErr = nil
	check(false)
	now = unix.Timeval{Sec: 122, Usec: 2} // clock adjusted during sleep
	check(true)
}

func TestPowerListenerCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registered := false
	err := listen(ctx, func(Event) {}, func() {
		registered = true
		cancel()
	})
	if !registered && !strings.Contains(err.Error(), "cgo disabled") {
		t.Fatalf("listener did not confirm registration: %v", err)
	}
}
