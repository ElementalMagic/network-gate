package power

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/sys/unix"
)

// wakeStamp compares the kernel's resume timestamp, independent of how
// time.Now and the Go ticker account for time spent asleep.
type wakeStamp struct {
	read        func() (unix.Timeval, error)
	last        unix.Timeval
	initialized bool
}

func (s *wakeStamp) changed() (bool, error) {
	now, err := s.read()
	if err != nil {
		return false, err
	}
	if now == (unix.Timeval{}) {
		s.initialized = true
		return false, nil
	}
	woke := s.initialized && now != s.last
	s.last, s.initialized = now, true
	return woke, nil
}

func kernelWake() (unix.Timeval, error) {
	stamp, err := unix.SysctlTimeval("kern.waketime")
	if err != nil {
		return unix.Timeval{}, err
	}
	return *stamp, nil
}

func run(ctx context.Context, log *slog.Logger, notify func(Event), available func(error)) {
	stamp := wakeStamp{read: kernelWake}
	_, _ = stamp.changed()
	err := listen(ctx, notify, func() { available(nil) })
	if ctx.Err() != nil {
		return
	}
	available(err)
	log.Warn("power: using kernel wake timestamp fallback", "err", err)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var loggedError bool
	for {
		woke, err := stamp.changed()
		if err != nil && !loggedError {
			log.Warn("power: cannot read kernel wake timestamp", "err", err)
		}
		loggedError = err != nil
		if woke {
			notify(Wake)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// powerTransition de-duplicates capability notifications. Video can come
// back without another CPU resume when a DarkWake becomes a user wake.
type powerTransition struct{ last Event }

func (p *powerTransition) next(capabilities uint32) Event {
	const cpu, video = 1, 2 // IOPMLibPrivate.h
	event := Sleep
	if capabilities&cpu != 0 {
		event = DarkWake
		if capabilities&video != 0 {
			event = FullWake
		}
	}
	if event == p.last {
		return 0
	}
	p.last = event
	return event
}
