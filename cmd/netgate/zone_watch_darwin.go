package main

import (
	"context"
	"errors"

	"netgate/internal/checkconn"
	"netgate/internal/egress"

	"golang.org/x/sys/unix"
)

func (a *app) setupZoneGate() {
	a.zoneGate = &zoneGate{read: readSystemZone, power: &a.powerState, lookup: func() routePath {
		iface, local, _ := egress.RouteFor(defaultRouteProbes[0])
		return routePath{iface, local}
	}}
	a.engine.TimezoneGate = a.zoneGate.reason
	a.checks = &checkconn.Registry{Reason: func() string {
		return a.zoneGate.reason(a.engine.Config().Timezone)
	}}
	a.systemZoneChanged = make(chan struct{}, 1)
}

func (a *app) watchSystemZone(ctx context.Context) {
	err := watchZoneDir(ctx, "/etc", func() {
		cfg := a.engine.Config().Timezone
		if !cfg.GateEnabled() {
			return
		}
		if zone, err := a.zoneGate.read(); err == nil && zone == cfg.Zone {
			return
		}
		a.zoneGate.repairing.Store(true)
		a.checks.Revoke()
		if a.zoneGateChanged != nil {
			a.zoneGateChanged()
		}
		select {
		case a.systemZoneChanged <- struct{}{}:
		default:
		}
	})
	if err != nil && ctx.Err() == nil {
		a.log.Warn("timezone: cannot watch system zone changes", "err", err)
	}
}

// macOS changes the timezone by replacing the localtime symlink. Watch its
// parent because a descriptor to the old symlink would miss later changes.
func watchZoneDir(ctx context.Context, path string, changed func()) error {
	dir, err := unix.Open(path, unix.O_EVTONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	queue, err := unix.Kqueue()
	if err != nil {
		return err
	}
	defer unix.Close(queue)
	unix.CloseOnExec(queue)

	var changes [2]unix.Kevent_t
	unix.SetKevent(&changes[0], dir, unix.EVFILT_VNODE, unix.EV_ADD|unix.EV_CLEAR)
	changes[0].Fflags = unix.NOTE_WRITE
	unix.SetKevent(&changes[1], 1, unix.EVFILT_USER, unix.EV_ADD|unix.EV_CLEAR)
	if _, err := unix.Kevent(queue, changes[:], nil, nil); err != nil {
		return err
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			var stop unix.Kevent_t
			unix.SetKevent(&stop, 1, unix.EVFILT_USER, 0)
			stop.Fflags = unix.NOTE_TRIGGER
			for {
				if _, err := unix.Kevent(queue, []unix.Kevent_t{stop}, nil, nil); !errors.Is(err, unix.EINTR) {
					break
				}
			}
		case <-done:
		}
	}()
	defer func() { close(done); <-stopped }()

	for ctx.Err() == nil {
		var events [2]unix.Kevent_t
		n, err := unix.Kevent(queue, nil, events[:], nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		for _, event := range events[:n] {
			if event.Filter == unix.EVFILT_VNODE && ctx.Err() == nil {
				changed()
			}
		}
	}
	return nil
}
