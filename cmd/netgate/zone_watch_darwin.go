package main

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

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
	a.watchTimezoneChanges(ctx, "system zone", &a.zoneGate.zoneWatchLost, func(ready func()) error {
		return watchZoneDir(ctx, "/etc", ready, func() {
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
	})
}

// Keep the gate closed across a gap in notifications. Even if the route and
// zone look unchanged, discard work from before the replacement subscription.
func (a *app) watchTimezoneChanges(ctx context.Context, name string, lost *atomic.Bool, watch func(ready func()) error) {
	const initialDelay = 2 * time.Second
	delay := initialDelay
	for ctx.Err() == nil {
		var subscribed time.Time
		err := watch(func() {
			subscribed = time.Now()
			if lost.Load() {
				a.invalidateWatcherGap(ctx)
				lost.Store(false)
				if a.engine.Config().Timezone.GateEnabled() {
					a.kickRouteProbe()
				}
			}
		})
		if ctx.Err() != nil {
			return
		}
		if !subscribed.IsZero() && time.Since(subscribed) >= 15*time.Second {
			delay = initialDelay
		}
		firstLoss := !lost.Swap(true)
		if firstLoss {
			a.invalidateWatcherGap(ctx)
		}
		a.log.Warn("timezone: watcher unavailable", "watcher", name, "retry_in", delay, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(15*time.Second, 2*delay)
	}
}

func (a *app) invalidateWatcherGap(ctx context.Context) {
	if !a.engine.Config().Timezone.GateEnabled() {
		return
	}
	a.zoneGate.invalidatePath()
	a.checks.Revoke()
	a.prober.Invalidate()
	a.refreshFirewallRoute(ctx, "", 0)
}

// macOS changes the timezone by replacing the localtime symlink. Watch its
// parent because a descriptor to the old symlink would miss later changes.
func watchZoneDir(ctx context.Context, path string, ready, changed func()) error {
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
	changes[0].Fflags = unix.NOTE_WRITE | unix.NOTE_DELETE | unix.NOTE_RENAME | unix.NOTE_REVOKE
	unix.SetKevent(&changes[1], 1, unix.EVFILT_USER, unix.EV_ADD|unix.EV_CLEAR)
	if _, err := unix.Kevent(queue, changes[:], nil, nil); err != nil {
		return err
	}
	ready()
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
			if event.Flags&unix.EV_ERROR != 0 {
				return fmt.Errorf("zone watch: %w", unix.Errno(event.Data))
			}
			if event.Filter == unix.EVFILT_VNODE && ctx.Err() == nil {
				if event.Fflags&(unix.NOTE_DELETE|unix.NOTE_RENAME|unix.NOTE_REVOKE) != 0 {
					return errors.New("zone watch directory changed")
				}
				changed()
			}
		}
	}
	return nil
}
