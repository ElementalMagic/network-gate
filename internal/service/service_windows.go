package service

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	description = "netgate: blocks connections to watched destinations unless they leave " +
		"through a network interface whose public IP is in an allowed country."
	stopTimeout = 30 * time.Second
)

// serviceConfig is the SCM configuration: auto-start as LocalSystem, after
// the Base Filtering Engine that the WinDivert driver needs.
func serviceConfig() mgr.Config {
	return mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: "LocalSystem",
		DisplayName:      Name,
		Description:      description,
		Dependencies:     []string{"BFE"},
	}
}

// Install registers exe+args as the auto-start service and starts it. An
// existing installation is stopped, updated and restarted.
func Install(exe string, args []string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	switch {
	case err == nil:
		defer s.Close()
		if err := stop(s); err != nil {
			return err
		}
		cfg := serviceConfig()
		cfg.BinaryPathName = commandLine(exe, args)
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("service: update %s: %w", Name, err)
		}
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		if s, err = m.CreateService(Name, exe, serviceConfig(), args...); err != nil {
			return fmt.Errorf("service: create %s: %w", Name, err)
		}
		defer s.Close()
	default:
		return fmt.Errorf("service: open %s: %w", Name, err)
	}

	// Restart after failures, including a non-zero exit from Run.
	restart := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(restart, 24*60*60); err != nil {
		return fmt.Errorf("service: set recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("service: set recovery actions: %w", err)
	}
	// A recovery restart may already have started it.
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("service: start %s: %w", Name, err)
	}
	return nil
}

// Uninstall stops and deletes the service.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("service: %s is not installed", Name)
	}
	if err != nil {
		return fmt.Errorf("service: open %s: %w", Name, err)
	}
	defer s.Close()
	if err := stop(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("service: delete %s: %w", Name, err)
	}
	return nil
}

// stop asks the service to stop and waits until it has.
func stop(s *mgr.Service) error {
	deadline := time.Now().Add(stopTimeout)
	for {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("service: query %s: %w", Name, err)
		}
		switch st.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
		default:
			// A service that is still starting rejects Stop (1061): retry.
			_, err := s.Control(svc.Stop)
			if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
				!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
				return fmt.Errorf("service: stop %s: %w", Name, err)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service: %s did not stop within %s", Name, stopTimeout)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// commandLine quotes exe and args the way CreateService does.
func commandLine(exe string, args []string) string {
	s := syscall.EscapeArg(exe)
	for _, a := range args {
		s += " " + syscall.EscapeArg(a)
	}
	return s
}

// IsService reports whether the process was started by the SCM.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// Run runs fn under the SCM; ctx is cancelled on Stop or Shutdown. Outside
// the SCM it just calls fn.
func Run(fn func(ctx context.Context) error) error {
	if !IsService() {
		return fn(context.Background())
	}
	h := &handler{run: fn}
	if err := svc.Run(Name, h); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	return h.err
}

type handler struct {
	run func(ctx context.Context) error
	err error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()

	// PreShutdown, unlike Shutdown, honours the StopPending wait hint, so
	// the backends get time to remove what they installed.
	current := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown}
	status <- current
	var tick <-chan time.Time // reports progress while stopping
	for {
		select {
		case h.err = <-done:
			if h.err != nil && current.State != svc.StopPending {
				return true, 1 // unrequested failure: triggers the recovery actions
			}
			return false, 0
		case <-tick:
			current.CheckPoint++
			status <- current
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- current
			case svc.Stop, svc.Shutdown, svc.PreShutdown:
				if current.State == svc.StopPending {
					continue
				}
				current = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: 20_000}
				status <- current
				cancel()
				t := time.NewTicker(5 * time.Second)
				defer t.Stop()
				tick = t.C
			}
		}
	}
}
