package pfgate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"netgate/internal/policy"
)

func TestRevocationsFailWhenBackendExits(t *testing.T) {
	b := New(Options{Logger: discard})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	startErr := errors.New("startup failed")
	started, finish := make(chan struct{}), make(chan struct{})
	exited := make(chan error, 1)
	go func() {
		exited <- b.runSession(ctx, func(ctx context.Context) error {
			close(started)
			select {
			case <-finish:
			case <-ctx.Done():
			}
			return startErr
		})
	}()
	<-started
	reply := make(chan error, 1)
	go func() { reply <- b.RouteChanged(ctx, "", 0) }()
	waitFor(t, "queued route revocation", func() bool {
		b.priorityMu.Lock()
		defer b.priorityMu.Unlock()
		return len(b.pending) == 1
	})
	close(finish)
	if err := <-exited; err != startErr {
		t.Fatalf("backend error = %v, want %v", err, startErr)
	}
	if err := <-reply; !errors.Is(err, errBackendStopped) {
		t.Fatalf("pending revocation must fail as soon as the backend exits, got %v", err)
	}

	if err := b.PowerChange(ctx, true); !errors.Is(err, errBackendStopped) {
		t.Fatal("stopped backend accepted a new revocation")
	}
	if n := len(b.takeRevocations()); n != 0 {
		t.Fatalf("stopped backend retained %d revocations", n)
	}
}

func TestRevokeRetriesLogOnlyFirstFailureAndOutcome(t *testing.T) {
	cfg := testConfig(t)
	eng := policy.New(cfg, &fakeProber{}, nil, nil, discard)
	var output bytes.Buffer
	log := slog.New(slog.NewTextHandler(&output, nil))
	b := New(Options{Engine: eng, Logger: log})
	attempts := 0
	pf := &interceptPF{fakePF: &fakePF{tables: map[string][]string{}}, beforeLoad: func(context.Context) error {
		attempts++
		if attempts < 4 {
			return errors.New("temporary load failure")
		}
		return nil
	}}
	s := newSession(b, hooks{pf: pf})
	s.loadConfig()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := s.revokeRules(ctx, true); err != nil || attempts != 4 {
		t.Fatalf("revokeRules() = %v after %d attempts", err, attempts)
	}
	if logs := output.String(); strings.Count(logs, "temporary load failure") != 1 || !strings.Contains(logs, "revocation succeeded") {
		t.Fatalf("expected one failure and a recovery in logs, got %s", logs)
	}
}
