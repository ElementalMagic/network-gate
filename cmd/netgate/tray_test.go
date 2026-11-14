package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"netgate/internal/backend"
	"netgate/internal/policy"
)

func TestTrayViewOf(t *testing.T) {
	until := time.Date(2026, 1, 2, 14, 30, 0, 0, time.Local)
	ok := []backend.Status{{Name: "proxy", Active: true}, {Name: "windivert", Active: true}}
	for _, c := range []struct {
		name  string
		st    *daemonStatus
		err   error
		level trayLevel
		title string
	}{
		{"down", nil, errors.New("connection refused"), trayDown, "Служба не отвечает"},
		{"other token", nil, errUnauthorized, trayWarn, "Нет доступа к службе"},
		{"ok", &daemonStatus{RuleCount: 3, Backends: ok}, nil, trayOK, "Защита работает"},
		{"paused", &daemonStatus{Backends: ok, Pause: policy.PauseState{Paused: true, Until: until}}, nil, trayPaused, "Защита на паузе"},
		{"driver failed", &daemonStatus{Backends: []backend.Status{{Name: "proxy", Active: true}, {Name: "windivert", Error: "driver not found"}}},
			nil, trayWarn, "Ошибка перехвата: windivert"},
		{"inactive", &daemonStatus{Backends: []backend.Status{{Name: "windivert"}}}, nil, trayWarn, "Перехват не активен"},
	} {
		v := trayViewOf(c.st, c.err)
		if v.Level != c.level || v.Title != c.title {
			t.Errorf("%s: got %d %q, want %d %q", c.name, v.Level, v.Title, c.level, c.title)
		}
		if tip := v.tip(); len([]rune(tip)) > 127 || !strings.HasPrefix(tip, "netgate: ") {
			t.Errorf("%s: tooltip %q", c.name, tip)
		}
	}
	if v := trayViewOf(&daemonStatus{Pause: policy.PauseState{Paused: true, Until: until}}, nil); v.Detail != "до 14:30" {
		t.Errorf("pause detail %q", v.Detail)
	}
	if v := trayViewOf(&daemonStatus{RuleCount: 3, Backends: ok}, nil); v.tip() != "netgate: защита работает\n3 правила" {
		t.Errorf("tooltip %q", v.tip())
	}
}

func TestRulesText(t *testing.T) {
	for n, want := range map[int]string{0: "правил нет", 1: "1 правило", 2: "2 правила", 5: "5 правил",
		11: "11 правил", 12: "12 правил", 21: "21 правило", 22: "22 правила", 111: "111 правил"} {
		if got := rulesText(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

func TestTrayMenu(t *testing.T) {
	ids := func(items []trayMenuItem) (out []int) {
		for _, it := range items {
			out = append(out, it.ID)
			for _, s := range it.Sub {
				out = append(out, s.ID)
			}
		}
		return out
	}
	has := func(items []trayMenuItem, id int) bool {
		for _, x := range ids(items) {
			if x == id {
				return true
			}
		}
		return false
	}
	on := trayMenu(trayViewOf(&daemonStatus{Backends: []backend.Status{{Name: "windivert", Active: true}}}, nil))
	if !has(on, trayCmdPause15) || has(on, trayCmdResume) || !on[0].Disabled || !on[2].Default {
		t.Errorf("running: %+v", on)
	}
	paused := trayMenu(trayViewOf(&daemonStatus{Pause: policy.PauseState{Paused: true}}, nil))
	if !has(paused, trayCmdResume) || has(paused, trayCmdPause15) {
		t.Errorf("paused: %+v", paused)
	}
	down := trayMenu(trayViewOf(nil, errors.New("refused")))
	if has(down, trayCmdPause15) || has(down, trayCmdResume) || down[2].Text != "Запустить netgate" {
		t.Errorf("down: %+v", down)
	}
	if last := on[len(on)-1]; last.ID != trayCmdQuit {
		t.Errorf("last item %+v", last)
	}
}

// A problem is announced once it lasts two polls, and its end once.
func TestTrayNotifier(t *testing.T) {
	ok := trayView{Level: trayOK}
	down := trayView{Level: trayDown}
	var n trayNotifier
	type want struct{ notify, recovered bool }
	for i, step := range []struct {
		v trayView
		want
	}{
		{trayView{Level: trayConnecting}, want{}},
		{ok, want{}},
		{down, want{}},                        // one failed poll: maybe just slow
		{ok, want{}},                          // back: nothing was announced
		{down, want{}},                        //
		{down, want{notify: true}},            // second in a row: announce
		{down, want{}},                        // once
		{ok, want{true, true}},                // recovery
		{ok, want{}},                          //
		{trayView{Level: trayPaused}, want{}}, // pausing is the user's own doing
	} {
		notify, recovered := n.next(step.v)
		if notify != step.notify || recovered != step.recovered {
			t.Errorf("step %d (%d): notify=%v recovered=%v, want %+v", i, step.v.Level, notify, recovered, step.want)
		}
	}
}

// At logon the icon may start before the service: no alarm while it may
// still be starting, but one if it never comes up.
func TestTrayNotifierStartGrace(t *testing.T) {
	var n trayNotifier
	down := trayView{Level: trayDown}
	for i := 1; i <= trayStartGrace; i++ {
		if notify, _ := n.next(down); notify {
			t.Fatalf("poll %d: alarm while the service may still be starting", i)
		}
	}
	if notify, _ := n.next(down); !notify {
		t.Fatal("no alarm after the grace period")
	}

	n = trayNotifier{}
	n.next(down)
	if notify, recovered := n.next(trayView{Level: trayOK}); notify || recovered {
		t.Fatal("the service coming up at logon is not news")
	}
}
