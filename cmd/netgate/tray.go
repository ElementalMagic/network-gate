package main

import (
	"context"
	"errors"
	"fmt"
	"image"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"netgate/internal/config"
	"netgate/internal/icon"
)

// The tray icon (Windows): a per-user process that shows whether the
// service protects traffic, opens the web UI on a click and pauses or
// resumes protection from its menu. This file holds what it shows and when
// it notifies; tray_windows.go draws it.

type trayLevel int

const (
	trayConnecting trayLevel = iota // no answer yet
	trayOK
	trayPaused
	trayWarn // running, but not protecting as configured
	trayDown // the service does not answer
)

// trayView is the state the icon, its tooltip and menu show.
type trayView struct {
	Level  trayLevel
	Title  string // "Защита работает"
	Detail string // "3 правила"; may be empty
	// CanPause: the service answers and can be paused (or resumed).
	CanPause bool
}

func (v trayView) problem() bool { return v.Level == trayWarn || v.Level == trayDown }

// trayViewOf describes the service's status (st, or err if it could not
// be read), the way the web UI's header does.
func trayViewOf(st *daemonStatus, err error) trayView {
	switch {
	case errors.Is(err, errUnauthorized):
		return trayView{Level: trayWarn, Title: "Нет доступа к службе", Detail: "она запущена с другими настройками"}
	case err != nil:
		return trayView{Level: trayDown, Title: "Служба не отвечает", Detail: "трафик не проверяется"}
	case st.Pause.Paused:
		until := "до возобновления"
		if !st.Pause.Until.IsZero() {
			until = "до " + st.Pause.Until.Local().Format("15:04")
		}
		return trayView{Level: trayPaused, Title: "Защита на паузе", Detail: until, CanPause: true}
	}
	var failed []string
	var firstErr string
	active := 0
	for _, b := range st.Backends {
		if b.Error != "" {
			failed = append(failed, b.Name)
			if firstErr == "" {
				firstErr = b.Name + ": " + b.Error
			}
		}
		if b.Active {
			active++
		}
	}
	switch {
	case len(failed) > 0:
		return trayView{Level: trayWarn, Title: "Ошибка перехвата: " + strings.Join(failed, ", "), Detail: firstErr, CanPause: true}
	case active == 0 && len(st.Backends) > 0:
		return trayView{Level: trayWarn, Title: "Перехват не активен", CanPause: true}
	}
	return trayView{Level: trayOK, Title: "Защита работает", Detail: rulesText(st.RuleCount), CanPause: true}
}

func rulesText(n int) string {
	if n == 0 {
		return "правил нет"
	}
	word := "правил"
	switch {
	case n%10 == 1 && n%100 != 11:
		word = "правило"
	case n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14):
		word = "правила"
	}
	return fmt.Sprintf("%d %s", n, word)
}

// tip is the tooltip: "netgate: защита работает\n3 правила".
func (v trayView) tip() string {
	s := "netgate: " + lowerFirst(v.Title)
	if v.Detail != "" {
		s += "\n" + v.Detail
	}
	return s
}

// header is the menu's first, grayed line.
func (v trayView) header() string {
	s := v.Title
	if v.Detail != "" {
		s += " · " + v.Detail
	}
	return cut(s, 70)
}

// balloon is the notification about entering this state.
func (v trayView) balloon(recovered bool) (title, text string) {
	if recovered {
		return "netgate: " + lowerFirst(v.Title), upperFirst(v.Detail)
	}
	text = upperFirst(v.Detail)
	if v.Level == trayDown {
		text += ". Щёлкните значок netgate, чтобы запустить службу."
	}
	return "netgate: " + lowerFirst(v.Title), text
}

func trayIcon(l trayLevel) func(size int) *image.NRGBA {
	g, m := icon.Gray, icon.MarkNone
	switch l {
	case trayOK:
		g, m = icon.Blue, icon.MarkCheck
	case trayPaused:
		g, m = icon.Amber, icon.MarkPause
	case trayWarn:
		g, m = icon.Amber, icon.MarkAlert
	case trayDown:
		g, m = icon.Red, icon.MarkCross
	}
	return func(size int) *image.NRGBA { return icon.Tray(size, g, m) }
}

// Menu commands.
const (
	trayCmdOpen = iota + 1
	trayCmdPause15
	trayCmdPause60
	trayCmdPauseOn
	trayCmdResume
	trayCmdQuit
)

// trayMenuItem mirrors tray.Item, so the menu is built (and tested) on
// every platform.
type trayMenuItem struct {
	ID       int
	Text     string
	Default  bool
	Disabled bool
	Sub      []trayMenuItem
}

func trayMenu(v trayView) []trayMenuItem {
	open := trayMenuItem{ID: trayCmdOpen, Text: "Открыть панель netgate", Default: true}
	if v.Level == trayDown {
		open.Text = "Запустить netgate"
	}
	items := []trayMenuItem{{Text: v.header(), Disabled: true}, {}, open}
	switch {
	case v.Level == trayPaused:
		items = append(items, trayMenuItem{ID: trayCmdResume, Text: "Возобновить защиту"})
	case v.CanPause:
		items = append(items, trayMenuItem{Text: "Пауза", Sub: []trayMenuItem{
			{ID: trayCmdPause15, Text: "На 15 минут"},
			{ID: trayCmdPause60, Text: "На 1 час"},
			{ID: trayCmdPauseOn, Text: "До возобновления"},
		}})
	}
	return append(items, trayMenuItem{}, trayMenuItem{ID: trayCmdQuit, Text: "Убрать значок"})
}

// trayNotifier decides which state changes deserve a notification: a
// problem that lasted two polls in a row (a single slow answer is not
// one), and the recovery from a problem that was announced.
type trayNotifier struct {
	polls    int
	bad      int  // consecutive polls in a problem state
	seenUp   bool // the service has answered since the icon started
	notified bool // the user was told about the current problem
}

// trayStartGrace is how many polls (a minute) a service that has not
// answered yet may still be starting: at logon the icon can come up before
// the service started at boot.
const trayStartGrace = 20

// next returns whether to notify about v, and whether it is a recovery.
func (n *trayNotifier) next(v trayView) (notify, recovered bool) {
	n.polls++
	if v.Level != trayDown && v.Level != trayConnecting {
		n.seenUp = true
	}
	if v.problem() {
		n.bad++
		starting := v.Level == trayDown && !n.seenUp && n.polls <= trayStartGrace
		if n.bad >= 2 && !n.notified && !starting {
			n.notified = true
			return true, false
		}
		return false, false
	}
	n.bad = 0
	if n.notified && v.Level != trayConnecting {
		n.notified = false
		return true, true
	}
	return false, false
}

type trayUpdate struct {
	View      trayView
	Notify    bool
	Recovered bool
}

// pollTray reads the service's status every interval (and whenever poke
// fires) and publishes changes and notifications.
func pollTray(ctx context.Context, cfg *config.Config, every time.Duration, poke <-chan struct{}, publish func(trayUpdate)) {
	var n trayNotifier
	var last trayView
	first := true
	for {
		st, err := fetchStatus(cfg)
		v := trayViewOf(st, err)
		notify, recovered := n.next(v)
		if first || v != last || notify {
			publish(trayUpdate{View: v, Notify: notify, Recovered: recovered})
		}
		first, last = false, v
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		case <-poke:
		}
	}
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 || strings.HasPrefix(s, "netgate") {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func cut(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max-1]) + "…"
}
