package main

import (
	"context"
	"debug/pe"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"netgate/internal/config"
	"netgate/internal/icon"
	"netgate/internal/tray"
)

// trayClass names the icon's window and its single-instance mutex.
const trayClass = "netgate-tray"

// cmdTray shows the icon in the notification area until the user removes it
// or logs off. The service runs in session 0 and cannot show anything on
// the desktop, so this is a separate per-user process: the launcher starts
// it, and the Run registry key at every logon.
func cmdTray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "config file (default: the per-user netgate folder)")
	hello := fs.Bool("hello", false, "show a notification that says where the icon is")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		dir, err := appDir()
		if err != nil {
			return err
		}
		*cfgPath = filepath.Join(dir, "netgate.yaml")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		showError("netgate: значок в области уведомлений не запущен, ошибка в настройках: " + err.Error())
		return err
	}
	if cfg.UI.Listen == "off" {
		return errors.New("the web UI is disabled (ui.listen: off): the tray icon needs its API")
	}
	a := &trayApp{cfg: cfg, poke: make(chan struct{}, 1), log: slog.New(slog.DiscardHandler)}
	if f, err := openServiceLog(cfg.Resolve("logs/tray.log")); err == nil {
		defer f.Close()
		a.log = slog.New(slog.NewTextHandler(f, nil))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err = tray.Run(tray.Options{Class: trayClass, Open: a.open, Menu: a.menu, Choose: a.choose}, func(t *tray.Tray) {
		a.t = t
		a.log.Info("tray icon started", "version", fullVersion(), "config", cfg.Path)
		a.show(trayUpdate{View: trayView{Level: trayConnecting, Title: "Подключение к службе…"}})
		if *hello {
			t.Notify(tray.Balloon{
				Title: "netgate работает",
				Text: "Значок netgate — в области уведомлений рядом с часами: щелчок открывает панель, " +
					"правый щелчок — меню. Если значка не видно, нажмите ^ рядом с часами.",
				Icon: trayIcon(trayOK),
			})
		}
		go pollTray(ctx, cfg, 3*time.Second, a.poke, a.show)
	})
	if errors.Is(err, tray.ErrRunning) {
		return nil
	}
	if err != nil {
		a.log.Error("tray icon failed", "err", err)
		return err
	}
	a.log.Info("tray icon removed")
	return nil
}

type trayApp struct {
	cfg  *config.Config
	t    *tray.Tray
	log  *slog.Logger
	poke chan struct{}
	busy atomic.Bool // starting the service or opening the UI

	mu   sync.Mutex
	view trayView
}

func (a *trayApp) current() trayView {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.view
}

func (a *trayApp) show(u trayUpdate) {
	a.mu.Lock()
	prev := a.view
	a.view = u.View
	a.mu.Unlock()
	a.t.Set(tray.State{Icon: trayIcon(u.View.Level), Tip: u.View.tip()})
	if u.View.Level != prev.Level || u.View.Title != prev.Title {
		a.log.Info("state", "title", u.View.Title, "detail", u.View.Detail)
	}
	if u.Notify {
		title, text := u.View.balloon(u.Recovered)
		a.t.Notify(tray.Balloon{Title: title, Text: text, Icon: trayIcon(u.View.Level)})
	}
}

// refresh polls the service now.
func (a *trayApp) refresh() {
	select {
	case a.poke <- struct{}{}:
	default:
	}
}

func (a *trayApp) menu() []tray.Item { return toTrayItems(trayMenu(a.current())) }

func toTrayItems(items []trayMenuItem) []tray.Item {
	out := make([]tray.Item, len(items))
	for i, it := range items {
		out[i] = tray.Item{ID: it.ID, Text: it.Text, Default: it.Default, Disabled: it.Disabled, Sub: toTrayItems(it.Sub)}
	}
	return out
}

func (a *trayApp) choose(id int) {
	switch id {
	case trayCmdOpen:
		a.open()
	case trayCmdPause15:
		a.post("поставить на паузу", "/api/pause", map[string]int{"minutes": 15})
	case trayCmdPause60:
		a.post("поставить на паузу", "/api/pause", map[string]int{"minutes": 60})
	case trayCmdPauseOn:
		a.post("поставить на паузу", "/api/pause", map[string]int{"minutes": 0})
	case trayCmdResume:
		a.post("возобновить защиту", "/api/resume", struct{}{})
	case trayCmdQuit:
		a.t.Quit()
	}
}

func (a *trayApp) post(what, path string, body any) {
	err := daemonCall(a.cfg, "POST", path, body, nil)
	a.refresh()
	if err != nil {
		a.log.Error("request failed", "path", path, "err", err)
		showError(fmt.Sprintf("netgate: не удалось %s: %v", what, err))
	}
}

// open opens the web UI; when the service does not answer, it first starts
// it like the desktop shortcut does (one administrator prompt).
func (a *trayApp) open() {
	if !a.busy.CompareAndSwap(false, true) {
		return // still busy with the previous click
	}
	defer a.busy.Store(false)
	if err := a.openUI(); err != nil {
		a.log.Error("open", "err", err)
		showError(err.Error())
	}
}

func (a *trayApp) openUI() error {
	if a.current().Level == trayDown {
		if _, ok := daemonVersion(a.cfg); !ok {
			exe, err := selfPath()
			if err != nil {
				return err
			}
			a.log.Info("starting the service", "exe", exe)
			err = installService(a.cfg, exe)
			a.refresh()
			if err != nil {
				return err
			}
		}
	}
	return openUIInBrowser(a.cfg)
}

// ---- launcher side: run this build's icon, at logon too ----

// trayBinary picks the build the icon runs from: exe itself if it is the
// GUI build, else netgate-app.exe next to it (the console build would open
// a console window). "" if there is none.
func trayBinary(exe string) string {
	for _, p := range []string{exe, filepath.Join(filepath.Dir(exe), "netgate-app.exe")} {
		if isGUIExe(p) {
			return p
		}
	}
	return ""
}

func isGUIExe(path string) bool {
	f, err := pe.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		return h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI
	case *pe.OptionalHeader32:
		return h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI
	}
	return false
}

// trayExe is where the icon runs from: a copy in the per-user folder, so
// the folder netgate was started from can be replaced by an update
// (unpacked over it) while the icon is shown. The path never changes:
// Windows remembers per program path whether the user chose to show the
// icon on the taskbar, and a new path would hide it again after an update.
func trayExe() (string, error) {
	dir, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "bin", "netgate.exe"), nil
}

// startTray makes sure the icon of this build runs in the user's session
// and starts at every logon. netgate works without the icon, so failures
// are only logged.
func startTray(cfg *config.Config, exe string, hello bool) {
	if err := runTray(cfg, exe, hello); err != nil {
		logTray(cfg, "tray icon not started", "err", err)
	}
}

func runTray(cfg *config.Config, exe string, hello bool) error {
	src := trayBinary(exe)
	if src == "" {
		return fmt.Errorf("no GUI build of netgate next to %s (netgate-app.exe)", exe)
	}
	target, err := trayExe()
	if err != nil {
		return err
	}
	if !stopOtherTray(exe) && trayRunning(target) {
		return setAutostart(target, cfg.Path) // this build already shows the icon
	}
	// The copy of a closed icon's process may stay locked for a moment.
	for i := 0; ; i++ {
		if err = copyTrayExe(src, target); err == nil || i == 10 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("copy to %s: %w", target, err)
	}
	if err := setAutostart(target, cfg.Path); err != nil {
		logTray(cfg, "tray icon will not start at logon", "err", err)
	}
	args := []string{"tray", "-config", cfg.Path}
	if hello {
		args = append(args, "-hello")
	}
	cmd := exec.Command(target, args...)
	cmd.Dir = filepath.Dir(target)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// trayRunning reports whether the icon runs from target.
func trayRunning(target string) bool {
	pid, ok := tray.Find(trayClass)
	return ok && samePath(processPath(pid), target)
}

// stopOtherTray closes an icon that runs another build than exe (or from
// another place); it reports whether there was one.
func stopOtherTray(exe string) bool {
	pid, ok := tray.Find(trayClass)
	if !ok {
		return false
	}
	// A running program cannot be overwritten, so the copy is the build
	// the icon runs.
	src := trayBinary(exe)
	target, err := trayExe()
	if err == nil && src != "" && samePath(processPath(pid), target) && sameHash(src, target) {
		return false
	}
	closeTray(pid)
	return true
}

// closeTray asks the icon's process to exit and waits for it.
func closeTray(pid uint32) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, pid)
	tray.Close(trayClass)
	if err != nil {
		time.Sleep(time.Second)
		return
	}
	defer windows.CloseHandle(h)
	if ev, _ := windows.WaitForSingleObject(h, 5000); ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(h, 1)
		_, _ = windows.WaitForSingleObject(h, 2000)
	}
}

func processPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func samePath(a, b string) bool {
	return a != "" && b != "" && strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func copyTrayExe(src, target string) error {
	if samePath(src, target) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	if err := copyIfDifferent(src, target, 0o755); err != nil {
		return err
	}
	// "Запустить netgate" in the icon's menu installs the service from this
	// copy, and the packet driver must sit next to the program.
	for _, f := range []string{"WinDivert.dll", "WinDivert64.sys"} {
		from := filepath.Join(filepath.Dir(src), f)
		if _, err := os.Stat(from); err == nil {
			_ = copyIfDifferent(from, filepath.Join(filepath.Dir(target), f), 0o644)
		}
	}
	return nil
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func setAutostart(exe, cfgPath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cmd := `"` + exe + `" tray -config "` + cfgPath + `"`
	if cur, _, err := k.GetStringValue("netgate"); err == nil && cur == cmd {
		return nil
	}
	return k.SetStringValue("netgate", cmd)
}

// afterUninstall removes what the launcher set up for this user: the icon,
// its autostart and its copies of netgate.
func afterUninstall() {
	if pid, ok := tray.Find(trayClass); ok {
		closeTray(pid)
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("netgate")
		k.Close()
	}
	if dir, err := appDir(); err == nil {
		_ = os.RemoveAll(filepath.Join(dir, "bin"))
	}
}

// logTray appends to the icon's log, for the launcher (which has no other).
func logTray(cfg *config.Config, msg string, args ...any) {
	f, err := openServiceLog(cfg.Resolve("logs/tray.log"))
	if err != nil {
		return
	}
	defer f.Close()
	slog.New(slog.NewTextHandler(f, nil)).Warn(msg, args...)
}

// ensureShortcuts points the "netgate" shortcuts on the desktop and in the
// Start menu (where Windows search finds it) at this launcher, with the
// app icon.
func ensureShortcuts(exe string) {
	if !isGUIExe(exe) {
		return // a console build would open a console window on every click
	}
	setIcon := ""
	if dir, err := appDir(); err == nil {
		ico := filepath.Join(dir, "netgate.ico")
		b, err := icon.ICO(icon.App(16), icon.App(24), icon.App(32), icon.App(48), icon.App(256))
		if err == nil && os.WriteFile(ico, b, 0o644) == nil {
			setIcon = "$s.IconLocation=" + psQuote(ico+",0") + ";"
		}
	}
	ps := `$w=New-Object -COM WScript.Shell;foreach($f in 'Desktop','Programs'){` +
		`$s=$w.CreateShortcut((Join-Path ([Environment]::GetFolderPath($f)) 'netgate.lnk'));` +
		`$s.TargetPath=` + psQuote(exe) + `;$s.WorkingDirectory=` + psQuote(filepath.Dir(exe)) + `;` +
		`$s.Description='netgate';` + setIcon + `$s.Save()}`
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
