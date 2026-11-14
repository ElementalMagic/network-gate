package main

import (
	"fmt"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"

	"netgate/internal/config"
)

// installServiceElevated re-runs this executable with "service install"
// through the UAC prompt. The caller then waits for the web UI to come up.
func installServiceElevated(exe, cfgPath string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(`service install -config "` + cfgPath + `"`)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err := windows.ShellExecute(0, verb, file, args, dir, windows.SW_HIDE); err != nil {
		if err == windows.ERROR_CANCELLED {
			return fmt.Errorf("запуск отменён: без прав администратора netgate не может защищать все программы")
		}
		return fmt.Errorf("не удалось запустить установку службы: %w", err)
	}
	return nil
}

func serviceLogHint(cfg *config.Config) string { return cfg.Resolve("logs/netgate.log") }

func openBrowser(url string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Run()
}

func showError(msg string) {
	text, _ := windows.UTF16PtrFromString(msg)
	title, _ := windows.UTF16PtrFromString("netgate")
	windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR)
}
