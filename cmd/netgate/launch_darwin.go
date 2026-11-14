package main

import (
	"fmt"
	"os/exec"
	"strings"

	"netgate/internal/config"
)

// installServiceElevated installs (or re-installs) the LaunchDaemon through
// the standard macOS administrator password dialog.
func installServiceElevated(exe, cfgPath string) error {
	cmd := shellQuote(exe) + " service install -config " + shellQuote(cfgPath)
	script := fmt.Sprintf(`do shell script %s with administrator privileges with prompt %s`,
		appleString(cmd), appleString("netgate включает защиту для всех программ. Для этого нужен пароль администратора (один раз)."))
	out, err := exec.Command("osascript", "-e", script).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "-128") {
			return fmt.Errorf("запуск отменён: без прав администратора netgate не может защищать все программы")
		}
		return fmt.Errorf("не удалось установить службу netgate: %s", msg)
	}
	return nil
}

func serviceLogHint(*config.Config) string { return "/var/log/netgate.log" }

func openBrowser(url string) error { return exec.Command("open", url).Run() }

func showError(msg string) {
	script := fmt.Sprintf(`display dialog %s with title "netgate" buttons {"OK"} default button "OK" with icon stop`, appleString(msg))
	_ = exec.Command("osascript", "-e", script).Run()
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func appleString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
