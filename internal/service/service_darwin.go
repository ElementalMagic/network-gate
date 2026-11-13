package service

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
)

const (
	label     = "com.netgate.daemon"
	plistPath = "/Library/LaunchDaemons/" + label + ".plist"
	logPath   = "/var/log/netgate.log"
	envMarker = "NETGATE_SERVICE"
)

// Install writes a LaunchDaemon (runs as root at boot, restarted if it exits)
// and loads it.
func Install(exe string, args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("service install needs root: run it with sudo")
	}
	var progArgs strings.Builder
	for _, a := range append([]string{exe}, args...) {
		progArgs.WriteString("\t\t<string>")
		xml.EscapeText(&progArgs, []byte(a))
		progArgs.WriteString("</string>\n")
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>%s</key>
		<string>launchd</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, label, progArgs.String(), envMarker, logPath, logPath)

	_ = exec.Command("launchctl", "bootout", "system/"+label).Run() // replace a previous install
	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Uninstall stops the daemon and removes its plist.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("service uninstall needs root: run it with sudo")
	}
	out, err := exec.Command("launchctl", "bootout", "system/"+label).CombinedOutput()
	if rmErr := os.Remove(plistPath); rmErr != nil && !os.IsNotExist(rmErr) {
		return rmErr
	}
	if err != nil && !strings.Contains(string(out), "No such process") && !strings.Contains(string(out), "Could not find") {
		return fmt.Errorf("launchctl bootout: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func IsService() bool { return os.Getenv(envMarker) == "launchd" }

// Run runs under launchd, which stops daemons with SIGTERM.
func Run(run func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
