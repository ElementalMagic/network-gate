//go:build !windows

package main

import (
	"errors"

	"netgate/internal/config"
)

// The icon in the notification area is implemented for Windows; on macOS
// Netgate.app opens the web UI.

func cmdTray([]string) error {
	return errors.New("the tray icon is implemented for Windows only")
}

func startTray(*config.Config, string, bool) {}
func stopOtherTray(string) bool              { return false }
func ensureShortcuts(string)                 {}
func afterUninstall()                        {}
