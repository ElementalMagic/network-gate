//go:build !darwin && !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"netgate/internal/config"
)

func installServiceElevated(exe, cfgPath string) error {
	return errors.New("start the daemon with `sudo netgate run`; one-click launch is implemented for macOS and Windows")
}

func serviceLogHint(*config.Config) string { return "stderr of `netgate run`" }

func openBrowser(url string) error { return exec.Command("xdg-open", url).Run() }

func showError(msg string) { fmt.Fprintln(os.Stderr, "netgate:", msg) }
