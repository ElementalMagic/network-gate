// Package sysproxy points the operating system's proxy settings at netgate
// and restores the previous settings afterwards.
package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// The three macOS proxy kinds netgate takes over; its listener speaks both
// HTTP and SOCKS5, so all of them can point at the same port.
var kinds = []struct{ get, set, state string }{
	{"-getwebproxy", "-setwebproxy", "-setwebproxystate"},
	{"-getsecurewebproxy", "-setsecurewebproxy", "-setsecurewebproxystate"},
	{"-getsocksfirewallproxy", "-setsocksfirewallproxy", "-setsocksfirewallproxystate"},
}

type proxySetting struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
}

type serviceState struct {
	Service  string         `json:"service"`
	Settings []proxySetting `json:"settings"` // same order as kinds
}

// Enable saves the current proxy settings of every enabled network service to
// stateFile and points them at host:port.
func Enable(host string, port int, stateFile string) error {
	if _, err := os.Stat(stateFile); err == nil {
		return fmt.Errorf("%s exists: a previous run did not restore the system proxy; run `netgate sysproxy-restore` first", stateFile)
	}
	services, err := listServices()
	if err != nil {
		return err
	}
	var saved []serviceState
	for _, svc := range services {
		st := serviceState{Service: svc}
		for _, k := range kinds {
			ps, err := getProxy(k.get, svc)
			if err != nil {
				return err
			}
			st.Settings = append(st.Settings, ps)
		}
		saved = append(saved, st)
	}
	if err := writeState(stateFile, saved); err != nil {
		return err
	}
	for _, svc := range services {
		for _, k := range kinds {
			if err := networksetup(k.set, svc, host, strconv.Itoa(port)); err != nil {
				restoreErr := Restore(stateFile)
				return errors.Join(err, restoreErr)
			}
		}
	}
	return nil
}

// Restore re-applies the settings saved by Enable and removes stateFile.
func Restore(stateFile string) error {
	data, err := os.ReadFile(stateFile)
	if err != nil {
		return err
	}
	var saved []serviceState
	if err := json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("%s: %w", stateFile, err)
	}
	var errs []error
	for _, st := range saved {
		for i, k := range kinds {
			if i >= len(st.Settings) {
				break
			}
			ps := st.Settings[i]
			if ps.Enabled && ps.Server != "" {
				errs = append(errs, networksetup(k.set, st.Service, ps.Server, strconv.Itoa(ps.Port)))
			} else {
				errs = append(errs, networksetup(k.state, st.Service, "off"))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return os.Remove(stateFile)
}

func listServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, fmt.Errorf("networksetup -listallnetworkservices: %w", err)
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		// The first line is a legend; disabled services start with "*".
		if line == "" || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		services = append(services, line)
	}
	if len(services) == 0 {
		return nil, errors.New("no enabled network services found")
	}
	return services, nil
}

func getProxy(flag, svc string) (proxySetting, error) {
	out, err := exec.Command("networksetup", flag, svc).Output()
	if err != nil {
		return proxySetting{}, fmt.Errorf("networksetup %s %q: %w", flag, svc, err)
	}
	var ps proxySetting
	for _, line := range strings.Split(string(out), "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.TrimSpace(key) {
		case "Enabled":
			ps.Enabled = val == "Yes"
		case "Server":
			ps.Server = val
		case "Port":
			ps.Port, _ = strconv.Atoi(val)
		}
	}
	return ps, nil
}

func networksetup(args ...string) error {
	out, err := exec.Command("networksetup", args...).CombinedOutput()
	// networksetup prints nothing on success and may exit 0 even on failure.
	msg := strings.TrimSpace(string(out))
	if err != nil || strings.Contains(strings.ToLower(msg), "error") || strings.Contains(msg, "admin") {
		return fmt.Errorf("networksetup %s: %v %s (changing proxy settings may require sudo)", strings.Join(args, " "), err, msg)
	}
	return nil
}

func writeState(path string, s []serviceState) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
