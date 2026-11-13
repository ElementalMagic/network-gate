//go:build !darwin

// Package sysproxy points the operating system's proxy settings at netgate.
// Only macOS is supported for now; elsewhere configure the proxy manually.
package sysproxy

import "errors"

var errUnsupported = errors.New("automatic system proxy setup is only implemented for macOS; configure HTTP/SOCKS5 proxy manually")

func Enable(host string, port int, stateFile string) error { return errUnsupported }
func Restore(stateFile string) error                       { return errUnsupported }
