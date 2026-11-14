//go:build !windows

package proxy

import "syscall"

var (
	errConnRefused error = syscall.ECONNREFUSED
	errHostUnreach error = syscall.EHOSTUNREACH
	errNetUnreach  error = syscall.ENETUNREACH
)
