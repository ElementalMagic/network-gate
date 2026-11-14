package proxy

import "syscall"

// Winsock reports its own error codes, which do not match the POSIX-style
// syscall.ECONNREFUSED & co. on Windows.
var (
	errConnRefused error = syscall.Errno(10061) // WSAECONNREFUSED
	errHostUnreach error = syscall.Errno(10065) // WSAEHOSTUNREACH
	errNetUnreach  error = syscall.Errno(10051) // WSAENETUNREACH
)
