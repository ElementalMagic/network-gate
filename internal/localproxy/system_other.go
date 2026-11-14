//go:build !windows

package localproxy

// System returns the local proxies in the system proxy settings. Only
// Windows is supported; elsewhere it returns none.
func System() ([]Proxy, error) { return nil, nil }
