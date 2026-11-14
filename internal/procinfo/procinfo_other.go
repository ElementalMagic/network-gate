//go:build !darwin && !windows

package procinfo

import (
	"errors"
	"net/netip"
)

var errUnsupported = errors.New("procinfo: not supported on this OS")

func OwnerOf(proto string, local netip.AddrPort) (*Process, error) { return nil, errUnsupported }
func ByPID(pid int) (*Process, error)                              { return nil, errUnsupported }

func ListRunning() ([]Running, error) { return nil, errUnsupported }
