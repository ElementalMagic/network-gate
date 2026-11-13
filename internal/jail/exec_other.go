//go:build !darwin

package jail

import (
	"errors"
	"os/exec"
)

var errUnsupported = errors.New("jail is macOS-only; on Windows use rules with apps — WinDivert sees every program")

func Command(argv []string, proxyPort int, allowLocalhost bool, localPorts []int) (*exec.Cmd, error) {
	return nil, errUnsupported
}

func Exec(argv []string, proxyPort int, allowLocalhost bool, localPorts []int) error {
	return errUnsupported
}
