//go:build !darwin && !windows

package service

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("service: not supported on this OS")

func Install(exe string, args []string) error { return errUnsupported }
func Uninstall() error                        { return errUnsupported }
func IsService() bool                         { return false }
func Run(run func(ctx context.Context) error) error {
	return run(context.Background())
}
