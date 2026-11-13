//go:build !windows

package windivert

import (
	"context"
	"errors"
	"net/netip"
)

var ownerPIDFunc func(proto string, local netip.AddrPort) (int, error)

func (b *Backend) Run(context.Context) error {
	return b.fail(errors.New("windivert backend is Windows-only"))
}
