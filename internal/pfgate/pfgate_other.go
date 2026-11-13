//go:build !darwin

package pfgate

import (
	"context"
	"errors"
)

func (b *Backend) run(context.Context) error { return errors.New("pf backend is macOS-only") }
