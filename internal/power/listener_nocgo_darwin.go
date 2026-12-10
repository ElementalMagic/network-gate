//go:build !cgo

package power

import (
	"context"
	"errors"
)

func listen(context.Context, func(Event)) error {
	return errors.New("built without macOS power notifications (cgo disabled)")
}
