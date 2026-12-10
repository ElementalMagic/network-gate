// Package power reports system sleep and wake transitions.
package power

import (
	"context"
	"log/slog"
)

type Event uint8

const (
	Sleep Event = iota + 1
	DarkWake
	FullWake
	// Wake is a kernel resume for which the display state is unknown.
	Wake
)

// Run delivers transitions in order. On macOS the sleep callback finishes
// before the power notification is acknowledged. available reports successful
// registration (nil), then a failure if the listener falls back.
func Run(ctx context.Context, log *slog.Logger, notify func(Event), available func(error)) {
	run(ctx, log, notify, available)
}
