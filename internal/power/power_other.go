//go:build !darwin

package power

import (
	"context"
	"log/slog"
)

func run(context.Context, *slog.Logger, func(Event), func(error)) {}
