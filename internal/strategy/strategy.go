// Package strategy provides internal execution-strategy selection hooks for
// differential and property verification (REQ-verify-forced-strategies).
package strategy

import (
	"context"
	"errors"
)

// Mode identifies an execution strategy for pattern matching.
type Mode uint8

const (
	// Auto selects the fastest eligible execution strategy automatically.
	Auto Mode = iota
	// VM forces unaccelerated backtracking VM execution.
	VM
	// PrefilterVM forces prefilter-accelerated backtracking VM execution.
	PrefilterVM
	// Literal forces pure-literal search without entering the VM loop.
	Literal
)

// String returns the human-readable name of m.
func (m Mode) String() string {
	switch m {
	case Auto:
		return "Auto"
	case VM:
		return "VM"
	case PrefilterVM:
		return "PrefilterVM"
	case Literal:
		return "Literal"
	default:
		return "Unknown"
	}
}

// ErrInapplicable is returned when a forced execution strategy is ineligible
// for the compiled pattern or match configuration.
var ErrInapplicable = errors.New("pcre: forced execution strategy is inapplicable for pattern or options")

type ctxKey struct{}

type forcedCtx struct {
	context.Context
	mode Mode
}

func (c forcedCtx) Value(key any) any {
	if key == (ctxKey{}) {
		return c.mode
	}
	return c.Context.Value(key)
}

// WithForced returns a derived Context that forces matching operations to use m.
func WithForced(ctx context.Context, m Mode) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return forcedCtx{Context: ctx, mode: m}
}

// Unwrap returns the underlying context with any outer WithForced wrappers
// peeled off, and the outermost forced strategy Mode (or Auto if none is set).
func Unwrap(ctx context.Context) (context.Context, Mode) {
	if ctx == nil {
		return nil, Auto
	}
	mode := Auto
	hasMode := false
	for {
		fc, ok := ctx.(forcedCtx)
		if !ok {
			break
		}
		if !hasMode {
			mode = fc.mode
			hasMode = true
		}
		ctx = fc.Context
	}
	if !hasMode {
		if m, ok := ctx.Value(ctxKey{}).(Mode); ok {
			mode = m
		}
	}
	return ctx, mode
}

// ForcedFromContext returns the forced strategy Mode stored in ctx, or Auto if none is set.
func ForcedFromContext(ctx context.Context) Mode {
	_, mode := Unwrap(ctx)
	return mode
}
