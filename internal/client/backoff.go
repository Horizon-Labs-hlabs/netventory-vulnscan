package client

import (
	"context"
	"math/rand/v2"
	"time"
)

// Backoff computes exponential delays with full jitter.
type Backoff struct {
	Min, Max time.Duration
}

// Next returns the delay before retry number attempt (0-based): a random
// value in [d/2, d] where d = min(Max, Min*2^attempt).
func (b Backoff) Next(attempt int) time.Duration {
	d := b.Min
	for i := 0; i < attempt && d < b.Max; i++ {
		d *= 2
	}
	if d > b.Max {
		d = b.Max
	}
	if d <= 0 {
		return 0
	}
	half := d / 2
	return half + rand.N(half+1) //nolint:gosec // jitter, not security relevant
}

// Jitter returns d ± up to frac*d.
func Jitter(d time.Duration, frac float64) time.Duration {
	if d <= 0 || frac <= 0 {
		return d
	}
	span := time.Duration(float64(d) * frac)
	if span <= 0 {
		return d
	}
	return d - span + rand.N(2*span+1) //nolint:gosec // jitter, not security relevant
}

// Sleep waits for d or until ctx is done; it reports whether d elapsed.
func Sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
