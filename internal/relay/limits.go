package relay

import (
	"context"
	"time"
)

// limiter is a token bucket allowing a burst of one second of traffic.
type limiter struct {
	rate   float64
	tokens float64
	last   time.Time
}

func newLimiter(bytesPerSec int) *limiter {
	return &limiter{rate: float64(bytesPerSec), tokens: float64(bytesPerSec), last: time.Now()}
}

// wait consumes n tokens, sleeping while the bucket is in debt.
func (l *limiter) wait(ctx context.Context, n int) error {
	now := time.Now()
	l.tokens += now.Sub(l.last).Seconds() * l.rate
	if l.tokens > l.rate {
		l.tokens = l.rate
	}
	l.last = now
	l.tokens -= float64(n)
	if l.tokens >= 0 {
		return nil
	}
	d := time.Duration(-l.tokens / l.rate * float64(time.Second))
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
