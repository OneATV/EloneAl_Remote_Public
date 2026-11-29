package trustedtime

import (
	"context"
	"math"
	"sync"
	"time"
)

const (
	evidenceAge = 60 * time.Second
	acquisitionMax = 5 * time.Millisecond
	stepMax = 10 * time.Millisecond
	driftDivisor = uint64(9999)
)

// An independently authenticated source must establish this interval,
// including upstream and acquisition uncertainty and <=100 ppm drift.
// Health cancellation signals source/continuity loss. No producer or
// wall-clock self-calibration is supplied by this isolated slice.
type calibration struct {
	before, after time.Time
	lower, upper uint64
	health context.Context
}

type calibratedClock struct {
	mu sync.Mutex
	ref calibration
	last time.Time
	failed bool
}

func monotonic(t time.Time) bool {
	return !t.IsZero() && t != t.Round(0)
}

func elapsed(now, old time.Time) (uint64, bool) {
	if !monotonic(now) || !monotonic(old) || now.Before(old) {
		return 0, false
	}
	return uint64(now.Sub(old)), true
}

func drift(n uint64) uint64 {
	q := n / driftDivisor
	if n % driftDivisor != 0 { q++ }
	return q
}

func newCalibratedClock(ref calibration) (*calibratedClock, error) {
	span, ok := elapsed(ref.after, ref.before)
	if !ok || span > uint64(acquisitionMax) || ref.health == nil ||
		ref.health.Err() != nil || ref.lower == 0 || ref.upper < ref.lower ||
		ref.upper-ref.lower > 2*maxError ||
		ref.upper > uint64(math.MaxInt64)-maxError-maxRTT-2*uint64(evidenceAge) {
		return nil, errDenied
	}
	c := &calibratedClock{ref: ref, last: ref.before}
	if _, err := c.sample(); err != nil { return nil, err }
	return c, nil
}

func (c *calibratedClock) sample() (observation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sampleLocked(time.Now())
}

func (c *calibratedClock) sampleLocked(now time.Time) (at observation, err error) {
	defer func() { if err != nil { c.failed = true } }()
	if c.failed || c.ref.health.Err() != nil {
		return observation{}, errDenied
	}
	age, ok := elapsed(now, c.ref.before)
	short, ok2 := elapsed(now, c.ref.after)
	delta, ok3 := elapsed(now, c.last)
	if !ok || !ok2 || !ok3 || age >= uint64(evidenceAge) {
		return observation{}, errDenied
	}
	// Compare server wall change to monotonic change. Wall time alone
	// is not an independent reference. Endpoints have a different policy.
	wallDelta := now.Round(0).Sub(c.last.Round(0))
	if wallDelta < 0 || uint64(wallDelta) > delta+uint64(stepMax) ||
		delta > uint64(wallDelta)+uint64(stepMax) {
		return observation{}, errDenied
	}
	d := drift(age)
	loAdvance := uint64(0)
	if short > d { loAdvance = short-d }
	lower := c.ref.lower+loAdvance
	upper := c.ref.upper+age+d
	if now.Before(time.Unix(0,0)) || now.After(time.Unix(0,math.MaxInt64)) {
		return observation{}, errDenied
	}
	wall := uint64(now.UnixNano())
	if wall < lower || wall > upper { return observation{}, errDenied }
	e := max(wall-lower, upper-wall)
	if e == 0 || e > maxError || wall <= e ||
		wall > uint64(math.MaxInt64)-maxError-maxRTT {
		return observation{}, errDenied
	}
	if c.ref.health.Err() != nil { return observation{}, errDenied }
	c.last = now
	return observation{unixNanos:wall,errorNanos:e}, nil
}
