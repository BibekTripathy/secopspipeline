package demo

import "time"

// NextReset returns the next instant strictly after now that is a whole
// multiple of interval since the Unix epoch, in UTC: a 6h interval resets at
// 00, 06, 12 and 18 UTC. It returns the zero time for interval <= 0.
func NextReset(now time.Time, interval time.Duration) time.Time {
	if interval <= 0 {
		return time.Time{}
	}
	step := interval.Nanoseconds()
	n := now.UnixNano()
	next := (n/step + 1) * step
	if n < 0 && n%step != 0 {
		// Go truncates toward zero; for times before 1970 that already
		// rounds up, so the next boundary is n/step*step.
		next = (n / step) * step
	}
	return time.Unix(0, next).UTC()
}
