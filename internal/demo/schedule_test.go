package demo

import (
	"testing"
	"time"
)

func TestNextReset(t *testing.T) {
	utc := func(h, m, s int) time.Time { return time.Date(2026, 3, 10, h, m, s, 0, time.UTC) }
	zone := time.FixedZone("x", 5*3600+1800)
	tests := []struct {
		name     string
		now      time.Time
		interval time.Duration
		want     time.Time
	}{
		{"6h mid-interval", utc(7, 30, 0), 6 * time.Hour, utc(12, 0, 0)},
		{"6h just before boundary", utc(11, 59, 59), 6 * time.Hour, utc(12, 0, 0)},
		{"6h exactly on boundary goes to the next", utc(12, 0, 0), 6 * time.Hour, utc(18, 0, 0)},
		{"6h after last of the day", utc(18, 0, 1), 6 * time.Hour, time.Date(2026, 3, 11, 0, 0, 0, 0, time.UTC)},
		{"1h", utc(7, 30, 0), time.Hour, utc(8, 0, 0)},
		{"1h on boundary", utc(8, 0, 0), time.Hour, utc(9, 0, 0)},
		{"non-UTC input", time.Date(2026, 3, 10, 12, 0, 0, 0, zone), 6 * time.Hour, utc(12, 0, 0)}, // 06:30Z
		{"non-UTC input on boundary", utc(6, 0, 0).In(zone), 6 * time.Hour, utc(12, 0, 0)},
		{"before the epoch", time.Date(1969, 12, 31, 23, 0, 0, 0, time.UTC), time.Hour, time.Unix(0, 0).UTC()},
		{"zero interval", utc(1, 0, 0), 0, time.Time{}},
		{"negative interval", utc(1, 0, 0), -time.Hour, time.Time{}},
	}
	for _, tt := range tests {
		got := NextReset(tt.now, tt.interval)
		if !got.Equal(tt.want) {
			t.Errorf("%s: NextReset = %v, want %v", tt.name, got, tt.want)
		}
		if !tt.want.IsZero() && got.Location() != time.UTC {
			t.Errorf("%s: result not in UTC: %v", tt.name, got.Location())
		}
	}
}
