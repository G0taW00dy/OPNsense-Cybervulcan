package tunnel

import (
	"testing"
	"time"
)

func TestNeedsRebind(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	now := start.Add(10 * time.Minute)
	recent := now.Add(-30 * time.Second).Unix()
	old := now.Add(-5 * time.Minute).Unix()
	cases := []struct {
		name       string
		hs, tx0, t int64
		want       bool
	}{
		{"idle and old handshake is fine", old, 100, 100, false},
		{"sending with recent handshake", recent, 100, 200, false},
		{"sending with stale handshake", old, 100, 200, true},
		{"sending, never handshook, started long ago", 0, 0, 148, true},
	}
	for _, c := range cases {
		if got := needsRebind(start, now, c.hs, c.tx0, c.t); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	if needsRebind(now.Add(-5*time.Second), now, 0, 0, 148) {
		t.Error("a brand-new tunnel gets time for its first handshake")
	}
}
