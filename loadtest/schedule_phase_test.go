// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package loadtest

import (
	"hash/fnv"
	"testing"
	"time"
)

// TestScenarioSchedulePhasePreEpoch covers issue #159: for instants before
// 1970 the phase must still be the latest planned tick at or before now.
func TestScenarioSchedulePhasePreEpoch(t *testing.T) {
	check := func(id string, interval time.Duration, nanos int64) {
		t.Helper()
		now := time.Unix(0, nanos)
		got := ScenarioSchedulePhase(id, interval, now).UnixNano()
		if got > nanos {
			t.Fatalf("%q/%d at %d: phase %d is after now", id, interval, nanos, got)
		}
		if got <= nanos-int64(interval) {
			t.Fatalf("%q/%d at %d: phase %d is a full interval or more before now", id, interval, nanos, got)
		}
		hash := fnv.New64a()
		_, _ = hash.Write([]byte(id))
		phase := int64(hash.Sum64() % uint64(interval))
		if r := (got - phase) % int64(interval); r != 0 {
			t.Fatalf("%q/%d at %d: phase %d is off the schedule grid", id, interval, nanos, got)
		}
	}

	// Exhaustive small sweep across the epoch, which includes the issue's
	// counterexample shape (now = -2ns returning -1ns).
	for _, id := range []string{"", "job-a", "job-b"} {
		for interval := time.Duration(1); interval <= 16; interval++ {
			for nanos := int64(-64); nanos <= 64; nanos++ {
				check(id, interval, nanos)
			}
		}
	}
	check("job-c", time.Minute, -int64(90*time.Second))
	check("job-c", time.Hour, -int64(1000*time.Hour)+7)
	check("job-c", time.Hour, int64(1000*time.Hour)+7)
}
