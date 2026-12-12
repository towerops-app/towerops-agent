// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

// swapProcessMetrics isolates schedule-lag samples without replacing the
// process-wide pointer that background ping callbacks may still be using.
func swapProcessMetrics(t *testing.T) *agentMetrics {
	t.Helper()
	metrics := processMetrics
	metrics.scheduleLagMu.Lock()
	oldLag := append([]uint64(nil), metrics.scheduleLag...)
	oldPos, oldFull := metrics.scheduleLagPos, metrics.scheduleLagFull
	metrics.scheduleLag = nil
	metrics.scheduleLagPos = 0
	metrics.scheduleLagFull = false
	metrics.scheduleLagMu.Unlock()
	t.Cleanup(func() {
		metrics.scheduleLagMu.Lock()
		metrics.scheduleLag = oldLag
		metrics.scheduleLagPos = oldPos
		metrics.scheduleLagFull = oldFull
		metrics.scheduleLagMu.Unlock()
	})
	return metrics
}

// Issue 201: the lag sample is taken where the executor starts, so the time
// a submission spends queued behind saturated pool workers is visible. A
// sample taken at scheduler wake-up (the old behavior) or at submission
// would be near zero here.
func TestScheduleLagSampledAtExecutorStart(t *testing.T) {
	m := swapProcessMetrics(t)
	p := testPools(t)
	out := testQueue()

	// Occupy every check worker with a task that parks until released.
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	for range 4 {
		if !p.checks.submit(context.Background(), func() {
			started <- struct{}{}
			<-release
		}) {
			t.Fatal("blocking task rejected")
		}
	}
	for range 4 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("blocking task did not start")
		}
	}

	done := make(chan struct{})
	planned := time.Now()
	if !submitCheck(context.Background(), &pb.Check{Id: "lag-check", CheckType: "unknown"}, p, out, func() { close(done) }, false, planned) {
		t.Fatal("queued check rejected")
	}

	// Hold the workers long enough that the queue wait dominates any
	// scheduler wake-up delay, then release.
	time.Sleep(250 * time.Millisecond)
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("check did not complete")
	}

	lag, ok := m.scheduleLagP95()
	if !ok {
		t.Fatal("no schedule lag sample recorded")
	}
	if lag < 150 {
		t.Errorf("schedule lag = %dms, want the queue wait of at least 150ms", lag)
	}
	if lag > 5000 {
		t.Errorf("schedule lag = %dms, unexpectedly large", lag)
	}
}

// Issue 201: a tick skipped because the previous phase is still running
// records one lag sample of one interval, so a persistently saturated job
// does not look perfectly on time.
func TestScheduleLagSkipRecordsOneInterval(t *testing.T) {
	m := swapProcessMetrics(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := newPhaseClock(time.Now())
	s := newRecurringScheduler(ctx, clock)
	defer s.cancelAll()

	release := make(chan struct{})
	submitted := make(chan struct{}, 8)
	interval := time.Minute
	spec := scheduleSpec{
		id:       "lag-skip",
		interval: interval,
		submit: func(ctx context.Context, planned time.Time, done func()) bool {
			submitted <- struct{}{}
			go func() {
				<-release
				done()
			}()
			return true
		},
	}
	s.replace(&s.jobs, []scheduleSpec{spec})

	first := nextPhaseTimer(t, clock)
	firePhaseTimer(t, first)
	<-submitted

	// The first tick is still pinned when the second phase fires: the skip
	// records a sample of one interval.
	second := nextPhaseTimer(t, clock)
	firePhaseTimer(t, second)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if lag, ok := m.scheduleLagP95(); ok {
			if want := uint64(interval.Milliseconds()); lag != want {
				t.Fatalf("skip lag sample = %dms, want one interval (%dms)", lag, want)
			}
			close(release)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("skipped tick recorded no lag sample")
}
