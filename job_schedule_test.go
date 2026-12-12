// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
)

type manualScheduleClock struct {
	requests chan manualTimerRequest
}

type manualTimerRequest struct {
	interval time.Duration
	timer    *manualScheduleTimer
}

type manualScheduleTimer struct {
	ch      chan time.Time
	stopped chan struct{}
	stop    sync.Once
}

func newManualScheduleClock() *manualScheduleClock {
	return &manualScheduleClock{requests: make(chan manualTimerRequest, 32)}
}

func (c *manualScheduleClock) NewTimer(interval time.Duration) scheduleTimer {
	timer := &manualScheduleTimer{ch: make(chan time.Time), stopped: make(chan struct{})}
	c.requests <- manualTimerRequest{interval: interval, timer: timer}
	return timer
}

func (t *manualScheduleTimer) C() <-chan time.Time { return t.ch }
func (t *manualScheduleTimer) Stop() bool {
	t.stop.Do(func() { close(t.stopped) })
	return true
}

type manualWallScheduleClock struct {
	*manualScheduleClock
	now time.Time
}

func (c *manualWallScheduleClock) Now() time.Time { return c.now }

type scheduleInvocation struct {
	ctx  context.Context
	done chan struct{}
}

func nextInvocation(t *testing.T, runs <-chan scheduleInvocation) scheduleInvocation {
	t.Helper()
	select {
	case run := <-runs:
		return run
	case <-time.After(time.Second):
		t.Fatal("scheduler did not submit work")
		return scheduleInvocation{}
	}
}

func nextManualTimer(t *testing.T, clock *manualScheduleClock) manualTimerRequest {
	t.Helper()
	select {
	case request := <-clock.requests:
		return request
	case <-time.After(time.Second):
		t.Fatal("scheduler did not create timer")
		return manualTimerRequest{}
	}
}

func fireManualTimer(t *testing.T, timer *manualScheduleTimer) {
	t.Helper()
	select {
	case timer.ch <- time.Time{}:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not receive timer tick")
	}
}

// fireFirstTickDelay releases a new entry's staggered first tick and verifies
// the delay stays below both the entry's interval and the stagger cap.
func fireFirstTickDelay(t *testing.T, clock *manualScheduleClock, interval time.Duration) {
	t.Helper()
	timer := nextManualTimer(t, clock)
	if window := min(interval, maxFirstTickDelay); timer.interval <= 0 || timer.interval >= window {
		t.Fatalf("first tick delay = %s, want within [0, %s)", timer.interval, window)
	}
	fireManualTimer(t, timer.timer)
}

func assertNoInvocation(t *testing.T, runs <-chan scheduleInvocation) {
	t.Helper()
	select {
	case <-runs:
		t.Fatal("scheduler submitted overlapping or unchanged work")
	default:
	}
}

func testScheduleSpec(id, value string, interval time.Duration, runs chan<- scheduleInvocation) scheduleSpec {
	return scheduleSpec{
		id:       id,
		interval: interval,
		payload:  &pb.Check{Id: id, CheckType: value},
		submit: func(ctx context.Context, planned time.Time, done func()) bool {
			if ctx.Err() != nil {
				return false
			}
			completion := make(chan struct{})
			runs <- scheduleInvocation{ctx: ctx, done: completion}
			go func() {
				select {
				case <-completion:
					done()
				case <-ctx.Done():
					<-completion

					done()
				}
			}()
			return true
		},
	}
}
func TestSplitRecurringJobsUsesIntervalSignal(t *testing.T) {
	jobs := []*pb.AgentJob{
		{JobId: "discover:device-1", JobType: pb.JobType_DISCOVER, IntervalSeconds: 60},
		{JobId: "poll:device-1", JobType: pb.JobType_POLL, IntervalSeconds: 60},
		{JobId: "mikrotik:device-1", JobType: pb.JobType_MIKROTIK, IntervalSeconds: 60},
		{JobId: "ping:device-1", JobType: pb.JobType_PING, IntervalSeconds: 60},
		{JobId: "future:device-1", JobType: pb.JobType_CREDENTIAL_PROBE, IntervalSeconds: 60},
		{JobId: "poll-with-new-prefix", JobType: pb.JobType_POLL},
		{JobId: "credential:test", JobType: pb.JobType_CREDENTIAL_PROBE},
		nil,
	}

	recurring, oneShot := splitRecurringJobs(jobs)
	if got := jobIDs(recurring); !slices.Equal(got, []string{
		"discover:device-1",
		"poll:device-1",
		"mikrotik:device-1",
		"ping:device-1",
		"future:device-1",
	}) {
		t.Fatalf("recurring job IDs = %v", got)
	}
	if got := jobIDs(oneShot); !slices.Equal(got, []string{
		"poll-with-new-prefix",
		"credential:test",
	}) {
		t.Fatalf("one-shot job IDs = %v", got)
	}
}

func jobIDs(jobs []*pb.AgentJob) []string {
	ids := make([]string, len(jobs))
	for i, job := range jobs {
		ids[i] = job.JobId
	}
	return ids
}

func TestRecurringSchedulerRejectsInvalidAndPostDisconnectAssignments(t *testing.T) {
	scheduler := newRecurringScheduler(context.Background(), newManualScheduleClock())
	scheduler.replaceJobs([]*pb.AgentJob{
		nil,
		{JobType: pb.JobType_POLL},
	}, nil, nil)
	scheduler.replaceChecks([]*pb.Check{
		nil,
		{CheckType: "http"},
	}, nil, nil)
	if len(scheduler.jobs) != 0 || len(scheduler.checks) != 0 {
		t.Fatal("scheduler retained assignment without a stable ID")
	}

	scheduler.cancelAll()
	scheduler.replaceJobs([]*pb.AgentJob{{
		JobId:   "poll:device-1",
		JobType: pb.JobType_POLL,
	}}, nil, nil)
	if len(scheduler.jobs) != 0 {
		t.Fatal("disconnected scheduler accepted a new assignment")
	}
	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerIntervalAndNonOverlap(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 4)

	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("job-1", "first", 17*time.Second, runs),
	})
	assertNoInvocation(t, runs)
	fireFirstTickDelay(t, clock, 17*time.Second)
	first := nextInvocation(t, runs)
	timer := nextManualTimer(t, clock)
	if timer.interval != 17*time.Second {
		t.Fatalf("timer interval = %s, want 17s", timer.interval)
	}

	// Finish before the next phase, then wait for the timer the scheduler
	// creates only after it has observed the finished marker.
	close(first.done)
	timer = nextManualTimer(t, clock)
	fireManualTimer(t, timer.timer)

	second := nextInvocation(t, runs)
	_ = nextManualTimer(t, clock)
	close(second.done)
	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerReplacementAndRemoval(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 4)

	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("job-1", "old", time.Minute, runs),
	})
	fireFirstTickDelay(t, clock, time.Minute)
	oldRun := nextInvocation(t, runs)
	_ = nextManualTimer(t, clock)

	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("job-1", "intermediate", time.Minute, runs),
	})
	intermediate := scheduler.jobs["job-1"]
	select {
	case <-oldRun.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("replacement did not cancel old assignment")
	}
	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("job-1", "new", time.Minute, runs),
	})
	assertNoInvocation(t, runs)

	// The executor barrier waits for the active tick: the intermediate entry
	// cannot report stopped until the old tick has released the assignment.
	close(oldRun.done)
	select {
	case <-intermediate.stopped:
	case <-time.After(time.Second):
		t.Fatal("superseded replacement did not stop after the old tick")
	}

	// A changed assignment skips the first-tick stagger.
	newRun := nextInvocation(t, runs)
	_ = nextManualTimer(t, clock)
	entry := scheduler.jobs["job-1"]
	scheduler.replace(&scheduler.jobs, nil)
	select {
	case <-newRun.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("removal did not cancel assignment")
	}
	close(newRun.done)
	select {
	case <-entry.stopped:
	case <-time.After(time.Second):
		t.Fatal("removed assignment did not stop")
	}
	assertNoInvocation(t, runs)

	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerRemovalAndReaddition(t *testing.T) {
	for _, groupName := range []string{"jobs", "checks"} {
		for _, replaceFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replace=%t", groupName, replaceFirst), func(t *testing.T) {
				clock := newManualScheduleClock()
				scheduler := newRecurringScheduler(context.Background(), clock)
				t.Cleanup(func() { scheduler.cancelAll(); scheduler.wait(time.Second) })
				group := &scheduler.jobs
				if groupName == "checks" {
					group = &scheduler.checks
				}
				runs := make(chan scheduleInvocation, 4)
				scheduler.replace(group, []scheduleSpec{testScheduleSpec("same-id", "old", time.Minute, runs)})
				fireFirstTickDelay(t, clock, time.Minute)
				oldRun := nextInvocation(t, runs)
				released := false
				defer func() {
					if !released {
						close(oldRun.done)
					}
				}()
				_ = nextManualTimer(t, clock)
				if replaceFirst {
					scheduler.replace(group, []scheduleSpec{testScheduleSpec("same-id", "intermediate", time.Minute, runs)})
				}
				scheduler.replace(group, nil)
				scheduler.replace(group, []scheduleSpec{testScheduleSpec("same-id", "new", time.Minute, runs)})
				// Remove and re-add again while the replacement is still waiting.
				scheduler.replace(group, nil)
				scheduler.replace(group, []scheduleSpec{testScheduleSpec("same-id", "newest", time.Minute, runs)})
				select {
				case <-clock.requests:
					t.Fatal("re-added assignment started its timer before removed execution completed")
				case <-time.After(50 * time.Millisecond):
				}
				// Release the original execution, then the re-added entry's stagger.
				close(oldRun.done)
				released = true
				fireFirstTickDelay(t, clock, time.Minute)
				newRun := nextInvocation(t, runs)
				close(newRun.done)
			})
		}
	}
}

func TestRecurringSchedulerRetirementCleanupAndGroupIsolation(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	t.Cleanup(func() { scheduler.cancelAll(); scheduler.wait(time.Second) })
	runs := make(chan scheduleInvocation, 4)
	spec := testScheduleSpec("same-id", "old", time.Minute, runs)
	scheduler.replace(&scheduler.jobs, []scheduleSpec{spec})
	fireFirstTickDelay(t, clock, time.Minute)
	jobRun := nextInvocation(t, runs)
	jobReleased := false
	defer func() {
		if !jobReleased {
			close(jobRun.done)
		}
	}()
	_ = nextManualTimer(t, clock)
	scheduler.replace(&scheduler.jobs, nil)

	// A check with the same ID has its own inventory and must not wait for
	// a retiring device job.
	scheduler.replace(&scheduler.checks, []scheduleSpec{spec})
	fireFirstTickDelay(t, clock, time.Minute)
	checkRun := nextInvocation(t, runs)
	defer close(checkRun.done)
	_ = nextManualTimer(t, clock)
	scheduler.replace(&scheduler.checks, nil)
	close(jobRun.done)
	jobReleased = true
	checkRun.done <- struct{}{}
	if !scheduler.wait(time.Second) {
		t.Fatal("retiring entries did not finish")
	}
	scheduler.mu.Lock()
	defer scheduler.mu.Unlock()
	if len(scheduler.retiringJobs) != 0 || len(scheduler.retiringChecks) != 0 {
		t.Fatal("completed assignments retained retirement barriers")
	}
}

func TestRecurringSchedulerPreservesUnchangedAssignment(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 4)
	spec := testScheduleSpec("job-1", "same", time.Minute, runs)

	scheduler.replace(&scheduler.jobs, []scheduleSpec{spec})
	fireFirstTickDelay(t, clock, time.Minute)
	first := nextInvocation(t, runs)
	timer := nextManualTimer(t, clock)
	entry := scheduler.jobs["job-1"]

	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("job-1", "same", time.Minute, runs),
	})
	if scheduler.jobs["job-1"] != entry {
		t.Fatal("unchanged assignment was replaced")
	}
	assertNoInvocation(t, runs)

	close(first.done)
	timer = nextManualTimer(t, clock)
	fireManualTimer(t, timer.timer)
	second := nextInvocation(t, runs)
	close(second.done)
	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerReconnectStartsEmpty(t *testing.T) {
	clock := newManualScheduleClock()
	firstSession := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 4)
	firstSession.replace(&firstSession.jobs, []scheduleSpec{
		testScheduleSpec("job-1", "credential-bearing", time.Minute, runs),
	})
	fireFirstTickDelay(t, clock, time.Minute)
	run := nextInvocation(t, runs)
	_ = nextManualTimer(t, clock)

	firstSession.cancelAll()
	select {
	case <-run.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("disconnect did not cancel assignment")
	}
	close(run.done)
	if !firstSession.wait(time.Second) {
		t.Fatal("disconnected scheduler did not stop")
	}
	if len(firstSession.jobs) != 0 || len(firstSession.checks) != 0 {
		t.Fatal("disconnected scheduler retained assignment inventory")
	}

	secondSession := newRecurringScheduler(context.Background(), newManualScheduleClock())
	assertNoInvocation(t, runs)
	secondSession.cancelAll()
	if !secondSession.wait(time.Second) {
		t.Fatal("replacement session scheduler did not stop")
	}
}

func TestRecurringSchedulerWaitsForPoolCapacity(t *testing.T) {
	clock := newManualScheduleClock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := newWorkerPool(1)
	release := make(chan struct{})
	fillWorkerPool(t, pool, release)

	started := make(chan struct{})
	scheduler := newRecurringScheduler(ctx, clock)
	scheduler.replace(&scheduler.jobs, []scheduleSpec{{
		id:       "job-1",
		interval: 29 * time.Second,
		payload:  &pb.AgentJob{JobId: "job-1"},
		submit: func(ctx context.Context, planned time.Time, done func()) bool {
			return pool.submitWait(ctx, func() {
				close(started)
				done()
			})
		},
	}})

	fireFirstTickDelay(t, clock, 29*time.Second)

	// The interval timer is created before the submission blocks in the queue,
	// so queue-wait time does not extend the period between dispatches.
	if timer := nextManualTimer(t, clock); timer.interval != 29*time.Second {
		t.Fatalf("job timer interval = %s, want 29s", timer.interval)
	}
	select {
	case <-started:
		t.Fatal("scheduled task bypassed full queue")
	case <-time.After(20 * time.Millisecond):
	}

	close(release)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("scheduled task did not start after capacity opened")
	}

	scheduler.cancelAll()
	pool.stop()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerUsesCheckInterval(t *testing.T) {
	clock := newManualScheduleClock()
	pools := &jobPools{checks: newWorkerPool(1), notices: make(chan outbound, 1)}
	scheduler := newRecurringScheduler(context.Background(), clock)
	scheduler.replaceChecks([]*pb.Check{{
		Id:              "check-1",
		IntervalSeconds: 47,
	}}, pools, testQueue())
	fireFirstTickDelay(t, clock, 47*time.Second)

	if timer := nextManualTimer(t, clock); timer.interval != 47*time.Second {
		t.Fatalf("check timer interval = %s, want 47s", timer.interval)
	}

	scheduler.cancelAll()
	pools.checks.stop()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerWaitHonorsTimeout(t *testing.T) {
	scheduler := newRecurringScheduler(context.Background(), realScheduleClock{})
	scheduler.wg.Add(1)
	if scheduler.wait(time.Millisecond) {
		t.Fatal("scheduler wait succeeded while work was still active")
	}
	scheduler.wg.Done()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler wait did not observe completed work")
	}
}

func fillWorkerPool(t *testing.T, pool *workerPool, release <-chan struct{}) {
	t.Helper()
	started := make(chan struct{})
	if !pool.submit(context.Background(), func() { close(started); <-release }) {
		t.Fatal("worker pool rejected initial blocker")
	}
	<-started
	for range cap(pool.tasks) {
		if !pool.submit(context.Background(), func() { <-release }) {
			t.Fatal("worker pool rejected task before queue filled")
		}
	}
}

func TestFirstTickDelay(t *testing.T) {
	for _, iv := range []time.Duration{time.Second, 17 * time.Second, time.Hour} {
		for _, id := range []string{"poll:device-1", "ping:device-2", "check-1"} {
			delay := firstTickDelay(id, iv)
			if delay < 0 || delay >= iv {
				t.Fatalf("firstTickDelay(%q, %s) = %s, want within [0, %s)", id, iv, delay, iv)
			}
			if again := firstTickDelay(id, iv); again != delay {
				t.Fatalf("firstTickDelay(%q, %s) not deterministic: %s then %s", id, iv, delay, again)
			}
		}
	}

	// Distinct jobs spread across the interval rather than clustering on a
	// single reconnect-synchronized tick.
	offsets := make(map[time.Duration]bool)
	for i := range 64 {
		offsets[firstTickDelay(fmt.Sprintf("poll:device-%d", i), time.Minute)] = true
	}
	if len(offsets) < 8 {
		t.Fatalf("first tick delays collapsed to %d distinct offsets", len(offsets))
	}

	// Long intervals are capped so an entry restarted by every reconnect still
	// fires well within a session instead of up to a full interval later.
	for _, iv := range []time.Duration{time.Hour, 24 * time.Hour} {
		for i := range 64 {
			id := fmt.Sprintf("mikrotik:device-%d", i)
			if delay := firstTickDelay(id, iv); delay < 0 || delay >= maxFirstTickDelay {
				t.Fatalf("firstTickDelay(%q, %s) = %s, want within [0, %s)", id, iv, delay, maxFirstTickDelay)
			}
		}
	}

	// Non-interval entries are never delayed.
	if delay := firstTickDelay("job-1", 0); delay != 0 {
		t.Fatalf("firstTickDelay with zero interval = %s, want 0", delay)
	}
}

func TestPayloadFingerprintUnmarshalable(t *testing.T) {
	// Invalid UTF-8 in a string field makes proto.Marshal fail; the entry is
	// then treated as always-changed rather than crashing replace.
	if got := payloadFingerprint(&pb.AgentJob{JobId: string([]byte{0xff})}); got != nil {
		t.Fatalf("fingerprint = %x, want nil for unmarshalable payload", got)
	}
	if payloadFingerprint(&pb.AgentJob{JobId: "ok"}) == nil {
		t.Fatal("fingerprint nil for a valid payload")
	}
}

// Regression: an hourly job on an agent that reconnects more often than its
// hash offset must still run every session. Each reconnect builds a fresh
// scheduler, so the first tick has to land within the capped stagger window.
func TestRecurringSchedulerLongIntervalRunsEachReconnect(t *testing.T) {
	for session := range 3 {
		clock := newManualScheduleClock()
		scheduler := newRecurringScheduler(context.Background(), clock)
		runs := make(chan scheduleInvocation, 2)
		scheduler.replace(&scheduler.checks, []scheduleSpec{
			testScheduleSpec("ssl:example.com", "ssl", time.Hour, runs),
		})

		var delay time.Duration
		select {
		case run := <-runs:
			// Zero offset: dispatched without a stagger timer.
			close(run.done)
		case timer := <-clock.requests:
			delay = timer.interval
			if delay >= maxFirstTickDelay {
				t.Fatalf("session %d: first tick delay = %s, want below %s", session, delay, maxFirstTickDelay)
			}
			fireManualTimer(t, timer.timer)
			close(nextInvocation(t, runs).done)
		case <-time.After(time.Second):
			t.Fatalf("session %d: scheduler neither ran nor staggered the job", session)
		}

		scheduler.cancelAll()
		if !scheduler.wait(time.Second) {
			t.Fatalf("session %d: scheduler did not stop", session)
		}
	}
}

// Regression: an operator fixing a daily MikroTik poll's credentials replaces
// the assignment in place, and the new payload must run promptly rather than
// wait out a hash offset of up to a day.
func TestRecurringSchedulerChangedPayloadRunsImmediately(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 2)

	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("mikrotik:device-1", "bad-credentials", 24*time.Hour, runs),
	})
	fireFirstTickDelay(t, clock, 24*time.Hour)
	first := nextInvocation(t, runs)
	if timer := nextManualTimer(t, clock); timer.interval != 24*time.Hour {
		t.Fatalf("timer interval = %s, want 24h", timer.interval)
	}
	close(first.done)

	scheduler.replace(&scheduler.jobs, []scheduleSpec{
		testScheduleSpec("mikrotik:device-1", "fixed-credentials", 24*time.Hour, runs),
	})
	fixed := nextInvocation(t, runs)
	// The next timer is the 24h interval, not a first-tick stagger.
	if timer := nextManualTimer(t, clock); timer.interval != 24*time.Hour {
		t.Fatalf("changed assignment created %s timer, want 24h interval with no stagger", timer.interval)
	}
	close(fixed.done)

	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerServiceCheckRetryAndRecoveryCadence(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 8)
	check := &pb.Check{
		Id:                   "check-daily",
		CheckType:            "http",
		IntervalSeconds:      86400,
		RetryIntervalSeconds: 60,
		MaxCheckAttempts:     3,
		RecoveryAttempts:     2,
	}
	state := &checkRetryState{}
	spec := testScheduleSpec(check.Id, check.CheckType, 24*time.Hour, runs)
	spec.payload = check
	spec.checkState = state

	scheduler.replace(&scheduler.checks, []scheduleSpec{spec})
	fireFirstTickDelay(t, clock, 24*time.Hour)

	finishRun := func(status uint32) manualTimerRequest {
		run := nextInvocation(t, runs)
		state.recordStatus(check, status)
		<-clock.requests
		close(run.done)
		return nextManualTimer(t, clock)
	}
	fireAndFinish := func(timer manualTimerRequest, status uint32) manualTimerRequest {
		fireManualTimer(t, timer.timer)
		return finishRun(status)
	}

	// Two unconfirmed failures re-run at the retry interval; the third
	// confirms the problem and returns to the normal daily cadence.
	timer := finishRun(1)
	if timer.interval != time.Minute {
		t.Fatalf("first failure timer = %s, want 1m retry", timer.interval)
	}
	timer = fireAndFinish(timer, 1)
	if timer.interval != time.Minute {
		t.Fatalf("second failure timer = %s, want 1m retry", timer.interval)
	}
	timer = fireAndFinish(timer, 1)
	if timer.interval != 24*time.Hour {
		t.Fatalf("confirmed failure timer = %s, want 24h interval", timer.interval)
	}

	// During recovery the first OK re-runs at the retry interval; the second
	// consecutive OK confirms recovery and restores the daily cadence.
	timer = fireAndFinish(timer, checkOK)
	if timer.interval != time.Minute {
		t.Fatalf("first recovery OK timer = %s, want 1m retry", timer.interval)
	}
	timer = fireAndFinish(timer, checkOK)
	if timer.interval != 24*time.Hour {
		t.Fatalf("confirmed recovery timer = %s, want 24h interval", timer.interval)
	}

	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestSchedulerApplyDeltaGuardsAndDuplicateUpserts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheduler := newRecurringScheduler(ctx, newManualScheduleClock())
	runs := make(chan scheduleInvocation, 1)
	group := &scheduler.jobs
	spec := testScheduleSpec("delta-same", "tcp", time.Minute, runs)

	scheduler.pause()
	if scheduler.applyDelta(group, []scheduleSpec{spec}, nil) {
		t.Fatal("paused scheduler accepted an incremental delta")
	}
	if len(scheduler.jobs) != 0 {
		t.Fatal("paused scheduler changed its job map")
	}
	scheduler.cancelAll()
	if scheduler.applyDelta(group, []scheduleSpec{spec}, nil) {
		t.Fatal("closed scheduler accepted an incremental delta")
	}

	active := newRecurringScheduler(context.Background(), newManualScheduleClock())
	defer active.cancelAll()
	if !active.applyDelta(&active.jobs, []scheduleSpec{spec}, nil) {
		t.Fatal("active scheduler rejected an incremental upsert")
	}
	first := active.jobs["delta-same"]
	if first == nil {
		t.Fatal("incremental upsert did not create the job")
	}
	if !active.applyDelta(&active.jobs, []scheduleSpec{spec}, nil) {
		t.Fatal("active scheduler rejected a duplicate upsert")
	}
	if active.jobs["delta-same"] != first {
		t.Fatal("unchanged upsert replaced its schedule entry")
	}
}

func TestSchedulerReplaceUsesCheckRetirementBarrier(t *testing.T) {
	scheduler := newRecurringScheduler(context.Background(), newManualScheduleClock())
	defer scheduler.cancelAll()
	checkBarrier := make(chan struct{})
	jobBarrier := make(chan struct{})
	scheduler.retiringChecks = map[string]<-chan struct{}{"shared": checkBarrier}
	scheduler.retiringJobs = map[string]<-chan struct{}{"shared": jobBarrier}

	spec := testScheduleSpec("shared", "payload", time.Hour, make(chan scheduleInvocation, 1))
	if !scheduler.replace(&scheduler.checks, []scheduleSpec{spec}) {
		t.Fatal("check scheduler replacement failed")
	}
	if got := scheduler.checks["shared"].predecessor; got != checkBarrier {
		t.Fatal("check schedule inherited the wrong retirement barrier")
	}

	deltaBarrier := make(chan struct{})
	scheduler.retiringChecks["delta"] = deltaBarrier
	deltaSpec := testScheduleSpec("delta", "payload", time.Hour, make(chan scheduleInvocation, 1))
	if !scheduler.applyDelta(&scheduler.checks, []scheduleSpec{deltaSpec}, nil) {
		t.Fatal("incremental check scheduler update failed")
	}
	if got := scheduler.checks["delta"].predecessor; got != deltaBarrier {
		t.Fatal("incremental check schedule inherited the wrong retirement barrier")
	}
}

func TestSchedulerReplacePreservesIdenticalEntry(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	defer scheduler.cancelAll()
	spec := testScheduleSpec("stable", "same", time.Minute, make(chan scheduleInvocation, 1))

	if !scheduler.replace(&scheduler.jobs, []scheduleSpec{spec}) {
		t.Fatal("initial scheduler replacement failed")
	}
	first := scheduler.jobs["stable"]
	if !scheduler.replace(&scheduler.jobs, []scheduleSpec{spec}) {
		t.Fatal("identical scheduler replacement failed")
	}
	if scheduler.jobs["stable"] != first {
		t.Fatal("identical replacement replaced the existing schedule")
	}
}

func TestSchedulerApplyDeltaCountsOnlyNewEntriesForImmediateThreshold(t *testing.T) {
	scheduler := newRecurringScheduler(context.Background(), newManualScheduleClock())
	defer scheduler.cancelAll()
	specs := make(map[string]scheduleSpec, 39)
	for i := range 39 {
		id := fmt.Sprintf("job-%02d", i)
		spec := testScheduleSpec(id, "old", time.Hour, make(chan scheduleInvocation, 1))
		specs[id] = spec
		stopped := make(chan struct{})
		close(stopped)
		scheduler.jobs[id] = &scheduleEntry{
			cancel:      func() {},
			stopped:     stopped,
			spec:        spec,
			fingerprint: payloadFingerprint(spec.payload),
		}
	}

	upserts := make([]scheduleSpec, 0, 24)
	for i := 0; i < 3; i++ {
		upserts = append(upserts, testScheduleSpec(
			fmt.Sprintf("job-%02d", i), "changed", time.Hour, make(chan scheduleInvocation, 1),
		))
	}
	for i := 3; i < 24; i++ {
		upserts = append(upserts, specs[fmt.Sprintf("job-%02d", i)])
	}
	if !scheduler.applyDelta(&scheduler.jobs, upserts, nil) {
		t.Fatal("scheduler rejected delta")
	}
	if scheduler.jobs["job-00"].stagedImmediate {
		t.Fatal("unchanged upserts inflated the inventory and made a 3-of-39 change immediate")
	}
}

func TestSchedulerApplyDeltaCountsRemovedEntriesForImmediateThreshold(t *testing.T) {
	scheduler := newRecurringScheduler(context.Background(), newManualScheduleClock())
	defer scheduler.cancelAll()
	for i := range 40 {
		id := fmt.Sprintf("job-%02d", i)
		spec := testScheduleSpec(id, "old", time.Hour, make(chan scheduleInvocation, 1))
		stopped := make(chan struct{})
		close(stopped)
		scheduler.jobs[id] = &scheduleEntry{
			cancel:      func() {},
			stopped:     stopped,
			spec:        spec,
			fingerprint: payloadFingerprint(spec.payload),
		}
	}
	runs := make(chan scheduleInvocation, 1)
	changed := testScheduleSpec("job-00", "changed", time.Hour, runs)
	added := testScheduleSpec("added", "new", time.Hour, runs)
	removes := make(map[string]struct{}, 21)
	for i := 19; i < 40; i++ {
		removes[fmt.Sprintf("job-%02d", i)] = struct{}{}
	}
	if !scheduler.applyDelta(&scheduler.jobs, []scheduleSpec{changed, added}, removes) {
		t.Fatal("scheduler rejected delta")
	}
	if scheduler.jobs["job-00"].stagedImmediate {
		t.Fatal("removed entries inflated the inventory and made a 2-of-20 change immediate")
	}
}

func TestSchedulerDeltaSizeBoundariesDriveImmediateReplacement(t *testing.T) {
	seed := func(count int) *recurringScheduler {
		scheduler := newRecurringScheduler(context.Background(), newManualScheduleClock())
		for i := range count {
			id := fmt.Sprintf("job-%02d", i)
			spec := testScheduleSpec(id, "old", time.Hour, make(chan scheduleInvocation, 1))
			stopped := make(chan struct{})
			close(stopped)
			scheduler.jobs[id] = &scheduleEntry{
				cancel:      func() {},
				stopped:     stopped,
				spec:        spec,
				fingerprint: payloadFingerprint(spec.payload),
			}
		}
		return scheduler
	}

	t.Run("addition crosses immediate threshold", func(t *testing.T) {
		scheduler := seed(39)
		defer scheduler.cancelAll()
		runs := make(chan scheduleInvocation, 1)
		changed := testScheduleSpec("job-00", "new", time.Hour, runs)
		added := testScheduleSpec("added", "new", time.Hour, runs)
		if !scheduler.applyDelta(&scheduler.jobs, []scheduleSpec{changed, added}, nil) {
			t.Fatal("scheduler rejected delta")
		}
		if !scheduler.jobs["job-00"].stagedImmediate {
			t.Fatal("two changes in a 40-job inventory were not immediate")
		}
	})

	t.Run("removal stays below immediate threshold", func(t *testing.T) {
		scheduler := seed(38)
		defer scheduler.cancelAll()
		runs := make(chan scheduleInvocation, 1)
		changed := testScheduleSpec("job-00", "new", time.Hour, runs)
		added := testScheduleSpec("added", "new", time.Hour, runs)
		if !scheduler.applyDelta(&scheduler.jobs, []scheduleSpec{changed, added}, map[string]struct{}{"job-37": {}}) {
			t.Fatal("scheduler rejected delta")
		}
		if scheduler.jobs["job-00"].stagedImmediate {
			t.Fatal("removal incorrectly increased the predicted inventory for immediate scheduling")
		}
	})
}

func TestSchedulerRunUsesLegacyIntervalAtZero(t *testing.T) {
	clock := newManualScheduleClock()
	ctx, cancel := context.WithCancel(context.Background())
	entry := &scheduleEntry{
		spec: scheduleSpec{id: "zero-interval", interval: 0, submit: func(_ context.Context, _ time.Time, done func()) bool {
			done()
			return true
		}},
		immediate: true,
		stopped:   make(chan struct{}),
	}
	scheduler := newRecurringScheduler(ctx, clock)
	scheduler.wg.Add(1)
	go scheduler.run(ctx, entry)
	request := nextManualTimer(t, clock)
	if request.interval != legacyJobInterval {
		t.Fatalf("zero interval scheduled %v, want legacy interval %v", request.interval, legacyJobInterval)
	}
	cancel()
	select {
	case <-entry.stopped:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not stop")
	}
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler wait did not finish")
	}
}

func TestSchedulerPausedAfterTickWaitsWithoutActiveMarker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	started, release := make(chan struct{}), make(chan struct{})
	entry := &scheduleEntry{
		spec: scheduleSpec{id: "paused-after-tick", interval: time.Minute, submit: func(_ context.Context, _ time.Time, done func()) bool {
			close(started)
			<-release
			done()
			return true
		}},
		immediate: true,
		stopped:   make(chan struct{}),
	}
	scheduler.wg.Add(1)
	go scheduler.run(ctx, entry)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("initial tick did not start")
	}
	// The interval timer exists only once the loop has passed its paused
	// check with the first tick still running.
	timer := nextManualTimer(t, clock).timer
	scheduler.pause()
	// The finished tick sends the loop into its paused wait, which must not
	// dereference the cleared active marker. The loop stops its interval
	// timer exactly when it takes the finished-tick path, and the context is
	// still live until then, so no other path can be taken.
	close(release)
	select {
	case <-timer.stopped:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not observe the finished tick")
	}
	cancel()
	select {
	case <-entry.stopped:
	case <-time.After(time.Second):
		t.Fatal("paused scheduler did not stop")
	}
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler wait did not finish")
	}
}
func TestSchedulerRunWhilePausedDoesNotArmTimer(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	scheduler.pause()
	ctx, cancel := context.WithCancel(context.Background())
	entry := &scheduleEntry{
		spec: scheduleSpec{id: "paused", interval: time.Minute, submit: func(_ context.Context, _ time.Time, done func()) bool {
			done()
			return true
		}},
		immediate: true,
		stopped:   make(chan struct{}),
	}
	scheduler.wg.Add(1)
	go scheduler.run(ctx, entry)
	cancel()
	select {
	case <-entry.stopped:
	case <-time.After(time.Second):
		t.Fatal("paused scheduler did not stop")
	}
	if !scheduler.wait(time.Second) {
		t.Fatal("paused scheduler wait did not finish")
	}
	select {
	case request := <-clock.requests:
		t.Fatalf("paused scheduler armed a %v timer", request.interval)
	default:
	}
	scheduler.cancelAll()
}

func TestCheckRetryStateThresholdEquality(t *testing.T) {
	check := &pb.Check{
		RetryIntervalSeconds: 30,
		MaxCheckAttempts:     2,
		RecoveryAttempts:     2,
	}
	state := &checkRetryState{}
	state.recordStatus(check, 1)
	state.recordStatus(check, 1)
	if state.consecutiveBad != 2 {
		t.Fatalf("consecutive failures = %d, want the exact confirmation threshold 2", state.consecutiveBad)
	}
	state.recordStatus(check, checkOK)
	if state.recovering != 1 || state.consecutiveBad != 2 {
		t.Fatalf("first recovery state = (%d, %d), want (2 failures, 1 recovery)", state.consecutiveBad, state.recovering)
	}

	state.recovering = 1
	state.recordStatus(check, checkOK)
	if state.recovering != 0 || state.consecutiveBad != 0 {
		t.Fatalf("recovery at the exact threshold left state (%d, %d)", state.consecutiveBad, state.recovering)
	}

	state.recovering = 2
	if _, ok := state.retryDelay(check); ok {
		t.Fatal("retry cadence continued at the exact recovery confirmation threshold")
	}
	state.recovering = 0
	state.consecutiveBad = 2
	if _, ok := state.retryDelay(check); ok {
		t.Fatal("retry cadence continued at the exact failure confirmation threshold")
	}
}

func TestCheckRetryStateResetAndDisabledRetry(t *testing.T) {
	check := &pb.Check{MaxCheckAttempts: 3, RecoveryAttempts: 2}
	state := &checkRetryState{consecutiveBad: 1, recovering: 0}
	state.recordStatus(check, checkOK)
	if state.consecutiveBad != 0 || state.recovering != 0 {
		t.Fatalf("state after unconfirmed success = (%d, %d), want reset", state.consecutiveBad, state.recovering)
	}
	if _, ok := state.retryDelay(check); ok {
		t.Fatal("retryDelay must be disabled when retry_interval_seconds is zero")
	}
}

func TestReplaceChecksSubmitReportsStatus(t *testing.T) {
	clock := newManualScheduleClock()
	scheduler := newRecurringScheduler(context.Background(), clock)
	pools := &jobPools{notices: make(chan outbound, 1)}
	pools.stopAccepting.Store(true)
	out := newResultQueue(1)
	if !scheduler.replaceChecks([]*pb.Check{{Id: "check-submit", CheckType: "tcp", IntervalSeconds: 60}}, pools, out) {
		t.Fatal("replaceChecks refused the initial check")
	}
	entry := scheduler.checks["check-submit"]
	if entry == nil {
		t.Fatal("check entry was not installed")
	}
	done := make(chan struct{})
	if entry.spec.submit(context.Background(), time.Time{}, func() { close(done) }) {
		t.Fatal("draining pools must refuse the check submission")
	}
	select {
	case <-done:
	default:
		t.Fatal("refused submission must still call done")
	}
	scheduler.cancelAll()
}

func TestRecurringSchedulerWallRetryReplan(t *testing.T) {
	const id = "wall-retry-check"
	interval := time.Hour
	base := time.Unix(0, int64(schedulePhase(id, interval)))
	clock := &manualWallScheduleClock{manualScheduleClock: newManualScheduleClock(), now: base}
	scheduler := newRecurringScheduler(context.Background(), clock)
	runs := make(chan scheduleInvocation, 8)
	check := &pb.Check{
		Id:                   id,
		CheckType:            "http",
		IntervalSeconds:      3600,
		RetryIntervalSeconds: 60,
		MaxCheckAttempts:     3,
		RecoveryAttempts:     2,
	}
	state := &checkRetryState{}
	spec := testScheduleSpec(id, check.CheckType, interval, runs)
	spec.payload = check
	spec.checkState = state

	scheduler.replace(&scheduler.checks, []scheduleSpec{spec})

	// The phase-aligned clock makes the first tick immediate. A failure enters
	// the retry phase and replans against wall time.
	first := nextInvocation(t, runs)
	// The first post-tick timer is created before the run finishes; discard it
	// so the next request is the replanned retry timer.
	_ = nextManualTimer(t, clock.manualScheduleClock)
	state.recordStatus(check, 1)
	close(first.done)
	retryTimer := nextManualTimer(t, clock.manualScheduleClock)
	if retryTimer.interval != time.Minute {
		t.Fatalf("wall retry timer = %s, want 1m", retryTimer.interval)
	}

	// Ending the retry phase replans back onto the wall-clock grid. Keep the
	// clock exactly on the phase so the zero-delay branch widens to a whole
	// interval instead of scheduling a zero timer.
	fireManualTimer(t, retryTimer.timer)
	second := nextInvocation(t, runs)
	// Discard the timer created while the retry tick is still active.
	_ = nextManualTimer(t, clock.manualScheduleClock)
	state.recordStatus(check, checkOK)
	clock.now = time.Unix(0, int64(schedulePhase(id, interval)))
	close(second.done)
	intervalTimer := nextManualTimer(t, clock.manualScheduleClock)
	if intervalTimer.interval != interval {
		t.Fatalf("post-retry timer = %s, want %s", intervalTimer.interval, interval)
	}

	scheduler.cancelAll()
	if !scheduler.wait(time.Second) {
		t.Fatal("scheduler did not stop")
	}
}

func TestRecurringSchedulerReplanSkipsNonCheckSpecs(t *testing.T) {
	interval := time.Hour
	for _, tc := range []struct {
		name       string
		checkState *checkRetryState
		payload    proto.Message
	}{
		{name: "nil state", payload: &pb.Check{Id: "nil-state"}},
		{name: "non-check payload", checkState: &checkRetryState{}, payload: &pb.AgentJob{JobId: "job"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "replan-" + tc.name
			base := time.Unix(0, int64(schedulePhase(id, interval)))
			clock := &manualWallScheduleClock{manualScheduleClock: newManualScheduleClock(), now: base}
			ctx, cancel := context.WithCancel(context.Background())
			scheduler := newRecurringScheduler(ctx, clock)
			entry := &scheduleEntry{
				stopped:   make(chan struct{}),
				immediate: true,
				spec: scheduleSpec{
					id:         id,
					interval:   interval,
					payload:    tc.payload,
					checkState: tc.checkState,
					submit: func(ctx context.Context, planned time.Time, done func()) bool {
						done()
						return true
					},
				},
			}
			scheduler.wg.Add(1)
			go scheduler.run(ctx, entry)
			// The first timer is armed while the tick runs. The second is
			// armed only after the finished tick has gone through
			// replanAfterTick, so cancelling earlier could skip the replan.
			_ = nextManualTimer(t, clock.manualScheduleClock)
			_ = nextManualTimer(t, clock.manualScheduleClock)
			cancel()
			select {
			case <-entry.stopped:
			case <-time.After(time.Second):
				t.Fatal("entry did not stop")
			}
		})
	}
}
