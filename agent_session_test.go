// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/towerops-app/towerops-agent/pb"
)

// runAgent connects with local recurring scheduling.
func runAgent(ctx context.Context, wsURL, token string, traps <-chan *pb.SnmpTrap) {
	runAgentWithScheduling(ctx, wsURL, token, traps)
}

// runSession runs one WebSocket session with local recurring scheduling and
// a fresh spool.
func runSession(ctx context.Context, baseURL, token string, traps <-chan *pb.SnmpTrap) error {
	return runSessionWithResults(ctx, baseURL, token, traps, newResultQueueForAgentBytes(ctx, resultSpoolByteLimit()))
}

func runSessionWithResults(
	ctx context.Context,
	baseURL, token string,
	traps <-chan *pb.SnmpTrap,
	results *resultQueue,
) error {
	poller := newProcessPoller(ctx, results)
	defer poller.stop()
	return runSessionWithPoller(ctx, baseURL, token, traps, results, poller)
}

// joinFrameTopic reads the agent's phx_join frame and returns its topic so a
// fake server can reply on it. Returns "" when the frame cannot be read.
func joinFrameTopic(conn net.Conn) string {
	data, err := readMaskedFrame(conn)
	if err != nil {
		return ""
	}
	join, err := decodePhoenixMessage(websocket.MessageText, data)
	if err != nil {
		return ""
	}
	return join.Topic
}

// SIGTERM while a self-update holds a drained session: the loop runs the
// shutdown drain, cancelActiveUpdate makes the update return, and
// abortDrainedSession must not cancel the session I/O context the shutdown
// drain is still writing through.
func TestAbortDrainedSessionDuringShutdownKeepsShutdownDrain(t *testing.T) {
	t.Cleanup(func() { drainedSession.Store(nil) })
	pools := testPools(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	jobCtx, jobCancel := context.WithCancel(context.Background())
	t.Cleanup(jobCancel)
	s := &session{
		ctx:        ctx,
		cancel:     cancel,
		jobCtx:     jobCtx,
		results:    newResultQueue(4),
		pools:      pools,
		scheduler:  pools.scheduler,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		abortCh:    make(chan error, 1),
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), time.Second)
	defer drainCancel()
	if !s.drainResults(drainCtx) {
		t.Fatal("drain failed")
	}

	// Process shutdown cancels the agent context, and with it jobCtx.
	jobCancel()
	abortDrainedSession()

	if s.ctx.Err() != nil {
		t.Fatal("abort cancelled the session I/O context during process shutdown")
	}
	if len(s.abortCh) != 0 {
		t.Fatal("abort published errSelfUpdateAborted during process shutdown")
	}
	if drainedSession.Load() != nil {
		t.Fatal("drained session was not cleared")
	}
}

// Zero-result acknowledgements must not emit a release log.
func TestAcknowledgementLogOnlyReportsReleasedResults(t *testing.T) {
	logs := agtCaptureLogs(t)
	logAcknowledgedResults(0)
	if logs.has("server acknowledged results") {
		t.Fatalf("zero-result acknowledgement was logged\n%s", logs.dump())
	}
	logAcknowledgedResults(1)
	if !logs.has("server acknowledged results released=1") {
		t.Fatalf("positive acknowledgement count was not logged with its released count\n%s", logs.dump())
	}
}

func TestShouldStartQueuedFrameBoundaries(t *testing.T) {
	now := time.Unix(100, 0)
	for _, test := range []struct {
		name      string
		inFlight  bool
		pausedTil time.Time
		want      bool
	}{
		{name: "in flight", inFlight: true, pausedTil: now.Add(-time.Second), want: false},
		{name: "pause in future", pausedTil: now.Add(time.Second), want: false},
		{name: "exact pause deadline", pausedTil: now, want: true},
		{name: "pause elapsed", pausedTil: now.Add(-time.Second), want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldStartQueuedFrame(test.inFlight, test.pausedTil, now); got != test.want {
				t.Fatalf("shouldStartQueuedFrame() = %t, want %t", got, test.want)
			}
		})
	}
}

// Pending entries are released through the cumulative acknowledged sequence;
// entries above it and entries not stored in the spool remain pending.
func TestReleasePendingThroughIncludesExactAcknowledgedSequence(t *testing.T) {
	s := &session{pending: map[string]pendingResult{
		"equal": {
			spooled: true,
			result:  outbound{sequence: 10},
		},
		"later": {
			spooled: true,
			result:  outbound{sequence: 11},
		},
		"not-spooled": {
			result: outbound{sequence: 9},
		},
	}}
	s.releasePendingThrough(10)
	if _, ok := s.pending["equal"]; ok {
		t.Fatal("pending result at the exact acknowledged sequence was retained")
	}
	if _, ok := s.pending["later"]; !ok {
		t.Fatal("result above the cumulative acknowledgment was released")
	}
	if _, ok := s.pending["not-spooled"]; !ok {
		t.Fatal("non-spooled pending result was released by an ack")
	}
}

func TestTrackPendingCapsEntriesByCount(t *testing.T) {
	s := &session{results: newResultQueue(4)}
	total := maxPendingResults + 10
	for i := range total {
		ref := strconv.Itoa(i)
		s.trackPendingFrame(ref, []outbound{{event: "result"}}, true)
		s.pending[ref] = pendingResult{result: s.pending[ref].result, sentAt: time.Now(), seq: s.pending[ref].seq}
	}
	if got := len(s.pending); got != maxPendingResults {
		t.Fatalf("pending holds %d entries, want %d", got, maxPendingResults)
	}
	for i := range 10 {
		if _, ok := s.pending[strconv.Itoa(i)]; ok {
			t.Fatalf("oldest entry %d survived the cap", i)
		}
	}
	if _, ok := s.pending[strconv.Itoa(total-1)]; !ok {
		t.Fatal("newest entry was evicted")
	}
}

// "overloaded" means the server's ingest queue is full. Re-sending at once
// hits the same full queue, so the retry waits overloadRetryDelay.
func TestHandleResultReplyDelaysOverloadedRetry(t *testing.T) {
	orig := overloadRetryDelay
	t.Cleanup(func() { overloadRetryDelay = orig })
	overloadRetryDelay = 100 * time.Millisecond

	results := newResultQueue(4)
	s := &session{results: results}
	s.trackPendingFrame("5", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}}, true)
	ref := "5"
	start := time.Now()
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"overloaded"}}`),
	})

	if len(results.items) != 0 {
		t.Fatal("overloaded result was requeued immediately")
	}
	select {
	case queued := <-results.items:
		if elapsed := time.Since(start); elapsed < overloadRetryDelay {
			t.Fatalf("retry arrived after %v, want at least %v", elapsed, overloadRetryDelay)
		}
		if queued.attempts != 1 {
			t.Fatalf("requeued attempts = %d, want 1", queued.attempts)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("overloaded result was never requeued")
	}
}

// When every pending entry is a spooled frame awaiting the cumulative ack,
// eviction cannot make progress and the cap overflows by one instead of
// spinning or dropping an unacked result.
func TestTrackPendingFrameBreaksWhenNothingEvictable(t *testing.T) {
	results := newResultQueue(4)
	s := &session{
		results:            results,
		serverCapabilities: map[string]struct{}{capabilityResultAck: {}},
		pending:            make(map[string]pendingResult),
	}
	for i := 0; i < maxPendingResults; i++ {
		ref := strconv.Itoa(i + 1)
		s.pending[ref] = pendingResult{seq: uint64(i + 1), spooled: true}
	}
	s.trackPendingFrame("over", []outbound{{event: "result", payload: json.RawMessage(`{}`)}}, false)
	if len(s.pending) != maxPendingResults+1 {
		t.Fatalf("pending len = %d, want %d", len(s.pending), maxPendingResults+1)
	}
	if _, ok := s.pending["1"]; !ok {
		t.Error("spooled entries must survive eviction")
	}
}

// A binary V2 reply carries its status in the frame with the payload as the
// bare response object; the rejection must still reach the overload retry
// path rather than being logged unparseable (issue 188).
func TestHandleResultReplyV2AcceptsEmptyAndObjectPayloads(t *testing.T) {
	for _, payload := range []string{"", "{}"} {
		t.Run("payload="+payload, func(t *testing.T) {
			logs := agtCaptureLogs(t)
			ref := "reply"
			result := outbound{event: "result", sequence: 1}
			s := &session{
				results: newResultQueue(2),
				pending: map[string]pendingResult{
					ref: {result: result, results: []outbound{result}},
				},
			}
			s.handleResultReply(channelMsg{
				Ref: &ref, Status: "ok", Payload: json.RawMessage(payload),
			})
			if _, ok := s.pending[ref]; ok {
				t.Fatal("successful V2 reply remained pending")
			}
			if logs.has("unparseable channel reply") {
				t.Fatalf("valid empty/object V2 payload was rejected\n%s", logs.dump())
			}
		})
	}
}

func TestHandleResultReplyParsesV2BinaryReply(t *testing.T) {
	orig := overloadRetryDelay
	t.Cleanup(func() { overloadRetryDelay = orig })
	overloadRetryDelay = 100 * time.Millisecond

	results := newResultQueue(4)
	s := &session{results: results}
	s.trackPendingFrame("5", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}}, true)

	// Encode a Phoenix V2 binary reply: kind 1, then the four length bytes,
	// join ref, ref, topic, status and the response payload.
	payload := []byte(`{"reason":"overloaded"}`)
	frame := []byte{1, 1, 1, 9, 5}
	frame = append(frame, '1', '5')
	frame = append(frame, "agent:abc"...)
	frame = append(frame, "error"...)
	frame = append(frame, payload...)
	msg, err := decodePhoenixMessage(websocket.MessageBinary, frame)
	if err != nil {
		t.Fatalf("decodePhoenixMessage: %v", err)
	}
	if msg.Status != "error" {
		t.Fatalf("decoded status = %q, want error", msg.Status)
	}

	ref := "5"
	msg.Ref = &ref
	start := time.Now()
	s.handleResultReply(msg)

	select {
	case queued := <-results.items:
		if elapsed := time.Since(start); elapsed < overloadRetryDelay {
			t.Fatalf("retry arrived after %v, want at least %v", elapsed, overloadRetryDelay)
		}
		if queued.attempts != 1 {
			t.Fatalf("requeued attempts = %d, want 1", queued.attempts)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("v2 binary rejection was never requeued")

	}
}

// The delayed retry reports a full spool instead of blocking or panicking.
func TestDelayedRetryDroppedWhenSpoolFull(t *testing.T) {
	logs := agtCaptureLogs(t)
	results := newResultQueueForAgentBytes(context.Background(), 4)
	if !results.enqueue(outbound{event: "filler", payload: json.RawMessage("xxxx")}) {
		t.Fatal("seed enqueue failed")
	}
	results.enqueueAfter(outbound{event: "result", payload: json.RawMessage("x")}, time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for !logs.has("result buffer full - agent overloaded") {
		if time.Now().After(deadline) {
			t.Fatalf("no spool-full report\nlogged:\n%s", logs.dump())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// "Invalid message" is a decode failure on the server: the same bytes fail
// the same way, so the result is dropped instead of re-sent.
func TestHandleResultReplyDropsInvalidMessage(t *testing.T) {
	results := newResultQueue(4)
	s := &session{results: results}
	s.trackPendingFrame("6", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}}, true)
	ref := "6"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"Invalid message: decode_error"}}`),
	})
	select {
	case queued := <-results.items:
		t.Fatalf("invalid-message result was requeued: %+v", queued)
	default:
	}
}

// The self-update drain stops new recurring ticks but lets a running tick
// finish with a live context, so its result reaches the spool.
func TestDrainResultsLetsRunningRecurringJobFinish(t *testing.T) {
	pools := testPools(t)
	results := newResultQueue(4)
	s := &session{results: results, pools: pools, scheduler: pools.scheduler}
	t.Cleanup(func() { drainedSession.CompareAndSwap(s, nil) })

	started := make(chan struct{})
	release := make(chan struct{})
	ctxErr := make(chan error, 1)
	var ticks atomic.Int32
	spec := scheduleSpec{
		id:       "poll:drain",
		interval: 20 * time.Millisecond,
		payload:  &pb.AgentJob{JobId: "poll:drain"},
		submit: func(ctx context.Context, planned time.Time, done func()) bool {
			return pools.snmp.submitMode(ctx, func() {
				defer done()
				if ticks.Add(1) == 1 {
					close(started)
					<-release
					ctxErr <- ctx.Err()
				}
			}, true)
		},
	}
	pools.scheduler.replace(&pools.scheduler.jobs, []scheduleSpec{spec})

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("recurring tick never started")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	drained := make(chan bool, 1)
	go func() { drained <- s.drainResults(ctx) }()

	select {
	case <-drained:
		t.Fatal("drain finished while a recurring tick was running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-ctxErr; err != nil {
		t.Fatalf("running recurring tick saw ctx error %v, want a live context", err)
	}
	if !<-drained {
		t.Fatal("drain returned false after the tick finished")
	}

	// Paused: no further ticks, and a new inventory is refused.
	time.Sleep(100 * time.Millisecond)
	if got := ticks.Load(); got != 1 {
		t.Fatalf("scheduler ran %d ticks after the drain paused it, want 1", got)
	}
	other := spec
	other.id = "poll:other"
	pools.scheduler.replace(&pools.scheduler.jobs, []scheduleSpec{spec, other})
	pools.scheduler.mu.Lock()
	_, added := pools.scheduler.jobs["poll:other"]
	pools.scheduler.mu.Unlock()
	if added {
		t.Fatal("paused scheduler accepted a new inventory")
	}
}

// A recurring tick or check refused by a paused pool sends no "pool
// overloaded" notice: the refusal is the drain, not saturation.
func TestPausedPoolRefusalSendsNoOverloadNotice(t *testing.T) {
	origJitter := dispatchJitterMax
	t.Cleanup(func() { dispatchJitterMax = origJitter })
	dispatchJitterMax = 0

	submits := map[string]func(*jobPools, func()) bool{
		"job": func(pools *jobPools, done func()) bool {
			pools.snmp.pause()
			job := &pb.AgentJob{JobId: "poll:paused", JobType: pb.JobType_POLL, DeviceId: "d1"}
			return submitJob(context.Background(), job, pools, testQueue(), done, true, time.Time{})
		},
		"check": func(pools *jobPools, done func()) bool {
			pools.checks.pause()
			return submitCheck(context.Background(), &pb.Check{Id: "c1"}, pools, testQueue(), done, true, time.Time{})
		},
	}
	for name, submit := range submits {
		t.Run(name, func(t *testing.T) {
			pools := testPools(t)
			notices := make(chan outbound, 1)
			pools.notices = notices
			var done atomic.Int32
			if submit(pools, func() { done.Add(1) }) {
				t.Fatal("paused pool accepted the submission")
			}
			if got := done.Load(); got != 1 {
				t.Fatalf("done called %d times, want 1", got)
			}
			select {
			case notice := <-notices:
				t.Fatalf("drain refusal sent an overload notice: %s", notice.payload)
			default:
			}
		})
	}
}

// An unsupported job type still releases the caller's done callback.
func TestSubmitJobUnsupportedTypeCallsDone(t *testing.T) {
	pools := testPools(t)
	var done atomic.Int32
	job := &pb.AgentJob{JobId: "x", JobType: pb.JobType(999)}
	if submitJob(context.Background(), job, pools, testQueue(), func() { done.Add(1) }, false, time.Time{}) {
		t.Fatal("unsupported job type was accepted")
	}
	if got := done.Load(); got != 1 {
		t.Fatalf("done called %d times, want 1", got)
	}
}

// The reserved job type 3 (the removed credential test) is reported as
// unsupported with the job id, and still releases done exactly once.
func TestSubmitJobReservedType3ReportsUnsupported(t *testing.T) {
	pools := testPools(t)
	var done atomic.Int32
	job := &pb.AgentJob{JobId: "ct-legacy", JobType: pb.JobType(3)}
	if submitJob(context.Background(), job, pools, testQueue(), func() { done.Add(1) }, false, time.Time{}) {
		t.Fatal("reserved job type 3 was accepted")
	}
	if got := done.Load(); got != 1 {
		t.Fatalf("done called %d times, want 1", got)
	}
	select {
	case notice := <-pools.notices:
		payload := decodeQueuedResult[*pb.AgentError](t, notice)
		if payload.Message != "unsupported job type 3" {
			t.Fatalf("notice message = %q, want %q", payload.Message, "unsupported job type 3")
		}
		if payload.JobId != "ct-legacy" {
			t.Fatalf("notice job id = %q, want ct-legacy", payload.JobId)
		}
	default:
		t.Fatal("no unsupported job notice queued")
	}
}

// Frames that arrive while the process shuts down are logged as a shutdown
// refusal; only the self-update drain marks the inventory rejected.
func TestHandleMessageRefusesDuringShutdownWithoutDrainNotice(t *testing.T) {
	for _, event := range []string{"jobs", "check_jobs", "discovery_job"} {
		t.Run(event, func(t *testing.T) {
			logs := agtCaptureLogs(t)
			pools := testPools(t)
			pools.stopAccepting.Store(true)
			out := testQueue()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			end, err := handleMessage(ctx,
				channelMsg{Topic: "agent:test", Event: event, Payload: makeJobPayload()},
				"agent:test", pools, out)
			if end || err != nil {
				t.Fatalf("handleMessage = (%v, %v), want (false, nil)", end, err)
			}
			if logs.has("self-update drain") {
				t.Fatalf("shutdown refusal blamed the self-update drain\nlogged:\n%s", logs.dump())
			}
			if !logs.has("during shutdown") {
				t.Fatalf("no shutdown refusal logged\nlogged:\n%s", logs.dump())
			}
			if rejected, _ := pools.rejectedInventory.Load().(string); rejected != "" {
				t.Fatalf("shutdown refusal marked inventory %q rejected", rejected)
			}
		})
	}
}

// A frame addressed to another channel topic is ignored, even a restart.
func TestHandleMessageIgnoresOtherTopic(t *testing.T) {
	end, err := handleMessage(context.Background(),
		channelMsg{Topic: "agent:other", Event: "restart", Payload: json.RawMessage(`{}`)},
		"agent:mine", testPools(t), testQueue())
	if end || err != nil {
		t.Fatalf("handleMessage = (%v, %v), want (false, nil)", end, err)
	}
}

// The join reply must come back on the topic the agent joined.
func TestValidateJoinReplyRejectsWrongTopic(t *testing.T) {
	data, err := json.Marshal(channelMsg{
		Topic:   "agent:other",
		Event:   "phx_reply",
		Payload: json.RawMessage(`{"status":"ok"}`),
		Ref:     new("1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := testValidateJoinReply(data, "agent:mine"); err == nil || !strings.Contains(err.Error(), "topic") {
		t.Fatalf("testValidateJoinReply() error = %v, want a topic mismatch", err)
	}
}

// The "flushed" count is the number of results acked during the shutdown
// drain, including ones queued after the drain started.
func TestDrainForShutdownCountsAckedResults(t *testing.T) {
	logs := agtCaptureLogs(t)
	results := newResultQueue(4)
	pools := testPools(t)
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{ctx: sessionCtx, cancel: cancel, results: results, pools: pools, scheduler: pools.scheduler}
	s.ackedResults.Store(5)

	first := outbound{event: "result"}
	if !results.enqueue(first) {
		t.Fatal("enqueue failed")
	}
	inFlight := <-results.items // one write already in flight at drain start
	if !results.enqueue(outbound{event: "result"}) {
		t.Fatal("enqueue failed")
	}

	done := make(chan struct{})
	go s.drainForShutdown(done)
	// drainSpool stops intake after the drain records its starting count.
	for !pools.stopAccepting.Load() {
		time.Sleep(time.Millisecond)
	}

	_ = s.resolveInFlight(&inFlightWrite{result: inFlight, spooled: true}, nil)
	queued := <-results.items
	_ = s.resolveInFlight(&inFlightWrite{result: queued, spooled: true}, nil)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown drain did not finish")
	}
	if !logs.has("flushed=2") {
		t.Fatalf("flushed count does not match the 2 acked results\nlogged:\n%s", logs.dump())
	}
}

// A poller stopped by disconnect-grace expiry is drained and replaced on the
// next reconnect pass: the loop waits on stopDone so the new poller never
// schedules onto the old ping engine (issue 5167).
func TestRunAgentReplacesGraceStoppedPoller(t *testing.T) {
	origRetry := initialRetryDelay
	t.Cleanup(func() { initialRetryDelay = origRetry })
	initialRetryDelay = 20 * time.Millisecond

	configureAgentRuntime(agentRuntimeConfig{
		SNMPDeviceRate:   50,
		ResultSpoolBytes: 64 << 20,
		DisconnectGrace:  20 * time.Millisecond,
	})
	t.Cleanup(func() {
		configureAgentRuntime(agentRuntimeConfig{
			SNMPDeviceRate:   50,
			ResultSpoolBytes: 64 << 20,
			DisconnectGrace:  15 * time.Minute,
		})
	})

	logs := agtCaptureLogs(t)
	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runAgent(ctx, agtURL(ln), "token", nil)
		close(done)
	}()

	conn, _ := agtAccept(t, ln)
	_ = conn.Close()
	_ = ln.Close()

	deadline := time.Now().Add(5 * time.Second)
	for !logs.has("disconnect grace expired, stopping scheduled polling") {
		if time.Now().After(deadline) {
			t.Fatalf("grace never expired\nlogged:\n%s", logs.dump())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The stopped poller drains quickly with no work; give the reconnect
	// loop a few delays to reach the rebuild select before ending the run.
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runAgent did not return after ctx cancel")
	}
}

// Cancelling the run while a grace-stopped poller is still draining takes the
// ctx arm of the rebuild select (issue 5167).
func TestRunAgentCancelWhileStoppedPollerDrains(t *testing.T) {
	origRetry := initialRetryDelay
	t.Cleanup(func() { initialRetryDelay = origRetry })
	initialRetryDelay = 20 * time.Millisecond

	configureAgentRuntime(agentRuntimeConfig{
		SNMPDeviceRate:   50,
		ResultSpoolBytes: 64 << 20,
		DisconnectGrace:  20 * time.Millisecond,
	})
	t.Cleanup(func() {
		configureAgentRuntime(agentRuntimeConfig{
			SNMPDeviceRate:   50,
			ResultSpoolBytes: 64 << 20,
			DisconnectGrace:  15 * time.Minute,
		})
	})

	// Hold a device session lock: closeSNMPSessions runs near the end of
	// stop(), so stopDone stays open until this test lets go.
	job := &pb.AgentJob{DeviceId: "drain-wedge", SnmpDevice: &pb.SnmpDevice{Ip: "10.7.7.7"}}
	state := defaultSNMPEngine.state(job)
	t.Cleanup(func() { resetSNMPDeviceState(job) })
	state.sessionMu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			state.sessionMu.Unlock()
		}
	}
	defer unlock()

	logs := agtCaptureLogs(t)
	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runAgent(ctx, agtURL(ln), "token", nil)
		close(done)
	}()

	conn, _ := agtAccept(t, ln)
	_ = conn.Close()
	_ = ln.Close()

	deadline := time.Now().Add(5 * time.Second)
	for !logs.has("disconnect grace expired, stopping scheduled polling") {
		if time.Now().After(deadline) {
			t.Fatalf("grace never expired\nlogged:\n%s", logs.dump())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The wedged drain keeps stopDone open, so the loop parks in the rebuild
	// select once a reconnect delay passes; cancelling then takes ctx.Done.
	time.Sleep(150 * time.Millisecond)
	cancel()
	// runAgent's deferred poller.stop() joins the wedged stop on stopOnce:
	// release the session lock so both can finish.
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runAgent did not return after ctx cancel")
	}
}

// testValidateJoinReply checks a legacy JSON join reply byte slice the way the
// deleted compatibility validator did: frame decode plus reply validation.
func testValidateJoinReply(data []byte, topic string) error {
	reply, err := decodeChannelFrame(data)
	if err != nil {
		return fmt.Errorf("join reply unmarshal: %w", err)
	}
	_, err = parseJoinReplyMsg(reply, topic)
	return err
}

// A result staged in the session loop's lanes is charged but sits in
// neither the items channel, the retry lane nor the sent ring. The drain
// must still see it, or shutdown exits with finished results in memory
// (issue 219).
func TestSpoolEmptyCoversStagedLanes(t *testing.T) {
	results := newResultQueueForAgentBytes(context.Background(), 0)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage("{}")}) {
		t.Fatal("enqueue failed")
	}
	s := &session{results: results}
	var lanes [5][]outbound
	s.stageResults(&lanes)
	if len(lanes[resultPriority("result", false)]) != 1 {
		t.Fatal("result was not staged in its lane")
	}
	if results.empty() {
		t.Fatal("spool reported empty with a result staged in lanes")
	}
	results.ack(lanes[resultPriority("result", false)][0])
	if !results.empty() {
		t.Fatal("spool not empty after the staged result was acked")
	}
}

// A delayed retry parks outside the spool while its timer runs, carrying no
// charge. empty must account for it or the drain exits before it lands
// (issue 219).
func TestSpoolEmptyCoversDelayedRetry(t *testing.T) {
	results := newResultQueueForAgentBytes(context.Background(), 0)
	results.enqueueAfter(outbound{event: "result", payload: json.RawMessage("{}")}, 30*time.Millisecond)
	if results.empty() {
		t.Fatal("spool reported empty while a delayed retry was parked")
	}
	deadline := time.Now().Add(2 * time.Second)
	for results.empty() {
		if time.Now().After(deadline) {
			t.Fatal("delayed retry never landed in the spool")
		}
		time.Sleep(time.Millisecond)
	}
	// Once the timer has fired and the result is queued and acked, empty
	// must report true again.
	result, ok := results.takeRetry()
	if !ok {
		select {
		case result = <-results.items:
		case <-time.After(time.Second):
			t.Fatal("no result available after the delayed retry landed")
		}
	}
	results.ack(result)
	if !results.empty() {
		t.Fatal("spool not empty after the delayed retry was acked")
	}
}

// connected() must report a poller the grace timer already stopped, so the
// session is abandoned instead of heartbeatting on dead scheduling (issue
// 195).
func TestConnectedReportsStoppedPoller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poller := newProcessPoller(ctx, newResultQueue(4))
	if !poller.connected() {
		t.Fatal("connected() on a live poller must succeed")
	}
	poller.stop()
	if poller.connected() {
		t.Fatal("connected() on a stopped poller must report false")
	}
	if poller.attached.Load() {
		t.Fatal("attached must stay false on a stopped poller")
	}
}

// Whichever of connected() and stop() takes graceMu first decides the race:
// repeated concurrent attach/stop cycles never end with attached true on a
// stopped poller (issue 195).
func TestConnectedStopRaceNeverAttachesToStoppedPoller(t *testing.T) {
	for range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		poller := newProcessPoller(ctx, newResultQueue(4))
		attach := make(chan bool, 1)
		go func() { attach <- poller.connected() }()
		go poller.stop()
		attached := <-attach
		// stop() always runs to completion here; connected may win or lose.
		<-poller.stopDone
		if poller.stopped.Load() && poller.attached.Load() {
			cancel()
			t.Fatalf("attached=%v stopped=true: a session would poll nothing", attached)
		}
		cancel()
	}
}

// An inventory frame that reaches a stopped poller ends the session with a
// reason instead of disappearing silently (issue 195).
func TestInventoryDecodeOnStoppedPollerFailsSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poller := newProcessPoller(ctx, newResultQueue(4))
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()
	s := &session{
		ctx:       sessCtx,
		cancel:    sessCancel,
		poller:    poller,
		abortCh:   make(chan error, 1),
		jobCtx:    ctx,
		scheduler: poller.scheduler,
	}
	poller.stop()

	s.applyInventoryDecode(inventoryDecodeResult{
		decoded: true,
		event:   "inventory_update",
		update:  &pb.AgentInventoryUpdate{Revision: 3, FullSync: true},
	}, poller.pools, newResultQueue(4))

	select {
	case err := <-s.abortCh:
		if !errors.Is(err, errPollerStopped) {
			t.Fatalf("session abort = %v, want errPollerStopped", err)
		}
	default:
		t.Fatal("inventory frame on a stopped poller did not fail the session")
	}
}

// A grace expiry landing while the next connect waits on its join reply
// fails the attach with errPollerStopped: the session is abandoned, the
// loop logs it and reconnects immediately instead of heartbeatting on
// dead scheduling (issue 195).
func TestRunAgentAbandonsSessionWhenGraceWinsDuringConnect(t *testing.T) {
	origRetry := initialRetryDelay
	t.Cleanup(func() { initialRetryDelay = origRetry })
	initialRetryDelay = 20 * time.Millisecond

	configureAgentRuntime(agentRuntimeConfig{
		SNMPDeviceRate:   50,
		ResultSpoolBytes: 64 << 20,
		DisconnectGrace:  100 * time.Millisecond,
	})
	t.Cleanup(func() {
		configureAgentRuntime(agentRuntimeConfig{
			SNMPDeviceRate:   50,
			ResultSpoolBytes: 64 << 20,
			DisconnectGrace:  15 * time.Minute,
		})
	})

	logs := agtCaptureLogs(t)
	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runAgent(ctx, agtURL(ln), "token", nil)
		close(done)
	}()

	// The first session joins and drops at once, starting the grace clock.
	conn1, _ := agtAccept(t, ln)
	_ = conn1.Close()

	// The second connect starts inside the grace window but its join reply
	// lands only after the timer has stopped the poller.
	conn2 := agtAcceptRaw(t, ln)
	topic := agtReadJoin(t, conn2)
	time.Sleep(300 * time.Millisecond)
	reply, err := json.Marshal(channelMsg{
		Topic:   topic,
		Event:   "phx_reply",
		Payload: json.RawMessage(`{"status":"ok"}`),
		Ref:     new("1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn2.Write(makeTextFrame(reply)); err != nil {
		t.Fatalf("write delayed join reply: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for !logs.has("poller stopped by disconnect grace during connect") {
		if time.Now().After(deadline) {
			t.Fatalf("attach failure never logged\nlogged:\n%s", logs.dump())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runAgent did not return after ctx cancel")
	}
}

// A rate_limited refusal says nothing about the content: the frame retries
// behind the overload delay without consuming the single content retry, so
// repeated rate limiting never drops the result (issue 198).
func TestHandleResultReplyRateLimitedKeepsContentRetry(t *testing.T) {
	results := newResultQueue(4)
	s := &session{results: results}
	s.trackPendingFrame("9", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}}, true)
	ref := "9"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"rate_limited"}}`),
	})

	// The requeue itself is immediate: what throttles the retry is the
	// session-wide send pause, so the window is not billed again (issue
	// 185).
	select {
	case queued := <-results.items:
		if queued.attempts != 0 {
			t.Fatalf("rate limited retry consumed the content retry: attempts = %d, want 0", queued.attempts)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rate limited result was never requeued")
	}
	if !time.Now().Before(s.resultsPausedUntil) {
		t.Fatal("rate limited refusal did not pause result sending")
	}
	if got := results.dropped.Load(); got != 0 {
		t.Fatalf("rate limited refusal dropped %d results", got)
	}
}

// rate_limited is a frame-rate refusal, not a content refusal: the result
// keeps its zero attempt count no matter how often the window refuses it,
// and every refusal extends the session-wide send pause (issue 185).
func TestHandleResultReplyRateLimitedNeverDrops(t *testing.T) {
	results := newResultQueue(4)
	s := &session{results: results}
	payload := json.RawMessage(`{"binary":"e30="}`)
	s.trackPendingFrame("7", []outbound{{event: "result", payload: payload}}, true)
	ref := "7"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"rate_limited"}}`),
	})

	var queued outbound
	select {
	case queued = <-results.items:
	case <-time.After(time.Second):
		t.Fatal("rate_limited result was not requeued")
	}
	if queued.attempts != 0 {
		t.Fatalf("rate_limited consumed the content retry: attempts = %d, want 0", queued.attempts)
	}
	if !time.Now().Before(s.resultsPausedUntil) {
		t.Fatal("rate_limited did not pause result sending")
	}

	// The second refusal of the same result must also survive: before the
	// pause existed this is where the result was dropped.
	s.trackPendingFrame("8", []outbound{queued}, true)
	ref = "8"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"rate_limited"}}`),
	})
	select {
	case again := <-results.items:
		if again.attempts != 0 {
			t.Fatalf("second rate_limited consumed the content retry: attempts = %d", again.attempts)
		}
	case <-time.After(time.Second):
		t.Fatal("rate_limited result was dropped on the second refusal")
	}
}

// batch_too_large and unsupported_batch_event name the frame, not every
// result in it: a multi-result frame splits into singles without consuming
// the retry, and a singleton refusal drops only that result (issue 185).
func TestHandleResultReplySplitsRefusedBatch(t *testing.T) {
	for _, reason := range []string{"batch_too_large", "unsupported_batch_event"} {
		results := newResultQueue(8)
		s := &session{results: results}
		frame := []outbound{
			{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)},
			{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)},
			{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)},
		}
		s.trackPendingFrame("9", frame, true)
		ref := "9"
		s.handleResultReply(channelMsg{
			Ref:     &ref,
			Payload: json.RawMessage(`{"status":"error","response":{"reason":"` + reason + `"}}`),
		})

		for i := range 3 {
			select {
			case queued := <-results.items:
				if !queued.solo {
					t.Errorf("%s split result %d lost its solo flag", reason, i)
				}
				if queued.attempts != 0 {
					t.Errorf("%s split consumed the retry: attempts = %d", reason, queued.attempts)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s split requeued only %d of 3 results", reason, i)
			}
		}
	}
}

// A singleton frame refused with a batch reason is itself the offender:
// splitting cannot help, so it drops like any undeliverable frame.
func TestHandleResultReplyDropsSingletonBatchRefusal(t *testing.T) {
	results := newResultQueue(4)
	s := &session{results: results}
	s.trackPendingFrame("10", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`), solo: true}}, true)
	ref := "10"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"unsupported_batch_event"}}`),
	})
	select {
	case queued := <-results.items:
		t.Fatalf("singleton batch refusal was requeued: %+v", queued)
	default:
	}
}

// result_batch_unsupported means the join negotiation lied: the session
// fails so the reconnect renegotiates, and the refused results stay in the
// sent ring for the replay instead of being dropped (issue 185).
func TestHandleResultReplyBatchUnsupportedFailsSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueue(4)
	s := &session{
		results: results,
		abortCh: make(chan error, 1),
		ctx:     ctx,
		cancel:  cancel,
	}
	out := outbound{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}
	results.hold(out)
	s.trackPendingFrame("11", []outbound{out}, true)
	ref := "11"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"result_batch_unsupported"}}`),
	})
	select {
	case err := <-s.abortCh:
		if !errors.Is(err, errResultBatchUnsupported) {
			t.Fatalf("abort = %v, want errResultBatchUnsupported", err)
		}
	case <-time.After(time.Second):
		t.Fatal("result_batch_unsupported did not fail the session")
	}
	select {
	case queued := <-results.items:
		t.Fatalf("refused result left the replay path: %+v", queued)
	default:
	}
}

// The reason strings the agent handles are a wire contract with the server:
// pin each one with its outcome so a rename on either side fails loudly
// (issue 185).
func TestHandleResultReplyReasonOutcomes(t *testing.T) {
	for _, tc := range []struct {
		reason   string
		requeued bool
		delayed  bool
		pause    bool
		fails    bool
	}{
		{"Message too large: frame", false, false, false, false},
		{"Invalid message: decode", false, false, false, false},
		{"overloaded", true, true, false, false},
		{"rate_limited", true, false, true, false},
		{"batch_rejected", true, false, false, false},
		{"batch_too_large", false, false, false, false},
		{"unsupported_batch_event", false, false, false, false},
		{"result_batch_unsupported", false, false, false, true},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			results := newResultQueue(4)
			s := &session{
				results: results,
				abortCh: make(chan error, 1),
				ctx:     ctx,
				cancel:  cancel,
			}
			// A singleton frame: the batch split has nowhere to go, so the
			// batch reasons drop; multi-result splitting is covered above.
			s.trackPendingFrame("r", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`), solo: true}}, true)
			ref := "r"
			start := time.Now()
			s.handleResultReply(channelMsg{
				Ref:     &ref,
				Payload: json.RawMessage(`{"status":"error","response":{"reason":"` + tc.reason + `"}}`),
			})
			if tc.fails {
				select {
				case err := <-s.abortCh:
					_ = err
				default:
					t.Errorf("%s did not fail the session", tc.reason)
				}
				return
			}
			if tc.pause && !time.Now().Before(s.resultsPausedUntil) {
				t.Errorf("%s did not pause result sending", tc.reason)
			}
			if !tc.pause && time.Now().Before(s.resultsPausedUntil) {
				t.Errorf("%s unexpectedly paused result sending", tc.reason)
			}
			select {
			case <-results.items:
				if !tc.requeued || tc.delayed {
					t.Errorf("%s requeued immediately, want requeued=%t delayed=%t", tc.reason, tc.requeued, tc.delayed)
				}
			case <-time.After(300 * time.Millisecond):
				if tc.requeued && !tc.delayed {
					t.Errorf("%s was not requeued", tc.reason)
				}
			}
			if tc.delayed {
				select {
				case <-results.items:
					if elapsed := time.Since(start); elapsed < overloadRetryDelay {
						t.Errorf("%s retry arrived after %v, want at least %v", tc.reason, elapsed, overloadRetryDelay)
					}
				case <-time.After(overloadRetryDelay + 2*time.Second):
					t.Errorf("%s delayed retry never arrived", tc.reason)
				}
			}
		})
	}
}

// After a rate_limited reply the loop sends no result frame before the
// pause ends and sends the held result after it; the legacy lane is the
// interesting case because only the pause timer wakes it (issue 185).
func TestLoopPausesResultSendsAfterRateLimited(t *testing.T) {
	orig := rateLimitRetryDelay
	t.Cleanup(func() { rateLimitRetryDelay = orig })
	rateLimitRetryDelay = 400 * time.Millisecond

	sessionCtx, cancel := context.WithCancel(context.Background())
	results := newResultQueue(8)
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		topic:      "agent:test",
		writeCh:    make(chan writeRequest, 8),
		msgCh:      make(chan channelMsg, 8),
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		abortCh:    make(chan error, 1),
		results:    results,
	}
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}) {
		t.Fatal("seed enqueue failed")
	}

	loopDone := make(chan error, 1)
	go func() { loopDone <- s.loop(context.Background()) }()
	defer func() {
		cancel()
		select {
		case err := <-loopDone:
			_ = err
		case <-time.After(2 * time.Second):
			t.Error("loop did not end with the session")
		}
	}()

	// The fake writer acks every frame and reports the first result frame's
	// ref so the test can refuse it.
	type frameRef struct {
		data string
		ref  string
	}
	refs := make(chan frameRef, 8)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case w := <-s.writeCh:
				ref := ""
				if msg, err := decodePhoenixMessage(websocket.MessageText, w.data); err == nil && msg.Ref != nil {
					ref = *msg.Ref
				}
				refs <- frameRef{data: string(w.data), ref: ref}
				w.ack <- nil
			case <-sessionCtx.Done():
				return
			}
		}
	}()

	// The seeded result leaves at once on the legacy lane.
	var first frameRef
	select {
	case first = <-refs:
	case <-time.After(2 * time.Second):
		t.Fatal("seeded result never went out")
	}
	if first.ref == "" {
		t.Fatalf("result frame carries no ref: %s", first.data)
	}

	// The server refuses it rate_limited; the reply must reach the loop
	// before the write resolution, so feed it before the ack lands by
	// sending it now (the ack is already queued behind it in ordering
	// because handleResultReply runs for the in-flight ref at resolve).
	s.msgCh <- channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"rate_limited"}}`),
		Ref:     &first.ref,
	}

	// No result frame may leave while the pause runs. Heartbeats are far
	// apart, so any frame inside the window is a violation.
	violation := make(chan string, 1)
	go func() {
		deadline := time.Now().Add(250 * time.Millisecond)
		for time.Now().Before(deadline) {
			select {
			case fr := <-refs:
				violation <- fr.data
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	select {
	case data := <-violation:
		t.Fatalf("result frame went out during the pause: %.120s", data)
	case <-time.After(400 * time.Millisecond):
	}

	// Past the pause the requeued result is sent again.
	select {
	case fr := <-refs:
		if !strings.Contains(fr.data, "result") {
			t.Fatalf("post-pause frame is not a result: %.120s", fr.data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held result was not sent after the pause ended")
	}
}

// A batch_rejected reply resends the frame intact: the server's recovery
// keys on the first result, so the retry must lead the next frame with the
// same results in the same order, ahead of newer staged work (issue 214).
func TestBatchRejectedResendsFrameIntact(t *testing.T) {
	ctx := context.Background()
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	s := &session{results: results, resultBatches: true}
	mk := func(id byte, seq uint64) outbound {
		return outbound{event: "result", payload: json.RawMessage(`{"binary":"` + string(id) + `"}`), sequence: seq, encodedBytes: 10, lane: 2}
	}
	frame := []outbound{mk('A', 51), mk('B', 52), mk('C', 53)}
	for _, r := range frame {
		results.hold(r)
	}
	s.trackPendingFrame("rej", frame, true)
	ref := "rej"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"batch_rejected"}}`),
	})

	// Newer results already waiting in the lanes must not mix in.
	var lanes [5][]outbound
	lanes[2] = append(lanes[2], mk('D', 0), mk('E', 0), mk('F', 0))

	got, _, rejected := s.nextSendableFrame(&lanes, true)
	if !rejected {
		t.Fatal("next frame did not come from the rejected deque")
	}
	if len(got) != 3 {
		t.Fatalf("retried frame holds %d results, want 3", len(got))
	}
	for i, want := range []byte{'A', 'B', 'C'} {
		if !strings.Contains(string(got[i].payload), string(want)) {
			t.Errorf("retried frame position %d is not result %c", i, want)
		}
	}
	if len(lanes[2]) != 3 {
		t.Fatalf("newer results were consumed by the retried frame: %d left", len(lanes[2]))
	}
	// The newer results follow in a later frame.
	got2, _, rejected2 := s.nextSendableFrame(&lanes, true)
	if rejected2 {
		t.Fatal("second frame unexpectedly came from the rejected deque")
	}
	if len(got2) != 3 {
		t.Fatalf("follow-up frame holds %d results, want the 3 newer ones", len(got2))
	}
}

// The retry limit is per result: a result whose own count is spent drops,
// the rest of the frame retries with their own counters intact (issue 214).
func TestBatchRejectedPartitionsAttemptsPerResult(t *testing.T) {
	run := func(attempts ...int) (retried []int, droppedRing []uint64) {
		ctx := context.Background()
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{results: results, resultBatches: true}
		frame := make([]outbound, len(attempts))
		for i, a := range attempts {
			frame[i] = outbound{
				event: "result", payload: json.RawMessage(`{"binary":"e30="}`),
				sequence: uint64(70 + i), encodedBytes: 10, lane: 2, attempts: a,
			}
			results.hold(frame[i])
		}
		s.trackPendingFrame("part", frame, true)
		ref := "part"
		s.handleResultReply(channelMsg{
			Ref:     &ref,
			Payload: json.RawMessage(`{"status":"error","response":{"reason":"batch_rejected"}}`),
		})
		for i, a := range attempts {
			if a >= 1 {
				if _, ok := results.takeSent(uint64(70 + i)); ok {
					droppedRing = append(droppedRing, uint64(70+i))
				}
			}
		}
		retry, ok := results.takeRejectedFrame()
		if !ok {
			return nil, droppedRing
		}
		for _, r := range retry {
			retried = append(retried, r.attempts)
		}
		return retried, droppedRing
	}

	retried, _ := run(1, 0, 0)
	if len(retried) != 2 {
		t.Fatalf("frame 1,0,0 retried %d results, want the 2 fresh ones", len(retried))
	}
	for i, a := range retried {
		if a != 1 {
			t.Errorf("retried result %d attempts = %d, want 1", i, a)
		}
	}

	retried, _ = run(0, 1, 0)
	if len(retried) != 2 {
		t.Fatalf("frame 0,1,0 retried %d results, want 2 (the middle one drops)", len(retried))
	}
	for i, a := range retried {
		if a != 1 {
			t.Errorf("retried result %d attempts = %d, want 1: the spent result must not reset others", i, a)
		}
	}

	// A frame whose results are all spent drops wholesale with no retry.
	retried, _ = run(1, 1)
	if len(retried) != 0 {
		t.Errorf("spent frame retried %d results, want none", len(retried))
	}
}

// A batch rejection that arrives minutes after the write must still find
// its pending entry on an ack-mode session: the cumulative acknowledgement
// releases entries, age and count do not (issue 210).
func TestPendingAckModeSurvivesTTLAndReleasesOnAck(t *testing.T) {
	ctx := context.Background()
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	s := &session{
		results:            results,
		serverCapabilities: map[string]struct{}{capabilityResultAck: {}},
	}
	frame := []outbound{
		{event: "result", payload: json.RawMessage(`{"binary":"e30="}`), sequence: 41, encodedBytes: 10},
		{event: "result", payload: json.RawMessage(`{"binary":"e30="}`), sequence: 42, encodedBytes: 10},
	}
	for _, r := range frame {
		results.hold(r)
	}
	s.trackPendingFrame("late", frame, true)
	entry := s.pending["late"]
	entry.sentAt = time.Now().Add(-2 * pendingReplyTTL)
	s.pending["late"] = entry

	s.prunePending()
	if _, ok := s.pending["late"]; !ok {
		t.Fatal("ack-mode pending entry was pruned by age")
	}

	ref := "late"
	s.handleResultReply(channelMsg{
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"batch_rejected"}}`),
	})
	retry, ok := results.takeRejectedFrame()
	if !ok || len(retry) != 2 {
		t.Fatalf("rejected frame retry = %d results, want both frame results held intact", len(retry))
	}
	if _, ok := results.takeSent(41); ok {
		t.Error("sequence 41 is still in the sent ring after the retry requeue")
	}
	if _, ok := results.takeSent(42); ok {
		t.Error("sequence 42 is still in the sent ring after the retry requeue")
	}

	s.trackPendingFrame("notice", frame, false)
	s.releasePendingThrough(42)
	if _, ok := s.pending["notice"]; !ok {
		t.Error("unspooled pending entry was released by a result ack")
	}

	// Acks release entries by sequence: a frame covered by the cumulative
	// sequence leaves the map.
	s.trackPendingFrame("acked", frame, true)
	s.releasePendingThrough(42)
	if _, ok := s.pending["acked"]; ok {
		t.Error("ack-covered pending entry survived releasePendingThrough")
	}
	s.trackPendingFrame("newer", frame, true)
	s.releasePendingThrough(41)
	if _, ok := s.pending["newer"]; !ok {
		t.Error("pending entry past the acknowledged sequence was released early")
	}
}
