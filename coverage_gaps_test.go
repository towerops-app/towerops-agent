package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
)

// The tests in this file cover the thin error/branch paths that only trigger
// under timeouts, refusals and refusal-adjacent state the happy-path suite
// cannot reach.

func TestSessionFailDefault(t *testing.T) {
	ch := make(chan error, 1)
	ch <- errors.New("first")
	s := &session{cancel: func() {}}
	// Second failure must not block: the cause is already recorded.
	s.fail(ch, errors.New("second"))
	if got := <-ch; got.Error() != "first" {
		t.Fatalf("first error must win, got %v", got)
	}
}

func TestSessionStopPoolAndSchedulerTimeout(t *testing.T) {
	orig := poolShutdownTimeout
	poolShutdownTimeout = 30 * time.Millisecond
	t.Cleanup(func() { poolShutdownTimeout = orig })

	ctx, cancel := context.WithCancel(context.Background())
	pools := testPools(t)
	// Occupy one worker so its pool cannot drain inside the timeout.
	release := make(chan struct{})
	defer close(release)
	if !pools.snmp.submit(ctx, func() { <-release }) {
		t.Fatal("blocked task must be admitted")
	}
	// Park the scheduler on a job that never finishes so wait() times out.
	pools.scheduler.wg.Add(1)
	t.Cleanup(func() { pools.scheduler.wg.Add(-1) })

	ws, closeSrv := dialWS(t)
	defer closeSrv()
	s := &session{
		ctx:        context.Background(),
		cancel:     cancel,
		ws:         ws,
		pools:      pools,
		scheduler:  pools.scheduler,
		writeCh:    make(chan writeRequest),
		writerDone: make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	close(s.writerDone)
	close(s.readerDone)
	start := time.Now()
	s.stop() // must return after the shared budget, not block on the worker
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("stop exceeded shutdown budget: %v", elapsed)
	}
}

func TestJoinWriteError(t *testing.T) {
	ws, closeSrv := dialWS(t)
	defer closeSrv()
	_ = ws.conn.CloseNow() // next write fails deterministically
	s := &session{
		ctx:   context.Background(),
		topic: "agent:cov",
		ws:    ws,
	}
	if err := s.join("token"); err == nil {
		t.Fatal("join must surface the write error")
	}
}

func TestJoinReplyCapabilities(t *testing.T) {
	ref := "1"
	s := &session{
		ctx:   context.Background(),
		topic: "agent:cov",
		msgCh: make(chan channelMsg, 1),
		errCh: make(chan error, 1),
	}
	payload, _ := json.Marshal(map[string]any{
		"status": "ok",
		"response": map[string]any{
			"capabilities": []string{capabilityResultBatch, capabilityInventoryUpdate},
		},
	})
	s.msgCh <- channelMsg{
		Topic:   "agent:cov",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(payload),
	}
	ws, closeSrv := dialWS(t)
	defer closeSrv()
	s.ws = ws
	if err := s.join("token"); err != nil {
		t.Fatalf("join: %v", err)
	}
	if !s.resultBatches || !s.inventoryUpdates {
		t.Error("capabilities must enable both raw lanes")
	}
}

func TestMarshalPhoenixEnvelopeText(t *testing.T) {
	ref := "7"
	buf, data, binary, err := marshalPhoenixEnvelope(
		"agent:cov", "result", "j1", []byte(`{"a":1}`), &ref, false)
	if err != nil || data == nil || buf == nil {
		t.Fatalf("text envelope: %v", err)
	}
	if binary {
		t.Error("text envelope is never binary")
	}
	putFrameBuffer(buf)
}

func TestQueueResultFrameSessionError(t *testing.T) {
	orig := writeQueueTimeout
	writeQueueTimeout = 500 * time.Millisecond
	t.Cleanup(func() { writeQueueTimeout = orig })

	sessionCtx, cancel := context.WithCancel(context.Background())
	s := &session{
		ctx:     sessionCtx,
		writeCh: make(chan writeRequest), // unread: the write never completes
		results: newResultQueueForAgentBytes(sessionCtx, 1<<20),
	}
	// A cancelled session fails before enqueueing the frame.
	cancel()
	if _, err := s.queueResultFrame(
		[]outbound{{event: "result", protoPayload: []byte("x")}}, "result", true); err == nil {
		t.Fatal("dead session must surface sessionErr")
	}
}

func TestInFlightResultsNil(t *testing.T) {
	if inFlightResults(nil) != nil {
		t.Fatal("nil write must return nil results")
	}
}

func TestLoopChannelHeartbeatEnqueueFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		orig := writeQueueTimeout
		origHB := channelHeartbeatInterval
		writeQueueTimeout = 5 * time.Millisecond
		channelHeartbeatInterval = 10 * time.Millisecond
		t.Cleanup(func() {
			writeQueueTimeout = orig
			channelHeartbeatInterval = origHB
		})

		ctx := context.Background()
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s, end := loopSession(ctx, results)
		defer end()
		s.writeCh = make(chan writeRequest) // unbuffered and unread: enqueue fails

		done := make(chan error, 1)
		go func() { done <- s.loop(context.Background()) }()
		// The heartbeat tick must fire and hit the putFrameBuffer else-arm;
		// give it a beat before cancelling.
		time.Sleep(50 * time.Millisecond)
		end()
		if err := <-done; err != nil && !errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
	})
}

func TestLoopBatchFlushWriteFailure(t *testing.T) {
	origDelay, origTimeout := resultBatchFlushDelay, writeQueueTimeout
	resultBatchFlushDelay = 5 * time.Millisecond
	writeQueueTimeout = 5 * time.Millisecond
	t.Cleanup(func() {
		resultBatchFlushDelay = origDelay
		writeQueueTimeout = origTimeout
	})

	ctx := context.Background()
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	results.enqueue(outbound{event: "result", protoPayload: []byte("x"), lane: 2})
	s, end := loopSession(ctx, results)
	defer end()
	s.writeCh = make(chan writeRequest) // enqueueWrite times out
	s.resultBatches = true

	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("batch flush write failure must end the loop")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("loop did not end")
	}
}

func TestResultQueueForAgentBytesDefault(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 0)
	if q.byteLimit != defaultResultSpoolBytes {
		t.Errorf("default byte limit: %d", q.byteLimit)
	}
}

func TestResultQueueHoldGrow(t *testing.T) {
	// Guard arms first: count-mode and sequence-0 both return without holding.
	countQ := newResultQueue(4)
	countQ.hold(outbound{event: "result", sequence: 1, encodedBytes: 4})
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	q.hold(outbound{event: "result", sequence: 0, encodedBytes: 4})
	if q.sentCount != 0 {
		t.Fatal("guard arms must not hold")
	}
	// sent starts empty: the first hold grows it to 8 slots. Filling those
	// and holding one more forces the copy loop on the second grow.
	for seq := uint64(1); seq <= 9; seq++ {
		q.hold(outbound{event: "result", sequence: seq, encodedBytes: 4})
	}
	if q.sentCount != 9 || len(q.sent) < 9 {
		t.Fatalf("sentCount/len = %d/%d", q.sentCount, len(q.sent))
	}
}

func TestAckThroughPartial(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	for seq := uint64(1); seq <= 4; seq++ {
		q.hold(outbound{event: "result", sequence: seq, encodedBytes: 4})
	}
	// Guard arms: count-mode and cumulative=0 both return early.
	countQ := newResultQueue(4)
	if countQ.ackThrough(2) != 0 {
		t.Error("count-mode ackThrough must no-op")
	}
	if q.ackThrough(0) != 0 {
		t.Error("zero cumulative must no-op")
	}
	// Ack only the first two; seqs 3-4 stay held.
	if released := q.ackThrough(2); released != 2 {
		t.Fatalf("released = %d, want 2", released)
	}
	if q.sentCount != 2 {
		t.Fatalf("sentCount = %d, want 2", q.sentCount)
	}
}

func TestUnholdMiddle(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	for seq := uint64(1); seq <= 3; seq++ {
		q.hold(outbound{event: "result", sequence: seq, encodedBytes: 4})
	}
	// Guard arms.
	countQ := newResultQueue(4)
	countQ.unhold(2)
	q.unhold(0)
	q.unhold(2) // middle entry: tail compacts forward
	if q.sentCount != 2 {
		t.Fatalf("sentCount = %d", q.sentCount)
	}
	remaining := map[uint64]bool{}
	for i := range q.sentCount {
		remaining[q.sent[i].sequence] = true
	}
	if !remaining[1] || !remaining[3] || remaining[2] {
		t.Errorf("remaining sequences: %v", remaining)
	}
}

func TestReleaseCapacityZeroesAccounting(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	q.byteUsage.Store(8)
	q.depth.Store(1)
	q.releaseCapacity(outbound{event: "result", encodedBytes: 8})
	if q.byteUsage.Load() != 0 || q.depth.Load() != 0 {
		t.Errorf("release must zero accounting: %d %d", q.byteUsage.Load(), q.depth.Load())
	}
}

func TestEnqueueIngressFull(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	// Fill the small ingress channel without a consumer: the next enqueue
	// releases the charge and reports a drop.
	for i := 0; i < resultIngressDepth; i++ {
		if !q.enqueue(outbound{event: "result", payload: json.RawMessage("x")}) {
			t.Fatalf("ingress slot %d must admit", i)
		}
	}
	if q.enqueue(outbound{event: "result", payload: json.RawMessage("x")}) {
		t.Fatal("full ingress must refuse")
	}
	if q.dropped.Load() == 0 {
		t.Error("refused enqueue must count a drop")
	}
}

func TestSubmitJobPingEngineRefusal(t *testing.T) {
	// Full engine submit queue → submitPingJob fails inside the ping pool
	// dispatch → reportPoolRejection + done.
	engine := newPingEngine(context.Background())
	for i := 0; i < cap(engine.submit); i++ {
		engine.submit <- &pingJob{ctx: context.Background(), cancel: func() {}}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := testPools(t)
	pools.pingEngine.shutdown()
	pools.pingEngine = engine
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	done := make(chan struct{}, 1)
	job := &pb.AgentJob{
		JobId:      "ping-refused",
		JobType:    pb.JobType_PING,
		DeviceId:   "dev-p",
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1"},
	}
	ok := submitJob(ctx, job, pools, out, func() { done <- struct{}{} }, false, time.Time{})
	<-done
	if !ok {
		// submitJob still returns true for ping dispatch; the refusal is
		// reported asynchronously through notices.
		t.Error("ping dispatch must return true even when the engine refuses")
	}
	select {
	case notice := <-pools.notices:
		if notice.event != "error" {
			t.Errorf("notice event = %q", notice.event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rejection notice missing")
	}
}

func TestSubmitJobClosedPool(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := testPools(t)
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	pools.snmp.stop() // closed, not paused → reportPoolRejection
	done := make(chan struct{}, 1)
	job := &pb.AgentJob{
		JobId:      "snmp-refused",
		JobType:    pb.JobType_POLL,
		DeviceId:   "dev-s",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}
	if submitJob(ctx, job, pools, out, func() { done <- struct{}{} }, true, time.Time{}) {
		t.Error("closed pool must refuse")
	}
	<-done
	select {
	case notice := <-pools.notices:
		if notice.event != "error" {
			t.Errorf("notice event = %q", notice.event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rejection notice missing")
	}
}

func TestRuntimeSettingDefaults(t *testing.T) {
	configureAgentRuntime(agentRuntimeConfig{
		ResultSpoolBytes:    4096,
		DisconnectGrace:     42 * time.Second,
		SNMPConcurrency:     12,
		MikrotikConcurrency: 7,
		PingConcurrency:     9,
		CheckConcurrency:    11,
	})
	t.Cleanup(func() {
		configureAgentRuntime(agentRuntimeConfig{
			SNMPDeviceRate:   50,
			ResultSpoolBytes: 64 << 20,
			DisconnectGrace:  15 * time.Minute,
		})
	})

	if got := resultSpoolByteLimit(); got != 4096 {
		t.Errorf("resultSpoolByteLimit = %d", got)
	}
	if got := disconnectGracePeriod(); got != 42*time.Second {
		t.Errorf("disconnectGracePeriod = %v", got)
	}
	if got := snmpPoolSize(); got != 12 {
		t.Errorf("snmpPoolSize = %d", got)
	}
	if got := mikrotikPoolSize(); got != 7 {
		t.Errorf("mikrotikPoolSize = %d", got)
	}
	if got := pingPoolSize(); got != 9 {
		t.Errorf("pingPoolSize = %d", got)
	}
	if got := checksPoolSize(); got != 11 {
		t.Errorf("checksPoolSize = %d", got)
	}

	configureAgentRuntime(agentRuntimeConfig{})
	if got := resultSpoolByteLimit(); got != defaultResultSpoolBytes {
		t.Errorf("zero config must fall back: %d", got)
	}
	if got := disconnectGracePeriod(); got != 15*time.Minute {
		t.Errorf("zero grace must fall back: %v", got)
	}
}

func TestPollerGraceTimerDoesNotRestart(t *testing.T) {
	// Pin a long grace so the armed timer cannot fire while the test
	// inspects it; expiry is driven explicitly below.
	configureAgentRuntime(agentRuntimeConfig{
		DisconnectGrace: time.Hour,
	})
	t.Cleanup(func() {
		configureAgentRuntime(agentRuntimeConfig{
			SNMPDeviceRate:   50,
			ResultSpoolBytes: 64 << 20,
			DisconnectGrace:  15 * time.Minute,
		})
	})

	done := make(chan struct{})
	close(done)
	p := &processPoller{
		cancel:       func() {},
		maintainDone: done,
		stopDone:     make(chan struct{}),
	}
	p.attached.Store(true)
	p.disconnected()
	armed := p.graceTimer
	if armed == nil {
		t.Fatal("first disconnect must arm the grace countdown")
	}
	// The retry loop calls disconnected() after every failed attempt; the
	// countdown must keep the original deadline rather than restarting, or
	// the grace never expires while the agent keeps trying (issue 5150).
	p.disconnected()
	if p.graceTimer != armed {
		t.Fatal("second disconnect restarted the grace countdown")
	}
	// The countdown still runs the expiry path: advancing the armed timer
	// stops the poller.
	armed.Reset(time.Millisecond)
	select {
	case <-p.stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("grace expiry did not stop the poller")
	}
}

func TestInventoryResultAppliesViaPoller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := testPools(t)
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	s := &session{
		jobCtx:    ctx,
		pools:     pools,
		scheduler: pools.scheduler,
		results:   out,
		poller:    &processPoller{pools: pools, scheduler: pools.scheduler},
	}
	s.applyInventoryDecode(inventoryDecodeResult{
		event:   "inventory_update",
		decoded: true,
		update:  &pb.AgentInventoryUpdate{Revision: 5},
	}, pools, out)

	// nil poller fallback applies directly.
	s.poller = nil
	s.applyInventoryDecode(inventoryDecodeResult{
		event:   "inventory_update",
		decoded: true,
		update:  &pb.AgentInventoryUpdate{Revision: 6},
	}, pools, out)
	if got := pools.appliedRevision.Load(); got != 6 {
		t.Errorf("applied revision = %d, want 6", got)
	}
}

func TestApplyJobListRemoteScheduling(t *testing.T) {
	ctx := context.Background()
	pools := testPools(t)
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	applyJobList(ctx, "jobs", &pb.AgentJobList{Jobs: []*pb.AgentJob{
		{JobId: "j1", JobType: pb.JobType_PING, IntervalSeconds: 60, SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1"}},
	}}, pools, out)
	applyCheckList(ctx, "check_jobs", &pb.CheckList{Checks: []*pb.Check{
		{Id: "c1", CheckType: "tcp", IntervalSeconds: 60},
	}}, pools, out)
	if len(pools.scheduler.jobs) != 1 || pools.scheduler.jobs["j1"] == nil {
		t.Errorf("scheduled jobs = %v, want j1", pools.scheduler.jobs)
	}
	if len(pools.scheduler.checks) != 1 || pools.scheduler.checks["c1"] == nil {
		t.Errorf("scheduled checks = %v, want c1", pools.scheduler.checks)
	}
}

func TestApplyJobListStopAccepting(t *testing.T) {
	ctx := context.Background()
	pools := testPools(t)
	pools.stopAccepting.Store(true)
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	applyJobList(ctx, "jobs", &pb.AgentJobList{}, pools, out)
	applyCheckList(ctx, "check_jobs", &pb.CheckList{}, pools, out)
	if got := pools.rejectedInventory.Load(); got == "" {
		t.Error("refused inventory must record the rejected frame")
	}
}

func TestExpandInventoryQueryDedup(t *testing.T) {
	// Columns × indexes produce duplicates the appendOID dedup drops; the
	// empty OID and the zero index are skipped entirely.
	query := &pb.SnmpQuery{
		Oids:       []string{".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.1.0", ""},
		OidColumns: []string{"", ".1.3.6.1.2.1.25"},
		OidIndexes: []uint32{0, 3, 3},
	}
	got := expandSnmpQueryOIDs(query)
	want := []string{".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.25.3"}
	if len(got) != len(want) {
		t.Fatalf("expanded = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expanded[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestFullSyncDefaultsAndRemoveChecks(t *testing.T) {
	ctx := context.Background()
	pools := testPools(t)
	out := newResultQueueForAgentBytes(ctx, 8<<20)

	// ChunkCount/ChunkIndex unset must default to 1.
	update := &pb.AgentInventoryUpdate{Revision: 1, FullSync: true}
	applyInventoryUpdate(pools, pools.scheduler, update, out)
	if update.ChunkCount != 1 || update.ChunkIndex != 1 {
		t.Errorf("chunk defaults: %d %d", update.ChunkCount, update.ChunkIndex)
	}
}

func TestIncrementalRemoveChecks(t *testing.T) {
	ctx := context.Background()
	pools := testPools(t)
	out := newResultQueueForAgentBytes(ctx, 8<<20)

	// Seed two checks via a full sync: removing one leaves the other, which
	// exercises the filtered append arm.
	full := &pb.AgentInventoryUpdate{
		Revision: 1,
		FullSync: true,
		UpsertChecks: []*pb.Check{
			{Id: "keep", CheckType: "tcp", IntervalSeconds: 60},
			{Id: "stays", CheckType: "tcp", IntervalSeconds: 60},
		},
	}
	applyInventoryUpdate(pools, pools.scheduler, full, out)

	inc := &pb.AgentInventoryUpdate{
		Revision:       2,
		RemoveCheckIds: []string{"keep"},
		Upserts:        []*pb.AgentJob{{JobId: "j9", JobType: pb.JobType_PING, SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1"}}},
		RemoveJobIds:   []string{"ghost"},
	}
	applyInventoryUpdate(pools, pools.scheduler, inc, out)
	if pools.appliedRevision.Load() != 2 {
		t.Errorf("applied revision = %d", pools.appliedRevision.Load())
	}
}

func TestAssemblerBoundRejects(t *testing.T) {
	ctx := context.Background()
	pools := testPools(t)
	out := newResultQueueForAgentBytes(ctx, 8<<20)

	// First chunk near the bound; the second pushes over it.
	big := strings.Repeat("x", maxInventoryAssemblyBytes/2)
	update := &pb.AgentInventoryUpdate{
		Revision:   1,
		FullSync:   true,
		ChunkCount: 2,
		ChunkIndex: 1,
		Upserts:    []*pb.AgentJob{{JobId: big}},
	}
	applyInventoryUpdate(pools, pools.scheduler, update, out)

	second := &pb.AgentInventoryUpdate{
		Revision:   1,
		FullSync:   true,
		ChunkCount: 2,
		ChunkIndex: 2,
		Upserts:    []*pb.AgentJob{{JobId: big}},
	}
	applyInventoryUpdate(pools, pools.scheduler, second, out)
	select {
	case res := <-out.items:
		if res.event != "error" {
			t.Errorf("event = %q", res.event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("assembly bound rejection missing")
	}
}

func TestSchedulePhaseZeroInterval(t *testing.T) {
	if got := schedulePhase("job", 0); got != 0 {
		t.Errorf("schedulePhase(0) = %v", got)
	}
	if got := wallClockPhaseDelay("job", 0, time.Now()); got != 0 {
		t.Errorf("wallClockPhaseDelay(0) = %v", got)
	}
}

func TestSchedulerPhaseFallbackInterval(t *testing.T) {
	// A spec with no interval falls back to legacyJobInterval for phasing.
	ctx, cancel := context.WithCancel(context.Background())
	sched := newRecurringScheduler(ctx, realScheduleClock{})
	entry := &scheduleEntry{
		stopped: make(chan struct{}),
		spec: scheduleSpec{
			id:       "zero-interval",
			interval: 0,
			submit: func(ctx context.Context, planned time.Time, done func()) bool {
				done()
				return true
			},
		},
	}
	sched.wg.Add(1)
	cancel() // run() computes the fallback phase then exits on ctx
	sched.run(ctx, entry)
	select {
	case <-entry.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduler entry did not stop")
	}
}

func TestNoteInventoryFootprintPerDeviceFloor(t *testing.T) {
	orig := inventoryFootprintCurrent.Load()
	t.Cleanup(func() { inventoryFootprintCurrent.Store(orig) })
	noteInventoryFootprint(4, 2, maxDecodedJobPayloadBytes) // 2/4 = 0, floored to 1
	if got := inventoryCapacityDevices(); got != uint64(maxDecodedJobPayloadBytes) {
		t.Errorf("capacity with per-device floor = %d, want the full bound", got)
	}
}

func TestDeliverNotifyFull(t *testing.T) {
	notify := make(chan pingSocketEvent, 1)
	notify <- pingSocketEvent{} // full: send takes default arm
	w := &pingWaiter{
		ch:     make(chan icmpReply, 1),
		notify: notify,
		dst:    net.ParseIP("10.0.0.1"),
	}
	s := &icmpSocket{}
	s.deliver(w, icmpReply{received: time.Now()})
	select {
	case <-w.ch:
	case <-time.After(time.Second):
		t.Fatal("waiter channel must still receive")
	}
}

func TestFallbackLoop(t *testing.T) {
	e, pj, out := newTestPingJob(t, true)
	done := make(chan struct{}, 1)
	pj.done = func() { done <- struct{}{} }
	orig := execPingSeries
	t.Cleanup(func() { execPingSeries = orig })
	execPingSeries = func(ctx context.Context, ip string, count, timeoutMs int) (int, float64, error) {
		return count, 2.0, nil
	}
	var wg sync.WaitGroup
	e.wg.Add(1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.runFallback()
	}()
	e.fallback <- pj
	select {
	case <-out.items:
	case <-time.After(2 * time.Second):
		t.Fatal("fallback round produced no result")
	}
	e.cancel()
	wg.Wait()
}

func TestSNMPDeviceStateDialRetries(t *testing.T) {
	state := newSNMPDeviceState(1000)
	job := &pb.AgentJob{
		JobId:          "dial-retries",
		SnmpDevice:     &pb.SnmpDevice{Ip: "127.0.0.1", Community: "public", Version: "2c"},
		SnmpRetries:    0,
		SnmpRetriesSet: true,
	}
	conn, release, err := state.dial(context.Background(), job)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer release()
	limited, ok := conn.(*rateLimitedQuerier)
	if !ok {
		t.Fatalf("conn = %T", conn)
	}
	inner, ok := limited.q.(*gosnmp.GoSNMP)
	if !ok {
		t.Fatalf("inner = %T", limited.q)
	}
	if inner.Retries != 0 {
		t.Errorf("SnmpRetriesSet with 0 must pin retries to 0: %d", inner.Retries)
	}
}

func TestSNMPDialNoRetriesCtx(t *testing.T) {
	state := newSNMPDeviceState(1000)
	job := &pb.AgentJob{
		JobId:      "dial-noretry",
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1", Community: "public", Version: "2c"},
	}
	ctx := snmpWithoutRetries(context.Background())
	conn, release, err := state.dial(ctx, job)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer release()
	limited := conn.(*rateLimitedQuerier)
	inner := limited.q.(*gosnmp.GoSNMP)
	if inner.Retries != 0 || inner.Timeout != snmpSilentProbeTimeout {
		t.Errorf("silent probe ctx: retries=%d timeout=%v", inner.Retries, inner.Timeout)
	}
}

func TestSNMPDialReleaseAfterCancel(t *testing.T) {
	// release() after ctx cancellation must close the socket and evict the
	// cached session — the arm previously covered only by poll timing.
	state := newSNMPDeviceState(1000)
	job := &pb.AgentJob{
		JobId:      "dial-release-cancel",
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1", Community: "public", Version: "2c"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	conn, release, err := state.dial(ctx, job)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sock := conn.(*rateLimitedQuerier).q.(*gosnmp.GoSNMP).Conn
	cancel()
	release()
	if state.session != nil {
		t.Error("cancelled release must evict the cached session")
	}
	if _, err := sock.Write([]byte("x")); err == nil {
		t.Error("cancelled release must close the socket")
	}
}

func TestObserveRTTBranches(t *testing.T) {
	s := newSNMPDeviceState(10)
	s.observeRTT(0) // non-positive ignored
	if s.rtt != 0 {
		t.Error("zero sample must not set rtt")
	}
	s.observeRTT(5 * time.Millisecond)
	if s.rtt != 5*time.Millisecond {
		t.Errorf("first sample sets rtt: %v", s.rtt)
	}
	s.observeRTT(10 * time.Millisecond)
	if s.rtt == 0 {
		t.Error("second sample must still leave rtt set")
	}
}

func TestWalkTooBigNilState(t *testing.T) {
	ctx := context.Background()
	state := newSNMPDeviceState(10)
	// tooBig with nil queue state halves repetitions (>1) then retries.
	calls := 0
	bulk := &mockSnmpQuerier{getBulkFunc: func(oids []string, nr uint8, mr uint32) (*gosnmp.SnmpPacket, error) {
		calls++
		if calls == 1 {
			return &gosnmp.SnmpPacket{Error: gosnmp.TooBig}, nil
		}
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.9", Type: gosnmp.EndOfMibView},
		}}, nil
	}}
	_, errs := snmpWalkRoots(ctx, bulk, []string{".1.3.6.1"}, false, nil)
	_ = state
	if calls < 2 {
		t.Errorf("halved retry must re-request: %d calls", calls)
	}
	_ = errs
}

func TestWalkFullResponseNilState(t *testing.T) {
	ctx := context.Background()
	// A full first response (vars == active*repetitions) with nil state
	// adapts repetitions upward: covered by a second call carrying a small
	// varbind count that ends the walk.
	calls := 0
	bulk := &mockSnmpQuerier{getBulkFunc: func(oids []string, nr uint8, mr uint32) (*gosnmp.SnmpPacket, error) {
		calls++
		if calls == 1 {
			vars := make([]gosnmp.SnmpPDU, snmpMaxRepetitions)
			for i := range vars {
				vars[i] = gosnmp.SnmpPDU{
					Name:  ".1.3.6.1." + string(rune('a'+i%26)),
					Type:  gosnmp.Integer,
					Value: i,
				}
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		}
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.zzz", Type: gosnmp.EndOfMibView},
		}}, nil
	}}
	_, _ = snmpWalkRoots(ctx, bulk, []string{".1.3.6.1"}, false, nil)
	if calls < 2 {
		t.Errorf("full response should trigger another round: %d", calls)
	}
}

func TestWalkAbsorbError(t *testing.T) {
	ctx := context.Background()
	// Second binding for the same root is non-increasing → pduErr path.
	bulk := &mockSnmpQuerier{getBulkFunc: func(oids []string, nr uint8, mr uint32) (*gosnmp.SnmpPacket, error) {
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.5", Type: gosnmp.Integer, Value: 1},
			{Name: ".1.3.6.1.2", Type: gosnmp.Integer, Value: 2}, // decreases
		}}, nil
	}}
	_, errs := snmpWalkRoots(ctx, bulk, []string{".1.3.6.1"}, false, nil)
	if len(errs) == 0 || errs[0].err == nil {
		t.Error("non-increasing OID must error the root")
	}
}

func TestWalkExactRootStored(t *testing.T) {
	st := newSnmpWalkRootState(".1.3.6.1.2.1.1.1.0")
	done, exact, err := st.absorb(gosnmp.SnmpPDU{
		Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: "leaf"})
	// The device already answered the leaf: the value is stored and no
	// exact GET is needed.
	if err != nil || !done || exact {
		t.Fatalf("exact leaf: done=%v exact=%v err=%v", done, exact, err)
	}
	if st.values["1.3.6.1.2.1.1.1.0"] != "leaf" {
		t.Errorf("leaf value not stored: %v", st.values)
	}
}

// Absent roots must share one batched GET for the leaf check instead of one
// paced request each (issue 5166).
func TestWalkExactLeavesShareOneGet(t *testing.T) {
	ctx := context.Background()
	roots := []string{
		".1.3.6.1.4.1.9.9.1",
		".1.3.6.1.4.1.9.9.2",
		".1.3.6.1.4.1.9.9.3",
		".1.3.6.1.4.1.9.9.4",
		".1.3.6.1.4.1.9.9.5",
	}
	var getCalls [][]string
	bulk := &mockSnmpQuerier{
		getBulkFunc: func(oids []string, nr uint8, mr uint32) (*gosnmp.SnmpPacket, error) {
			// Every root's first answer escapes its subtree.
			vars := make([]gosnmp.SnmpPDU, len(oids))
			for i := range oids {
				vars[i] = gosnmp.SnmpPDU{Name: ".1.3.6.1.9.9.9", Type: gosnmp.Integer, Value: 1}
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
		getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
			getCalls = append(getCalls, append([]string(nil), oids...))
			vars := make([]gosnmp.SnmpPDU, len(oids))
			for i, oid := range oids {
				vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject}
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
	}
	_, errs := snmpWalkRoots(ctx, bulk, roots, false, nil)
	if len(getCalls) != 1 || len(getCalls[0]) != 5 {
		t.Fatalf("exact GETs: got %d calls %v, want one GET with 5 OIDs", len(getCalls), getCalls)
	}
	for i, e := range errs {
		if e.err != nil {
			t.Errorf("root %d should complete cleanly: %v", i, e.err)
		}
	}

	// A silent device stops the whole leaf check after one attempt.
	getCalls = nil
	bulk.getFunc = func(oids []string) (*gosnmp.SnmpPacket, error) {
		getCalls = append(getCalls, oids)
		return nil, context.DeadlineExceeded
	}
	_, errs = snmpWalkRoots(ctx, bulk, roots, false, nil)
	if len(getCalls) != 1 {
		t.Fatalf("silent device: got %d GET calls, want 1", len(getCalls))
	}
	for i, e := range errs {
		if !e.noResponse {
			t.Errorf("root %d must be flagged noResponse", i)
		}
	}
}

func TestExecuteSnmpJobPlainConn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	job := &pb.AgentJob{
		JobId:      "cov-plain",
		DeviceId:   "cov-plain-dev",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.8", Community: "public", Version: "2c"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1"},
		}},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{getBulkFunc: func(oids []string, nr uint8, mr uint32) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
				{Name: ".1.3.6.1.9", Type: gosnmp.EndOfMibView},
			}}, nil
		}}, func() {}, nil
	}
	executeSnmpJob(ctx, job, out)
	select {
	case res := <-out.items:
		if res.event != "result" {
			t.Errorf("event = %q", res.event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no result")
	}
}

func TestExecuteSnmpJobWalkTimeoutMarksSilent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	job := &pb.AgentJob{
		JobId:      "cov-walktimeout",
		DeviceId:   "cov-walktimeout-dev",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.9", Community: "public", Version: "2c"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1"},
		}},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{getBulkFunc: func(oids []string, nr uint8, mr uint32) (*gosnmp.SnmpPacket, error) {
			return nil, errTimeoutForTest{}
		}}, func() {}, nil
	}
	executeSnmpJob(ctx, job, out)
	select {
	case res := <-out.items:
		if res.event != "result" {
			t.Errorf("event = %q", res.event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no result")
	}
	state := defaultSNMPEngine.state(job)
	if !state.isSilent() {
		t.Error("unanswered walk must mark the device silent")
	}
}

type errTimeoutForTest struct{}

func (errTimeoutForTest) Error() string   { return "request timeout (after 0 retries)" }
func (errTimeoutForTest) Timeout() bool   { return true }
func (errTimeoutForTest) Temporary() bool { return true }

type fakeNetConn struct {
	net.Conn // nil embedded; only LocalAddr is exercised
}

func (fakeNetConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5050}
}

func TestRecordAndDrainLocalAddr(t *testing.T) {
	ch := make(chan string, 1)
	recordLocalAddr(ch, fakeNetConn{})
	if got := lastLocalAddr(ch); got == "" {
		t.Error("recorded addr must drain")
	}
	// Second record on a full channel must not block.
	recordLocalAddr(ch, fakeNetConn{})
	recordLocalAddr(ch, fakeNetConn{})
	if got := lastLocalAddr(ch); got == "" {
		t.Error("drained channel must yield the last recorded addr")
	}
	if got := lastLocalAddr(ch); got != "" {
		t.Errorf("empty channel must yield \"\": %q", got)
	}
}

func TestExecuteSnmpJobLimitedGetTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	job := &pb.AgentJob{
		JobId:      "cov-limited-timeout",
		DeviceId:   "cov-limited-timeout-dev",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.11", Community: "public", Version: "2c"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_GET,
			Oids:      []string{".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.3.0"},
		}},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	snmpDial = func(dialCtx context.Context, j *pb.AgentJob) (snmpQuerier, func(), error) {
		return &rateLimitedQuerier{
			ctx:    dialCtx,
			cached: true,
			device: newTokenBucket(1000, nil),
			q: &mockSnmpQuerier{getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return nil, errTimeoutForTest{}
			}},
		}, func() {}, nil
	}
	executeSnmpJob(ctx, job, out)
	select {
	case res := <-out.items:
		if res.event != "result" {
			t.Errorf("event = %q", res.event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no result")
	}
}

// A session cancelled while its result frame waits for the writer reports
// the session error and leaves the frame unsent. The encoder seam cancels
// the session after the entry check, so enqueueWrite sees the cancellation.
func TestQueueResultFrameCancelledDuringEnqueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orig := resultBatchEncoder
	resultBatchEncoder = func(results []outbound) *pb.AgentResultBatch {
		cancel()
		return orig(results)
	}
	t.Cleanup(func() { resultBatchEncoder = orig })

	writeCh := make(chan writeRequest) // unbuffered and unread
	s := &session{
		ctx: ctx, resultBatches: true, topic: "agent:test",
		results: newResultQueueForAgentBytes(ctx, 1<<20),
		writeCh: writeCh,
	}

	w, err := s.queueResultFrame([]outbound{{event: "result", protoPayload: []byte("x")}}, "result", true)
	if w != nil || !errors.Is(err, errSessionCancelled) {
		t.Fatalf("queueResultFrame = %v, %v; want nil, errSessionCancelled", w, err)
	}
	if len(writeCh) != 0 {
		t.Fatal("cancelled frame reached the writer")
	}
}

func TestRetryResultsEmptyLeavesRetryLaneEmpty(t *testing.T) {
	s := &session{results: newResultQueue(4)}
	s.retryResults(nil)
	if _, ok := s.results.takeRetry(); ok {
		t.Fatal("empty retry put a result on the retry lane")
	}
}

// The decoder stops when the session ends while its result queue is full,
// instead of blocking forever on a loop that no longer reads results.
func TestInventoryDecoderStopsWhenResultsBackUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		s := &session{ctx: ctx}
		s.startInventoryDecoder()
		for range inventoryDecodeQueueDepth + 1 {
			s.inventoryWork <- inventoryDecodeRequest{event: "jobs"}
		}
		synctest.Wait()
		if got := len(s.inventoryResult); got != inventoryDecodeQueueDepth {
			t.Fatalf("buffered results = %d, want %d", got, inventoryDecodeQueueDepth)
		}
		if got := len(s.inventoryWork); got != 0 {
			t.Fatalf("queued work = %d, want 0 while the decoder holds the last request", got)
		}
		// synctest.Test fails if the decoder goroutine outlives the bubble.
		cancel()
	})
}

// A summary window with no job activity logs nothing.
func TestJobSummaryLoggerSkipsIdleWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })
		jobSummary.run.Store(0)
		jobSummary.failed.Store(0)
		jobSummary.partial.Store(0)
		jobSummary.dropped.Store(0)

		stop := startJobSummaryLogger(context.Background())
		time.Sleep(jobSummaryInterval)
		synctest.Wait()
		stop()

		if strings.Contains(buf.String(), "job summary") {
			t.Fatalf("idle window logged a summary: %s", buf.String())
		}
	})
}

// Each maintenance tick drops reachability hints older than their max age.
func TestSNMPMaintenanceTickExpiresReachability(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const device = "dev-maintenance-tick"
		reachabilityMu.Lock()
		reachByDevice[device] = deviceReachability{reachable: true, at: time.Now()}
		reachabilityMu.Unlock()
		t.Cleanup(func() {
			reachabilityMu.Lock()
			delete(reachByDevice, device)
			reachabilityMu.Unlock()
		})

		ctx, cancel := context.WithCancel(context.Background())
		p := &processPoller{workCtx: ctx, maintainDone: make(chan struct{})}
		p.startSNMPMaintenance()
		time.Sleep(snmpPingHintMaxAge + snmpSessionMaintenanceInterval)
		synctest.Wait()

		reachabilityMu.RLock()
		_, kept := reachByDevice[device]
		reachabilityMu.RUnlock()
		if kept {
			t.Error("stale reachability hint survived a maintenance tick")
		}
		cancel()
		<-p.maintainDone
	})
}
