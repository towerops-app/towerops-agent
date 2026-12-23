// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

// TestExpandSnmpQueryOIDs covers the compact interface form: plain OIDs stay
// first, every column/index pair expands once, duplicates are dropped, and an
// empty side expands nothing.
func TestExpandSnmpQueryOIDs(t *testing.T) {
	query := &pb.SnmpQuery{
		Oids:       []string{"1.3.6.1.2.1.1.3.0"},
		OidColumns: []string{"1.3.6.1.2.1.2.2.1.1", "1.3.6.1.2.1.2.2.1.1."},
		OidIndexes: []uint32{1, 10101},
	}
	got := expandSnmpQueryOIDs(query)
	want := []string{
		"1.3.6.1.2.1.1.3.0",
		"1.3.6.1.2.1.2.2.1.1.1",
		"1.3.6.1.2.1.2.2.1.1.10101",
	}
	if len(got) != len(want) {
		t.Fatalf("expanded %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expanded[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	empty := expandSnmpQueryOIDs(&pb.SnmpQuery{OidColumns: []string{"1.2.3"}})
	if len(empty) != 0 {
		t.Fatalf("columns without indexes expanded to %v", empty)
	}
}

// TestInventoryFullSyncAppliesAtomically verifies that chunks of a full sync
// are buffered until the last one lands, then replace the schedule once.
func TestInventoryFullSyncAppliesAtomically(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	job := &pb.AgentJob{JobId: "job-1", IntervalSeconds: 300}
	first := &pb.AgentInventoryUpdate{
		Revision: 7, FullSync: true, ChunkIndex: 1, ChunkCount: 2,
		Upserts: []*pb.AgentJob{job},
	}
	second := &pb.AgentInventoryUpdate{
		Revision: 7, FullSync: true, ChunkIndex: 2, ChunkCount: 2,
		RemoveJobIds: []string{"stale"},
	}

	applyInventoryUpdate(pools, scheduler, first, results)
	if got := len(scheduler.jobs); got != 0 {
		t.Fatalf("partial full sync applied %d jobs", got)
	}
	if got := pools.appliedRevision.Load(); got != 0 {
		t.Fatalf("partial full sync advanced revision to %d", got)
	}

	applyInventoryUpdate(pools, scheduler, second, results)
	if got := len(scheduler.jobs); got != 1 {
		t.Fatalf("completed full sync scheduled %d jobs, want 1", got)
	}
	if got := pools.appliedRevision.Load(); got != 7 {
		t.Fatalf("applied revision = %d, want 7", got)
	}

	// An older incremental change is ignored once reconciliation lands.
	stale := &pb.AgentInventoryUpdate{
		Revision: 6, Upserts: []*pb.AgentJob{{JobId: "stale-job", IntervalSeconds: 60}},
	}
	applyInventoryUpdate(pools, scheduler, stale, results)
	if got := len(scheduler.jobs); got != 1 {
		t.Fatalf("stale update changed the schedule to %d jobs", got)
	}
}

// TestInventoryFullSyncAssemblyIsPerPools pins ownership of chunked assembly
// state: two poller pool sets interleave chunks without merging each other's
// schedules.
func TestInventoryFullSyncAssemblyIsPerPools(t *testing.T) {
	pools1, scheduler1, results1 := capacityTestRig(t)
	pools2, scheduler2, results2 := capacityTestRig(t)

	for _, step := range []struct {
		pools     *jobPools
		scheduler *recurringScheduler
		results   *resultQueue
		jobID     string
		chunk     uint32
	}{
		{pools1, scheduler1, results1, "one-job", 1},
		{pools2, scheduler2, results2, "two-job", 1},
		{pools1, scheduler1, results1, "", 2},
		{pools2, scheduler2, results2, "", 2},
	} {
		update := &pb.AgentInventoryUpdate{
			Revision: 3, FullSync: true, ChunkIndex: step.chunk, ChunkCount: 2,
		}
		if step.jobID != "" {
			update.Upserts = []*pb.AgentJob{{JobId: step.jobID, IntervalSeconds: 300}}
		}
		applyInventoryUpdate(step.pools, step.scheduler, update, step.results)
	}

	if len(scheduler1.jobs) != 1 || scheduler1.jobs["one-job"] == nil {
		t.Fatalf("first pools schedule = %v, want only one-job", scheduler1.jobs)
	}
	if len(scheduler2.jobs) != 1 || scheduler2.jobs["two-job"] == nil {
		t.Fatalf("second pools schedule = %v, want only two-job", scheduler2.jobs)
	}
}

// TestInventoryIncrementalUpsertPreservesUnchanged verifies a per-device
// update replaces only the named assignment and keeps the rest.
func TestInventoryIncrementalUpsertPreservesUnchanged(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	full := &pb.AgentInventoryUpdate{
		Revision: 1, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
		Upserts: []*pb.AgentJob{
			{JobId: "keep", IntervalSeconds: 60},
			{JobId: "change", IntervalSeconds: 60},
		},
	}
	applyInventoryUpdate(pools, scheduler, full, results)

	update := &pb.AgentInventoryUpdate{
		Revision:     2,
		Upserts:      []*pb.AgentJob{{JobId: "change", IntervalSeconds: 120}},
		RemoveJobIds: []string{"keep"},
	}
	applyInventoryUpdate(pools, scheduler, update, results)

	if got := len(scheduler.jobs); got != 1 {
		t.Fatalf("scheduled jobs = %d, want 1", got)
	}
	entry := scheduler.jobs["change"]
	if entry == nil || entry.spec.interval != 120*time.Second {
		t.Fatalf("changed assignment interval = %v", entry)
	}
	if pools.appliedRevision.Load() != 2 {
		t.Fatalf("applied revision = %d, want 2", pools.appliedRevision.Load())
	}
}

func TestInventoryCapacityUsesMeasuredFootprint(t *testing.T) {
	before := inventoryFootprintCurrent.Load()
	defer inventoryFootprintCurrent.Store(before)
	noteInventoryFootprint(10, 1000, maxInventoryAssemblyBytes)
	want := uint64(maxInventoryAssemblyBytes) / 100
	if got := inventoryCapacityDevices(); got != want {
		t.Fatalf("capacity = %d, want %d", got, want)
	}
}

// TestInventoryFullSyncRefusedOncePerRevision covers issue 217: a full sync
// that overflows the assembly bound produces exactly one refusal notice no
// matter how many chunks follow, the assembler releases the partial chunks,
// and a later revision assembles normally.
func TestInventoryFullSyncRefusedOncePerRevision(t *testing.T) {
	oldBound := maxInventoryAssemblyBytes
	maxInventoryAssemblyBytes = 500
	t.Cleanup(func() { maxInventoryAssemblyBytes = oldBound })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	// Each chunk carries a job whose ID pads the encoded chunk to a few
	// hundred bytes: the first chunk fits the 500 byte bound, the second
	// overflows it, and chunks three to five must be ignored silently.
	padding := string(make([]byte, 200))
	for chunk := uint32(1); chunk <= 5; chunk++ {
		applyInventoryUpdate(pools, scheduler, &pb.AgentInventoryUpdate{
			Revision: 9, FullSync: true, ChunkIndex: chunk, ChunkCount: 5,
			Upserts: []*pb.AgentJob{{JobId: padding + "-job", IntervalSeconds: 300}},
		}, results)
	}

	notices := 0
	for {
		select {
		case result := <-results.items:
			if result.event == "error" {
				notices++
			}
		default:
			goto drained
		}
	}
drained:
	if notices != 1 {
		t.Fatalf("refusal notices = %d, want exactly 1", notices)
	}

	assembler := pools.inventoryAssembly
	assembler.mu.Lock()
	heldBytes := assembler.bytes
	heldChunks := len(assembler.upserts) + len(assembler.upsertChecks) +
		len(assembler.removeJobs) + len(assembler.removeChecks)
	assembler.mu.Unlock()
	if heldBytes != 0 || heldChunks != 0 {
		t.Fatalf("assembler still holds %d bytes in %d chunk maps after refusal", heldBytes, heldChunks)
	}

	// A later full sync with a new revision that fits is assembled and applied.
	fitting := &pb.AgentInventoryUpdate{
		Revision: 10, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
		Upserts: []*pb.AgentJob{{JobId: "small-job", IntervalSeconds: 300}},
	}
	applyInventoryUpdate(pools, scheduler, fitting, results)
	if got := len(scheduler.jobs); got != 1 {
		t.Fatalf("fitting full sync scheduled %d jobs, want 1", got)
	}
	if got := pools.appliedRevision.Load(); got != 10 {
		t.Fatalf("applied revision = %d, want 10", got)
	}
}

// capacityTestRig builds the pools/scheduler pair the inventory apply paths
// need, with worker pools stopped on cleanup.
func capacityTestRig(t *testing.T) (*jobPools, *recurringScheduler, *resultQueue) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	t.Cleanup(pools.snmp.stop)
	t.Cleanup(pools.mikrotik.stop)
	t.Cleanup(pools.ping.stop)
	t.Cleanup(pools.checks.stop)
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	t.Cleanup(scheduler.cancelAll)
	return pools, scheduler, results
}

// capacityTestSync builds a single-chunk full sync of n devices with
// jobsPerDevice recurring jobs each.
func capacityTestSync(revision uint64, devices int, jobsPerDevice int) *pb.AgentInventoryUpdate {
	update := &pb.AgentInventoryUpdate{
		Revision: revision, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
	}
	for device := range devices {
		deviceID := "device-" + strconv.Itoa(device)
		for job := range jobsPerDevice {
			update.Upserts = append(update.Upserts, &pb.AgentJob{
				JobId:           deviceID + "-job-" + strconv.Itoa(job),
				DeviceId:        deviceID,
				IntervalSeconds: 300,
			})
		}
	}
	return update
}

// Issue 196: an incremental update must leave the capacity computed from the
// last full sync unchanged; dividing the delta by the schedule size jumped
// the value by orders of magnitude.
func TestInventoryCapacityStableAcrossIncrementals(t *testing.T) {
	orig := inventoryFootprintCurrent.Load()
	t.Cleanup(func() { inventoryFootprintCurrent.Store(orig) })
	inventoryFootprintCurrent.Store(nil)

	pools, scheduler, results := capacityTestRig(t)
	applyInventoryUpdate(pools, scheduler, capacityTestSync(1, 100, 3), results)
	before := inventoryCapacityDevices()

	applyInventoryUpdate(pools, scheduler, &pb.AgentInventoryUpdate{
		Revision: 2,
		Upserts:  []*pb.AgentJob{{JobId: "device-0-job-0", DeviceId: "device-0", IntervalSeconds: 300}},
	}, results)

	if got := inventoryCapacityDevices(); got != before {
		t.Fatalf("capacity moved from %d to %d across an incremental update", before, got)
	}
}

// Issue 196/222: the reported value is the lane's byte bound divided by the
// encoded bytes per distinct device, not per schedule entry.
func TestInventoryCapacityMatchesFullSyncFootprint(t *testing.T) {
	orig := inventoryFootprintCurrent.Load()
	t.Cleanup(func() { inventoryFootprintCurrent.Store(orig) })
	inventoryFootprintCurrent.Store(nil)

	pools, scheduler, results := capacityTestRig(t)
	applyInventoryUpdate(pools, scheduler, capacityTestSync(1, 100, 3), results)

	footprint := inventoryFootprintCurrent.Load()
	if footprint == nil {
		t.Fatal("full sync recorded no footprint")
	}
	if footprint.devices != 100 {
		t.Fatalf("footprint devices = %d, want 100 distinct devices, not 300 jobs", footprint.devices)
	}
	if footprint.boundBytes != maxInventoryAssemblyBytes {
		t.Fatalf("footprint bound = %d, want the assembly bound", footprint.boundBytes)
	}
	perDevice := uint64(footprint.encodedBytes) / 100
	want := uint64(maxInventoryAssemblyBytes) / perDevice
	if got := inventoryCapacityDevices(); got != want {
		t.Fatalf("capacity = %d, want %d", got, want)
	}
}

// Issue 196: on the legacy lane a check_jobs frame must not overwrite the
// per-device figure the jobs frame recorded.
func TestLegacyCheckJobsFrameKeepsCapacity(t *testing.T) {
	orig := inventoryFootprintCurrent.Load()
	t.Cleanup(func() { inventoryFootprintCurrent.Store(orig) })
	inventoryFootprintCurrent.Store(nil)

	pools, _, results := capacityTestRig(t)
	ctx := context.Background()
	jobList := &pb.AgentJobList{
		Revision: 1,
		Jobs: []*pb.AgentJob{
			{JobId: "device-0-poll", DeviceId: "device-0", IntervalSeconds: 300},
			{JobId: "device-1-poll", DeviceId: "device-1", IntervalSeconds: 300},
		},
	}
	applyJobList(ctx, "jobs", jobList, pools, results)
	before := inventoryCapacityDevices()
	if inventoryFootprintCurrent.Load() == nil {
		t.Fatal("jobs frame recorded no footprint")
	}

	applyCheckList(ctx, "check_jobs", &pb.CheckList{
		Revision: 1,
		Checks:   []*pb.Check{{Id: "check-0", IntervalSeconds: 60}},
	}, pools, results)

	if got := inventoryCapacityDevices(); got != before {
		t.Fatalf("capacity moved from %d to %d when the check_jobs frame landed", before, got)
	}
}

// Issue 186: the advertised capabilities are exactly the tokens the server
// implements and confirms; inventory_capacity was never negotiated by either
// side and misleads readers into looking for a feature that does not exist.
func TestInventoryCapabilitiesExactlyFour(t *testing.T) {
	got := inventoryCapabilities()
	want := []string{"inventory_update_v1", "result_batch_v1", "result_ack_v1", "snmp_octets_v1"}
	if len(got) != len(want) {
		t.Fatalf("inventoryCapabilities() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("inventoryCapabilities()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// Issue 9031: the server may ship a hostname target to a cloud poller only
// when the poller proves its private-target guard is active. Advertise the
// capability only in that configuration.
func TestInventoryCapabilitiesAdvertiseDenyPrivateTargets(t *testing.T) {
	withDenyPrivateTargets(t, true)

	got := inventoryCapabilities()
	want := []string{
		"inventory_update_v1",
		"result_batch_v1",
		"result_ack_v1",
		"snmp_octets_v1",
		"deny_private_targets_v1",
	}
	if len(got) != len(want) {
		t.Fatalf("inventoryCapabilities() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("inventoryCapabilities()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestInventoryUpdateRefusedDuringDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 8),
		targets:  &targetGates{},
	}
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	pools.stopAccepting.Store(true)

	applyInventoryUpdate(pools, scheduler, &pb.AgentInventoryUpdate{
		Revision: 7, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
		Upserts: []*pb.AgentJob{{JobId: "job-1", IntervalSeconds: 300}},
	}, results)
	if got := pools.appliedRevision.Load(); got != 0 {
		t.Fatalf("refused full sync advanced revision to %d", got)
	}
	if got, _ := pools.rejectedInventory.Load().(string); got != "inventory_update" {
		t.Fatalf("rejected inventory = %q, want inventory_update", got)
	}

	pools.rejectedInventory.Store("")
	applyInventoryUpdate(pools, scheduler, &pb.AgentInventoryUpdate{
		Revision: 8,
		Upserts:  []*pb.AgentJob{{JobId: "job-2", IntervalSeconds: 300}},
	}, results)
	if got := pools.appliedRevision.Load(); got != 0 {
		t.Fatalf("refused increment advanced revision to %d", got)
	}
	if got, _ := pools.rejectedInventory.Load().(string); got != "inventory_update" {
		t.Fatalf("rejected inventory = %q, want inventory_update", got)
	}
}

// Even without the intake flag, a paused scheduler must not report an
// inventory change as applied: the revision stamp stays back and the
// server is told to repair it (issue 205).
func TestInventoryUpdateRefusedWhenSchedulerPaused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 8),
		targets:  &targetGates{},
	}
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	scheduler.pause()

	applyInventoryUpdate(pools, scheduler, &pb.AgentInventoryUpdate{
		Revision: 7, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
		Upserts: []*pb.AgentJob{{JobId: "job-1", IntervalSeconds: 300}},
	}, results)
	if got := pools.appliedRevision.Load(); got != 0 {
		t.Fatalf("paused scheduler reported full sync applied at revision %d", got)
	}
	if got, _ := pools.rejectedInventory.Load().(string); got != "inventory_update" {
		t.Fatalf("rejected inventory = %q, want inventory_update", got)
	}

	pools.rejectedInventory.Store("")
	applyInventoryUpdate(pools, scheduler, &pb.AgentInventoryUpdate{
		Revision: 8,
		Upserts:  []*pb.AgentJob{{JobId: "job-2", IntervalSeconds: 300}},
	}, results)
	if got := pools.appliedRevision.Load(); got != 0 {
		t.Fatalf("paused scheduler reported increment applied at revision %d", got)
	}
	if got, _ := pools.rejectedInventory.Load().(string); got != "inventory_update" {
		t.Fatalf("rejected inventory = %q, want inventory_update", got)
	}
}
