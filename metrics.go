// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"sync/atomic"

	"github.com/towerops-app/towerops-agent/pb"
)

// inventoryFootprint is the measured cost of one recurring device in encoded
// inventory bytes, plus the byte bound of the lane the inventory arrived on.
// The unit is devices: capacity reporting feeds the server's saturation gate,
// which compares this value against assigned device count (issues 196, 222).
type inventoryFootprint struct {
	devices      int
	encodedBytes int
	boundBytes   int
}

// inventoryFootprintCurrent holds the footprint of the last authoritative
// full sync. Incremental updates never replace it: a delta's size says
// nothing about what a device costs, and the server sends a full sync on
// every connection.
var inventoryFootprintCurrent atomic.Pointer[inventoryFootprint]

// noteInventoryFootprint records the encoded size of an authoritative
// inventory, the distinct device count it covered and the byte bound of the
// lane it arrived on, so capacity reporting follows the deployment's real
// payload shape (compact OID columns count for their encoded size, not
// their expanded poll cost).
func noteInventoryFootprint(devices int, encodedBytes int, boundBytes int) {
	if devices <= 0 || encodedBytes <= 0 || boundBytes <= 0 {
		return
	}
	inventoryFootprintCurrent.Store(&inventoryFootprint{
		devices:      devices,
		encodedBytes: encodedBytes,
		boundBytes:   boundBytes,
	})
}

// distinctJobDevices counts distinct non-empty device ids across jobs. When
// no job carries a device id the job count stands in, matching the one job
// per device shape of the earliest inventories.
func distinctJobDevices(jobs []*pb.AgentJob) int {
	seen := make(map[string]struct{}, len(jobs))
	for _, job := range jobs {
		if job != nil && job.DeviceId != "" {
			seen[job.DeviceId] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return len(jobs)
	}
	return len(seen)
}

// inventoryCapacityDevices estimates how many recurring devices of the
// deployment's measured payload size fit the byte bound of the lane the
// inventory arrives on (the assembly bound on the chunked lane, the decode
// bound on the legacy lane). Until the first full sync lands it falls back
// to the fleet estimate behind issue A2 against the decode bound. The value
// saturates at uint32, the wire type of the heartbeat field.
func inventoryCapacityDevices() uint64 {
	footprint := inventoryFootprintCurrent.Load()
	if footprint == nil {
		return uint64(maxDecodedJobPayloadBytes) / estimatedInventoryDeviceBytes
	}
	perDevice := uint64(footprint.encodedBytes) / uint64(footprint.devices)
	if perDevice == 0 {
		perDevice = 1
	}
	return uint64(footprint.boundBytes) / perDevice
}

// installPoolLoadSnapshotHook publishes the poller's pool stats through the
// parent-owned hook the heartbeat and debug listener consume.
func installPoolLoadSnapshotHook(pools *jobPools) {
	if pools == nil {
		poolLoadSnapshotHook.Store(nil)
		return
	}
	snapshot := func() []poolLoadSnapshot { return pools.loadSnapshots() }
	poolLoadSnapshotHook.Store(&snapshot)
}

// activeResultQueue publishes the process-wide result spool so the debug
// listener can report its depth and usage even between sessions, following
// the poolLoadSnapshotHook pattern. The heartbeat passes its queue directly.
var activeResultQueue atomic.Pointer[resultQueue]

// heartbeatMetrics composes the process counter snapshot with the active
// spool, pool and inventory-capacity figures the heartbeat reports.
func heartbeatMetrics(results *resultQueue) metricsSnapshot {
	snapshot := processMetrics.snapshot()
	snapshot.Pools = poolLoadSnapshots()
	if results != nil {
		snapshot.SpoolDepth = results.depth.Load()
		snapshot.SpoolBytes = uint64(results.byteUsage.Load())
		// The configured cap travels with the usage so the server can flag a
		// spool at or past 90% of its limit (S5); without it the near/full
		// signals have no denominator and never fire.
		snapshot.SpoolLimit = uint64(results.byteLimit)
	}
	snapshot.InventoryCapacity = inventoryCapacityDevices()
	return snapshot
}
