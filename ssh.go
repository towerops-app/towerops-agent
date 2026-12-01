// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

var doPing = pingDevice

const defaultPingTimeoutMs = 5000

// pingProbeCount is how many echo requests one ping job sends. One probe
// cannot express loss at all (it is either 0 or 100, and the status field
// already says which), so the job sends three and reports the share that
// got no reply on monitoring_check's packet_loss_percent. Three is the
// smallest count that distinguishes "dropping some packets" from
// "answering" and "dead" without tripling the job's wall time.
const pingProbeCount = 3

// executePingJob pings a device and sends a monitoring check result.
func executePingJob(ctx context.Context, job *pb.AgentJob, out *resultQueue) {
	dev := job.SnmpDevice
	if dev == nil {
		slog.Error("job missing device info for ping", "job_id", job.JobId)
		result := &pb.MonitoringCheck{
			DeviceId:  job.DeviceId,
			Status:    "failure",
			Timestamp: time.Now().Unix(),
		}
		slog.Info("ping job complete", "device", job.DeviceId, "status", result.Status)
		sendResult(ctx, out, "monitoring_check", result, job.JobId)
		return
	}

	timestamp := time.Now().Unix()
	timeoutMs := int(job.PingTimeoutMs)
	if timeoutMs <= 0 {
		timeoutMs = defaultPingTimeoutMs
	}
	// The job's timeout budgets the whole round; each probe gets a share so
	// three timeouts still end inside the deadline the scheduler planned.
	probeTimeoutMs := timeoutMs / pingProbeCount
	if probeTimeoutMs <= 0 {
		probeTimeoutMs = 1
	}

	var firstRTT float64
	replies := 0
	var lastErr error
	for range pingProbeCount {
		rtt, err := doPing(ctx, dev.Ip, probeTimeoutMs)
		if err != nil {
			lastErr = err
			continue
		}
		if replies == 0 {
			firstRTT = rtt
		}
		replies++
	}
	lossPercent := float64(pingProbeCount-replies) * 100.0 / float64(pingProbeCount)

	if replies == 0 {
		slog.Debug("device down", "device", job.DeviceId, "error", lastErr)
		result := &pb.MonitoringCheck{
			DeviceId:          job.DeviceId,
			Status:            "failure",
			Timestamp:         timestamp,
			PacketLossPercent: lossPercent,
		}
		slog.Debug("ping job complete", "device", job.DeviceId, "status", result.Status)
		sendResult(ctx, out, "monitoring_check", result, job.JobId)
		return
	}

	slog.Debug("device up", "device", job.DeviceId, "response_time_ms", firstRTT,
		"replies", replies, "probes", pingProbeCount)
	result := &pb.MonitoringCheck{
		DeviceId:          job.DeviceId,
		Status:            "success",
		ResponseTimeMs:    firstRTT,
		Timestamp:         timestamp,
		PacketLossPercent: lossPercent,
	}
	slog.Debug("ping job complete", "device", job.DeviceId, "status", result.Status)
	sendResult(ctx, out, "monitoring_check", result, job.JobId)
}
