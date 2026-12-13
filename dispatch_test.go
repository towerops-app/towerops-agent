// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

func dispatchCredentialPools(t *testing.T) *jobPools {
	t.Helper()
	pools := &jobPools{
		snmp:    newWorkerPool(1),
		notices: make(chan outbound, 4),
		targets: &targetGates{},
	}
	t.Cleanup(pools.snmp.stop)
	return pools
}

func submitCredentialForTest(t *testing.T, pools *jobPools, planned time.Time) {
	t.Helper()
	originalDial := snmpDial
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return nil, nil, errors.New("test credential probe finished")
	}
	t.Cleanup(func() { snmpDial = originalDial })

	done := make(chan struct{})
	accepted := submitJob(context.Background(), &pb.AgentJob{
		JobId:   "dispatch-lag",
		JobType: pb.JobType_CREDENTIAL_PROBE,
		CredentialProbe: &pb.CredentialProbe{
			Candidates: []*pb.SnmpDevice{{Ip: "192.0.2.1"}},
		},
	}, pools, testQueue(), func() { close(done) }, false, planned)
	if !accepted {
		t.Fatal("credential probe was not admitted")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("credential probe did not finish")
	}
}

func TestRecordDispatchLagBoundaries(t *testing.T) {
	metrics := swapProcessMetrics(t)
	planned := time.Unix(100, 0)
	for _, test := range []struct {
		name   string
		start  time.Time
		jitter time.Duration
		want   bool
	}{
		{name: "zero planned", start: planned, want: false},
		{name: "exactly zero", start: planned, want: false},
		{name: "exactly consumed by jitter", start: planned.Add(250 * time.Millisecond), jitter: 250 * time.Millisecond, want: false},
		{name: "positive", start: planned.Add(time.Second), jitter: 250 * time.Millisecond, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := recordDispatchLag(func() time.Time {
				if test.name == "zero planned" {
					return time.Time{}
				}
				return planned
			}(), test.jitter, test.start)
			if got != test.want {
				t.Fatalf("recordDispatchLag() = %t, want %t", got, test.want)
			}
			lag, present := metrics.scheduleLagP95()
			if present != test.want {
				t.Fatalf("sample presence = %t, want %t", present, test.want)
			}
			if test.want && lag != 750 {
				t.Fatalf("recorded lag = %dms, want 750ms", lag)
			}
		})
	}
}

func TestSubmitJobRecordsOnlyPositiveExecutorLag(t *testing.T) {
	originalJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = originalJitter })

	t.Run("positive", func(t *testing.T) {
		metrics := swapProcessMetrics(t)
		submitCredentialForTest(t, dispatchCredentialPools(t), time.Now().Add(-time.Second))
		lag, ok := metrics.scheduleLagP95()
		if !ok || lag < 950 {
			t.Fatalf("schedule lag = (%d, %t), want at least the one-second planned delay", lag, ok)
		}
	})

	t.Run("future", func(t *testing.T) {
		metrics := swapProcessMetrics(t)
		submitCredentialForTest(t, dispatchCredentialPools(t), time.Now().Add(time.Hour))
		if lag, ok := metrics.scheduleLagP95(); ok {
			t.Fatalf("future planned start recorded lag sample %dms", lag)
		}
	})
}

func TestSubmitJobWithoutPlannedStartRecordsNoLag(t *testing.T) {
	originalJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = originalJitter })

	metrics := swapProcessMetrics(t)
	submitCredentialForTest(t, dispatchCredentialPools(t), time.Time{})
	if lag, ok := metrics.scheduleLagP95(); ok {
		t.Fatalf("unscheduled job recorded lag sample %dms", lag)
	}
}

func TestSubmitPingJobRecordsOnlyPositiveExecutorLag(t *testing.T) {
	originalJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = originalJitter })

	submit := func(t *testing.T, metrics *agentMetrics, planned time.Time) {
		t.Helper()
		pools := &jobPools{
			ping:    newWorkerPool(1),
			notices: make(chan outbound, 1),
			targets: &targetGates{},
		}
		t.Cleanup(pools.ping.stop)
		done := make(chan struct{})
		if !submitJob(context.Background(), &pb.AgentJob{
			JobId:      "ping-lag",
			DeviceId:   "device-lag",
			JobType:    pb.JobType_PING,
			SnmpDevice: &pb.SnmpDevice{Ip: "192.0.2.2"},
		}, pools, testQueue(), func() { close(done) }, false, planned) {
			t.Fatal("ping job was not admitted")
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ping dispatch did not finish")
		}
		lag, ok := metrics.scheduleLagP95()
		if planned.IsZero() {
			if ok {
				t.Fatalf("unscheduled ping job recorded lag sample %dms", lag)
			}
		} else if planned.After(time.Now()) {
			if ok {
				t.Fatalf("future planned start recorded lag sample %dms", lag)
			}
		} else if !ok || lag < 950 {
			t.Fatalf("schedule lag = (%d, %t), want at least the one-second planned delay", lag, ok)
		}
	}

	t.Run("positive", func(t *testing.T) {
		submit(t, swapProcessMetrics(t), time.Now().Add(-time.Second))
	})
	t.Run("future", func(t *testing.T) {
		submit(t, swapProcessMetrics(t), time.Now().Add(time.Hour))
	})
	t.Run("unscheduled", func(t *testing.T) {
		submit(t, swapProcessMetrics(t), time.Time{})
	})
}

func TestSubmitJobCancelledDispatchDoesNotLogPoolOverload(t *testing.T) {
	logs := agtCaptureLogs(t)
	pools := dispatchCredentialPools(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	if !submitJob(ctx, &pb.AgentJob{
		JobId:      "cancelled-dispatch",
		DeviceId:   "device-cancelled",
		JobType:    pb.JobType_POLL,
		SnmpDevice: &pb.SnmpDevice{Ip: "192.0.2.3"},
	}, pools, testQueue(), func() { close(done) }, false, time.Time{}) {
		t.Fatal("cancelled dispatch should be admitted before its asynchronous cancellation")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled dispatch did not release its bookkeeping")
	}
	if logs.has("job rejected, pool full") {
		t.Fatal("cancelled dispatch was logged as worker-pool saturation")
	}
}

func TestSubmitCheckReportRecordsFailureAndReportsStatus(t *testing.T) {
	metrics := swapProcessMetrics(t)
	_ = metrics
	pools := &jobPools{
		checks:  newWorkerPool(1),
		notices: make(chan outbound, 1),
	}
	t.Cleanup(pools.checks.stop)
	out := testQueue()
	done := make(chan struct{})
	reported := make(chan uint32, 1)
	failedBefore := jobSummary.failed.Load()
	runBefore := jobSummary.run.Load()
	if !submitCheckReport(context.Background(), &pb.Check{
		Id: "failed-check", CheckType: "unknown",
	}, pools, out, func() { close(done) }, false, time.Time{}, func(status uint32) {
		reported <- status
	}) {
		t.Fatal("check was not admitted")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("check did not finish")
	}
	select {
	case status := <-reported:
		if status == checkOK {
			t.Fatalf("unknown check reported success status %d", status)
		}
	case <-time.After(time.Second):
		t.Fatal("check status callback was not invoked")
	}
	if got := jobSummary.run.Load() - runBefore; got != 1 {
		t.Fatalf("job run count delta = %d, want 1", got)
	}
	if got := jobSummary.failed.Load() - failedBefore; got != 1 {
		t.Fatalf("job failure count delta = %d, want 1", got)
	}
	result := wantResult[*pb.CheckResult](t, out, "check_result", time.Second)
	if result.Status == checkOK {
		t.Fatalf("unknown check result status = %d, want failure", result.Status)
	}
}

func TestSubmitCheckRecordsOnlyPositiveExecutorLag(t *testing.T) {
	for _, test := range []struct {
		name    string
		planned func() time.Time
		want    bool
	}{
		{name: "positive", planned: func() time.Time { return time.Now().Add(-time.Second) }, want: true},
		{name: "future", planned: func() time.Time { return time.Now().Add(time.Hour) }, want: false},
		{name: "unscheduled", planned: func() time.Time { return time.Time{} }, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			metrics := swapProcessMetrics(t)
			pools := &jobPools{checks: newWorkerPool(1), notices: make(chan outbound, 1)}
			t.Cleanup(pools.checks.stop)
			done := make(chan struct{})
			if !submitCheck(context.Background(), &pb.Check{Id: "lag-" + test.name, CheckType: "unknown"},
				pools, testQueue(), func() { close(done) }, false, test.planned()) {
				t.Fatal("check was not admitted")
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("check did not finish")
			}
			lag, ok := metrics.scheduleLagP95()
			if ok != test.want {
				t.Fatalf("schedule lag presence = %t, want %t (sample %dms)", ok, test.want, lag)
			}
			if test.want && lag < 500 {
				t.Fatalf("schedule lag = %dms, want at least 500ms", lag)
			}
		})
	}
}
