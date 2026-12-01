// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

func TestExecutePingJob(t *testing.T) {
	t.Run("nil device", func(t *testing.T) {
		out := newResultQueue(1)
		executePingJob(context.Background(), &pb.AgentJob{JobId: "p1"}, out)
		result := sshTReceiveMonitoringResult(t, out)
		if result.Status != "failure" {
			t.Errorf("expected failure status for nil device, got: %s", result.Status)
		}
	})

	t.Run("success uses configured timeout", func(t *testing.T) {
		origPing := doPing
		defer func() { doPing = origPing }()
		var gotTimeoutMs []int
		doPing = func(_ context.Context, ip string, timeoutMs int) (float64, error) {
			gotTimeoutMs = append(gotTimeoutMs, timeoutMs)
			return 3.14, nil
		}

		out := newResultQueue(1)
		executePingJob(context.Background(), &pb.AgentJob{
			JobId:         "p1",
			DeviceId:      "dev-1",
			SnmpDevice:    &pb.SnmpDevice{Ip: "10.0.0.1"},
			PingTimeoutMs: 1_234,
		}, out)

		result := sshTReceiveMonitoringResult(t, out)
		if result.Status != "success" {
			t.Errorf("status: got %q, want %q", result.Status, "success")
		}
		if result.ResponseTimeMs != 3.14 {
			t.Errorf("response time: got %v, want 3.14", result.ResponseTimeMs)
		}
		if result.DeviceId != "dev-1" {
			t.Errorf("device id: got %q, want %q", result.DeviceId, "dev-1")
		}
		if result.PacketLossPercent != 0 {
			t.Errorf("packet loss: got %v, want 0", result.PacketLossPercent)
		}
		// The job's timeout budgets the whole round; each of the three
		// probes gets an equal share so all timeouts end inside it.
		if len(gotTimeoutMs) != pingProbeCount {
			t.Fatalf("probe count: got %d, want %d", len(gotTimeoutMs), pingProbeCount)
		}
		for i, tm := range gotTimeoutMs {
			if tm != 1_234/pingProbeCount {
				t.Errorf("probe %d timeout: got %dms, want %dms", i, tm, 1_234/pingProbeCount)
			}
		}
	})

	t.Run("small timeout keeps each probe at least 1ms", func(t *testing.T) {
		origPing := doPing
		defer func() { doPing = origPing }()
		var gotTimeoutMs []int
		doPing = func(_ context.Context, _ string, timeoutMs int) (float64, error) {
			gotTimeoutMs = append(gotTimeoutMs, timeoutMs)
			return 3.14, nil
		}

		out := newResultQueue(1)
		executePingJob(context.Background(), &pb.AgentJob{
			JobId:         "p-small-timeout",
			DeviceId:      "dev-small-timeout",
			SnmpDevice:    &pb.SnmpDevice{Ip: "10.0.0.2"},
			PingTimeoutMs: 2,
		}, out)
		sshTReceiveMonitoringResult(t, out)

		if len(gotTimeoutMs) != pingProbeCount {
			t.Fatalf("probe count: got %d, want %d", len(gotTimeoutMs), pingProbeCount)
		}
		for i, timeoutMs := range gotTimeoutMs {
			if timeoutMs != 1 {
				t.Errorf("probe %d timeout: got %dms, want 1ms", i, timeoutMs)
			}
		}
	})

	t.Run("failure uses default timeout for legacy jobs", func(t *testing.T) {
		origPing := doPing
		defer func() { doPing = origPing }()
		var gotTimeoutMs []int
		doPing = func(_ context.Context, ip string, timeoutMs int) (float64, error) {
			gotTimeoutMs = append(gotTimeoutMs, timeoutMs)
			return 0, fmt.Errorf("request timeout")
		}

		out := newResultQueue(1)
		executePingJob(context.Background(), &pb.AgentJob{
			JobId:      "p2",
			DeviceId:   "dev-2",
			SnmpDevice: &pb.SnmpDevice{Ip: "192.168.1.1"},
		}, out)

		result := sshTReceiveMonitoringResult(t, out)
		if result.Status != "failure" {
			t.Errorf("status: got %q, want %q", result.Status, "failure")
		}
		if result.PacketLossPercent != 100 {
			t.Errorf("packet loss: got %v, want 100 for a dead target", result.PacketLossPercent)
		}
		if len(gotTimeoutMs) != pingProbeCount {
			t.Fatalf("probe count: got %d, want %d", len(gotTimeoutMs), pingProbeCount)
		}
		for i, tm := range gotTimeoutMs {
			if tm != defaultPingTimeoutMs/pingProbeCount {
				t.Errorf("probe %d timeout: got %dms, want %dms",
					i, tm, defaultPingTimeoutMs/pingProbeCount)
			}
		}
	})

	t.Run("partial loss still reports success with the share that answered", func(t *testing.T) {
		origPing := doPing
		defer func() { doPing = origPing }()
		calls := 0
		doPing = func(_ context.Context, ip string, _ int) (float64, error) {
			calls++
			if calls == 2 {
				return 0, fmt.Errorf("request timeout")
			}
			return 4.4, nil
		}

		out := newResultQueue(1)
		executePingJob(context.Background(), &pb.AgentJob{
			JobId:      "p3",
			DeviceId:   "dev-3",
			SnmpDevice: &pb.SnmpDevice{Ip: "192.168.1.2"},
		}, out)

		result := sshTReceiveMonitoringResult(t, out)
		if result.Status != "success" {
			t.Errorf("status: got %q, want %q (a reply is a reply)", result.Status, "success")
		}
		wantLoss := float64(pingProbeCount-2) * 100.0 / float64(pingProbeCount)
		if result.PacketLossPercent != wantLoss {
			t.Errorf("packet loss: got %v, want %v (1 of %d probes lost)",
				result.PacketLossPercent, wantLoss, pingProbeCount)
		}
	})
}

func sshTReceiveMonitoringResult(t *testing.T, out *resultQueue) *pb.MonitoringCheck {
	t.Helper()
	select {
	case queued := <-out.items:
		if queued.event != "monitoring_check" {
			t.Fatalf("event = %q, want monitoring_check", queued.event)
		}
		return decodeQueuedResult[*pb.MonitoringCheck](t, queued)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for monitoring result")
		return nil
	}
}

func sshTReceiveMikrotikResult(t *testing.T, out *resultQueue) *pb.MikrotikResult {
	t.Helper()
	select {
	case queued := <-out.items:
		if queued.event != "mikrotik_result" {
			t.Fatalf("event = %q, want mikrotik_result", queued.event)
		}
		return decodeQueuedResult[*pb.MikrotikResult](t, queued)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for MikroTik result")
		return nil
	}
}

func TestExecuteMikrotikJob(t *testing.T) {
	t.Run("nil device", func(t *testing.T) {
		out := newResultQueue(1)
		executeMikrotikJob(context.Background(), &pb.AgentJob{JobId: "m1"}, out)
		result := sshTReceiveMikrotikResult(t, out)
		if result.Error == "" {
			t.Error("expected error for nil device")
		}
		if !strings.Contains(result.Error, "missing device") {
			t.Errorf("expected 'missing device' in error, got: %s", result.Error)
		}
	})

	t.Run("dial error", func(t *testing.T) {
		origDial := mikrotikDial
		defer func() { mikrotikDial = origDial }()
		mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
			return nil, fmt.Errorf("connection refused")
		}

		out := newResultQueue(1)
		executeMikrotikJob(context.Background(), &pb.AgentJob{
			JobId:          "m1",
			DeviceId:       "dev-1",
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
		}, out)

		result := sshTReceiveMikrotikResult(t, out)
		if result.Error == "" {
			t.Error("expected error")
		}
	})

	t.Run("success", func(t *testing.T) {
		origDial := mikrotikDial
		defer func() { mikrotikDial = origDial }()

		mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
			return newMockMikrotikClient([]mockMikrotikResponse{
				{resp: &mikrotikResponse{sentences: []mikrotikSentence{{attributes: map[string]string{"name": "ether1"}}}}},
				{resp: &mikrotikResponse{}}, // close /quit
			}), nil
		}

		out := newResultQueue(1)
		executeMikrotikJob(context.Background(), &pb.AgentJob{
			JobId:    "m1",
			DeviceId: "dev-1",
			MikrotikDevice: &pb.MikrotikDevice{
				Ip: "10.0.0.1", Port: 8728, Username: "admin", Password: "pass",
			},
			MikrotikCommands: []*pb.MikrotikCommand{
				{Command: "/interface/print"},
			},
		}, out)

		result := sshTReceiveMikrotikResult(t, out)
		if result.Error != "" {
			t.Errorf("unexpected error: %s", result.Error)
		}
		if len(result.Sentences) != 1 {
			t.Fatalf("got %d sentences, want 1", len(result.Sentences))
		}
		if result.Sentences[0].Attributes["name"] != "ether1" {
			t.Errorf("expected name=ether1, got %v", result.Sentences[0].Attributes)
		}
	})

	t.Run("command error", func(t *testing.T) {
		origDial := mikrotikDial
		defer func() { mikrotikDial = origDial }()

		mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
			return newMockMikrotikClient([]mockMikrotikResponse{
				{err: fmt.Errorf("fatal: connection lost")},
				{resp: &mikrotikResponse{}}, // close
			}), nil
		}

		out := newResultQueue(1)
		executeMikrotikJob(context.Background(), &pb.AgentJob{
			JobId:          "m1",
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
			MikrotikCommands: []*pb.MikrotikCommand{
				{Command: "/system/reboot"},
			},
		}, out)

		result := sshTReceiveMikrotikResult(t, out)
		if result.Error == "" {
			t.Error("expected error from failed command")
		}
	})

	t.Run("response error", func(t *testing.T) {
		origDial := mikrotikDial
		defer func() { mikrotikDial = origDial }()

		mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
			return newMockMikrotikClient([]mockMikrotikResponse{
				{resp: &mikrotikResponse{err: "no such command"}},
				{resp: &mikrotikResponse{}}, // close
			}), nil
		}

		out := newResultQueue(1)
		executeMikrotikJob(context.Background(), &pb.AgentJob{
			JobId:          "m1",
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
			MikrotikCommands: []*pb.MikrotikCommand{
				{Command: "/bad/command"},
			},
		}, out)

		result := sshTReceiveMikrotikResult(t, out)
		if result.Error == "" {
			t.Error("expected error from response error")
		}
	})

}

// mockMikrotikResponse pairs a response with an optional error for mock execute calls.
type mockMikrotikResponse struct {
	resp *mikrotikResponse
	err  error
}

// newMockMikrotikClient creates a mikrotikClient backed by a mock that returns
// canned responses from the provided list, in order.
func newMockMikrotikClient(responses []mockMikrotikResponse) *mikrotikClient {
	return &mikrotikClient{conn: &mockMikrotikConn{responses: responses}}
}

// mockMikrotikConn is a fake io.ReadWriteCloser that the mikrotikClient can use.
// It intercepts execute() calls by providing pre-encoded binary responses.
// Since mikrotikClient.execute calls writeSentence then readResponse, we need
// a conn that absorbs writes and returns pre-built binary sentences on read.
type mockMikrotikConn struct {
	responses []mockMikrotikResponse
	callIdx   int
	readBuf   []byte
}

func (m *mockMikrotikConn) Write(p []byte) (int, error) {
	// Absorb writes (the command sentence). When a full sentence is written,
	// prepare the response for the next read.
	// We detect sentence end by looking for the 0x00 terminator.
	for _, b := range p {
		if b == 0x00 {
			// A sentence was completed. Prepare the response.
			if m.callIdx < len(m.responses) {
				r := m.responses[m.callIdx]
				m.callIdx++
				if r.err != nil {
					// Encode a !fatal response
					m.readBuf = append(m.readBuf, encodeSentence([]string{"!fatal", "=message=" + r.err.Error()})...)
				} else {
					// Encode sentences
					for _, s := range r.resp.sentences {
						words := []string{"!re"}
						for k, v := range s.attributes {
							words = append(words, "="+k+"="+v)
						}
						m.readBuf = append(m.readBuf, encodeSentence(words)...)
					}
					if r.resp.err != "" {
						m.readBuf = append(m.readBuf, encodeSentence([]string{"!trap", "=message=" + r.resp.err})...)
					}
					m.readBuf = append(m.readBuf, encodeSentence([]string{"!done"})...)
				}
			}
		}
	}
	return len(p), nil
}

func (m *mockMikrotikConn) Read(p []byte) (int, error) {
	if len(m.readBuf) == 0 {
		return 0, fmt.Errorf("no data")
	}
	n := copy(p, m.readBuf)
	m.readBuf = m.readBuf[n:]
	return n, nil
}

func (m *mockMikrotikConn) Close() error { return nil }
