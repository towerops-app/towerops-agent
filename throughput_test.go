// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

// stubIperf3 points measureThroughput at a fake iperf3 binary for the test.
// A missing name makes the binary absent, exercising the fallback.
func stubIperf3(t *testing.T, path string) {
	t.Helper()
	prev := iperf3LookPath
	if path == "" {
		iperf3LookPath = func(string) (string, error) {
			return "", fmt.Errorf("executable file not found in $PATH")
		}
	} else {
		iperf3LookPath = func(string) (string, error) { return path, nil }
	}
	t.Cleanup(func() { iperf3LookPath = prev })
}

// writeFakeIperf3 creates an executable script that answers iperf3 client
// invocations the way `iperf3 -J` does: JSON on stdout, exit code as given.
func writeFakeIperf3(t *testing.T, stdout, stderr string, exitCode int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "iperf3")
	script := "#!/bin/sh\n" +
		fmt.Sprintf("printf '%%s' %s\n", shellQuote(stdout)) +
		fmt.Sprintf("printf '%%s' %s >&2\n", shellQuote(stderr)) +
		fmt.Sprintf("exit %d\n", exitCode)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

const iperf3TCPJSON = `{
	"start": {"test_start": {"protocol": "TCP"}},
	"end": {
		"streams": [
			{"sender": {"bits_per_second": 920000000, "retransmits": 3}, "receiver": {}},
			{"sender": {"bits_per_second": 120000000, "retransmits": 1}, "receiver": {}}
		],
		"sum_sent": {"bits_per_second": 1040000000, "retransmits": 4},
		"sum_received": {"bits_per_second": 935000000},
		"sum": {"bits_per_second": 935000000}
	}
}`

const iperf3UDPJSON = `{
	"end": {
		"sum": {
			"bits_per_second": 49800000,
			"jitter_ms": 0.42,
			"lost_packets": 10,
			"packets": 5000,
			"lost_percent": 0.2
		},
		"sum_received": {"bits_per_second": 49800000},
		"sum_sent": {"bits_per_second": 50000000}
	}
}`

func TestThroughputJobConfigDefaults(t *testing.T) {
	cfg := throughputJobConfig(&pb.ThroughputTestJob{Target: "192.0.2.1"})
	if cfg.port != throughputDefaultPort {
		t.Errorf("port = %d, want %d", cfg.port, throughputDefaultPort)
	}
	if cfg.protocol != pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP {
		t.Errorf("protocol = %v, want TCP", cfg.protocol)
	}
	if cfg.direction != pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD {
		t.Errorf("direction = %v, want DOWNLOAD", cfg.direction)
	}
	if cfg.duration != throughputDefaultDurationSeconds*time.Second {
		t.Errorf("duration = %v, want %v", cfg.duration, throughputDefaultDurationSeconds*time.Second)
	}
	if cfg.streams != throughputDefaultStreams {
		t.Errorf("streams = %d, want %d", cfg.streams, throughputDefaultStreams)
	}
	if cfg.connectTimeout != throughputDefaultConnectTimeout {
		t.Errorf("connectTimeout = %v, want %v", cfg.connectTimeout, throughputDefaultConnectTimeout)
	}
	if cfg.bandwidthMbps != throughputDefaultBandwidthMbps {
		t.Errorf("bandwidthMbps = %d, want %d", cfg.bandwidthMbps, throughputDefaultBandwidthMbps)
	}
}

func TestIperf3Args(t *testing.T) {
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       15 * time.Second,
		streams:        4,
		connectTimeout: 3 * time.Second,
		bandwidthMbps:  20,
	}
	args := strings.Join(iperf3Args(cfg), " ")
	for _, want := range []string{
		"-c 192.0.2.1", "-p 5201", "-t 15", "-P 4", "-J",
		"--connect-timeout 3000", "-u", "-b 20M", "-R",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("iperf3 args %q missing %q", args, want)
		}
	}

	cfg.protocol = pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP
	cfg.direction = pb.ThroughputDirection_THROUGHPUT_DIRECTION_UPLOAD
	args = strings.Join(iperf3Args(cfg), " ")
	if strings.Contains(args, "-u") || strings.Contains(args, "-R") {
		t.Errorf("TCP upload args %q should carry neither -u nor -R", args)
	}
}

func TestMeasureThroughputIperf3TCPDownload(t *testing.T) {
	binary := writeFakeIperf3(t, iperf3TCPJSON, "", 0)
	stubIperf3(t, binary)

	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
		bandwidthMbps:  50,
	}
	if err := measureThroughput(context.Background(), cfg, result); err != nil {
		t.Fatalf("measureThroughput: %v", err)
	}
	if got, want := result.ThroughputMbps, 935.0; got != want {
		t.Errorf("throughput_mbps = %v, want %v", got, want)
	}
	if got, want := result.Retransmits, 4.0; got != want {
		t.Errorf("retransmits = %v, want %v", got, want)
	}
}

func TestMeasureThroughputIperf3TCPUpload(t *testing.T) {
	binary := writeFakeIperf3(t, iperf3TCPJSON, "", 0)
	stubIperf3(t, binary)

	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_UPLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
		bandwidthMbps:  50,
	}
	if err := measureThroughput(context.Background(), cfg, result); err != nil {
		t.Fatalf("measureThroughput: %v", err)
	}
	// Upload reports the sent total, not the received one.
	if got, want := result.ThroughputMbps, 1040.0; got != want {
		t.Errorf("throughput_mbps = %v, want %v", got, want)
	}
}

func TestMeasureThroughputIperf3UDP(t *testing.T) {
	binary := writeFakeIperf3(t, iperf3UDPJSON, "", 0)
	stubIperf3(t, binary)

	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
		bandwidthMbps:  50,
	}
	if err := measureThroughput(context.Background(), cfg, result); err != nil {
		t.Fatalf("measureThroughput: %v", err)
	}
	if got, want := result.ThroughputMbps, 49.8; got != want {
		t.Errorf("throughput_mbps = %v, want %v", got, want)
	}
	if got, want := result.JitterMs, 0.42; got != want {
		t.Errorf("jitter_ms = %v, want %v", got, want)
	}
	if got, want := result.LossPercent, 0.2; got != want {
		t.Errorf("loss_percent = %v, want %v", got, want)
	}
}

func TestMeasureThroughputIperf3ErrorDocument(t *testing.T) {
	binary := writeFakeIperf3(t, `{"error": "unable to connect to server"}`, "", 1)
	stubIperf3(t, binary)

	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target: "192.0.2.1", port: 5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
		bandwidthMbps:  50,
	}
	err := measureThroughput(context.Background(), cfg, result)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "unable to connect to server") {
		t.Errorf("error = %q, want the iperf3 error document", err)
	}
}

func TestMeasureThroughputIperf3GarbageOutput(t *testing.T) {
	binary := writeFakeIperf3(t, "not json at all", "", 0)
	stubIperf3(t, binary)

	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target: "192.0.2.1", port: 5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
		bandwidthMbps:  50,
	}
	err := measureThroughput(context.Background(), cfg, result)
	if err == nil || !strings.Contains(err.Error(), "unparseable") {
		t.Errorf("error = %v, want an unparseable-output failure", err)
	}
}

func TestMeasureThroughputUDPWithoutIperf3Fails(t *testing.T) {
	stubIperf3(t, "")
	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target: "192.0.2.1", port: 5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
		bandwidthMbps:  50,
	}
	err := measureThroughput(context.Background(), cfg, result)
	if err == nil || !strings.Contains(err.Error(), "iperf3") {
		t.Errorf("error = %v, want an iperf3-missing failure", err)
	}
}

// streamServer returns a listener that pushes payload to each accepted
// connection until it closes.
func streamServer(t *testing.T, chunk int) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				payload := make([]byte, chunk)
				for {
					if _, err := conn.Write(payload); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln
}

func TestThroughputFallbackTCPDownload(t *testing.T) {
	stubIperf3(t, "")
	ln := streamServer(t, 64*1024)
	addr := ln.Addr().(*net.TCPAddr)

	job := &pb.AgentJob{
		JobId:    "job-tp-1",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target:           addr.IP.String(),
			Port:             uint32(addr.Port),
			DurationSeconds:  1,
			ConnectTimeoutMs: 2000,
		},
	}
	out := testQueue()
	executeThroughputJob(context.Background(), job, out)

	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if !result.Ok {
		t.Fatalf("result not ok: %q", result.ErrorMessage)
	}
	if result.ThroughputMbps <= 0 {
		t.Errorf("throughput_mbps = %v, want > 0", result.ThroughputMbps)
	}
	if result.Direction != pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD {
		t.Errorf("direction = %v, want DOWNLOAD", result.Direction)
	}
	if result.Protocol != pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP {
		t.Errorf("protocol = %v, want TCP", result.Protocol)
	}
	if result.JobId != "job-tp-1" || result.DeviceId != "dev-1" {
		t.Errorf("result ids = %q/%q, want job-tp-1/dev-1", result.JobId, result.DeviceId)
	}
}

func TestThroughputFallbackConnRefused(t *testing.T) {
	stubIperf3(t, "")
	// Bind, get a port, then close so the dial is refused.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	_ = ln.Close()

	job := &pb.AgentJob{
		JobId:    "job-tp-2",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target:           addr.IP.String(),
			Port:             uint32(addr.Port),
			DurationSeconds:  1,
			ConnectTimeoutMs: 1000,
		},
	}
	out := testQueue()
	executeThroughputJob(context.Background(), job, out)

	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if result.Ok {
		t.Fatal("expected a failed result")
	}
	if !strings.Contains(result.ErrorMessage, "refused") {
		t.Errorf("error_message = %q, want a refusal", result.ErrorMessage)
	}
	if len(result.ErrorMessage) > throughputErrorMaxLen {
		t.Errorf("error_message length = %d, want <= %d", len(result.ErrorMessage), throughputErrorMaxLen)
	}
}

// TestThroughputFallbackReadDeadline proves the measurement honors the
// duration bound: the server accepts but sends nothing, so the read must end
// on its deadline rather than hang.
func TestThroughputFallbackReadDeadline(t *testing.T) {
	stubIperf3(t, "")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		<-done // hold the connection open, never write
	}()

	addr := ln.Addr().(*net.TCPAddr)
	result := &pb.ThroughputTestResult{}
	cfg := throughputConfig{
		target:         addr.IP.String(),
		port:           uint32(addr.Port),
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       150 * time.Millisecond,
		streams:        1,
		connectTimeout: time.Second,
	}
	start := time.Now()
	if err := measureThroughputTCP(context.Background(), cfg, result); err != nil {
		t.Fatalf("measureThroughputTCP: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("measurement took %v, want roughly the 150ms duration", elapsed)
	}
	if result.ThroughputMbps != 0 {
		t.Errorf("throughput_mbps = %v, want 0 from a silent server", result.ThroughputMbps)
	}
}

func TestSubmitThroughputJobAgentBusy(t *testing.T) {
	stubIperf3(t, "")
	pools := testPools(t)
	out := testQueue()

	// Occupy the single-flight slot for the test's duration.
	throughputFlight <- struct{}{}
	t.Cleanup(func() { <-throughputFlight })

	job := &pb.AgentJob{
		JobId:    "job-tp-busy",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target: "192.0.2.1",
		},
	}
	if submitThroughputJob(context.Background(), job, pools, out, func() {}, false) {
		t.Fatal("submitThroughputJob admitted a second concurrent test")
	}
	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if result.Ok {
		t.Fatal("expected a failed result")
	}
	if !strings.Contains(result.ErrorMessage, "AGENT_BUSY") {
		t.Errorf("error_message = %q, want an AGENT_BUSY refusal", result.ErrorMessage)
	}
}

// Issue 5499: a real iperf3 client/server exchange, not only the JSON fixture.
// CI installs iperf3; a developer host without it skips this integration case.
func TestThroughputIperf3LocalServer(t *testing.T) {
	binary, err := exec.LookPath("iperf3")
	if err != nil {
		t.Skip("iperf3 is not installed")
	}
	stubIperf3(t, binary)

	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	server := exec.Command(binary, "--server", "--bind", "127.0.0.1", "--port", fmt.Sprint(port))
	server.Stdout = os.Stderr
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	waiting := make(chan error, 1)
	go func() { waiting <- server.Wait() }()
	defer func() {
		select {
		case err := <-waiting:
			if err != nil {
				t.Logf("iperf3 server exited: %v", err)
			}
		default:
			_ = server.Process.Kill()
			if err := <-waiting; err != nil {
				t.Logf("iperf3 server stopped: %v", err)
			}
		}
	}()

	// iperf3 versions differ on whether the listening line is stdout, stderr,
	// or already buffered behind the first client. Probe the bound port instead;
	// the server stays up until the real measurement because it is not --one-off.
	listened := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !listened {
		select {
		case err := <-waiting:
			t.Fatalf("iperf3 server exited before listening: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			listened = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !listened {
		t.Fatal("iperf3 server did not listen on its probe port")
	}

	job := &pb.AgentJob{
		JobId:    "job-tp-iperf3",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target:           "127.0.0.1",
			Port:             uint32(port),
			DurationSeconds:  1,
			ConnectTimeoutMs: 2000,
		},
	}
	out := testQueue()
	executeThroughputJob(context.Background(), job, out)

	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 10*time.Second)
	if !result.Ok {
		t.Fatalf("local iperf3 result not ok: %q", result.ErrorMessage)
	}
	if result.ThroughputMbps <= 0 {
		t.Errorf("throughput_mbps = %v, want > 0", result.ThroughputMbps)
	}
}

func TestThroughputJobRejectsLongDuration(t *testing.T) {
	job := &pb.AgentJob{
		JobId:    "job-tp-long",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target:          "192.0.2.1",
			DurationSeconds: throughputMaxDurationSeconds + 1,
		},
	}
	out := testQueue()
	executeThroughputJob(context.Background(), job, out)

	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if result.Ok {
		t.Fatal("expected a failed result")
	}
	if !strings.Contains(result.ErrorMessage, "exceeds 60") {
		t.Errorf("error_message = %q, want the 60-second bound", result.ErrorMessage)
	}
}

func TestThroughputJobMissingPayload(t *testing.T) {
	job := &pb.AgentJob{
		JobId:    "job-tp-nil",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
	}
	out := testQueue()
	executeThroughputJob(context.Background(), job, out)

	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if result.Ok {
		t.Fatal("expected a failed result")
	}
	if !strings.Contains(result.ErrorMessage, "missing payload") {
		t.Errorf("error_message = %q", result.ErrorMessage)
	}
}

func TestHeartbeatSupportsThroughputTest(t *testing.T) {
	s := &session{
		hostname: "agent-1",
		ws:       &wsConn{localAddr: "10.0.0.1:1234"},
	}
	hb := s.heartbeat()
	if !hb.SupportsThroughputTest {
		t.Error("heartbeat does not advertise supports_throughput_test")
	}
}
