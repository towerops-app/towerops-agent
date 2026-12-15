// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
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

// executeThroughputJob runs one THROUGHPUT_TEST job without a caller-supplied
// deadline. Test-only convenience wrapper.
func executeThroughputJob(ctx context.Context, job *pb.AgentJob, out *resultQueue) {
	executeThroughputJobCtx(ctx, ctx, job, out)
}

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
	if err == nil || !strings.HasPrefix(err.Error(), iperf3MissingMessage) {
		t.Errorf("error = %v, want it to lead with %q", err, iperf3MissingMessage)
	}
}

// Issue 5849: a real iperf3 run whose "end" document carries no bytes in any
// direction measured nothing. Reporting it as a 0 Mbps success would read as
// a dead link, so the job fails and says why.
func TestThroughputIperf3NoDataReportsFailure(t *testing.T) {
	stubIperf3(t, writeFakeIperf3(t, `{
		"end": {
			"streams": [],
			"sum": {"bits_per_second": 0},
			"sum_sent": {"bits_per_second": 0, "retransmits": 0},
			"sum_received": {"bits_per_second": 0}
		}
	}`, "", 0))
	job := &pb.AgentJob{
		JobId:    "job-tp-nodata",
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target:          "192.0.2.1",
			DurationSeconds: 1,
		},
	}
	out := testQueue()
	executeThroughputJob(context.Background(), job, out)

	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if result.Ok {
		t.Fatalf("an iperf3 run with no data reported ok with %v Mbps", result.ThroughputMbps)
	}
	want := "iperf3 transferred no data with 192.0.2.1:5201"
	if result.ErrorMessage != want {
		t.Errorf("error_message = %q, want %q", result.ErrorMessage, want)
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
	err = measureThroughputTCP(context.Background(), cfg, result)
	if err == nil || !strings.Contains(err.Error(), "iperf3") {
		t.Fatalf("measureThroughputTCP = %v, want a no-data error naming iperf3", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("measurement took %v, want roughly the 150ms duration", elapsed)
	}
	if result.ThroughputMbps != 0 {
		t.Errorf("throughput_mbps = %v, want 0 from a silent server", result.ThroughputMbps)
	}
}

// Without iperf3 the fallback dials fine but the server never streams: an
// iperf3 server waits for its control exchange. The job must report a clear
// failure, not 0 Mbps as a success (issue 171).
func TestThroughputFallbackSilentServerReportsFailure(t *testing.T) {
	stubIperf3(t, "")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				<-done // hold the connection open, never write
			}()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	job := &pb.AgentJob{
		JobId:    "job-tp-silent",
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
	if result.Ok {
		t.Fatalf("silent server reported ok with %v Mbps", result.ThroughputMbps)
	}
	if !strings.HasPrefix(result.ErrorMessage, iperf3MissingMessage) {
		t.Errorf("error_message = %q, want it to lead with %q", result.ErrorMessage, iperf3MissingMessage)
	}
	if !strings.Contains(result.ErrorMessage, addr.String()) {
		t.Errorf("error_message = %q, want it to name the target %s", result.ErrorMessage, addr)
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

func throughputJob(id, target string) *pb.AgentJob {
	return &pb.AgentJob{
		JobId:    id,
		DeviceId: "dev-1",
		JobType:  pb.JobType_THROUGHPUT_TEST,
		ThroughputTest: &pb.ThroughputTestJob{
			Target:          target,
			DurationSeconds: 1,
		},
	}
}

func TestSubmitJobRoutesThroughputTest(t *testing.T) {
	pools := testPools(t)
	out := testQueue()
	done := make(chan struct{})

	if !submitJob(context.Background(), throughputJob("job-tp-route", ""), pools, out, func() { close(done) }, false, time.Time{}) {
		t.Fatal("throughput job was not admitted")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("throughput task never finished")
	}
	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if result.Ok || !strings.Contains(result.ErrorMessage, "no target") {
		t.Errorf("result = ok %v error %q, want the missing-target failure", result.Ok, result.ErrorMessage)
	}
}

func TestThroughputJobSessionCancellation(t *testing.T) {
	job := throughputJob("job-tp-cancel-before", "192.0.2.1")
	out := testQueue()
	sessionCtx, cancel := context.WithCancel(context.Background())
	cancel()
	executeThroughputJobCtx(sessionCtx, context.Background(), job, out)
	select {
	case result := <-out.items:
		t.Fatalf("canceled session queued %+v", result)
	default:
	}

	stubIperf3(t, "")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	sessionCtx, cancel = context.WithCancel(context.Background())
	defer cancel()
	accepted := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			cancel()
			_ = conn.Close()
		}
		close(accepted)
	}()
	addr := ln.Addr().(*net.TCPAddr)
	job = throughputJob("job-tp-cancel-after", addr.IP.String())
	job.ThroughputTest.Port = uint32(addr.Port)
	executeThroughputJobCtx(sessionCtx, context.Background(), job, out)
	<-accepted
	select {
	case result := <-out.items:
		t.Fatalf("session canceled during measurement queued %+v", result)
	default:
	}
}

func TestSubmitThroughputJobUnavailablePool(t *testing.T) {
	pools := testPools(t)
	throughputPool := pools.throughput
	pools.throughput = nil
	t.Cleanup(func() { pools.throughput = throughputPool })
	out := testQueue()
	done := false

	if submitThroughputJob(context.Background(), throughputJob("job-tp-no-pool", "192.0.2.1"), pools, out, func() { done = true }, false) {
		t.Fatal("job was admitted without a throughput pool")
	}
	if !done {
		t.Fatal("done callback was not run")
	}
	result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
	if !strings.Contains(result.ErrorMessage, "dispatcher unavailable") {
		t.Errorf("error_message = %q, want dispatcher unavailable", result.ErrorMessage)
	}
}

func TestSubmitThroughputJobWaitSuccess(t *testing.T) {
	pools := testPools(t)
	out := testQueue()
	done := make(chan struct{})

	if !submitThroughputJob(context.Background(), throughputJob("job-tp-wait", ""), pools, out, func() { close(done) }, true) {
		t.Fatal("waiting throughput job was not admitted")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("waiting throughput task never finished")
	}
	_ = wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
}

func TestSubmitThroughputJobQueueRefusals(t *testing.T) {
	t.Run("waiting pool refusal", func(t *testing.T) {
		pools := testPools(t)
		pools.throughput.pause()
		out := testQueue()
		done := false
		if submitThroughputJob(context.Background(), throughputJob("job-tp-wait-full", "192.0.2.1"), pools, out, func() { done = true }, true) {
			t.Fatal("paused pool admitted a waiting throughput job")
		}
		if !done {
			t.Fatal("done callback was not run")
		}
		result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
		if !strings.Contains(result.ErrorMessage, "dispatcher saturated") {
			t.Errorf("error_message = %q, want dispatcher saturated", result.ErrorMessage)
		}
	})

	t.Run("waiting deadline", func(t *testing.T) {
		pools := testPools(t)
		out := testQueue()
		done := false
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if submitThroughputJob(ctx, throughputJob("job-tp-wait-deadline", "192.0.2.1"), pools, out, func() { done = true }, true) {
			t.Fatal("expired context admitted a waiting throughput job")
		}
		if !done {
			t.Fatal("done callback was not run")
		}
	})

	t.Run("nonwaiting pool refusal", func(t *testing.T) {
		pools := testPools(t)
		pools.throughput.pause()
		out := testQueue()
		done := false
		if submitThroughputJob(context.Background(), throughputJob("job-tp-nowait-full", "192.0.2.1"), pools, out, func() { done = true }, false) {
			t.Fatal("paused pool admitted a throughput job")
		}
		if !done {
			t.Fatal("done callback was not run")
		}
		result := wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
		if !strings.Contains(result.ErrorMessage, "dispatcher saturated") {
			t.Errorf("error_message = %q, want dispatcher saturated", result.ErrorMessage)
		}
	})
}

func TestBoundedBufferRetainsOnlyThePrefix(t *testing.T) {
	buf := boundedBuffer{limit: 3}
	if n, err := buf.Write([]byte("ab")); n != 2 || err != nil {
		t.Fatalf("first write = %d, %v", n, err)
	}
	if n, err := buf.Write([]byte("cdef")); n != 4 || err != nil {
		t.Fatalf("second write = %d, %v", n, err)
	}
	if n, err := buf.Write([]byte("z")); n != 1 || err != nil {
		t.Fatalf("full write = %d, %v", n, err)
	}
	if got := string(buf.Bytes()); got != "abc" {
		t.Errorf("buffer = %q, want abc", got)
	}
}

func TestMeasureThroughputIperf3FailureBranches(t *testing.T) {
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
	}

	run := func(stdout, stderr string, exitCode int) error {
		binary := writeFakeIperf3(t, stdout, stderr, exitCode)
		return measureThroughputIperf3(context.Background(), binary, cfg, &pb.ThroughputTestResult{})
	}

	if err := run("", "backend failed\nmore detail", 1); err == nil || !strings.Contains(err.Error(), "backend failed") {
		t.Errorf("stderr failure = %v", err)
	}
	if err := run("not an error document", "", 1); err == nil || !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("exit failure = %v", err)
	}
	if err := run(`{"error":"refused despite success"}`, "", 0); err == nil || !strings.Contains(err.Error(), "refused despite success") {
		t.Errorf("successful error document = %v", err)
	}
}

func TestMeasureThroughputIperf3ContextKillsProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iperf3")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
	}
	if err := measureThroughputIperf3(ctx, path, cfg, &pb.ThroughputTestResult{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want context deadline exceeded", err)
	}
}

func TestApplyIperf3EndFallbackFields(t *testing.T) {
	binary := writeFakeIperf3(t, `{
		"end": {
			"sum": {"bits_per_second": 100000000},
			"sum_sent": {"bits_per_second": 0, "retransmits": 7},
			"sum_received": {"bits_per_second": 0}
		}
	}`, "", 0)
	cfg := throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_UPLOAD,
		duration:       time.Second,
		streams:        1,
		connectTimeout: time.Second,
	}
	result := &pb.ThroughputTestResult{}
	if err := measureThroughputIperf3(context.Background(), binary, cfg, result); err != nil {
		t.Fatal(err)
	}
	if result.Retransmits != 7 {
		t.Errorf("retransmits = %v, want sum_sent fallback 7", result.Retransmits)
	}
	if result.ThroughputMbps != 100 {
		t.Errorf("throughput_mbps = %v, want sum fallback 100", result.ThroughputMbps)
	}
}

type throughputScriptRead struct {
	n   int
	err error
}

type throughputScriptConn struct {
	reads []throughputScriptRead
}

func (c *throughputScriptConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	read := c.reads[0]
	c.reads = c.reads[1:]
	if read.n > 0 {
		p[0] = 'x'
	}
	return read.n, read.err
}

func (c *throughputScriptConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *throughputScriptConn) Close() error                { return nil }
func (c *throughputScriptConn) LocalAddr() net.Addr         { return nil }
func (c *throughputScriptConn) RemoteAddr() net.Addr        { return nil }
func (c *throughputScriptConn) SetDeadline(time.Time) error { return nil }
func (c *throughputScriptConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *throughputScriptConn) SetWriteDeadline(time.Time) error {
	return nil
}

func throughputFallbackConfig() throughputConfig {
	return throughputConfig{
		target:         "192.0.2.1",
		port:           5201,
		protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
		direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
		duration:       100 * time.Millisecond,
		streams:        1,
		connectTimeout: time.Second,
	}
}

func TestMeasureThroughputConnReadBranches(t *testing.T) {
	cfg := throughputFallbackConfig()
	result := &pb.ThroughputTestResult{}
	eofConn := &throughputScriptConn{reads: []throughputScriptRead{{n: 1}, {err: io.EOF}}}
	if err := measureThroughputConn(context.Background(), cfg, eofConn, result); err != nil {
		t.Fatalf("EOF measurement: %v", err)
	}
	if result.ThroughputMbps <= 0 {
		t.Errorf("throughput_mbps = %v, want positive", result.ThroughputMbps)
	}

	boom := errors.New("read boom")
	err := measureThroughputConn(context.Background(), cfg, &throughputScriptConn{reads: []throughputScriptRead{{err: boom}}}, &pb.ThroughputTestResult{})
	if !errors.Is(err, boom) {
		t.Errorf("generic read error = %v, want %v", err, boom)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = measureThroughputConn(ctx, cfg, &throughputScriptConn{reads: []throughputScriptRead{{err: boom}}}, &pb.ThroughputTestResult{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read error = %v, want context canceled", err)
	}

	err = measureThroughputConn(ctx, cfg, &throughputScriptConn{reads: []throughputScriptRead{{err: errTimeoutForTest{}}}}, &pb.ThroughputTestResult{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("post-loop context error = %v, want context canceled", err)
	}
}

func TestMeasureThroughputConnNonpositiveDuration(t *testing.T) {
	cfg := throughputFallbackConfig()
	cfg.duration = -time.Nanosecond
	err := measureThroughputConn(context.Background(), cfg, &throughputScriptConn{}, &pb.ThroughputTestResult{})
	want := iperf3MissingMessage + ", and 192.0.2.1:5201 sent no data"
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("nonpositive duration reads nothing and must report it: %v", err)
	}
}

func TestClassifyThroughputDialErrorBranches(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5201}
	timeout := &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: errTimeoutForTest{}}
	if err := classifyThroughputDialError(timeout); err == nil || !strings.Contains(err.Error(), "connect to 192.0.2.1:5201 timed out") {
		t.Errorf("timeout classification = %v", err)
	}

	plain := errors.New("plain dial failure")
	if err := classifyThroughputDialError(plain); !errors.Is(err, plain) {
		t.Errorf("default classification = %v, want the original error", err)
	}
	if got := dialTarget(plain); got != "target" {
		t.Errorf("dialTarget = %q, want target", got)
	}
}

func TestApplyJobDeltaSubmitClosure(t *testing.T) {
	pools := testPools(t)
	out := testQueue()
	job := throughputJob("job-tp-scheduled", "")
	pools.scheduler.applyJobDelta([]*pb.AgentJob{job}, nil, pools, out)

	pools.scheduler.mu.Lock()
	entry := pools.scheduler.jobs[job.JobId]
	pools.scheduler.mu.Unlock()
	if entry == nil {
		t.Fatal("job delta did not install the schedule entry")
	}
	done := make(chan struct{})
	if !entry.spec.submit(context.Background(), time.Time{}, func() { close(done) }) {
		t.Fatal("scheduled throughput job was not admitted")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduled throughput job never finished")
	}
	_ = wantResult[*pb.ThroughputTestResult](t, out, "throughput_test_result", 5*time.Second)
}

func TestThroughputDurationValidAtExactMaximum(t *testing.T) {
	max := throughputMaxDurationSeconds * time.Second
	if !throughputDurationValid(max) {
		t.Fatal("the maximum duration was rejected")
	}
	if throughputDurationValid(max + time.Nanosecond) {
		t.Fatal("a duration above the maximum was accepted")
	}
}
