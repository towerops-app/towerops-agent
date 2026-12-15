// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"syscall"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

// Defaults for a ThroughputTestJob's zero-value fields, matching the proto
// contract's documented agent defaults.
const (
	throughputDefaultPort            = 5201
	throughputDefaultDurationSeconds = 10
	throughputDefaultStreams         = 1
	throughputDefaultConnectTimeout  = 10 * time.Second
	throughputDefaultBandwidthMbps   = 50
	// The server validates the same bound. Keep it here too so a malformed or
	// hostile job cannot hold a subscriber link at rate for hours.
	throughputMaxDurationSeconds = 60
	// Whole-job slack beyond connect + test duration: covers process start,
	// iperf3's handshake, and its teardown. Any test that outlives this is
	// killed and reported as a failure.
	throughputSlack = 10 * time.Second
	// throughputErrorMaxLen caps the sanitized error_message field.
	throughputErrorMaxLen = 300
	// throughputStderrCap bounds the captured iperf3 stderr kept for error
	// messages; only the first line is ever reported.
	throughputStderrCap = 4096
)

// throughputFlight is the agent-wide one-slot semaphore enforcing "one
// throughput test at a time". A second job while a test runs fails fast with
// an AGENT_BUSY error instead of queueing: a queued measurement would report
// a stale duration to the server.
var throughputFlight = make(chan struct{}, 1)

// iperf3MissingMessage leads every result the agent reports because the
// iperf3 binary is absent, so the device page names the fix (issue 5849).
const iperf3MissingMessage = "iperf3 is not installed on the agent host"

// iperf3LookPath is a var so tests can inject a fake or absent binary.
var iperf3LookPath = exec.LookPath

// throughputConfig is the resolved form of a ThroughputTestJob: every
// defaulted field already carries its agent default.
type throughputConfig struct {
	target         string
	port           uint32
	protocol       pb.ThroughputProtocol
	direction      pb.ThroughputDirection
	duration       time.Duration
	streams        uint32
	connectTimeout time.Duration
	bandwidthMbps  uint32
}

// throughputJobConfig applies the proto defaults to a job payload. A nil job
// yields an empty config; the caller reports the missing payload.
func throughputJobConfig(tj *pb.ThroughputTestJob) throughputConfig {
	cfg := throughputConfig{}
	if tj == nil {
		return cfg
	}
	cfg.target = tj.Target
	cfg.port = tj.Port
	if cfg.port == 0 {
		cfg.port = throughputDefaultPort
	}
	cfg.protocol = tj.Protocol
	if cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UNSPECIFIED {
		cfg.protocol = pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP
	}
	cfg.direction = tj.Direction
	if cfg.direction == pb.ThroughputDirection_THROUGHPUT_DIRECTION_UNSPECIFIED {
		cfg.direction = pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD
	}
	cfg.duration = time.Duration(tj.DurationSeconds) * time.Second
	if cfg.duration <= 0 {
		cfg.duration = throughputDefaultDurationSeconds * time.Second
	}
	cfg.streams = tj.ParallelStreams
	if cfg.streams == 0 {
		cfg.streams = throughputDefaultStreams
	}
	cfg.connectTimeout = time.Duration(tj.ConnectTimeoutMs) * time.Millisecond
	if cfg.connectTimeout <= 0 {
		cfg.connectTimeout = throughputDefaultConnectTimeout
	}
	cfg.bandwidthMbps = tj.BandwidthMbps
	if cfg.bandwidthMbps == 0 {
		cfg.bandwidthMbps = throughputDefaultBandwidthMbps
	}
	return cfg
}

// throughputJobTimeout resolves the whole-job deadline from the requested
// connect and measurement windows: the server starts accounting at dispatch,
// so the budget covers queueing and the single-flight wait as well as the
// test.
func throughputJobTimeout(job *pb.AgentJob) time.Duration {
	cfg := throughputJobConfig(job.ThroughputTest)
	return cfg.connectTimeout + cfg.duration + throughputSlack
}

func throughputDurationValid(duration time.Duration) bool {
	return duration <= throughputMaxDurationSeconds*time.Second
}

// executeThroughputJobCtx runs one throughput test and queues the result.
// sessionCtx reports on the agent session and is what results are sent
// through; jobCtx carries the whole-job deadline (dispatch to completion).
func executeThroughputJobCtx(sessionCtx, jobCtx context.Context, job *pb.AgentJob, out *resultQueue) {
	started := time.Now()
	finish := func(result *pb.ThroughputTestResult) {
		result.DurationMs = uint32(time.Since(started).Milliseconds())
		result.Timestamp = time.Now().Unix()
		sendResult(sessionCtx, out, "throughput_test_result", result, job.JobId)
		slog.Info("throughput test finished",
			"job_id", job.JobId,
			"device_id", job.DeviceId,
			"ok", result.Ok,
			"throughput_mbps", result.ThroughputMbps,
			"error", result.ErrorMessage,
			"duration_ms", result.DurationMs,
		)
	}
	fail := func(cfg throughputConfig, detail string) {
		finish(&pb.ThroughputTestResult{
			DeviceId:     job.DeviceId,
			JobId:        job.JobId,
			Ok:           false,
			ErrorMessage: firstLine(detail, throughputErrorMaxLen),
			Protocol:     cfg.protocol,
			Direction:    cfg.direction,
		})
	}

	cfg := throughputJobConfig(job.ThroughputTest)
	if job.ThroughputTest == nil {
		fail(cfg, "throughput test job missing payload")
		return
	}
	if cfg.target == "" {
		fail(cfg, "throughput test job has no target")
		return
	}
	if !throughputDurationValid(cfg.duration) {
		fail(cfg, "duration_seconds exceeds 60")
		return
	}

	if _, ok := jobCtx.Deadline(); !ok {
		var cancel context.CancelFunc
		jobCtx, cancel = context.WithTimeout(jobCtx, throughputJobTimeout(job))
		defer cancel()
	}

	if sessionCtx.Err() != nil {
		return
	}

	result := &pb.ThroughputTestResult{
		DeviceId:  job.DeviceId,
		JobId:     job.JobId,
		Protocol:  cfg.protocol,
		Direction: cfg.direction,
	}
	err := measureThroughput(jobCtx, cfg, result)
	if sessionCtx.Err() != nil {
		return
	}
	if err != nil {
		result.Ok = false
		result.ErrorMessage = firstLine(err.Error(), throughputErrorMaxLen)
	} else {
		result.Ok = true
	}
	finish(result)
}

// submitThroughputJob dispatches a THROUGHPUT_TEST job with its own deadline
// under the agent-wide single-flight semaphore. There is no per-target gate
// or queueing: a throughput test saturates the link the agent sits behind,
// so a second one is refused AGENT_BUSY immediately rather than measured
// later with a stale start time.
func submitThroughputJob(
	ctx context.Context,
	job *pb.AgentJob,
	pools *jobPools,
	out *resultQueue,
	done func(),
	wait bool,
) bool {
	jobCtx, cancel := context.WithTimeout(ctx, throughputJobTimeout(job))
	cfg := throughputJobConfig(job.ThroughputTest)
	report := func(detail string) {
		sendResult(ctx, out, "throughput_test_result", &pb.ThroughputTestResult{
			DeviceId:     job.DeviceId,
			JobId:        job.JobId,
			Ok:           false,
			ErrorMessage: firstLine(detail, throughputErrorMaxLen),
			Protocol:     cfg.protocol,
			Direction:    cfg.direction,
			Timestamp:    time.Now().Unix(),
		}, job.JobId)
		slog.Warn("throughput test not completed",
			"job_id", job.JobId,
			"device_id", job.DeviceId,
			"detail", detail,
		)
	}

	if pools.throughput == nil {
		cancel()
		report("throughput dispatcher unavailable")
		done()
		return false
	}

	task := func() {
		defer done()
		defer cancel()
		defer func() { <-throughputFlight }()
		executeThroughputJobCtx(ctx, jobCtx, job, out)
	}

	// The flight slot is taken at submission so a concurrent test is refused
	// before any queueing; it is released when the task's work ends.
	select {
	case throughputFlight <- struct{}{}:
	default:
		cancel()
		report("AGENT_BUSY: throughput test already running")
		done()
		return false
	}

	if wait {
		// Symmetric with submitJob's wait path: the caller's goroutine applies
		// backpressure until a queue slot opens.
		jitterDispatch(jobCtx, dispatchJitter())
		if !pools.throughput.submitMode(jobCtx, task, true) {
			cancel()
			<-throughputFlight
			if errors.Is(jobCtx.Err(), context.DeadlineExceeded) {
				report("job deadline expired waiting for a throughput worker")
			} else {
				report("AGENT_BUSY: throughput dispatcher saturated")
			}
			done()
			return false
		}
		return true
	}

	if !pools.throughput.submitMode(jobCtx, task, false) {
		cancel()
		<-throughputFlight
		report("AGENT_BUSY: throughput dispatcher saturated")
		done()
		return false
	}
	return true
}

// boundedBuffer retains at most limit bytes while satisfying io.Writer. The
// caller only needs the beginning of iperf3's stderr for an error message.
type boundedBuffer struct {
	limit int
	data  []byte
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	room := max(b.limit-len(b.data), 0)
	keep := min(len(p), room)
	b.data = append(b.data, p[:keep]...)
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte { return b.data }

// measureThroughput fills the metric fields of result. It prefers an iperf3
// client when the binary is on PATH; on TCP jobs it falls back to a pure-Go
// download measurement (documented on measureThroughputTCP). UDP has no
// fallback , without iperf3 there is no cooperating server protocol to
// measure loss against.
func measureThroughput(ctx context.Context, cfg throughputConfig, result *pb.ThroughputTestResult) error {
	binary, err := iperf3LookPath("iperf3")
	if err == nil {
		return measureThroughputIperf3(ctx, binary, cfg, result)
	}
	if cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP {
		return errors.New(iperf3MissingMessage + "; UDP throughput tests require it (install the iperf3 package)")
	}
	// Fallback (issue #3715): no iperf3 on the host. For TCP jobs the agent
	// still answers with a real measurement , a raw TCP download against
	// target:port for the requested duration. This measures any server that
	// streams bytes on accept (iperf3 servers do not, so it will not talk to
	// iperf3 -s); it is meant for plain TCP test endpoints. Whatever the job
	// asked for, the fallback measures the agent's downlink only, so the
	// result is always reported as DOWNLOAD.
	result.Direction = pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD
	return measureThroughputTCP(ctx, cfg, result)
}

// iperf3End mirrors the "end" section of `iperf3 -J` output. Only the fields
// the agent reports are decoded.
type iperf3End struct {
	Sum struct {
		BitsPerSecond float64 `json:"bits_per_second"`
		JitterMs      float64 `json:"jitter_ms"`
		LostPercent   float64 `json:"lost_percent"`
	} `json:"sum"`
	SumReceived struct {
		BitsPerSecond float64 `json:"bits_per_second"`
	} `json:"sum_received"`
	SumSent struct {
		BitsPerSecond float64 `json:"bits_per_second"`
		Retransmits   float64 `json:"retransmits"`
	} `json:"sum_sent"`
	Streams []struct {
		Sender struct {
			Retransmits float64 `json:"retransmits"`
		} `json:"sender"`
	} `json:"streams"`
}

// iperf3Error mirrors the {"error": "..."} document iperf3 emits for client
// failures such as a refused control connection.
type iperf3Error struct {
	Error string `json:"error"`
}

// iperf3Args builds the client-mode argv for one test. DOWNLOAD maps to -R
// (server sends, agent receives) and UPLOAD is iperf3's default direction;
// UDP adds -u with the requested target rate.
func iperf3Args(cfg throughputConfig) []string {
	args := []string{
		"-c", cfg.target,
		"-p", fmt.Sprint(cfg.port),
		"-t", fmt.Sprint(int(cfg.duration.Seconds())),
		"-P", fmt.Sprint(cfg.streams),
		"-J",
		"--connect-timeout", fmt.Sprint(cfg.connectTimeout.Milliseconds()),
	}
	if cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP {
		args = append(args, "-u", "-b", fmt.Sprint(cfg.bandwidthMbps)+"M")
	}
	if cfg.direction == pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD {
		args = append(args, "-R")
	}
	return args
}

// measureThroughputIperf3 runs `iperf3 -c ... -J` and maps its JSON "end"
// document onto the result. stderr is captured (bounded) for error messages;
// stdout carries the JSON.
func measureThroughputIperf3(ctx context.Context, binary string, cfg throughputConfig, result *pb.ThroughputTestResult) error {
	cmd := exec.CommandContext(ctx, binary, iperf3Args(cfg)...)
	stderrBuf := boundedBuffer{limit: throughputStderrCap}
	cmd.Stderr = &stderrBuf
	stdout, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			// The job deadline killed the process; report that, not the
			// opaque "signal: killed" exit status.
			return ctx.Err()
		}
		// iperf3 writes {"error": "..."} on stdout for most client-side
		// failures; prefer it over the exit status or stderr.
		var doc iperf3Error
		if json.Unmarshal(stdout, &doc) == nil && doc.Error != "" {
			return errors.New("iperf3: " + doc.Error)
		}
		if msg := firstLine(string(stderrBuf.Bytes()), throughputErrorMaxLen); msg != "" {
			return fmt.Errorf("iperf3: %s", msg)
		}
		return fmt.Errorf("iperf3: %w", err)
	}
	var errDoc iperf3Error
	if json.Unmarshal(stdout, &errDoc) == nil && errDoc.Error != "" {
		return errors.New("iperf3: " + errDoc.Error)
	}
	var doc struct {
		End *iperf3End `json:"end"`
	}
	if json.Unmarshal(stdout, &doc) != nil || doc.End == nil {
		return errors.New("iperf3: unparseable JSON output")
	}
	applyIperf3End(doc.End, cfg, result)
	if result.ThroughputMbps <= 0 {
		// A run that moved no bytes measured nothing; a 0 Mbps success would
		// read as a dead link rather than a failed test.
		return fmt.Errorf("iperf3 transferred no data with %s", throughputAddress(cfg))
	}
	return nil
}

func throughputAddress(cfg throughputConfig) string {
	return net.JoinHostPort(cfg.target, fmt.Sprint(cfg.port))
}

// applyIperf3End maps one parsed "end" document onto the result.
func applyIperf3End(end *iperf3End, cfg throughputConfig, result *pb.ThroughputTestResult) {
	if cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP {
		// UDP exposes jitter/loss on end.sum; the rate fields the agent
		// reports are the received (download) or sent (upload) totals.
		result.JitterMs = end.Sum.JitterMs
		result.LossPercent = end.Sum.LostPercent
	} else {
		retransmits := 0.0
		for _, stream := range end.Streams {
			retransmits += stream.Sender.Retransmits
		}
		if len(end.Streams) == 0 {
			retransmits = end.SumSent.Retransmits
		}
		result.Retransmits = retransmits
	}
	if cfg.direction == pb.ThroughputDirection_THROUGHPUT_DIRECTION_UPLOAD {
		result.ThroughputMbps = end.SumSent.BitsPerSecond / 1e6
	} else {
		result.ThroughputMbps = end.SumReceived.BitsPerSecond / 1e6
	}
	// Some iperf3 builds omit the directional sums; fall back to end.sum.
	if result.ThroughputMbps == 0 {
		result.ThroughputMbps = end.Sum.BitsPerSecond / 1e6
	}
}

// measureThroughputTCP is the iperf3-less fallback for TCP jobs: dial the
// target, then read for the configured duration with a rolling deadline and
// compute the observed receive rate. It cannot talk to `iperf3 -s` (that
// protocol wants its own control exchange); it is a best-effort measurement
// against plain streaming endpoints.
func measureThroughputTCP(ctx context.Context, cfg throughputConfig, result *pb.ThroughputTestResult) error {
	address := throughputAddress(cfg)
	dialer := net.Dialer{Timeout: cfg.connectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return classifyThroughputDialError(err)
	}
	return measureThroughputConn(ctx, cfg, conn, result)
}

// measureThroughputConn reads the fallback measurement from an already
// connected stream. Tests use this seam for deterministic read failures.
func measureThroughputConn(ctx context.Context, cfg throughputConfig, conn net.Conn, result *pb.ThroughputTestResult) error {
	defer func() { _ = conn.Close() }()

	started := time.Now()
	deadline := started.Add(cfg.duration)
	var bytesRead int64
	buf := make([]byte, 64*1024)
	for {
		remaining := time.Until(deadline)
		if !time.Now().Before(deadline) {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(remaining))
		n, rerr := conn.Read(buf)
		bytesRead += int64(n)
		if rerr != nil {
			if isNetTimeout(rerr) {
				break // duration exhausted
			}
			if errors.Is(rerr, io.EOF) {
				break // server stopped sending early
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("throughput read: %w", rerr)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if bytesRead == 0 {
		// A silent endpoint is almost always an iperf3 server: its protocol
		// waits for a control exchange the fallback never sends. Reporting 0
		// Mbps as a success hid the missing binary behind a false measurement.
		return fmt.Errorf("%s, and %s sent no data to the built-in TCP fallback, "+
			"which only measures endpoints that stream on connect; install the iperf3 package",
			iperf3MissingMessage, throughputAddress(cfg))
	}
	elapsed := max(time.Since(started), time.Nanosecond)
	result.ThroughputMbps = throughputMbps(bytesRead, elapsed)
	return nil
}

func throughputMbps(bytesRead int64, elapsed time.Duration) float64 {
	return float64(bytesRead) * 8 / elapsed.Seconds() / 1e6
}

// classifyThroughputDialError rewrites a dial error into a short result
// message; the dial deadline distinguishes a filtered host from the job's
// overall timeout.
func classifyThroughputDialError(err error) error {
	switch {
	case isDialTimeout(err):
		return fmt.Errorf("connect to %s timed out: %w", dialTarget(err), err)
	case isConnRefused(err):
		return fmt.Errorf("connection refused: %w", err)
	default:
		return err
	}
}

// dialTarget extracts the address a *net.OpError was dialing, for error
// messages that do not already name it.
func dialTarget(err error) string {
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Addr != nil {
		return opErr.Addr.String()
	}
	return "target"
}

func isDialTimeout(err error) bool {
	return isNetTimeout(err)
}

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isNetTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
