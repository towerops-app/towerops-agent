// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
	"pgregory.net/rapid"
)

const testWebSocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func computeAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + testWebSocketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestChannelMsgSerialization(t *testing.T) {
	msg := channelMsg{
		Topic:   "agent:123",
		Event:   "phx_join",
		Payload: json.RawMessage(`{"token":"test"}`),
		Ref:     new("1"),
	}

	data, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}

	s := string(data)
	checks := []string{"agent:123", "phx_join", "token", "test"}
	for _, c := range checks {
		if !strings.Contains(s, c) {
			t.Errorf("expected %q in JSON output %q", c, s)
		}
	}
}

func TestChannelMsgDeserialization(t *testing.T) {
	raw := `{"topic":"agent:123","event":"phx_reply","payload":{"status":"ok"},"ref":"1"}`
	var msg channelMsg
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Topic != "agent:123" {
		t.Errorf("topic: got %q, want %q", msg.Topic, "agent:123")
	}
	if msg.Event != "phx_reply" {
		t.Errorf("event: got %q, want %q", msg.Event, "phx_reply")
	}
	if msg.Ref == nil || *msg.Ref != "1" {
		t.Errorf("ref: got %v, want %q", msg.Ref, "1")
	}
}

func TestChannelMsgNullRef(t *testing.T) {
	raw := `{"topic":"agent:123","event":"job","payload":{},"ref":null}`
	var msg channelMsg
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Ref != nil {
		t.Errorf("expected nil ref, got %q", *msg.Ref)
	}
}

func testPools(t *testing.T) *jobPools {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	p := &jobPools{
		snmp:       newWorkerPool(4),
		mikrotik:   newWorkerPool(4),
		ping:       newWorkerPool(4),
		checks:     newWorkerPool(4),
		ubnt:       newWorkerPool(2),
		throughput: newWorkerPool(1),
		notices:    make(chan outbound, overloadNoticeQueueSize),
		targets:    &targetGates{},
	}
	p.scheduler = newRecurringScheduler(ctx, realScheduleClock{})
	p.pingEngine = newPingEngine(ctx)
	p.pingEngine.start()
	t.Cleanup(func() {
		cancel()
		p.scheduler.cancelAll()
		p.snmp.stop()
		p.mikrotik.stop()
		p.ping.stop()
		p.checks.stop()
		p.ubnt.stop()
		p.throughput.stop()
		p.pingEngine.shutdown()
		if !p.scheduler.wait(time.Second) {
			t.Error("scheduler did not stop")
		}
	})
	return p
}
func TestSendBinaryRejectsInvalidProtobufString(t *testing.T) {
	s := &session{
		ctx:     context.Background(),
		topic:   "agent:test",
		writeCh: make(chan writeRequest, 1),
	}
	if s.sendBinary("heartbeat", &pb.AgentHeartbeat{Hostname: string([]byte{0xff})}) {
		t.Fatal("sendBinary accepted an invalid UTF-8 protobuf string")
	}
	if len(s.writeCh) != 0 {
		t.Fatal("sendBinary queued an unencodable protobuf")
	}
}

// newResultQueue supplies an active agent context and a generous byte
// budget to tests that do not need to distinguish session cancellation from
// process shutdown. Tests asserting drop behavior construct the queue with
// newResultQueueForAgentBytes and an explicit budget.
func newResultQueue(size int) *resultQueue {
	return newResultQueueForAgentBytes(context.Background(), int64(size)<<20)
}

// testQueue returns a buffered result queue for tests that only need to see
// what an executor published.
// legacyChannelMessage decodes the V1 JSON bytes used by focused loop tests.
func legacyChannelMessage(t *testing.T, data []byte) channelMsg {
	t.Helper()
	msg, err := decodeChannelFrame(data)
	if err != nil {
		t.Fatalf("decode test channel frame: %v", err)
	}
	return msg
}

func testQueue() *resultQueue {
	return newResultQueue(8)
}

// wantResult reads the next queued result, asserting the event it was
// published under and its protobuf type.
func wantResult[T proto.Message](t *testing.T, out *resultQueue, event string, timeout time.Duration) T {
	t.Helper()
	var zero T
	select {
	case result := <-out.items:
		out.ack(result)
		if result.event != event {
			t.Fatalf("result event = %q, want %q", result.event, event)
		}
		return decodeQueuedResult[T](t, result)
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for a %q result", event)
		return zero
	}
}

func decodeQueuedResult[T proto.Message](t *testing.T, result outbound) T {
	t.Helper()
	var zero T
	msg := reflect.New(reflect.TypeOf(zero).Elem()).Interface().(T)
	if len(result.protoPayload) > 0 {
		if err := proto.Unmarshal(result.protoPayload, msg); err != nil {
			t.Fatalf("unmarshal raw protobuf payload: %v", err)
		}
		return msg
	}
	agtDecodeBinary(t, result.payload, msg)
	return msg
}

func TestEncodeOutboundSnmpResultBytes(t *testing.T) {
	// Exercise both sides of the size varint's 127/128 and 16383/16384
	// boundaries, including frames whose size field pushes them over one.
	for _, length := range []int{0, 116, 117, 118, 119, 120, 121, 122, 123, 124, 16368, 16369, 16370, 16371, 16372, 16373, 16374, 16375} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			msg := &pb.SnmpResult{
				JobId: strings.Repeat("j", length), JobType: pb.JobType_POLL,
				DurationMs: 17, Final: true, ResultBytes: 1<<32 - 1,
			}
			for range 2 {
				encoded, ok := encodeOutbound("result", msg, msg.JobId)
				if !ok {
					t.Fatal("could not encode SNMP result")
				}
				bin := encoded.protoPayload
				var got pb.SnmpResult
				if err := proto.Unmarshal(bin, &got); err != nil {
					t.Fatal(err)
				}
				if got.ResultBytes != uint32(len(bin)) || got.ResultBytes != msg.ResultBytes {
					t.Fatalf("reported bytes = %d (source %d), actual protobuf = %d",
						got.ResultBytes, msg.ResultBytes, len(bin))
				}
				if got.JobId != msg.JobId || got.DurationMs != 17 || !got.Final || got.JobType != pb.JobType_POLL {
					t.Fatalf("measurement metadata changed during encoding: %v", &got)
				}
				encodedLen := base64.StdEncoding.EncodedLen(len(bin))
				if encodedLen <= len(bin) || encoded.wireSize() <= encodedLen {
					t.Fatal("fixture does not distinguish protobuf size from base64 and JSON size")
				}
			}
		})
	}
}

func TestSnmpResultLegacyCostFields(t *testing.T) {
	// An old POLL frame with only device_id (1) and job_type (2) has no
	// measurements. Decoding must not manufacture a zero-cost observation.
	bin := []byte{0x0a, 0x05, 'd', 'e', 'v', '-', '1', 0x10, 0x01}
	var got pb.SnmpResult
	if err := proto.Unmarshal(bin, &got); err != nil {
		t.Fatal(err)
	}
	if got.DeviceId != "dev-1" || got.JobType != pb.JobType_POLL || got.DurationMs != 0 || got.ResultBytes != 0 {
		t.Fatalf("legacy result = %v", &got)
	}
}

// makeJobPayload creates a base64-encoded protobuf job list payload.
func makeJobPayload(jobs ...*pb.AgentJob) json.RawMessage {
	list := &pb.AgentJobList{Jobs: jobs}
	bin, _ := proto.Marshal(list)
	payload, _ := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString(bin)})
	return payload
}

func TestHandleMessage(t *testing.T) {
	t.Run("phx_reply", func(t *testing.T) {
		out := testQueue()
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "phx_reply", Payload: json.RawMessage(`{}`)}, "agent:test", testPools(t), out)
		// Just verify it doesn't panic
	})

	t.Run("jobs replace recurring inventory while dedicated events remain one-shot", func(t *testing.T) {
		origDial := snmpDial
		defer func() { snmpDial = origDial }()
		requested := make(chan []string, 4)
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return &mockSnmpQuerier{
				getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					select {
					case requested <- oids:
					default:
					}
					variables := make([]gosnmp.SnmpPDU, 0, len(oids))
					for _, oid := range oids {
						variables = append(variables, gosnmp.SnmpPDU{
							Name: oid, Type: gosnmp.Integer, Value: 1,
						})
					}
					return &gosnmp.SnmpPacket{Variables: variables}, nil
				},
			}, func() {}, nil
		}

		out := testQueue()
		pools := testPools(t)
		recurring := makeJobPayload(&pb.AgentJob{
			JobId:      "poll:device-1",
			JobType:    pb.JobType_POLL,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
			// A 1s interval keeps the deterministic first-tick offset
			// (hash of the job ID mod interval) under the wait below.
			IntervalSeconds: 1,
		})

		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "jobs", Payload: recurring}, "agent:test", pools, out)
		_ = wantResult[*pb.SnmpResult](t, out, "result", 2*time.Second)
		if _, ok := pools.scheduler.jobs["poll:device-1"]; !ok {
			t.Fatal("recurring poll was not retained")
		}

		oneShot := makeJobPayload(&pb.AgentJob{
			JobId:      "live_poll:device-1:topic",
			JobType:    pb.JobType_POLL,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
			// One-shot dedicated lanes must expand S2 compact columns too.
			Queries: []*pb.SnmpQuery{{
				QueryType:  pb.QueryType_GET,
				Oids:       []string{".1.3.6.1.2.1.1.3.0"},
				OidColumns: []string{".1.3.6.1.2.1.31.1.1.1.6"},
				OidIndexes: []uint32{7},
			}},
		})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "discovery_job", Payload: oneShot}, "agent:test", pools, out)
		_ = wantResult[*pb.SnmpResult](t, out, "result", 500*time.Millisecond)

		select {
		case oids := <-requested:
			if !slices.Contains(oids, ".1.3.6.1.2.1.31.1.1.1.6.7") {
				t.Fatalf("one-shot compact GET requested %v, want expanded ifIndex", oids)
			}
		case <-time.After(time.Second):
			t.Fatal("one-shot compact query never reached the SNMP executor")
		}

		if len(pools.scheduler.jobs) != 1 {
			t.Fatalf("dedicated one-shot push changed recurring inventory size to %d", len(pools.scheduler.jobs))
		}

		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "jobs", Payload: oneShot}, "agent:test", pools, out)
		_ = wantResult[*pb.SnmpResult](t, out, "result", 500*time.Millisecond)
		if len(pools.scheduler.jobs) != 1 {
			t.Fatalf("ad-hoc one-shot jobs frame changed recurring inventory size to %d", len(pools.scheduler.jobs))
		}
	})

	t.Run("invalid payload json", func(t *testing.T) {
		out := testQueue()
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "jobs", Payload: json.RawMessage(`not json`)}, "agent:test", testPools(t), out)
		// Should log error but not panic
	})

	t.Run("invalid base64", func(t *testing.T) {
		out := testQueue()
		payload, _ := json.Marshal(map[string]string{"binary": "not-base64!!!"})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "jobs", Payload: payload}, "agent:test", testPools(t), out)
	})

	t.Run("invalid protobuf", func(t *testing.T) {
		out := testQueue()
		payload, _ := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString([]byte{0xFF, 0xFF, 0xFF})})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "jobs", Payload: payload}, "agent:test", testPools(t), out)
	})

	t.Run("restart", func(t *testing.T) {
		out := testQueue()
		shouldEnd, reason := handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "restart", Payload: json.RawMessage(`{}`)}, "agent:test", testPools(t), out)

		if !shouldEnd {
			t.Error("expected handleMessage to return true for restart")
		}
		if reason != errRestartRequested {
			t.Fatalf("expected restart reason %v, got %v", errRestartRequested, reason)
		}
	})

	t.Run("phoenix channel teardown reconnects", func(t *testing.T) {
		events := []string{"phx_error", "phx_close"}

		for _, event := range events {
			out := testQueue()

			shouldEnd, reason := handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: event, Payload: json.RawMessage(`{}`)}, "agent:test", testPools(t), out)

			if !shouldEnd {
				t.Fatalf("expected handleMessage to end session for %s", event)
			}
			if reason != errChannelReloaded {
				t.Fatalf("expected reload reason %v for %s, got %v", errChannelReloaded, event, reason)
			}
		}
	})

	t.Run("close_reason supersedes reconnects as refused", func(t *testing.T) {
		out := testQueue()
		shouldEnd, reason := handleMessage(context.Background(), channelMsg{
			Topic: "agent:test", Event: "close_reason",
			Payload: json.RawMessage(`{"reason":"superseded"}`),
		}, "agent:test", testPools(t), out)
		if !shouldEnd {
			t.Fatal("close_reason superseded did not end the session")
		}
		if !isRefused(reason) {
			t.Errorf("superseded reason %v is not a refusal, want the slow redial window", reason)
		}
	})

	t.Run("close_reason token closed is refused", func(t *testing.T) {
		for _, reason := range []string{"token_disabled", "token_expired"} {
			out := testQueue()
			shouldEnd, got := handleMessage(context.Background(), channelMsg{
				Topic: "agent:test", Event: "close_reason",
				Payload: json.RawMessage(`{"reason":"` + reason + `"}`),
			}, "agent:test", testPools(t), out)
			if !shouldEnd {
				t.Fatalf("close_reason %s did not end the session", reason)
			}
			if !isRefused(got) {
				t.Errorf("close_reason %s reason %v is not a refusal, want no hot redial loop", reason, got)
			}
		}
	})

	t.Run("close_reason heartbeat timeout reloads", func(t *testing.T) {
		out := testQueue()
		shouldEnd, reason := handleMessage(context.Background(), channelMsg{
			Topic: "agent:test", Event: "close_reason",
			Payload: json.RawMessage(`{"reason":"heartbeat_timeout"}`),
		}, "agent:test", testPools(t), out)
		if !shouldEnd || reason != errChannelReloaded {
			t.Errorf("heartbeat_timeout = (%t, %v), want (true, errChannelReloaded)", shouldEnd, reason)
		}
	})

	t.Run("close_reason unknown and malformed ignored", func(t *testing.T) {
		out := testQueue()
		for _, payload := range []string{`{"reason":"bogus"}`, `not json`} {
			shouldEnd, reason := handleMessage(context.Background(), channelMsg{
				Topic: "agent:test", Event: "close_reason",
				Payload: json.RawMessage(payload),
			}, "agent:test", testPools(t), out)
			if shouldEnd || reason != nil {
				t.Errorf("payload %s = (%t, %v), want (false, nil)", payload, shouldEnd, reason)
			}
		}
	})

	t.Run("close_reason unknown and malformed logged at default level", func(t *testing.T) {
		var logs bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		t.Cleanup(func() { slog.SetDefault(previous) })

		out := testQueue()
		for _, payload := range []string{`{"reason":"future_reason"}`, `not json`} {
			_, _ = handleMessage(context.Background(), channelMsg{
				Topic: "agent:test", Event: "close_reason",
				Payload: json.RawMessage(payload),
			}, "agent:test", testPools(t), out)
		}
		got := logs.String()
		for _, want := range []string{"reason=future_reason", "close_reason payload undecodable"} {
			if !strings.Contains(got, want) {
				t.Errorf("default-level log missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("update runs asynchronously without session cancellation", func(t *testing.T) {
		origUpdate := doSelfUpdate
		t.Cleanup(func() {
			doSelfUpdate = origUpdate
			currentUpdate.Store(nil)
		})
		currentUpdate.Store(nil)

		called := make(chan struct{})
		release := make(chan struct{})
		finished := make(chan struct{})
		var calledURL string
		var updateCtx context.Context
		var calls atomic.Int32
		doSelfUpdate = func(ctx context.Context, url, checksum, version string) error {
			defer close(finished)
			updateCtx = ctx
			calledURL = url
			calls.Add(1)
			close(called)
			<-release
			return nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		returned := make(chan struct{})
		payload, _ := json.Marshal(map[string]string{"url": "https://example.com/agent", "checksum": "abc123"})
		pools := testPools(t)
		results := testQueue()
		go func() {
			_, _ = handleMessage(ctx, channelMsg{Topic: "agent:test", Event: "update", Payload: payload}, "agent:test", pools, results)
			close(returned)
		}()

		select {
		case <-called:
		case <-time.After(time.Second):
			t.Fatal("self-update was not started")
		}
		select {
		case <-returned:
		case <-time.After(time.Second):
			t.Fatal("handleMessage blocked on the self-update")
		}

		cancel()
		if updateCtx.Err() != nil {
			t.Fatalf("update context was cancelled with the session: %v", updateCtx.Err())
		}
		if calledURL != "https://example.com/agent" {
			t.Errorf("expected update URL %q, got %q", "https://example.com/agent", calledURL)
		}

		_, _ = handleMessage(ctx, channelMsg{Topic: "agent:test", Event: "update", Payload: payload}, "agent:test", pools, results)
		if got := calls.Load(); got != 1 {
			t.Fatalf("duplicate update started %d downloads, want 1", got)
		}

		close(release)
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatal("self-update did not finish after release")
		}
	})

	t.Run("update invalid payload", func(t *testing.T) {
		origUpdate := doSelfUpdate
		defer func() { doSelfUpdate = origUpdate }()

		called := false
		doSelfUpdate = func(_ context.Context, url, checksum, version string) error {
			called = true
			return nil
		}

		payload, _ := json.Marshal(map[string]string{"checksum": "abc123"})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "update", Payload: payload}, "agent:test", testPools(t), testQueue())

		if called {
			t.Error("selfUpdate should not be called with empty URL")
		}
	})

	t.Run("update unsigned with pinned release key is refused", func(t *testing.T) {
		isolateUpdateResultMemory(t)
		origUpdate, origKey, origExe := doSelfUpdate, releasePublicKey, osExecutable
		t.Cleanup(func() {
			doSelfUpdate, releasePublicKey, osExecutable = origUpdate, origKey, origExe
			currentUpdate.Store(nil)
		})
		seed := make([]byte, ed25519.SeedSize)
		private := ed25519.NewKeyFromSeed(seed)
		releasePublicKey = base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
		exePath := stageExecutable(t)
		osExecutable = func() (string, error) { return exePath, nil }

		called := false
		doSelfUpdate = func(_ context.Context, _, _, _ string) error {
			called = true
			return nil
		}
		payload, _ := json.Marshal(map[string]string{
			"url": "https://example.com/agent", "checksum": "abc123", "version": "1.2.3",
		})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "update", Payload: payload}, "agent:test", testPools(t), testQueue())

		if called {
			t.Fatal("unsigned update reached the downloader despite a pinned key")
		}
		res := readUpdateResult()
		if res == nil || !strings.Contains(res.Error, "no release signature") {
			t.Fatalf("recorded refusal = %+v, want an unsigned-update error", res)
		}
	})
	t.Run("update error", func(t *testing.T) {
		origUpdate := doSelfUpdate
		t.Cleanup(func() {
			doSelfUpdate = origUpdate
			currentUpdate.Store(nil)
		})
		currentUpdate.Store(nil)

		called := make(chan struct{})
		doSelfUpdate = func(_ context.Context, url, checksum, version string) error {
			close(called)
			return fmt.Errorf("download failed")
		}

		payload, _ := json.Marshal(map[string]string{"url": "https://example.com/agent", "checksum": "abc123"})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "update", Payload: payload}, "agent:test", testPools(t), testQueue())
		select {
		case <-called:
		case <-time.After(time.Second):
			t.Fatal("self-update error path was not called")
		}
	})

	t.Run("update missing checksum", func(t *testing.T) {
		origUpdate := doSelfUpdate
		defer func() { doSelfUpdate = origUpdate }()

		called := false
		doSelfUpdate = func(_ context.Context, url, checksum, version string) error {
			called = true
			return nil
		}

		payload, _ := json.Marshal(map[string]string{"url": "https://example.com/agent"})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "update", Payload: payload}, "agent:test", testPools(t), testQueue())

		if called {
			t.Error("selfUpdate should not be called with empty checksum")
		}
	})

	t.Run("unknown event", func(t *testing.T) {
		out := testQueue()
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "some_unknown_event", Payload: json.RawMessage(`{}`)}, "agent:test", testPools(t), out)
		// Should just log and not panic
	})

	t.Run("check_jobs valid", func(t *testing.T) {
		checkList := &pb.CheckList{Checks: []*pb.Check{
			// A 1s interval keeps the deterministic first-tick offset
			// (hash of the check ID mod interval) under the wait below.
			{Id: "c1", CheckType: "tcp", IntervalSeconds: 1, TimeoutMs: 1000,
				Config: &pb.Check_Tcp{Tcp: &pb.TcpCheckConfig{Host: "127.0.0.1", Port: 1}}},
		}}
		bin, _ := proto.Marshal(checkList)
		payload, _ := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString(bin)})

		out := testQueue()
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "check_jobs", Payload: payload}, "agent:test", testPools(t), out)
		_ = wantResult[*pb.CheckResult](t, out, "check_result", 2*time.Second)
	})

	t.Run("check_jobs invalid json", func(t *testing.T) {
		out := testQueue()
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "check_jobs", Payload: json.RawMessage(`not json`)}, "agent:test", testPools(t), out)
		// Should log error but not panic
	})

	t.Run("check_jobs invalid base64", func(t *testing.T) {
		out := testQueue()
		payload, _ := json.Marshal(map[string]string{"binary": "not-base64!!!"})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "check_jobs", Payload: payload}, "agent:test", testPools(t), out)
		// Should log error but not panic
	})

	t.Run("check_jobs invalid protobuf", func(t *testing.T) {
		out := testQueue()
		payload, _ := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString([]byte{0xFF, 0xFF, 0xFF})})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "check_jobs", Payload: payload}, "agent:test", testPools(t), out)
		// Should log error but not panic
	})

	t.Run("discovery_job event", func(t *testing.T) {
		origDial := snmpDial
		defer func() { snmpDial = origDial }()

		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return &mockSnmpQuerier{
				getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					return &gosnmp.SnmpPacket{}, nil
				},
			}, func() {}, nil
		}

		out := testQueue()

		payload := makeJobPayload(&pb.AgentJob{
			JobId:      "d1",
			JobType:    pb.JobType_DISCOVER,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		})
		_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "discovery_job", Payload: payload}, "agent:test", testPools(t), out)
		_ = wantResult[*pb.SnmpResult](t, out, "result", 500*time.Millisecond)
	})

	t.Run("discovery_job dropped in drain notifies per job", func(t *testing.T) {
		pools := testPools(t)
		pools.stopAccepting.Store(true)
		out := testQueue()
		payload := makeJobPayload(&pb.AgentJob{
			JobId:   "live_poll:device-1:live_poll_reply:abc",
			JobType: pb.JobType_POLL,
		})
		_, _ = handleMessage(context.Background(), channelMsg{
			Topic: "agent:test", Event: "discovery_job", Payload: payload,
		}, "agent:test", pools, out)
		select {
		case notice := <-pools.notices:
			if notice.event != "error" {
				t.Fatalf("notice event = %q, want error", notice.event)
			}
			e := decodeQueuedResult[*pb.AgentError](t, notice)
			if e.JobId != "live_poll:device-1:live_poll_reply:abc" {
				t.Errorf("notice job id = %q", e.JobId)
			}
			if e.DeviceId != "" {
				t.Errorf("notice device id = %q, want empty so no poll failure is recorded", e.DeviceId)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("drained one-shot job produced no notice")
		}
		select {
		case extra := <-pools.notices:
			t.Errorf("unexpected second notice %q", extra.event)
		default:
		}
	})

	t.Run("discovery_job dropped in shutdown stays silent", func(t *testing.T) {
		pools := testPools(t)
		pools.stopAccepting.Store(true)
		out := testQueue()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		payload := makeJobPayload(&pb.AgentJob{
			JobId:   "live_poll:device-1:live_poll_reply:xyz",
			JobType: pb.JobType_POLL,
		})
		_, _ = handleMessage(ctx, channelMsg{
			Topic: "agent:test", Event: "discovery_job", Payload: payload,
		}, "agent:test", pools, out)
		select {
		case notice := <-pools.notices:
			t.Errorf("shutdown drop produced a notice %q", notice.event)
		default:
		}
	})

	t.Run("discovery_job invalid payload", func(t *testing.T) {
		out := testQueue()
		_, _ = handleMessage(
			context.Background(),
			channelMsg{
				Topic:   "agent:test",
				Event:   "discovery_job",
				Payload: json.RawMessage(`not json`),
			},
			"agent:test",
			testPools(t),
			out,
		)
		// A dropped one-shot frame is not an inventory refusal: the schedule
		// was never touched, so the server must not resync or halt pushes
		// (issue 216).
		rejection := wantResult[*pb.AgentError](t, out, "error", 500*time.Millisecond)
		if rejection.InventoryRejection != "" {
			t.Errorf("one-shot decode failure reports inventory_rejection %q", rejection.InventoryRejection)
		}
	})

}

func TestHandleMessageRejectsPayloadAboveServerLimit(t *testing.T) {
	origDecode := decodeBase64
	defer func() { decodeBase64 = origDecode }()
	decodeBase64 = func(string) ([]byte, error) {
		t.Fatal("oversize payload reached the decoder")
		return nil, nil
	}

	out := testQueue()
	serverEncodedCeiling := base64.StdEncoding.EncodedLen(10 << 20)

	payload, _ := json.Marshal(map[string]string{"binary": strings.Repeat("A", serverEncodedCeiling+4)})

	_, _ = handleMessage(context.Background(), channelMsg{Topic: "agent:test", Event: "jobs", Payload: payload}, "agent:test", testPools(t), out)

	rejection := wantResult[*pb.AgentError](t, out, "error", 100*time.Millisecond)
	if !strings.Contains(rejection.Message, "Rejected malformed or oversized jobs payload") {
		t.Fatalf("rejection message = %q", rejection.Message)
	}
}

func TestDecodeBinaryPayloadAcceptsServerLimit(t *testing.T) {
	origDecode := decodeBase64
	defer func() { decodeBase64 = origDecode }()

	bin, err := proto.Marshal(&pb.AgentJobList{})
	if err != nil {
		t.Fatal(err)
	}
	decodeBase64 = func(string) ([]byte, error) { return bin, nil }

	serverEncodedCeiling := base64.StdEncoding.EncodedLen(10 << 20)
	if maxEncodedJobPayloadBytes != serverEncodedCeiling {
		t.Fatalf("agent encoded ceiling = %d, want server ceiling %d", maxEncodedJobPayloadBytes, serverEncodedCeiling)
	}
	payload, err := json.Marshal(map[string]string{"binary": strings.Repeat("A", serverEncodedCeiling)})
	if err != nil {
		t.Fatal(err)
	}

	if !decodeBinaryPayload("jobs", payload, &pb.AgentJobList{}) {
		t.Fatal("payload at the server's 10 MiB decoded limit was rejected")
	}
}

func TestMalformedInventoryPreservesScheduledAssignments(t *testing.T) {
	for _, event := range []string{"jobs", "check_jobs"} {
		for _, payload := range []string{`{}`, `null`, `{"binary":null}`} {
			t.Run(event+"/"+payload, func(t *testing.T) {
				pools := testPools(t)
				out := testQueue()
				group := &pools.scheduler.jobs
				if event == "check_jobs" {
					group = &pools.scheduler.checks
				}
				pools.scheduler.replace(group, []scheduleSpec{{
					id: "keep", interval: time.Hour, payload: &pb.Check{Id: "keep"},
					submit: func(context.Context, time.Time, func()) bool { return false },
				}})
				ended, err := handleMessage(context.Background(), channelMsg{
					Topic: "agent:test", Event: event, Payload: json.RawMessage(payload),
				}, "agent:test", pools, out)
				if ended || err != nil {
					t.Fatalf("malformed payload ended the session: (%v, %v)", ended, err)
				}
				pools.scheduler.mu.Lock()
				_, retained := (*group)["keep"]
				pools.scheduler.mu.Unlock()
				if !retained {
					t.Fatal("malformed inventory removed the existing assignment")
				}
				select {
				case result := <-out.items:
					if result.event != "error" {
						t.Fatalf("event = %q, want payload rejection", result.event)
					}
				default:
					t.Fatal("malformed inventory was not reported")
				}
			})
		}
	}
}

// Issue #2755: the agent stamps the newest applied inventory revision and
// the last refused frame onto its heartbeat so the server can re-push a
// schedule that never landed instead of paging overdue per device.
func TestInventoryRevisionTracking(t *testing.T) {
	t.Run("applied revision is monotonic and clears the refused marker", func(t *testing.T) {
		pools := testPools(t)

		pools.applyInventoryRevision("jobs", 3)
		pools.applyInventoryRevision("jobs", 1) // replayed frame cannot regress the stamp
		if got := pools.appliedRevision.Load(); got != 3 {
			t.Fatalf("appliedRevision = %d, want 3", got)
		}

		pools.rejectInventory("jobs")
		pools.applyInventoryRevision("jobs", 4)
		if got, _ := pools.rejectedInventory.Load().(string); got != "" {
			t.Fatalf("rejectedInventory = %q after a successful apply", got)
		}
	})

	// Jobs and check_jobs share one revision stream: a successful apply of
	// one type must not clear the other type's refusal or advance the stamp
	// over it, or the server reads the refused stream as reconciled and
	// never re-pushes it.
	t.Run("a cross-type apply holds the stamp and keeps the refusal", func(t *testing.T) {
		pools := testPools(t)

		pools.rejectInventory("jobs")
		pools.applyInventoryRevision("check_jobs", 6)
		if got := pools.appliedRevision.Load(); got != 0 {
			t.Fatalf("appliedRevision = %d while jobs was refused, want it held", got)
		}
		if got, _ := pools.rejectedInventory.Load().(string); got != "jobs" {
			t.Fatalf("rejectedInventory = %q after a check_jobs apply, want jobs kept", got)
		}
		s := &session{pools: pools, ws: &wsConn{}, hostname: "test-agent"}
		hb := s.heartbeat()
		if hb.AppliedRevision != 0 {
			t.Fatalf("heartbeat applied_revision = %d, want it held back", hb.AppliedRevision)
		}
		if hb.InventoryRejected != "jobs" {
			t.Fatalf("heartbeat inventory_rejected = %q, want jobs", hb.InventoryRejected)
		}

		// The re-pushed jobs stream applies and reconciles both signals.
		pools.applyInventoryRevision("jobs", 7)
		if got := pools.appliedRevision.Load(); got != 7 {
			t.Fatalf("appliedRevision = %d after the refused type applied, want 7", got)
		}
		if got, _ := pools.rejectedInventory.Load().(string); got != "" {
			t.Fatalf("rejectedInventory = %q after the refused type applied, want cleared", got)
		}

		// The same hold applies in the other direction.
		pools.rejectInventory("check_jobs")
		pools.applyInventoryRevision("jobs", 9)
		if got := pools.appliedRevision.Load(); got != 7 {
			t.Fatalf("appliedRevision = %d while check_jobs was refused, want it held", got)
		}
		if got, _ := pools.rejectedInventory.Load().(string); got != "check_jobs" {
			t.Fatalf("rejectedInventory = %q after a jobs apply, want check_jobs kept", got)
		}
	})

	t.Run("jobs frame applies its revision and the heartbeat echoes it", func(t *testing.T) {
		pools := testPools(t)
		out := testQueue()

		list := &pb.AgentJobList{Revision: 7}
		bin, _ := proto.Marshal(list)
		payload, _ := json.Marshal(map[string]string{
			"binary": base64.StdEncoding.EncodeToString(bin),
		})
		_, _ = handleMessage(context.Background(), channelMsg{
			Topic: "agent:test", Event: "jobs", Payload: payload,
		}, "agent:test", pools, out)

		if got := pools.appliedRevision.Load(); got != 7 {
			t.Fatalf("appliedRevision = %d, want 7", got)
		}

		s := &session{pools: pools, ws: &wsConn{}, hostname: "test-agent"}
		hb := s.heartbeat()
		if hb.AppliedRevision != 7 {
			t.Fatalf("heartbeat applied_revision = %d, want 7", hb.AppliedRevision)
		}
		if !hb.SupportsUbntDiscovery {
			t.Fatal("heartbeat does not advertise UBNT_DISCOVERY support")
		}
		if hb.InventoryRejected != "" {
			t.Fatalf("heartbeat inventory_rejected = %q, want empty", hb.InventoryRejected)
		}
	})

	t.Run("a jobs frame dropped during the self-update drain reports the refusal", func(t *testing.T) {
		pools := testPools(t)
		pools.stopAccepting.Store(true)
		out := testQueue()

		list := &pb.AgentJobList{Revision: 9}
		bin, _ := proto.Marshal(list)
		payload, _ := json.Marshal(map[string]string{
			"binary": base64.StdEncoding.EncodeToString(bin),
		})
		_, _ = handleMessage(context.Background(), channelMsg{
			Topic: "agent:test", Event: "jobs", Payload: payload,
		}, "agent:test", pools, out)

		if got := pools.appliedRevision.Load(); got != 0 {
			t.Fatalf("dropped inventory applied revision %d", got)
		}
		if got, _ := pools.rejectedInventory.Load().(string); got != "jobs" {
			t.Fatalf("rejectedInventory = %q, want jobs", got)
		}

		s := &session{pools: pools, ws: &wsConn{}, hostname: "test-agent"}
		if got := s.heartbeat().InventoryRejected; got != "jobs" {
			t.Fatalf("heartbeat inventory_rejected = %q, want jobs", got)
		}

		select {
		case result := <-out.items:
			out.ack(result)
			if result.event != "error" {
				t.Fatalf("event = %q, want the refusal notice", result.event)
			}
			notice := decodeQueuedResult[*pb.AgentError](t, result)
			if notice.InventoryRejection != "jobs" {
				t.Fatalf("inventory_rejection = %q, want jobs", notice.InventoryRejection)
			}
		default:
			t.Fatal("dropped inventory sent no refusal notice")
		}
	})

	t.Run("a malformed inventory is reported and marked refused", func(t *testing.T) {
		pools := testPools(t)
		out := testQueue()

		_, _ = handleMessage(context.Background(), channelMsg{
			Topic: "agent:test", Event: "check_jobs", Payload: json.RawMessage(`{}`),
		}, "agent:test", pools, out)

		if got, _ := pools.rejectedInventory.Load().(string); got != "check_jobs" {
			t.Fatalf("rejectedInventory = %q, want check_jobs", got)
		}
		select {
		case result := <-out.items:
			if result.event != "error" {
				t.Fatalf("event = %q, want payload rejection", result.event)
			}
		default:
			t.Fatal("malformed inventory was not reported")
		}
	})

	t.Run("an empty event name is not recorded as a refusal", func(t *testing.T) {
		pools := testPools(t)

		pools.rejectInventory("")
		if got, ok := pools.rejectedInventory.Load().(string); ok && got != "" {
			t.Fatalf("rejectedInventory = %q after an unnamed refusal, want unset", got)
		}
	})
}

func TestDecodeBinaryPayloadAcceptsExplicitEmptyInventory(t *testing.T) {
	if !decodeBinaryPayload("jobs", json.RawMessage(`{"binary":""}`), &pb.AgentJobList{}) {
		t.Fatal("explicitly encoded empty inventory was rejected")
	}
}

func TestPendingResultSurvivesSlowWrite(t *testing.T) {
	q := newResultQueue(4)
	if !q.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("could not enqueue result")
	}
	s := &session{ctx: context.Background(), topic: "agent:test", results: q, writeCh: make(chan writeRequest, 1)}
	w, err := s.queueResultWrite(<-q.items, true)
	if err != nil {
		t.Fatal(err)
	}
	request := <-s.writeCh
	defer putFrameBuffer(request.buf)
	msg, err := decodePhoenixMessage(websocket.MessageText, request.data)
	if err != nil {
		t.Fatal(err)
	}

	// Make every nonzero send timestamp expired while the writer still owns
	// the frame. The rejection window must begin when the write completes.
	originalTTL := pendingReplyTTL
	pendingReplyTTL = -time.Second
	t.Cleanup(func() { pendingReplyTTL = originalTTL })
	s.prunePending()
	if len(s.pending) != 1 {
		t.Fatal("rejection tracking expired before the write completed")
	}
	pendingReplyTTL = originalTTL
	if err := s.resolveInFlight(w, nil); err != nil {
		t.Fatal(err)
	}
	s.prunePending()
	s.handleResultReply(channelMsg{Ref: msg.Ref, Payload: json.RawMessage(`{"status":"error","response":{"reason":"temporary"}}`)})
	select {
	case retried := <-q.items:
		if retried.attempts != 1 {
			t.Fatalf("retry attempts = %d, want 1", retried.attempts)
		}
	default:
		t.Fatal("slowly written result was not retried after rejection")
	}
}

// TestResolveInFlightWithoutResultAckReleasesOnce verifies the legacy-server
// spool release: without result_ack_v1 the writer's acknowledgment frees the
// delivered result exactly once. Before the fix ack ran dropSent and
// releaseCapacity back to back, so a result still held in the sent ring
// drained its bytes twice, driving byteUsage negative and depth to
// uint64 underflow (issue 5151).
func TestResolveInFlightWithoutResultAckReleasesOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := newResultQueueForAgentBytes(ctx, 1<<20)
	s := &session{
		ctx: ctx, topic: "agent:test", results: q,
		writeCh: make(chan writeRequest, 1),
	}
	if !q.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("enqueue failed")
	}
	w, err := s.queueResultFrame([]outbound{<-q.items}, "result", true)
	if err != nil {
		t.Fatalf("queueResultFrame: %v", err)
	}
	request := <-s.writeCh
	defer putFrameBuffer(request.buf)
	if err := s.resolveInFlight(w, nil); err != nil {
		t.Fatal(err)
	}
	if got := q.byteUsage.Load(); got != 0 {
		t.Fatalf("byteUsage = %d after one released result, want 0", got)
	}
	if got := q.depth.Load(); got != 0 {
		t.Fatalf("depth = %d after one released result, want 0", got)
	}
	if got := q.pendingAckCount(); got != 0 {
		t.Fatalf("pendingAckCount = %d, want 0", got)
	}
}

// TestRetriedResultKeepsSpoolChargeUntilAck verifies the retry lane's
// accounting contract: a result whose write failed keeps the spool charge it
// already carried (the retry lane does not re-enqueue), so exactly one
// release happens when the re-sent result is finally acknowledged. Before
// the fix the unhold released the charge and the final ack released it a
// second time, driving byteUsage negative; the heartbeat then wrapped the
// signed counter into a uint64 and reported a petabyte-scale spool.
func TestRetriedResultKeepsSpoolChargeUntilAck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := newResultQueueForAgentBytes(ctx, 1<<20)
	s := &session{
		ctx: ctx, topic: "agent:test", results: q,
		writeCh: make(chan writeRequest, 1),
	}
	if !q.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("enqueue failed")
	}
	w, err := s.queueResultFrame([]outbound{<-q.items}, "result", true)
	if err != nil {
		t.Fatalf("queueResultFrame: %v", err)
	}
	first := <-s.writeCh
	putFrameBuffer(first.buf)
	if err := s.resolveInFlight(w, errors.New("write failed")); err == nil {
		t.Fatal("a failed write must report an error")
	}
	retried, ok := q.takeRetry()
	if !ok {
		t.Fatal("failed write must land in the retry lane")
	}
	w, err = s.queueResultFrame([]outbound{retried}, "result", true)
	if err != nil {
		t.Fatalf("queueResultFrame retry: %v", err)
	}
	second := <-s.writeCh
	putFrameBuffer(second.buf)
	if err := s.resolveInFlight(w, nil); err != nil {
		t.Fatal(err)
	}
	if got := q.byteUsage.Load(); got != 0 {
		t.Fatalf("byteUsage = %d after released retried result, want 0", got)
	}
	if got := q.depth.Load(); got != 0 {
		t.Fatalf("depth = %d after released retried result, want 0", got)
	}
	if got := q.pendingAckCount(); got != 0 {
		t.Fatalf("pendingAckCount = %d, want 0", got)
	}
}

func TestFailedResultWriteClearsRejectionTracking(t *testing.T) {
	s := &session{
		ctx: context.Background(), results: testQueue(), writeCh: make(chan writeRequest, 1),
	}
	w, err := s.queueResultWrite(outbound{event: "result", payload: json.RawMessage(`{}`)}, true)
	if err != nil {
		t.Fatal(err)
	}
	request := <-s.writeCh
	defer putFrameBuffer(request.buf)
	if err := s.resolveInFlight(w, io.ErrClosedPipe); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write error = %v, want closed pipe", err)
	}
	if len(s.pending) != 0 {
		t.Fatal("failed write retained rejection tracking for an unsent result")
	}
}

func TestDecodeBinaryPayloadZeroesDecodedBuffer(t *testing.T) {
	origDecode := decodeBase64
	defer func() { decodeBase64 = origDecode }()

	t.Run("successful protobuf", func(t *testing.T) {
		bin, err := proto.Marshal(&pb.AgentJobList{Jobs: []*pb.AgentJob{{
			JobId: "job-1",
			MikrotikDevice: &pb.MikrotikDevice{
				Password: "sensitive-password",
			},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		decodeBase64 = func(string) ([]byte, error) { return bin, nil }

		var got pb.AgentJobList
		if !decodeBinaryPayload("jobs", json.RawMessage(`{"binary":"ignored"}`), &got) {
			t.Fatal("decodeBinaryPayload rejected a valid protobuf")
		}
		if got.Jobs[0].MikrotikDevice.Password != "sensitive-password" {
			t.Fatal("decoded credentials were corrupted while zeroing the source buffer")
		}
		for i, b := range bin {
			if b != 0 {
				t.Fatalf("decoded byte %d = %d, want zero", i, b)
			}
		}
	})

	t.Run("invalid protobuf", func(t *testing.T) {
		bin := []byte{0xff, 0xff, 0xff}
		decodeBase64 = func(string) ([]byte, error) { return bin, nil }

		var got pb.AgentJobList
		if decodeBinaryPayload("jobs", json.RawMessage(`{"binary":"ignored"}`), &got) {
			t.Fatal("decodeBinaryPayload accepted an invalid protobuf")
		}
		for i, b := range bin {
			if b != 0 {
				t.Fatalf("decoded byte %d = %d after unmarshal failure, want zero", i, b)
			}
		}
	})
}

func TestRetryCeiling(t *testing.T) {
	origMax := maxRetryDelay
	defer func() { maxRetryDelay = origMax }()
	maxRetryDelay = 60 * time.Second

	if got := retryCeiling(2 * time.Second); got != 4*time.Second {
		t.Errorf("retryCeiling(2s) = %v, want 4s", got)
	}
	if got := retryCeiling(30 * time.Second); got != 60*time.Second {
		t.Errorf("retryCeiling(30s) = %v, want the 60s cap", got)
	}
	if got := retryCeiling(60 * time.Second); got != 60*time.Second {
		t.Errorf("retryCeiling(60s) = %v, want the 60s cap", got)
	}
	if got := retryCeiling(0); got != 2*initialRetryDelay {
		t.Errorf("retryCeiling(0) = %v, want %v (normalized then doubled)", got, 2*initialRetryDelay)
	}
}

func TestReconnectDelayBounds(t *testing.T) {
	originalInitial, originalMin, originalMax := initialRetryDelay, minRefusalDelay, maxRefusalDelay
	t.Cleanup(func() {
		initialRetryDelay, minRefusalDelay, maxRefusalDelay = originalInitial, originalMin, originalMax
	})
	initialRetryDelay = 4 * time.Second
	minRefusalDelay = 3 * time.Second
	maxRefusalDelay = 9 * time.Second

	if lo, hi := reconnectDelayBounds(true, false, time.Minute); lo != 2*time.Second || hi != 20*time.Second {
		t.Fatalf("healthy reconnect bounds = [%v,%v), want [2s,20s)", lo, hi)
	}
	if lo, hi := reconnectDelayBounds(true, true, time.Minute); lo != 3*time.Second || hi != 9*time.Second {
		t.Fatalf("refusal bounds = [%v,%v), want [3s,9s)", lo, hi)
	}
	if lo, hi := reconnectDelayBounds(false, false, 7*time.Second); lo != 0 || hi != 7*time.Second {
		t.Fatalf("unhealthy reconnect bounds = [%v,%v), want [0,7s)", lo, hi)
	}
}

func TestSessionDurationHealthyThreshold(t *testing.T) {
	original := successfulConnectionThreshold
	successfulConnectionThreshold = 10 * time.Second
	t.Cleanup(func() { successfulConnectionThreshold = original })

	if sessionDurationHealthy(successfulConnectionThreshold - time.Nanosecond) {
		t.Fatal("session just below the threshold was classified as healthy")
	}
	if !sessionDurationHealthy(successfulConnectionThreshold) {
		t.Fatal("session at the exact threshold was not classified as healthy")
	}
	if !sessionDurationHealthy(successfulConnectionThreshold + time.Nanosecond) {
		t.Fatal("session above the threshold was not classified as healthy")
	}
}

func TestReconnectDelay(t *testing.T) {
	origInitial, origMin, origMaxR, origMax := initialRetryDelay, minRefusalDelay, maxRefusalDelay, maxRetryDelay
	defer func() {
		initialRetryDelay, minRefusalDelay, maxRefusalDelay, maxRetryDelay =
			origInitial, origMin, origMaxR, origMax
	}()
	initialRetryDelay = time.Second
	minRefusalDelay = time.Minute
	maxRefusalDelay = 5 * time.Minute
	maxRetryDelay = time.Minute

	t.Run("first retry after a healthy session is jittered inside the window", func(t *testing.T) {
		seen := make(map[time.Duration]bool)
		for i := 0; i < 200; i++ {
			d := reconnectDelay(true, false, initialRetryDelay)
			if d < initialRetryDelay/2 || d >= 5*initialRetryDelay {
				t.Fatalf("healthy delay %v outside [%v, %v)", d, initialRetryDelay/2, 5*initialRetryDelay)
			}
			seen[d] = true
		}
		if len(seen) < 2 {
			t.Fatalf("healthy delay never varied across 200 draws: %v", seen)
		}
	})

	t.Run("sustained failures draw under the ceiling", func(t *testing.T) {
		ceiling := initialRetryDelay
		for i := 0; i < 200; i++ {
			d := reconnectDelay(false, false, ceiling)
			if d < 0 || d >= ceiling {
				t.Fatalf("failure delay %v outside [0, %v)", d, ceiling)
			}
			ceiling = retryCeiling(ceiling)
		}
		if ceiling != maxRetryDelay {
			t.Fatalf("ceiling = %v after repeated failures, want the %v cap", ceiling, maxRetryDelay)
		}
	})

	t.Run("a refusal draws from the refusal window", func(t *testing.T) {
		for i := 0; i < 100; i++ {
			d := reconnectDelay(false, true, initialRetryDelay)
			if d < minRefusalDelay || d >= maxRefusalDelay {
				t.Fatalf("refusal delay %v outside [%v, %v)", d, minRefusalDelay, maxRefusalDelay)
			}
		}
		// A refusal wins over the post-healthy spread.
		if d := reconnectDelay(true, true, initialRetryDelay); d < minRefusalDelay {
			t.Fatalf("refused healthy delay %v below the refusal floor", d)
		}
	})
}

func TestIsRefused(t *testing.T) {
	if isRefused(nil) {
		t.Error("nil error must not count as a refusal")
	}
	if isRefused(errors.New("boom")) {
		t.Error("ordinary error must not count as a refusal")
	}
	wrapped := fmt.Errorf("connect: %w", refusedError{errors.New("join rejected: error (bad token)")})
	if !isRefused(wrapped) {
		t.Error("wrapped refusedError not detected")
	}
}

func TestDispatchJob(t *testing.T) {
	t.Run("MIKROTIK", func(t *testing.T) {
		origDial := mikrotikDial
		defer func() { mikrotikDial = origDial }()
		mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
			return nil, fmt.Errorf("not reachable")
		}

		out := testQueue()

		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:          "mt1",
			JobType:        pb.JobType_MIKROTIK,
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
		}, testPools(t), out)

		if result := wantResult[*pb.MikrotikResult](t, out, "mikrotik_result", 500*time.Millisecond); result.Error == "" {
			t.Error("expected error from unreachable device")
		}
	})

	t.Run("CREDENTIAL_PROBE", func(t *testing.T) {
		origDial := snmpDial
		defer func() { snmpDial = origDial }()
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return nil, nil, fmt.Errorf("refused")
		}

		out := testQueue()

		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:   "cp1",
			JobType: pb.JobType_CREDENTIAL_PROBE,
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{{Ip: "10.0.0.1"}},
			},
		}, testPools(t), out)

		if result := wantResult[*pb.CredentialProbeResult](t, out, "credential_probe_result", 500*time.Millisecond); result.MatchedIndex != -1 {
			t.Errorf("expected no match, got index %d", result.MatchedIndex)
		}
	})

	t.Run("PING", func(t *testing.T) {
		conn := tpTNewFakeICMPConn()
		tpTUseFakeICMPConn(t, conn)
		job := &pb.AgentJob{
			JobId:         "p1",
			JobType:       pb.JobType_PING,
			DeviceId:      "dispatch-ping",
			SnmpDevice:    &pb.SnmpDevice{Ip: "127.0.0.1"},
			PingTimeoutMs: 1000,
		}

		out := testQueue()

		dispatchJob(context.Background(), job, testPools(t), out)

		for i := range 3 {
			sent := tpTWaitSent(t, conn, i+1)
			peTInjectEchoReply(t, conn, sent[i].pkt)
		}

		if result := wantResult[*pb.MonitoringCheck](t, out, "monitoring_check", 3*time.Second); result.Status != "success" {
			t.Errorf("expected success, got %q", result.Status)
		}
	})

	t.Run("default SNMP", func(t *testing.T) {
		origDial := snmpDial
		defer func() { snmpDial = origDial }()
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return &mockSnmpQuerier{
				getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					return &gosnmp.SnmpPacket{}, nil
				},
			}, func() {}, nil
		}

		out := testQueue()

		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:      "s1",
			JobType:    pb.JobType_POLL,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}, testPools(t), out)

		_ = wantResult[*pb.SnmpResult](t, out, "result", 500*time.Millisecond)
	})
}

func TestCancelledQueuedWorkDoesNotExecute(t *testing.T) {
	t.Run("job", func(t *testing.T) {
		pools := testPools(t)
		pools.snmp = newWorkerPool(1)
		t.Cleanup(func() { pools.snmp.stop() })
		release := make(chan struct{})
		started := make(chan struct{})
		if !pools.snmp.submit(context.Background(), func() {
			close(started)
			<-release
		}) {
			t.Fatal("pool rejected blocker")
		}
		<-started

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		accepted := submitJob(ctx, &pb.AgentJob{
			JobId:      "cancelled-job",
			JobType:    pb.JobType_POLL,
			SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1"},
		}, pools, testQueue(), func() { close(done) }, false, time.Time{})
		if !accepted {
			t.Fatal("pool rejected queued job")
		}
		cancel()
		close(release)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("cancelled queued job did not complete bookkeeping")
		}
	})

	t.Run("check", func(t *testing.T) {
		pools := testPools(t)
		pools.checks = newWorkerPool(1)
		t.Cleanup(func() { pools.checks.stop() })
		release := make(chan struct{})
		started := make(chan struct{})
		if !pools.checks.submit(context.Background(), func() {
			close(started)
			<-release
		}) {
			t.Fatal("pool rejected blocker")
		}
		<-started

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		accepted := submitCheck(ctx, &pb.Check{
			Id:        "cancelled-check",
			CheckType: "unknown",
		}, pools, testQueue(), func() { close(done) }, false, time.Time{})
		if !accepted {
			t.Fatal("pool rejected queued check")
		}
		cancel()
		close(release)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("cancelled queued check did not complete bookkeeping")
		}
	})
}

// A JobType this build does not know about must never reach an executor, and
// the server needs an error result so it can account for the rejected job.
func TestDispatchJobReportsUnknownJobType(t *testing.T) {
	logs := agtCaptureLogs(t)
	origDial := snmpDial
	defer func() { snmpDial = origDial }()
	var dials atomic.Int32
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		dials.Add(1)
		return nil, nil, errors.New("should not be dialled")
	}

	out := testQueue()
	pools := testPools(t)
	notices := make(chan outbound, 1)
	pools.notices = notices
	dispatchJob(context.Background(), &pb.AgentJob{
		JobId:      "unknown-1",
		DeviceId:   "device-1",
		JobType:    pb.JobType(99),
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}, pools, out)

	if len(out.items) != 0 {
		t.Fatal("unknown job type produced a completed result")
	}

	select {
	case notice := <-notices:
		report := decodeQueuedResult[*pb.AgentError](t, notice)
		if report.JobId != "unknown-1" || report.DeviceId != "device-1" {
			t.Fatalf("unsupported job notice = %#v", report)
		}
		if report.Message != "unsupported job type 99" {
			t.Fatalf("unsupported job message = %q", report.Message)
		}
	case <-time.After(time.Second):
		t.Fatal("unknown job type was not reported to the server")
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("unknown job type reached the SNMP executor %d times", got)
	}
	if !logs.has("job dropped, unknown job type") {
		t.Fatalf("unknown job type was not logged:\n%s", logs.dump())
	}
}

func TestRunSessionRejectsFailedJoin(t *testing.T) {
	origTimeout := joinTimeout
	defer func() { joinTimeout = origTimeout }()
	joinTimeout = 2 * time.Second

	// Start a fake WebSocket server that accepts the upgrade then sends a phx_error join reply
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		// Read HTTP upgrade request
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		reqStr := string(buf[:n])

		// Extract key and compute accept
		key := extractWSKey(reqStr)
		accept := computeAcceptKey(key)

		// Send valid 101 upgrade
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))

		// Read the join message (masked WebSocket frame) for its topic
		topic := joinFrameTopic(conn)

		// Send phx_error reply as an unmasked text frame
		reply, _ := json.Marshal(channelMsg{
			Topic:   topic,
			Event:   "phx_reply",
			Payload: json.RawMessage(`{"status":"error","response":{"reason":"invalid token"}}`),
			Ref:     new("1"),
		})
		frame := makeTextFrame(reply)
		_, _ = conn.Write(frame)

		// Keep connection open for a bit
		time.Sleep(200 * time.Millisecond)
	}()

	addr := ln.Addr().String()
	err = runSession(context.Background(), "ws://"+addr, "bad-token", nil)
	if err == nil {
		t.Fatal("expected error from rejected join")
	}
	if !strings.Contains(err.Error(), "join rejected: error (invalid token)") {
		t.Errorf("expected rejection reason in error, got: %v", err)
	}
	if !isRefused(err) {
		t.Errorf("a rejected join must be marked as a refusal for the slow retry window, got: %v", err)
	}
}

// TestRunSessionRejectedJoinStartsNoWorkerPools pins B1: the four worker pools
// total 220 goroutines, and creating them before the join reply was validated
// abandoned every one of them on each rejected token - which the reconnect
// loop retries within 10s.
func TestRunSessionRejectedJoinStartsNoWorkerPools(t *testing.T) {
	origTimeout := joinTimeout
	defer func() { joinTimeout = origTimeout }()
	joinTimeout = time.Second

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	const sessions = 5
	go func() {
		for range sessions {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Complete the upgrade, then drop the connection so the join fails.
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			accept := computeAcceptKey(extractWSKey(string(buf[:n])))
			_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
				"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"))
			_ = conn.Close()
		}
	}()

	addr := ln.Addr().String()
	baseline := runtime.NumGoroutine()
	for range sessions {
		if err := runSession(context.Background(), "ws://"+addr, "revoked-token", nil); err == nil {
			t.Fatal("expected a session error from the dropped join")
		}
	}

	// runSession joins its own reader and writer before returning, so only
	// runtime and library internals can still be winding down.
	const tolerance = 10
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline+tolerance && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline+tolerance {
		t.Fatalf("goroutines after %d rejected joins = %d, baseline %d: worker pools were started before the join",
			sessions, got, baseline)
	}
}

// TestSessionLoopReportsPublishedErrorOverCancellation pins B5. The reader and
// writer publish their error and only then cancel the session, so both the
// error channel and the cancellation are ready when the loop next runs; Go
// picks a ready case at random, which lost the real disconnect reason about
// half the time. Every iteration must report the read error.
func TestSessionLoopReportsPublishedErrorOverCancellation(t *testing.T) {
	for run := range 20 {
		sessionCtx, cancel := context.WithCancel(context.Background())
		s := &session{
			ctx:        sessionCtx,
			cancel:     cancel,
			writeCh:    make(chan writeRequest, 1),
			msgCh:      make(chan channelMsg, 1),
			errCh:      make(chan error, 1),
			writeErrCh: make(chan error, 1),
			results:    newResultQueue(1),
		}
		// Exactly what the reader does when the connection fails.
		s.fail(s.errCh, errors.New("connection reset"))

		err := s.loop(context.Background())
		cancel()

		if err == nil {
			t.Fatalf("run %d: loop returned nil, want the read error", run)
		}
		if errors.Is(err, errSessionCancelled) || !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("run %d: loop error = %v, want it to name the read failure", run, err)
		}
	}
}

// A cancellation with no published error is the only case that may report the
// generic reason: the session context was cancelled from outside its I/O.
func TestSessionErrWithoutPublishedError(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
	}
	if err := s.sessionErr(); !errors.Is(err, errSessionCancelled) {
		t.Fatalf("sessionErr() = %v, want %v", err, errSessionCancelled)
	}

	s.writeErrCh <- errors.New("broken pipe")
	err := s.sessionErr()
	if err == nil || !strings.HasPrefix(err.Error(), "write:") {
		t.Fatalf("sessionErr() = %v, want the write failure", err)
	}
}

// The write-failure arm of the loop select. In production `fail` publishes the
// error before cancelling, so the cancellation arm and this one are ready
// together and Go picks between them at random - coverage of the write arm was
// a coin flip on whichever integration test closed the connection. Both arms
// return the same "write: ..." error by design, so the behaviour is pinned here
// with the session context left alive: that makes this arm the only ready case,
// and every iteration must surface the published write failure.
func TestSessionLoopReportsWriteFailureWhileContextAlive(t *testing.T) {
	for run := range 20 {
		sessionCtx, cancel := context.WithCancel(context.Background())
		s := &session{
			ctx:        sessionCtx,
			cancel:     cancel,
			writeCh:    make(chan writeRequest, 1),
			errCh:      make(chan error, 1),
			writeErrCh: make(chan error, 1),
			results:    newResultQueue(1),
		}
		// Exactly what the writer does when the connection fails.
		s.fail(s.writeErrCh, errors.New("broken pipe"))

		err := s.loop(context.Background())
		cancel()

		if err == nil {
			t.Fatalf("run %d: loop returned nil, want the write error", run)
		}
		if !strings.HasPrefix(err.Error(), "write:") || !strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("run %d: loop error = %v, want it to name the write failure", run, err)
		}
	}
}

// The self-update abort arm of the loop select. abortDrainedSession publishes
// errSelfUpdateAborted and then cancels, so in production this arm races the
// cancellation arm (which returns the same error via sessionErr). With the
// session context left alive this arm is the only ready case.
func TestSessionLoopReportsAbortWhileContextAlive(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    make(chan writeRequest, 1),
		msgCh:      make(chan channelMsg, 1),
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		abortCh:    make(chan error, 1),
		results:    newResultQueue(1),
	}
	s.abortCh <- errSelfUpdateAborted

	if err := s.loop(context.Background()); !errors.Is(err, errSelfUpdateAborted) {
		t.Fatalf("loop error = %v, want %v", err, errSelfUpdateAborted)
	}
}

// sessionErr must prefer the abort and the write failure over whatever the
// reader posted: an abort cancels the session, the reader then sees only
// the cancellation echo, and the abort reason must not surface as
// "read: context canceled" — that logging hid the real cause and cost the
// aborted session its immediate reconnect.
func TestSessionErrPrefersAbortAndWriteOverReadEcho(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		abortCh:    make(chan error, 1),
	}
	// Exactly what an abort produces: the abort reason plus the reader's
	// cancellation echo.
	s.errCh <- errors.New("context canceled")
	s.abortCh <- errSelfUpdateAborted
	if err := s.sessionErr(); !errors.Is(err, errSelfUpdateAborted) {
		t.Fatalf("sessionErr() = %v, want the abort over the read echo", err)
	}

	// A writer failure must keep its real cause over a stale read echo.
	s2 := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		abortCh:    make(chan error, 1),
	}
	s2.errCh <- errors.New("context canceled")
	s2.writeErrCh <- errors.New("broken pipe")
	err := s2.sessionErr()
	if err == nil || !strings.HasPrefix(err.Error(), "write:") || !strings.Contains(err.Error(), "broken pipe") {
		t.Fatalf("sessionErr() = %v, want the write failure over the read echo", err)
	}
}

func TestNewAgentIDIsUnique(t *testing.T) {
	seen := make(map[string]struct{}, 1000)
	for range 1000 {
		id := newAgentID()
		if _, exists := seen[id]; exists {
			t.Fatalf("duplicate agent ID %q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestValidateJoinReplyRejectsWrongRef(t *testing.T) {
	for _, ref := range []*string{nil, new("2")} {
		data, err := json.Marshal(channelMsg{
			Event:   "phx_reply",
			Payload: json.RawMessage(`{"status":"ok"}`),
			Ref:     ref,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := testValidateJoinReply(data, ""); err == nil || !strings.Contains(err.Error(), "unexpected ref") {
			t.Fatalf("testValidateJoinReply() error = %v, want unexpected ref", err)
		}
	}
}

func TestValidateJoinReplyRejectionReason(t *testing.T) {
	tests := []struct {
		name    string
		payload json.RawMessage
		want    string
	}{
		{
			name:    "reason present",
			payload: json.RawMessage(`{"status":"error","response":{"reason":"invalid token"}}`),
			want:    "join rejected: error (invalid token)",
		},
		{
			name:    "reason absent",
			payload: json.RawMessage(`{"status":"error"}`),
			want:    "join rejected: error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(channelMsg{
				Event:   "phx_reply",
				Payload: tt.payload,
				Ref:     new("1"),
			})
			if err != nil {
				t.Fatal(err)
			}
			err = testValidateJoinReply(data, "")
			if err == nil || err.Error() != tt.want {
				t.Fatalf("testValidateJoinReply() error = %v, want %q", err, tt.want)
			}
			if !isRefused(err) {
				t.Errorf("testValidateJoinReply() error = %v, want it marked as a refusal", err)
			}
		})
	}
}

func TestRunSessionJoinTimeout(t *testing.T) {
	origTimeout := joinTimeout
	defer func() { joinTimeout = origTimeout }()
	joinTimeout = 500 * time.Millisecond

	// Server that upgrades but never sends a join reply
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		reqStr := string(buf[:n])
		key := extractWSKey(reqStr)
		accept := computeAcceptKey(key)
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))

		// Read join frame but never reply
		frameBuf := make([]byte, 4096)
		_, _ = conn.Read(frameBuf)

		time.Sleep(2 * time.Second)
	}()

	addr := ln.Addr().String()
	start := time.Now()
	err = runSession(context.Background(), "ws://"+addr, "token", nil)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "join timeout") {
		t.Errorf("expected 'join timeout' in error, got: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("took too long (%v), timeout didn't trigger", elapsed)
	}
}

// extractWSKey extracts the Sec-WebSocket-Key from a raw HTTP request.
func extractWSKey(req string) string {
	for _, line := range strings.Split(req, "\r\n") {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "sec-websocket-key: ") {
			return strings.TrimSpace(line[len("Sec-WebSocket-Key: "):])
		}
	}
	return ""
}

// makeTextFrame creates an unmasked WebSocket text frame (server→client).
func makeTextFrame(payload []byte) []byte {
	length := len(payload)
	var frame []byte
	frame = append(frame, 0x81) // FIN + text
	if length <= 125 {
		frame = append(frame, byte(length))
	} else if length <= 65535 {
		frame = append(frame, 126, byte(length>>8), byte(length))
	}
	frame = append(frame, payload...)
	return frame
}

func TestDispatchJobCancelledContext(t *testing.T) {
	// Use pools with size 1 (1 worker + 4 queue slots) and fill them
	// so that submit reliably fails with cancelled context.
	p := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		ubnt:     newWorkerPool(1),
	}
	t.Cleanup(func() { p.snmp.stop(); p.mikrotik.stop(); p.ping.stop(); p.checks.stop() })

	done := make(chan struct{})

	// Block each pool's worker + fill queue slots
	fillPool := func(pool *workerPool) {
		started := make(chan struct{})
		pool.submit(context.Background(), func() { close(started); <-done })
		<-started
		for range 4 {
			pool.submit(context.Background(), func() { <-done })
		}
	}
	fillPool(p.snmp)
	fillPool(p.mikrotik)
	fillPool(p.ping)

	out := testQueue()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// All dispatch types should hit the "pool full" warning
	dispatchJob(ctx, &pb.AgentJob{
		JobId: "s1", JobType: pb.JobType_POLL, SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}, p, out)

	dispatchJob(ctx, &pb.AgentJob{
		JobId: "m1", JobType: pb.JobType_MIKROTIK, MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1"},
	}, p, out)

	dispatchJob(ctx, &pb.AgentJob{
		JobId: "tc1", JobType: pb.JobType_CREDENTIAL_PROBE, SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}, p, out)

	dispatchJob(ctx, &pb.AgentJob{
		JobId: "p1", JobType: pb.JobType_PING, SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}, p, out)

	close(done)
}

func TestPoolOverloadReportsEveryJobClassWithoutUsingResultSpool(t *testing.T) {
	notices := make(chan outbound, 4)
	p := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		ubnt:     newWorkerPool(1),
		notices:  notices,
		targets:  &targetGates{},
	}
	t.Cleanup(func() { p.snmp.stop(); p.mikrotik.stop(); p.ping.stop(); p.checks.stop() })

	release := make(chan struct{})
	defer close(release)
	fill := func(pool *workerPool) {
		started := make(chan struct{})
		if !pool.submit(context.Background(), func() { close(started); <-release }) {
			t.Fatal("worker pool rejected its first task")
		}
		<-started
		for range cap(pool.tasks) {
			if !pool.submit(context.Background(), func() { <-release }) {
				t.Fatal("worker pool rejected a task before its queue filled")
			}
		}
	}
	fill(p.snmp)
	fill(p.mikrotik)
	fill(p.ping)
	fill(p.checks)

	out := newResultQueue(1)
	dispatchJob(context.Background(), &pb.AgentJob{
		JobId: "snmp-overload", DeviceId: "device-1", JobType: pb.JobType_POLL,
	}, p, out)
	dispatchJob(context.Background(), &pb.AgentJob{
		JobId: "mikrotik-overload", DeviceId: "device-2", JobType: pb.JobType_MIKROTIK,
	}, p, out)
	dispatchJob(context.Background(), &pb.AgentJob{
		JobId: "ping-overload", DeviceId: "device-3", JobType: pb.JobType_PING,
	}, p, out)
	_ = submitCheck(context.Background(), &pb.Check{Id: "check-overload"}, p, out, func() {}, false, time.Time{})

	if len(out.items) != 0 || out.byteUsage.Load() != 0 {
		t.Fatal("pool rejection notices consumed completed-result spool capacity")
	}
	if !out.enqueue(outbound{event: "real-result"}) {
		t.Fatal("pool rejection notices prevented a real result from being queued")
	}

	want := map[string]string{
		"snmp-overload":     "device-1",
		"mikrotik-overload": "device-2",
		"ping-overload":     "device-3",
		"check-overload":    "",
	}
	for range want {
		notice := <-notices
		if notice.event != "error" {
			t.Fatalf("notice event = %q, want error", notice.event)
		}
		result := decodeQueuedResult[*pb.AgentError](t, notice)
		deviceID, ok := want[result.JobId]
		if !ok {
			t.Fatalf("unexpected rejected job %q", result.JobId)
		}
		if result.DeviceId != deviceID {
			t.Fatalf("rejected job %q device = %q, want %q", result.JobId, result.DeviceId, deviceID)
		}
		if !strings.HasPrefix(result.Message, "worker pool overloaded; retry ") {
			t.Fatalf("rejected job %q error broke the server telemetry contract: %q", result.JobId, result.Message)
		}
		delete(want, result.JobId)
	}

	// Every rejected job's coordinator must have released its device gate —
	// a leaked gate would block that device for the rest of the session.
	gateCtx, gateCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer gateCancel()
	for _, key := range []string{
		jobTargetKey(&pb.AgentJob{DeviceId: "device-1", JobType: pb.JobType_POLL}),
		jobTargetKey(&pb.AgentJob{DeviceId: "device-2", JobType: pb.JobType_MIKROTIK}),
		jobTargetKey(&pb.AgentJob{DeviceId: "device-3", JobType: pb.JobType_PING}),
	} {
		r := p.targets.acquire(gateCtx, key)
		if r == nil {
			t.Fatalf("rejection leaked the device gate for %q", key)
		}
		r()
	}

	logs := agtCaptureLogs(t)
	reportPoolRejection(context.Background(), make(chan outbound), "", "dropped-notice", "CHECK")
	if !logs.has("job rejection notice queue full") {
		t.Fatal("dropped job rejection notice was not logged")
	}

	invalidNotices := make(chan outbound, 1)
	reportPoolRejection(context.Background(), invalidNotices, "", "\xff", "CHECK")
	if len(invalidNotices) != 0 || !logs.has("marshal protobuf") {
		t.Fatal("unencodable overload notice was not rejected and logged")
	}
}

// TestPingInvalidJobIsNotReportedAsPoolOverload pins the server telemetry
// contract: a malformed PING job is the job's fault, not agent saturation,
// so its rejection must not carry the worker-pool-overload prefix the
// server counts as capacity telemetry. A refusal from a full engine queue
// keeps the overload message.
func TestPingInvalidJobIsNotReportedAsPoolOverload(t *testing.T) {
	engine := newPingEngine(context.Background())
	t.Cleanup(engine.shutdown)
	notices := make(chan outbound, 4)
	p := &jobPools{
		ping:       newWorkerPool(1),
		notices:    notices,
		targets:    &targetGates{},
		pingEngine: engine,
	}
	t.Cleanup(p.ping.stop)
	out := newResultQueue(4)

	dispatchJob(context.Background(), &pb.AgentJob{
		JobId: "ping-no-device", DeviceId: "device-9", JobType: pb.JobType_PING,
	}, p, out)
	dispatchJob(context.Background(), &pb.AgentJob{
		JobId:      "ping-bad-ip",
		DeviceId:   "device-10",
		JobType:    pb.JobType_PING,
		SnmpDevice: &pb.SnmpDevice{Ip: "router.example"},
	}, p, out)

	readNotice := func() *pb.AgentError {
		t.Helper()
		select {
		case notice := <-notices:
			if notice.event != "error" {
				t.Fatalf("notice event = %q, want error", notice.event)
			}
			return decodeQueuedResult[*pb.AgentError](t, notice)
		case <-time.After(5 * time.Second):
			t.Fatal("no error notice for the ping job")
			return nil
		}
	}

	got := map[string]string{}
	for range 2 {
		result := readNotice()
		got[result.JobId] = result.Message
	}
	for _, jobID := range []string{"ping-no-device", "ping-bad-ip"} {
		message, ok := got[jobID]
		if !ok {
			t.Fatalf("no error notice for %q", jobID)
		}
		if strings.HasPrefix(message, "worker pool overloaded; retry ") {
			t.Fatalf("invalid ping job %q misreported as overload: %q", jobID, message)
		}
		if message != "ping job has no usable target address" {
			t.Fatalf("invalid ping job %q message = %q", jobID, message)
		}
	}
}

// TestPingFullEngineQueueKeepsOverloadMessage: only a genuine capacity
// refusal may carry the overload prefix the server counts as saturation.
func TestPingFullEngineQueueKeepsOverloadMessage(t *testing.T) {
	engine := newPingEngine(context.Background())
	// The engine never starts, so there are no goroutines to stop; draining
	// the stuffed queue is unnecessary and cancel only releases the context.
	t.Cleanup(engine.cancel)
	for range pingSubmitQueue {
		engine.submit <- &pingJob{}
	}
	notices := make(chan outbound, 4)
	p := &jobPools{
		ping:       newWorkerPool(1),
		notices:    notices,
		targets:    &targetGates{},
		pingEngine: engine,
	}
	t.Cleanup(p.ping.stop)
	out := newResultQueue(4)

	dispatchJob(context.Background(), &pb.AgentJob{
		JobId:      "ping-overload",
		DeviceId:   "device-11",
		JobType:    pb.JobType_PING,
		SnmpDevice: &pb.SnmpDevice{Ip: "192.0.2.44"},
	}, p, out)

	select {
	case notice := <-notices:
		if notice.event != "error" {
			t.Fatalf("notice event = %q, want error", notice.event)
		}
		result := decodeQueuedResult[*pb.AgentError](t, notice)
		if result.Message != "worker pool overloaded; retry PING job" {
			t.Fatalf("full engine queue message = %q, want the overload notice", result.Message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no error notice for the refused ping job")
	}
}

func TestResultQueueKeepsRetryAheadOfNewerResults(t *testing.T) {
	// Budget: first (17B) plus newer (2B) fit; a third 2B result does not.
	queue := newResultQueueForAgentBytes(context.Background(), 20)
	first := outbound{event: "first", payload: json.RawMessage(`{"binary":"first"}`)}
	if !queue.enqueue(first) {
		t.Fatal("result queue rejected its first result")
	}

	inFlight := <-queue.items
	newer := outbound{event: "newer", payload: json.RawMessage("xx")}
	if !queue.enqueue(newer) {
		t.Fatal("result queue rejected a newer result within the byte budget")
	}
	if queue.enqueue(outbound{event: "overflow", payload: json.RawMessage("xx")}) {
		t.Fatal("result queue admitted a result past its byte budget")
	}

	queue.retryBatch([]outbound{inFlight})
	retried, ok := queue.takeRetry()
	if !ok || string(retried.payload) != string(first.payload) {
		t.Fatalf("retried result = %+v, want first result", retried)
	}
	queue.ack(retried)

	if got := <-queue.items; got.event != newer.event {
		t.Fatalf("queued result = %q, want %q after retry", got.event, newer.event)
	}
	queue.ack(newer)
	if _, ok := queue.takeRetry(); ok {
		t.Fatal("retry lane retained an acknowledged result")
	}
}

func TestSendResultCancellationAndDropRateLimit(t *testing.T) {
	logs := agtCaptureLogs(t)
	previousInterval := resultDropLogInterval
	resultDropLogInterval = time.Hour
	t.Cleanup(func() { resultDropLogInterval = previousInterval })

	agentCtx, stopAgent := context.WithCancel(context.Background())
	out := newResultQueueForAgentBytes(agentCtx, 1)
	sessionCtx, stopSession := context.WithCancel(context.Background())
	stopSession()

	sendResult(sessionCtx, out, "result", &pb.SnmpResult{JobId: "cancelled"}, "cancelled")
	if !logs.has("DEBUG result discarded, job cancelled") {
		t.Fatal("cancelled job result was not discarded")
	}

	sendResult(context.Background(), out, "result", &pb.SnmpResult{JobId: "first-overflow"}, "first-overflow")
	sendResult(context.Background(), out, "result", &pb.SnmpResult{JobId: "second-overflow"}, "second-overflow")
	if got := strings.Count(logs.dump(), "ERROR result buffer full - agent overloaded"); got != 1 {
		t.Fatalf("spool overflow log count = %d, want 1", got)
	}
	// The one emitted line must name the job: the anonymous inner report
	// used to win the rate limit and hide it (issue 197).
	if !logs.has("job_id=first-overflow") {
		t.Fatalf("overload log does not name the job\nlogged:\n%s", logs.dump())
	}
	droppedBeforeShutdown := out.dropped.Load()
	stopAgent()
	sendResult(context.Background(), out, "result", &pb.SnmpResult{JobId: "full-during-shutdown"}, "full-during-shutdown")
	sendResult(sessionCtx, out, "result", &pb.SnmpResult{JobId: "cancelled-during-shutdown"}, "cancelled-during-shutdown")
	if !logs.has("DEBUG result dropped, agent stopped") {
		t.Fatal("agent shutdown result drop was not logged at debug level")
	}
	if got := out.dropped.Load() - droppedBeforeShutdown; got != 0 {
		t.Fatalf("drops after agent stop counted %d, want 0", got)
	}
}

// fakeWSServer is a test helper that sets up a WebSocket server for runSession tests.
type fakeWSServer struct {
	ln    net.Listener
	conn  net.Conn
	topic string
}

func newFakeWSServer(t *testing.T) *fakeWSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return &fakeWSServer{ln: ln}
}

func (s *fakeWSServer) addr() string { return s.ln.Addr().String() }

// acceptAndJoin accepts one WS connection and responds with a successful join.
func (s *fakeWSServer) acceptAndJoin(t *testing.T) {
	t.Helper()
	conn, err := s.ln.Accept()
	if err != nil {
		t.Logf("accept: %v", err)
		return
	}
	s.conn = conn

	// Read HTTP upgrade
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	key := extractWSKey(string(buf[:n]))
	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
	_, _ = conn.Write([]byte(resp))

	// Read join frame. Serializer V2 joins are JSON arrays; focused legacy
	// tests may still use the V1 object.
	joinPayload, err := readMaskedFrame(conn)
	if err == nil {
		if join, err := decodePhoenixMessage(websocket.MessageText, joinPayload); err == nil && join.Topic != "" {
			s.topic = join.Topic
		}
	}
	if s.topic == "" {
		s.topic = "agent:agent-0"
	}

	// Send join OK
	reply, _ := json.Marshal(channelMsg{
		Topic:   s.topic,
		Event:   "phx_reply",
		Payload: json.RawMessage(`{"status":"ok"}`),
		Ref:     new("1"),
	})
	_, _ = conn.Write(makeTextFrame(reply))
}

// sendEvent sends a channel message to the connected client.
func (s *fakeWSServer) sendEvent(event string, payload json.RawMessage) {
	msg, _ := json.Marshal(channelMsg{
		Topic:   s.topic,
		Event:   event,
		Payload: payload,
	})
	_, _ = s.conn.Write(makeTextFrame(msg))
}

// close shuts down the server connection.
func (s *fakeWSServer) close() {
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

func TestRunSessionCtxCancel(t *testing.T) {
	srv := newFakeWSServer(t)

	go srv.acceptAndJoin(t)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- runSession(ctx, "ws://"+srv.addr(), "token", nil)
	}()

	// Give the session time to enter the main loop
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("expected nil error on ctx cancel, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("runSession did not exit after ctx cancel")
	}
	srv.close()
}

func TestRunSessionDeliversPreviouslyBufferedResult(t *testing.T) {
	results := newResultQueue(1)
	result, ok := encodeOutbound("error", &pb.AgentError{
		DeviceId:  "device-1",
		JobId:     "job-1",
		Message:   "completed before disconnect",
		Timestamp: 1,
	}, "job-1")
	if !ok || !results.enqueue(result) {
		t.Fatal("could not prepare buffered result")
	}

	ln := agtListen(t)
	done := make(chan error, 1)
	go func() {
		done <- runSessionWithResults(context.Background(), agtURL(ln), "token", nil, results)
	}()

	conn, topic := agtAccept(t, ln)
	frame := agtWaitEvent(t, agtReadFrames(conn), "error")
	var got pb.AgentError
	agtDecodeBinary(t, frame.Payload, &got)
	if got.JobId != "job-1" || got.DeviceId != "device-1" {
		t.Fatalf("buffered result = %+v, want job-1 for device-1", &got)
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSessionWithResults error = %v, want %v", err, errRestartRequested)
	}
	if results.byteUsage.Load() != 0 {
		t.Fatal("delivered result remained charged in the reconnect buffer")
	}
}

// Cancelling the agent context with a result still spooled must flush it over
// the live socket before the session ends: the shutdown path shares the
// self-update drain instead of abandoning the spool (issue #2757).
func TestRunSessionFlushDrainsQueuedResultOnCancel(t *testing.T) {
	results := newResultQueue(1)
	result, ok := encodeOutbound("error", &pb.AgentError{
		DeviceId:  "device-1",
		JobId:     "job-queued",
		Message:   "completed before shutdown",
		Timestamp: 1,
	}, "job-queued")
	if !ok || !results.enqueue(result) {
		t.Fatal("could not prepare queued result")
	}

	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runSessionWithResults(ctx, agtURL(ln), "token", nil, results)
	}()

	conn, _ := agtAccept(t, ln)
	frames := agtReadFrames(conn)

	cancel()

	frame := agtWaitEvent(t, frames, "error")
	var got pb.AgentError
	agtDecodeBinary(t, frame.Payload, &got)
	if got.JobId != "job-queued" {
		t.Fatalf("flushed result = %+v, want job-queued", &got)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runSessionWithResults error = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not exit after the shutdown flush")
	}
	if n := results.byteUsage.Load(); n != 0 {
		t.Fatalf("flushed result kept %d bytes charged", n)
	}
}

func TestRunSessionRestartDoesNotWaitForServerClose(t *testing.T) {
	srv := newFakeWSServer(t)
	defer srv.close()

	go func() {
		srv.acceptAndJoin(t)
		srv.sendEvent("restart", json.RawMessage(`{}`))
	}()

	done := make(chan error, 1)
	go func() {
		done <- runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	}()

	select {
	case err := <-done:
		if !errors.Is(err, errRestartRequested) {
			t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runSession waited for the server to close after restart")
	}
}

func TestRunSessionReadError(t *testing.T) {
	srv := newFakeWSServer(t)

	go func() {
		srv.acceptAndJoin(t)
		// Small delay, then close to trigger read error
		time.Sleep(200 * time.Millisecond)
		srv.close()
	}()

	err := runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	if err == nil {
		t.Error("expected read error")
	}
	if !strings.Contains(err.Error(), "read:") {
		t.Errorf("expected 'read:' in error, got: %v", err)
	}
}

func TestRunSessionInvalidMessage(t *testing.T) {
	srv := newFakeWSServer(t)

	go func() {
		srv.acceptAndJoin(t)
		// Send invalid JSON - should be logged but not crash
		time.Sleep(100 * time.Millisecond)
		_, _ = srv.conn.Write(makeTextFrame([]byte("not json")))
		// Then close to end session
		time.Sleep(100 * time.Millisecond)
		srv.close()
	}()

	err := runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	// Should end with read error from close, not crash
	if err == nil {
		t.Error("expected error")
	}
}

func TestRunSessionConnectError(t *testing.T) {
	err := runSession(context.Background(), "ws://127.0.0.1:1", "token", nil)
	if err == nil {
		t.Error("expected connect error")
	}
	if !strings.Contains(err.Error(), "connect:") {
		t.Errorf("expected 'connect:' in error, got: %v", err)
	}
}

func TestRunSessionEndpointPreservesBaseURLQuery(t *testing.T) {
	for _, test := range []struct {
		name, suffix, want string
	}{
		{"query", "?tenant=ops", "/socket/agent/websocket?tenant=ops&vsn=2.0.0"},
		{"path and query", "/towerops/?tenant=ops", "/towerops/socket/agent/websocket?tenant=ops&vsn=2.0.0"},
		{"escaped path", "/proxy%2Ftenant/?scope=a%2Fb", "/proxy%2Ftenant/socket/agent/websocket?scope=a%2Fb&vsn=2.0.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests := make(chan string, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.RequestURI
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			baseURL := strings.Replace(server.URL, "http://", "ws://", 1) + test.suffix
			if err := runSession(ctx, baseURL, "token", nil); err == nil {
				t.Fatal("expected the test server to reject the handshake")
			}
			select {
			case got := <-requests:
				if got != test.want {
					t.Fatalf("request URI = %q, want %q", got, test.want)
				}
			default:
				t.Fatal("session did not attempt a handshake")
			}
		})
	}
}

func TestRunSessionRejectsMalformedBaseURL(t *testing.T) {
	err := runSession(context.Background(), "ws://example.com/%zz", "token", nil)
	if err == nil || !strings.Contains(err.Error(), "invalid URL escape") {
		t.Fatalf("runSession error = %v, want invalid URL escape", err)
	}
}

func TestRunAgentPreservesTrailingSlashInQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	requests := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.RequestURI
		w.WriteHeader(http.StatusBadRequest)
		cancel()
	}))
	defer server.Close()
	baseURL := strings.Replace(server.URL, "http://", "ws://", 1) + "/towerops/?tenant=ops/"
	runAgent(ctx, baseURL, "token", nil)
	select {
	case got := <-requests:
		if want := "/towerops/socket/agent/websocket?tenant=ops/&vsn=2.0.0"; got != want {
			t.Fatalf("request URI = %q, want %q", got, want)
		}
	default:
		t.Fatal("agent did not attempt a handshake")
	}
}

// join's send path must fail deterministically on a dead conn — a write to a
// CloseNow'd conn returns net.ErrClosed every time, unlike racing a server
// close. Pins agent.go's "send join" error return.
func TestJoinSendErrorOnClosedConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		key := extractWSKey(string(buf[:n]))
		accept := computeAcceptKey(key)
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
		time.Sleep(time.Second)
	}()

	ws, err := wsDial(context.Background(), "ws://"+ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Close()

	s := &session{ws: ws, ctx: context.Background(), topic: "agent:test"}
	// Assert the send path, not just "an error": if the write ever stopped
	// failing, join would block on nil channels until joinTimeout and still
	// return an error — the test would pass slowly for the wrong reason.
	if err := s.join("token"); err == nil || !strings.Contains(err.Error(), "send join") {
		t.Fatalf("join error = %v, want send join failure", err)
	}
}

func TestRunSessionJoinWriteError(t *testing.T) {
	// Server accepts WS upgrade but closes immediately after
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// Read HTTP upgrade
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		key := extractWSKey(string(buf[:n]))
		accept := computeAcceptKey(key)
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
		// Close immediately so join write may fail
		_ = conn.Close()
	}()

	err = runSession(context.Background(), "ws://"+ln.Addr().String(), "token", nil)
	if err == nil {
		t.Error("expected error")
	}
}

func TestRunSessionJoinUnmarshalError(t *testing.T) {
	// Server sends binary garbage as join reply
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		key := extractWSKey(string(buf[:n]))
		accept := computeAcceptKey(key)
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
		frameBuf := make([]byte, 4096)
		_, _ = conn.Read(frameBuf)
		// Send invalid JSON as reply
		_, _ = conn.Write(makeTextFrame([]byte("{invalid json")))
		time.Sleep(time.Second)
	}()

	err = runSession(context.Background(), "ws://"+ln.Addr().String(), "token", nil)
	if err == nil {
		t.Error("expected unmarshal error")
	}
	if !strings.Contains(err.Error(), "decode websocket frame") {
		t.Errorf("expected 'join reply unmarshal' in error, got: %v", err)
	}
}

func TestRunSessionReadErrorDuringJoin(t *testing.T) {
	// Server sends upgrade then closes before sending join reply
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		key := extractWSKey(string(buf[:n]))
		accept := computeAcceptKey(key)
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
		frameBuf := make([]byte, 4096)
		_, _ = conn.Read(frameBuf)
		// Close without sending reply
		_ = conn.Close()
	}()

	err = runSession(context.Background(), "ws://"+ln.Addr().String(), "token", nil)
	if err == nil {
		t.Error("expected read during join error")
	}
	if !strings.Contains(err.Error(), "read during join") {
		t.Errorf("expected 'read during join' in error, got: %v", err)
	}
}

func TestRunAgentReconnectOnError(t *testing.T) {
	origRetry := initialRetryDelay
	defer func() { initialRetryDelay = origRetry }()
	initialRetryDelay = 50 * time.Millisecond

	// Server that fails first connection then succeeds, then sends restart.
	// Agent should reconnect (not exit) after both error and restart.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var connCount atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			count := connCount.Add(1)
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			key := extractWSKey(string(buf[:n]))
			accept := computeAcceptKey(key)

			switch count {
			case 1:
				// First connection: upgrade then close immediately (triggers error reconnect)
				resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
				_, _ = conn.Write([]byte(resp))
				frameBuf := make([]byte, 4096)
				_, _ = conn.Read(frameBuf)
				_ = conn.Close()
			case 2:
				// Second connection: proper session with restart (triggers restart reconnect)
				resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
				_, _ = conn.Write([]byte(resp))
				topic := joinFrameTopic(conn)
				reply, _ := json.Marshal(channelMsg{
					Topic:   topic,
					Event:   "phx_reply",
					Payload: json.RawMessage(`{"status":"ok"}`),
					Ref:     new("1"),
				})
				_, _ = conn.Write(makeTextFrame(reply))
				time.Sleep(20 * time.Millisecond)
				restart, _ := json.Marshal(channelMsg{
					Topic:   topic,
					Event:   "restart",
					Payload: json.RawMessage(`{}`),
				})
				_, _ = conn.Write(makeTextFrame(restart))
				time.Sleep(50 * time.Millisecond)
				_ = conn.Close()
			default:
				// Third connection: agent successfully reconnected after restart
				_ = conn.Close()
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		runAgent(ctx, "ws://"+ln.Addr().String(), "token", nil)
		close(done)
	}()

	// Wait for 3rd connection attempt (proves agent reconnected after both error and restart)
	deadline := time.After(5 * time.Second)
	for {
		if connCount.Load() >= 3 {
			cancel()
			break
		}
		select {
		case <-deadline:
			t.Fatalf("expected at least 3 connections, got %d", connCount.Load())
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	<-done
}

func TestRunAgentContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	done := make(chan struct{})
	go func() {
		runAgent(ctx, "ws://127.0.0.1:1", "token", nil)
		close(done)
	}()

	select {
	case <-done:
		// runAgent returned as expected
	case <-time.After(5 * time.Second):
		t.Error("runAgent did not return after context cancellation")
	}
}

func TestRunAgentRestart(t *testing.T) {
	origRetry := initialRetryDelay
	defer func() { initialRetryDelay = origRetry }()
	initialRetryDelay = 50 * time.Millisecond

	// After receiving a restart event, the agent should reconnect (not exit).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var connCount atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			count := connCount.Add(1)

			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			key := extractWSKey(string(buf[:n]))
			accept := computeAcceptKey(key)
			resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
			_, _ = conn.Write([]byte(resp))

			topic := joinFrameTopic(conn)

			reply, _ := json.Marshal(channelMsg{
				Topic:   topic,
				Event:   "phx_reply",
				Payload: json.RawMessage(`{"status":"ok"}`),
				Ref:     new("1"),
			})
			_, _ = conn.Write(makeTextFrame(reply))

			if count == 1 {
				// First connection: send restart event
				time.Sleep(20 * time.Millisecond)
				restart, _ := json.Marshal(channelMsg{
					Topic:   topic,
					Event:   "restart",
					Payload: json.RawMessage(`{}`),
				})
				_, _ = conn.Write(makeTextFrame(restart))
				time.Sleep(200 * time.Millisecond)
			}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		runAgent(ctx, "ws://"+ln.Addr().String(), "test-token", nil)
		close(done)
	}()

	// Wait for 2nd connection (proves agent reconnected after restart instead of exiting)
	deadline := time.After(5 * time.Second)
	for {
		if connCount.Load() >= 2 {
			cancel()
			break
		}
		select {
		case <-deadline:
			t.Fatalf("expected at least 2 connections, got %d", connCount.Load())
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	<-done
}

// readMaskedFrame reads a single masked WebSocket frame from the server side.
func readMaskedFrame(conn net.Conn) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	masked := header[1]&0x80 != 0
	length := uint64(header[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(conn, ext[:]); err != nil {
			return nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(conn, ext[:]); err != nil {
			return nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(conn, maskKey[:]); err != nil {
			return nil, err
		}
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return payload, nil
}

// drainFrames reads and discards client frames until stop channel is closed or error.
func drainFrames(conn net.Conn, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := readMaskedFrame(conn); err != nil {
			select {
			case <-stop:
				return
			default:
				continue // timeout, retry
			}
		}
	}
}

func TestRunSessionProcessesJobResults(t *testing.T) {
	// Mock external dependencies for fast execution
	origSnmpDial := snmpDial
	origMtDial := mikrotikDial
	defer func() {
		snmpDial = origSnmpDial
		mikrotikDial = origMtDial
	}()

	snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{}, nil
			},
		}, func() {}, nil
	}
	mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
		return nil, fmt.Errorf("unreachable")
	}
	srv := newFakeWSServer(t)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		srv.acceptAndJoin(t)

		// Drain client frames so writes don't block
		stopDrain := make(chan struct{})
		go drainFrames(srv.conn, stopDrain)

		time.Sleep(100 * time.Millisecond)

		// SNMP job → snmpResultCh → sendBinaryResult
		srv.sendEvent("jobs", makeJobPayload(&pb.AgentJob{
			JobId: "s1", JobType: pb.JobType_POLL,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
		}))

		// Mikrotik job → mikrotikResultCh → sendBinaryResult("mikrotik_result")
		srv.sendEvent("jobs", makeJobPayload(&pb.AgentJob{
			JobId: "m1", JobType: pb.JobType_MIKROTIK,
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
		}))

		// Ping job → monitoringCheckCh → sendBinaryResult("monitoring_check")
		srv.sendEvent("jobs", makeJobPayload(&pb.AgentJob{
			JobId: "p1", JobType: pb.JobType_PING, DeviceId: "dev1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}))

		// Credential probe → sendBinaryResult("credential_probe_result")
		srv.sendEvent("jobs", makeJobPayload(&pb.AgentJob{
			JobId: "ct1", JobType: pb.JobType_CREDENTIAL_PROBE,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}))

		// Check job → checkResultCh → sendBinaryResult("check_result")
		checkList := &pb.CheckList{Checks: []*pb.Check{
			{Id: "c1", CheckType: "tcp", TimeoutMs: 500,
				Config: &pb.Check_Tcp{Tcp: &pb.TcpCheckConfig{Host: "127.0.0.1", Port: 1}}},
		}}
		bin, _ := proto.Marshal(checkList)
		checkPayload, _ := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString(bin)})
		srv.sendEvent("check_jobs", checkPayload)

		// Wait for results to flow through all channels
		time.Sleep(500 * time.Millisecond)
		close(stopDrain)
		srv.close()
	}()

	err := runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	<-serverDone
	if err == nil {
		t.Error("expected error after server close")
	}
}

func TestRunSessionDoesNotLogFailedResultAsSent(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	origDial := snmpDial
	defer func() { snmpDial = origDial }()
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			// Inject an invalid OID below the protocol parser to force a real
			// protobuf failure. RouterOS error text is now sanitized safely.
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
				Name: "\xff", Type: gosnmp.Integer, Value: 1,
			}}}, nil
		}}, func() {}, nil
	}

	ln := agtListen(t)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", nil) }()

	conn, topic := agtAccept(t, ln)
	agtSendEvent(t, conn, topic, "jobs", makeJobPayload(&pb.AgentJob{
		JobId:      "s-invalid",
		JobType:    pb.JobType_POLL,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
		Queries:    []*pb.SnmpQuery{{QueryType: pb.QueryType_GET, Oids: []string{oidSysDescr}}},
	}))
	logs.waitFor(t, "marshal protobuf")
	if logs.has("sent result") {
		t.Fatalf("failed result was logged as sent:\n%s", logs.dump())
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
}

func TestRunSessionForwardsManySnmpResults(t *testing.T) {
	origSnmpDial := snmpDial
	defer func() { snmpDial = origSnmpDial }()

	snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{}, nil
			},
		}, func() {}, nil
	}

	srv := newFakeWSServer(t)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		srv.acceptAndJoin(t)

		stopDrain := make(chan struct{})
		go drainFrames(srv.conn, stopDrain)

		time.Sleep(100 * time.Millisecond)

		// Send enough SNMP jobs to exercise sustained result forwarding.
		jobs := make([]*pb.AgentJob, 55)
		for i := range jobs {
			jobs[i] = &pb.AgentJob{
				JobId:      fmt.Sprintf("s%d", i),
				JobType:    pb.JobType_POLL,
				SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
			}
		}
		srv.sendEvent("jobs", makeJobPayload(jobs...))

		time.Sleep(time.Second)
		close(stopDrain)
		srv.close()
	}()

	err := runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	<-serverDone
	if err == nil {
		t.Error("expected error after server close")
	}
}

func TestExecuteCheckPoolFull(t *testing.T) {
	// newWorkerPool(1) creates 1 worker goroutine + queue buffer of 1*4=4
	// Block the worker and fill all 4 queue slots so the next submit is rejected.
	p := &jobPools{
		snmp:     newWorkerPool(4),
		mikrotik: newWorkerPool(4),
		ping:     newWorkerPool(4),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
	}
	t.Cleanup(func() { p.snmp.stop(); p.mikrotik.stop(); p.ping.stop(); p.checks.stop() })

	done := make(chan struct{})
	started := make(chan struct{})

	// Block the single worker
	p.checks.submit(context.Background(), func() {
		close(started)
		<-done
	})
	<-started

	// Fill all 4 queue slots
	for range 4 {
		p.checks.submit(context.Background(), func() { <-done })
	}

	// Pool is now truly full - submit with cancelled ctx will reliably fail
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	out := testQueue()
	check := &pb.Check{Id: "c1", CheckType: "tcp", TimeoutMs: 1000}
	_ = submitCheck(ctx, check, p, out, func() {}, false, time.Time{})
	// Should log "check rejected (pool full)" but not panic
	close(done)
}

func TestJobPoolsStopUsesSingleTimeout(t *testing.T) {
	blocker := make(chan struct{})
	pools := &jobPools{
		snmp: newWorkerPool(1), mikrotik: newWorkerPool(1),
		ping: newWorkerPool(1), checks: newWorkerPool(1),
	}
	for _, pool := range []*workerPool{pools.snmp, pools.mikrotik, pools.ping, pools.checks} {
		started := make(chan struct{})
		pool.submit(context.Background(), func() { close(started); <-blocker })
		<-started
	}

	start := time.Now()
	timedOut := pools.stop(50 * time.Millisecond)
	elapsed := time.Since(start)
	close(blocker)
	if len(timedOut) != 4 {
		t.Fatalf("timed out pools = %v, want all four", timedOut)
	}
	if elapsed >= time.Second {
		t.Fatalf("parallel pool stop took %v, want one timeout window", elapsed)
	}
}

func TestRunSessionRestartInMainLoop(t *testing.T) {
	srv := newFakeWSServer(t)

	go func() {
		srv.acceptAndJoin(t)
		stopDrain := make(chan struct{})
		go drainFrames(srv.conn, stopDrain)

		time.Sleep(50 * time.Millisecond)
		// Send restart event - exercised in the main loop select
		srv.sendEvent("restart", json.RawMessage(`{}`))
		time.Sleep(200 * time.Millisecond)
		close(stopDrain)
		srv.close()
	}()

	err := runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	if err != errRestartRequested {
		t.Errorf("expected errRestartRequested, got: %v", err)
	}
}

func TestRunSessionSendsImmediateHeartbeat(t *testing.T) {
	origHostname := getHostname
	origContainer := runningInContainer
	origProcessStart := processStart
	defer func() {
		getHostname = origHostname
		runningInContainer = origContainer
		processStart = origProcessStart
	}()

	getHostname = func() (string, error) {
		return "tower-agent-01", nil
	}
	runningInContainer = func() bool { return true }
	processStart = time.Now().Add(-2 * time.Minute)

	ln := agtListen(t)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", nil) }()

	conn, topic := agtAccept(t, ln)
	msgs := agtReadFrames(conn)
	frame := agtWaitEvent(t, msgs, "heartbeat")
	var heartbeat pb.AgentHeartbeat
	agtDecodeBinary(t, frame.Payload, &heartbeat)

	if heartbeat.Version != version {
		t.Errorf("heartbeat version = %q, want %q", heartbeat.Version, version)
	}
	if heartbeat.Arch != runtime.GOARCH {
		t.Errorf("heartbeat arch = %q, want %q", heartbeat.Arch, runtime.GOARCH)
	}
	if heartbeat.Hostname != "tower-agent-01" {
		t.Errorf("heartbeat hostname = %q, want %q", heartbeat.Hostname, "tower-agent-01")
	}
	if net.ParseIP(heartbeat.IpAddress) == nil {
		t.Errorf("heartbeat ip_address = %q, want the session's local address", heartbeat.IpAddress)
	}
	if !heartbeat.Container {
		t.Error("heartbeat container = false, want the detected value")
	}
	if !heartbeat.SchedulesJobs {
		t.Error("heartbeat schedules_jobs = false with local scheduler enabled")
	}
	if heartbeat.UptimeSeconds < 119 {
		t.Errorf("heartbeat uptime_seconds = %d, want process uptime near 120s", heartbeat.UptimeSeconds)
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
}

// A session handed a drained poller must refuse to attach: the drain pause
// never resumes, so attaching would poll nothing while reporting healthy
// inventory (issue 205).
func TestRunSessionRefusesDrainedPoller(t *testing.T) {
	ln := agtListen(t)
	done := make(chan error, 1)
	go func() {
		results := newResultQueue(1)
		poller := newProcessPoller(context.Background(), results)
		defer poller.stop()
		poller.drained.Store(true)
		done <- runSessionWithPoller(
			context.Background(),
			agtURL(ln),
			"token",
			nil,
			results,
			poller,
		)
	}()

	conn, _ := agtAccept(t, ln)
	_ = conn.Close()
	if err := <-done; !errors.Is(err, errSelfUpdateAborted) {
		t.Fatalf("runSession error = %v, want %v", err, errSelfUpdateAborted)
	}
}

func TestRunSessionHeartbeats(t *testing.T) {
	origHB := heartbeatInterval
	origCHB := channelHeartbeatInterval
	origHostname := getHostname
	origContainer := runningInContainer
	defer func() {
		heartbeatInterval = origHB
		channelHeartbeatInterval = origCHB
		getHostname = origHostname
		runningInContainer = origContainer
	}()
	heartbeatInterval = 50 * time.Millisecond
	channelHeartbeatInterval = time.Hour
	// The server suppresses pushed self-updates for containerised agents, so
	// the heartbeat has to carry what the detector found.
	runningInContainer = func() bool { return true }

	var hostnameCalls atomic.Int32
	getHostname = func() (string, error) {
		hostnameCalls.Add(1)
		return "tower-agent-01", nil
	}

	ln := agtListen(t)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", nil) }()

	conn, topic := agtAccept(t, ln)
	msgs := agtReadFrames(conn)
	for range 2 {
		frame := agtWaitEvent(t, msgs, "heartbeat")
		var heartbeat pb.AgentHeartbeat
		agtDecodeBinary(t, frame.Payload, &heartbeat)
		if heartbeat.Hostname != "tower-agent-01" {
			t.Fatalf("heartbeat hostname = %q, want %q", heartbeat.Hostname, "tower-agent-01")
		}
		if net.ParseIP(heartbeat.IpAddress) == nil {
			t.Fatalf("heartbeat ip_address = %q, want the session's local address", heartbeat.IpAddress)
		}
		if !heartbeat.Container {
			t.Fatal("heartbeat container = false, want the detected value")
		}
		if !heartbeat.SchedulesJobs {
			t.Fatal("heartbeat schedules_jobs = false with local scheduler enabled")
		}
	}
	if got := hostnameCalls.Load(); got != 1 {
		t.Fatalf("hostname resolved %d times, want once per session", got)
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
}

func TestRunSessionHostnameErrorStillSendsHeartbeat(t *testing.T) {
	logs := agtCaptureLogs(t)
	origHB := heartbeatInterval
	origCHB := channelHeartbeatInterval
	origHostname := getHostname
	defer func() {
		heartbeatInterval = origHB
		channelHeartbeatInterval = origCHB
		getHostname = origHostname
	}()
	heartbeatInterval = 10 * time.Millisecond
	channelHeartbeatInterval = time.Hour
	getHostname = func() (string, error) {
		return "", errors.New("hostname unavailable")
	}

	ln := agtListen(t)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", nil) }()

	conn, topic := agtAccept(t, ln)
	msgs := agtReadFrames(conn)
	frame := agtWaitEvent(t, msgs, "heartbeat")
	var heartbeat pb.AgentHeartbeat
	agtDecodeBinary(t, frame.Payload, &heartbeat)
	if heartbeat.Hostname != "" {
		t.Fatalf("heartbeat hostname = %q after resolution error, want empty", heartbeat.Hostname)
	}
	if !logs.has("resolve hostname error=hostname unavailable") {
		t.Fatalf("hostname resolution error was not logged:\n%s", logs.dump())
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
}

func TestRunAgentCancelDuringRetry(t *testing.T) {
	origRetry := initialRetryDelay
	defer func() { initialRetryDelay = origRetry }()
	initialRetryDelay = 100 * time.Millisecond

	// Connects to a port nothing listens on, then cancel during retry delay
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		runAgent(ctx, "ws://127.0.0.1:1", "token", nil)
		close(done)
	}()

	// Wait for first connection attempt to fail and retry delay to start
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case <-done:
		// runAgent returned after cancel during retry
	case <-time.After(time.Second):
		t.Error("runAgent did not return after cancel during retry")
	}
}

func TestRunSessionWriteError(t *testing.T) {
	// Server accepts join, drains one frame, then sends a jobs event.
	// Meanwhile we close the connection from the server side to trigger
	// a write error in the writer goroutine when it tries to send results.
	srv := newFakeWSServer(t)

	go func() {
		srv.acceptAndJoin(t)

		// Send a bulk of events so the client tries to write back
		time.Sleep(100 * time.Millisecond)

		// Close the connection from the server side - any writes by the
		// client's writer goroutine will fail, triggering writeErrCh.
		srv.close()
	}()

	// Use short heartbeat to generate write traffic
	origCHB := channelHeartbeatInterval
	defer func() { channelHeartbeatInterval = origCHB }()
	channelHeartbeatInterval = 50 * time.Millisecond

	err := runSession(context.Background(), "ws://"+srv.addr(), "token", nil)
	if err == nil {
		t.Error("expected error from write or read failure")
	}
	// Either "read:" or "write:" error is acceptable
}

// ---------------------------------------------------------------------------
// log capture harness
// ---------------------------------------------------------------------------

// agtLogWaiter unblocks once need records containing sub have been logged.
type agtLogWaiter struct {
	sub   string
	need  int
	seen  int
	fired bool
	done  chan struct{}
}

// agtLogSink is a slog.Handler that records every log line so tests can assert
// on the branches the agent reports only through logs. It can also gate the
// goroutine that logs a chosen message, which gives tests a precise point
// inside runSession to interfere from the outside.
type agtLogSink struct {
	mu            sync.Mutex
	lines         []string
	waiters       []*agtLogWaiter
	gateMsg       string
	gateHit       chan struct{}
	gateHitClosed bool
	gateRelease   chan struct{}
}

// agtCaptureLogs installs a recording slog handler for the duration of the test.
func agtCaptureLogs(t *testing.T) *agtLogSink {
	t.Helper()
	sink := &agtLogSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(sink))
	t.Cleanup(func() {
		sink.ungate()
		slog.SetDefault(prev)
	})
	return sink
}

func (s *agtLogSink) Enabled(context.Context, slog.Level) bool { return true }

func (s *agtLogSink) WithAttrs([]slog.Attr) slog.Handler { return s }

func (s *agtLogSink) WithGroup(string) slog.Handler { return s }

func (s *agtLogSink) Handle(_ context.Context, r slog.Record) error {
	var line strings.Builder
	line.WriteString(r.Level.String())
	line.WriteByte(' ')
	line.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		line.WriteByte(' ')
		line.WriteString(a.Key)
		line.WriteByte('=')
		line.WriteString(a.Value.String())
		return true
	})
	text := line.String()

	var wait chan struct{}
	s.mu.Lock()
	s.lines = append(s.lines, text)
	for _, w := range s.waiters {
		if w.fired || !strings.Contains(text, w.sub) {
			continue
		}
		w.seen++
		if w.seen >= w.need {
			w.fired = true
			close(w.done)
		}
	}
	if s.gateRelease != nil && r.Message == s.gateMsg {
		if !s.gateHitClosed {
			s.gateHitClosed = true
			close(s.gateHit)
		}
		wait = s.gateRelease
	}
	s.mu.Unlock()

	if wait != nil {
		<-wait
	}
	return nil
}

// gateOn parks whichever goroutine logs msg until release is called. hit is
// closed once the gate is reached.
func (s *agtLogSink) gateOn(msg string) (hit <-chan struct{}, release func()) {
	s.mu.Lock()
	s.gateMsg = msg
	s.gateHit = make(chan struct{})
	s.gateHitClosed = false
	s.gateRelease = make(chan struct{})
	h := s.gateHit
	s.mu.Unlock()
	return h, s.ungate
}

func (s *agtLogSink) ungate() {
	s.mu.Lock()
	rel := s.gateRelease
	s.gateRelease = nil
	s.gateMsg = ""
	s.mu.Unlock()
	if rel != nil {
		close(rel)
	}
}

func (s *agtLogSink) expect(sub string, need int) <-chan struct{} {
	w := &agtLogWaiter{sub: sub, need: need, done: make(chan struct{})}
	s.mu.Lock()
	for _, line := range s.lines {
		if strings.Contains(line, sub) {
			w.seen++
		}
	}
	if w.seen >= w.need {
		w.fired = true
		close(w.done)
	}
	s.waiters = append(s.waiters, w)
	s.mu.Unlock()
	return w.done
}

func (s *agtLogSink) waitFor(t *testing.T, sub string) {
	t.Helper()
	s.waitForCount(t, sub, 1)
}

func (s *agtLogSink) waitForCount(t *testing.T, sub string, need int) {
	t.Helper()
	select {
	case <-s.expect(sub, need):
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for %d log record(s) containing %q\nlogged:\n%s", need, sub, s.dump())
	}
}

func (s *agtLogSink) has(sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, line := range s.lines {
		if strings.Contains(line, sub) {
			return true
		}
	}
	return false
}

func (s *agtLogSink) dump() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// ---------------------------------------------------------------------------
// websocket server harness (driven from the test goroutine so assertions and
// t.Fatalf stay on the right goroutine)
// ---------------------------------------------------------------------------

func agtListen(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.(*net.TCPListener)
}

func agtURL(ln net.Listener) string { return "ws://" + ln.Addr().String() }

// agtUpgrade completes the WebSocket handshake for one accepted connection.
func agtUpgrade(t *testing.T, conn *net.TCPConn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read upgrade request: %v", err)
	}
	accept := computeAcceptKey(extractWSKey(string(buf[:n])))
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		t.Fatalf("write upgrade response: %v", err)
	}
}

// agtAcceptRaw accepts one connection and completes the handshake without
// reading the channel join frame.
func agtAcceptRaw(t *testing.T, ln *net.TCPListener) *net.TCPConn {
	t.Helper()
	_ = ln.SetDeadline(time.Now().Add(15 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	conn := c.(*net.TCPConn)
	t.Cleanup(func() { _ = conn.Close() })
	agtUpgrade(t, conn)
	return conn
}

// agtReadJoin reads the channel join frame and returns the topic the agent used.
func agtReadJoin(t *testing.T, conn *net.TCPConn) string {
	t.Helper()
	data, err := readMaskedFrame(conn)
	if err != nil {
		t.Fatalf("read join frame: %v", err)
	}
	join, err := decodePhoenixMessage(websocket.MessageText, data)
	if err != nil {
		t.Fatalf("decode join frame: %v", err)
	}
	if join.Event != "phx_join" {
		t.Fatalf("first frame event = %q, want phx_join", join.Event)
	}
	return join.Topic
}

// agtAccept accepts one agent connection, completes the handshake and replies
// to the channel join with status ok. It returns the connection and topic.
func agtAccept(t *testing.T, ln *net.TCPListener) (*net.TCPConn, string) {
	t.Helper()
	conn := agtAcceptRaw(t, ln)
	topic := agtReadJoin(t, conn)
	reply, err := json.Marshal(channelMsg{
		Topic:   topic,
		Event:   "phx_reply",
		Payload: json.RawMessage(`{"status":"ok"}`),
		Ref:     new("1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(makeTextFrame(reply)); err != nil {
		t.Fatalf("write join reply: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, topic
}

// agtSendEvent pushes a channel event to the connected agent.
func agtSendEvent(t *testing.T, conn net.Conn, topic, event string, payload json.RawMessage) {
	t.Helper()
	msg, err := json.Marshal(channelMsg{Topic: topic, Event: event, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(makeTextFrame(msg)); err != nil {
		t.Fatalf("send %q: %v", event, err)
	}
}

// agtReadFrames decodes the agent's outbound frames in the background until the
// connection dies.
func agtReadFrames(conn net.Conn) <-chan channelMsg {
	out := make(chan channelMsg, 512)
	go func() {
		defer close(out)
		for {
			data, err := readMaskedFrame(conn)
			if err != nil {
				return
			}
			msg, err := decodePhoenixMessage(websocket.MessageText, data)
			if err != nil {
				continue
			}
			select {
			case out <- msg:
			default:
			}
		}
	}()
	return out
}

// agtWaitEvent returns the next outbound frame carrying event, skipping others.
func agtWaitEvent(t *testing.T, msgs <-chan channelMsg, event string) channelMsg {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case msg, ok := <-msgs:
			if !ok {
				t.Fatalf("connection closed before a %q frame arrived", event)
			}
			if msg.Event == event {
				return msg
			}
		case <-deadline:
			t.Fatalf("timed out waiting for a %q frame", event)
		}
	}
}

// agtDecodeBinary unwraps the {"binary": ...} payload of an outbound frame.
func agtDecodeBinary(t *testing.T, payload json.RawMessage, msg proto.Message) {
	t.Helper()
	var wrapper struct {
		Binary string `json:"binary"`
	}
	if err := json.Unmarshal(payload, &wrapper); err != nil {
		t.Fatalf("unmarshal payload wrapper: %v", err)
	}
	bin, err := base64.StdEncoding.DecodeString(wrapper.Binary)
	if err != nil {
		t.Fatalf("decode base64 payload: %v", err)
	}
	if err := proto.Unmarshal(bin, msg); err != nil {
		t.Fatalf("unmarshal protobuf payload: %v", err)
	}
}

// agtReset aborts a connection with a TCP RST so the peer's pending writes and
// reads fail immediately instead of draining a graceful close.
func agtReset(conn *net.TCPConn) {
	_ = conn.SetLinger(0)
	_ = conn.Close()
}

// agtTrap builds a valid trap, optionally padded so a single trap message is
// larger than any socket buffer.
func agtTrap(sourceIP string, pad int) *pb.SnmpTrap {
	trap := &pb.SnmpTrap{
		SourceIp:  sourceIP,
		Version:   2,
		TrapOid:   "1.3.6.1.6.3.1.1.5.3",
		Timestamp: 1,
	}
	if pad > 0 {
		trap.Varbinds = map[string]string{"1.3.6.1.2.1.1.1.0": strings.Repeat("x", pad)}
	}
	return trap
}

// agtFillerFrame builds an ignorable inbound frame of roughly size bytes.
func agtFillerFrame(size int) []byte {
	msg, _ := json.Marshal(struct {
		Topic   string          `json:"topic"`
		Event   string          `json:"event"`
		Payload json.RawMessage `json:"payload"`
		Pad     string          `json:"pad"`
	}{Topic: "phoenix", Event: "phx_reply", Payload: json.RawMessage(`{}`), Pad: strings.Repeat("f", size)})
	return makeTextFrame(msg)
}

// agtShortHeartbeats disables both heartbeats so they cannot interfere with
// tests that count outbound frames or fill the write channel deliberately.
func agtSilenceHeartbeats(t *testing.T) {
	t.Helper()
	origHB, origCHB := heartbeatInterval, channelHeartbeatInterval
	heartbeatInterval = time.Hour
	channelHeartbeatInterval = time.Hour
	t.Cleanup(func() {
		heartbeatInterval = origHB
		channelHeartbeatInterval = origCHB
	})
}

// ---------------------------------------------------------------------------
// join handshake failures
// ---------------------------------------------------------------------------

func TestAgtRunSessionJoinReplyWrongEvent(t *testing.T) {
	ln := agtListen(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		conn := c.(*net.TCPConn)
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		accept := computeAcceptKey(extractWSKey(string(buf[:n])))
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"))
		if _, err := readMaskedFrame(conn); err != nil {
			return
		}
		reply, _ := json.Marshal(channelMsg{
			Topic:   "agent:whatever",
			Event:   "phx_error",
			Payload: json.RawMessage(`{"status":"ok"}`),
			Ref:     new("1"),
		})
		_, _ = conn.Write(makeTextFrame(reply))
		_, _ = readMaskedFrame(conn) // hold the connection open until the agent leaves
	}()

	err := runSession(context.Background(), agtURL(ln), "token", nil)
	if err == nil || !strings.Contains(err.Error(), "expected phx_reply, got phx_error") {
		t.Fatalf("runSession error = %v, want 'expected phx_reply, got phx_error'", err)
	}
}

func TestAgtRunSessionJoinReplyBadStatusPayload(t *testing.T) {
	ln := agtListen(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		conn := c.(*net.TCPConn)
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		accept := computeAcceptKey(extractWSKey(string(buf[:n])))
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"))
		topic := joinFrameTopic(conn)
		if topic == "" {
			return
		}
		// Payload is a JSON array, so decoding it into the status struct fails.
		reply, _ := json.Marshal(channelMsg{
			Topic:   topic,
			Event:   "phx_reply",
			Payload: json.RawMessage(`[1,2,3]`),
			Ref:     new("1"),
		})
		_, _ = conn.Write(makeTextFrame(reply))
		_, _ = readMaskedFrame(conn)
	}()

	err := runSession(context.Background(), agtURL(ln), "token", nil)
	if err == nil || !strings.Contains(err.Error(), "join reply payload") {
		t.Fatalf("runSession error = %v, want 'join reply payload'", err)
	}
}

func TestAgtRunSessionJoinWriteFails(t *testing.T) {
	logs := agtCaptureLogs(t)
	// Park the agent right after the WebSocket handshake, before it writes the
	// channel join, then kill the connection under it.
	hit, release := logs.gateOn("connected")
	defer release()

	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		conn := c.(*net.TCPConn)
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		accept := computeAcceptKey(extractWSKey(string(buf[:n])))
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"))
		<-hit
		cancel()
		agtReset(conn)
		release()
	}()

	err := runSession(ctx, agtURL(ln), "token", nil)
	if err == nil || !strings.Contains(err.Error(), "send join") {
		t.Fatalf("runSession error = %v, want 'send join'", err)
	}
}

// ---------------------------------------------------------------------------
// trap forwarding
// ---------------------------------------------------------------------------

func TestAgtRunSessionTrapForwarding(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	ln := agtListen(t)
	traps := make(chan *pb.SnmpTrap, 4)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", traps) }()

	conn, topic := agtAccept(t, ln)
	msgs := agtReadFrames(conn)

	traps <- agtTrap("10.9.9.9", 0)
	frame := agtWaitEvent(t, msgs, "trap")
	var got pb.SnmpTrap
	agtDecodeBinary(t, frame.Payload, &got)
	if got.SourceIp != "10.9.9.9" || got.TrapOid != "1.3.6.1.6.3.1.1.5.3" {
		t.Fatalf("forwarded trap = %+v, want source 10.9.9.9", &got)
	}
	if frame.Topic != topic {
		t.Errorf("trap frame topic = %q, want %q", frame.Topic, topic)
	}

	// A nil trap is dropped instead of being forwarded or crashing the session.
	traps <- nil
	logs.waitFor(t, "ignoring nil snmp trap")

	// A closed listener channel detaches the trap arm and keeps the session up.
	close(traps)
	logs.waitFor(t, "snmp trap listener stopped")

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
	if n := len(msgs); n > 0 {
		for msg := range msgs {
			if msg.Event == "trap" {
				t.Errorf("nil trap was forwarded as %+v", msg)
			}
		}
	}
}

func TestAgtRunSessionTrapMarshalFailure(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	ln := agtListen(t)
	traps := make(chan *pb.SnmpTrap, 4)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", traps) }()

	conn, topic := agtAccept(t, ln)
	msgs := agtReadFrames(conn)

	// Invalid UTF-8 in a proto3 string field makes protobuf marshalling fail.
	traps <- &pb.SnmpTrap{SourceIp: "\xff\xfe", TrapOid: "1.2.3"}
	logs.waitFor(t, "marshal protobuf")

	// The session survives and still forwards the next valid trap.
	traps <- agtTrap("10.0.0.7", 0)
	frame := agtWaitEvent(t, msgs, "trap")
	var got pb.SnmpTrap
	agtDecodeBinary(t, frame.Payload, &got)
	if got.SourceIp != "10.0.0.7" {
		t.Fatalf("forwarded trap source = %q, want 10.0.0.7 (the unmarshalable trap must be dropped)", got.SourceIp)
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
}

func TestSessionLoopRetriesResultWhenWriterQueueStalls(t *testing.T) {
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = 5 * time.Millisecond

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueue(1)
	result := outbound{event: "result", payload: json.RawMessage(`{"binary":"queued"}`)}
	if !results.enqueue(result) {
		t.Fatal("failed to seed result queue")
	}
	writeCh := make(chan writeRequest, 1)
	writeCh <- writeRequest{data: []byte("writer is stalled")}
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}

	err := s.loop(context.Background())
	if err == nil || !strings.Contains(err.Error(), "queue result result") {
		t.Fatalf("session loop error = %v, want result queue timeout", err)
	}
	retried, ok := results.takeRetry()
	if !ok || retried.event != result.event || len(results.items) != 0 {
		t.Fatal("failed write did not restore the result at the head of the retry lane")
	}
}

func TestSessionLoopRetainsRetryWhenWriterQueueStalls(t *testing.T) {
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = 5 * time.Millisecond

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueue(1)
	result := outbound{event: "retried", payload: json.RawMessage(`{}`)}
	if !results.enqueue(result) {
		t.Fatal("failed to seed result queue")
	}
	results.retryBatch([]outbound{<-results.items})

	writeCh := make(chan writeRequest, 1)
	writeCh <- writeRequest{data: []byte("writer is stalled")}
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}

	err := s.loop(context.Background())
	if err == nil || !strings.Contains(err.Error(), "queue retried result") {
		t.Fatalf("session loop error = %v, want retried result queue timeout", err)
	}
	retried, ok := results.takeRetry()
	if !ok || retried.event != result.event {
		t.Fatal("failed retried write was not retained at the queue head")
	}
}

// A session built without startInventoryDecoder (a directly constructed
// session in tests) routes inventory events through the synchronous
// handleMessage compatibility path instead of parking on a nil channel.
func TestSessionLoopCompatPathHandlesInventoryEvent(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msgCh := make(chan channelMsg, 2)
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		jobCtx:     sessionCtx,
		topic:      "agent:test",
		writeCh:    make(chan writeRequest, 4),
		msgCh:      msgCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    newResultQueue(4),
		pools:      &jobPools{},
	}
	msgCh <- channelMsg{Topic: s.topic, Event: "jobs", Payload: json.RawMessage(`"x"`)}
	msgCh <- channelMsg{Topic: s.topic, Event: "phx_close"}

	err := s.loop(context.Background())
	if !errors.Is(err, errChannelReloaded) {
		t.Fatalf("loop error = %v, want channel reload", err)
	}
	if rejected, _ := s.pools.rejectedInventory.Load().(string); rejected != "jobs" {
		t.Fatalf("rejected inventory = %q, want jobs", rejected)
	}
}

// Issue 2757: a process shutdown used to exit with the whole spool still
// in memory. The session loop now drains through the same budget the
// self-update path uses, so a queued result is written before the loop
// returns.
func TestSessionLoopFlushesQueuedResultsOnShutdown(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	results := newResultQueue(4)
	want := outbound{event: "result", payload: json.RawMessage(`{"check":"flushed"}`)}
	if !results.enqueue(want) {
		t.Fatal("failed to seed result queue")
	}

	writeCh := make(chan writeRequest, 4)
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		ubnt:     newWorkerPool(1),
		targets:  &targetGates{},
	}
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		notices:    make(chan outbound, 1),
		results:    results,
		pools:      pools,
		scheduler:  newRecurringScheduler(sessionCtx, realScheduleClock{}),
	}
	s.refCounter.Store(1)
	// The drain records the session globally; leave no entry behind for the
	// next test's abortDrainedSession to pick up.
	t.Cleanup(func() { drainedSession.CompareAndSwap(s, nil) })

	done := make(chan error, 1)
	go func() { done <- s.loop(parent) }()

	// Ack every frame the writer queues so the drain can observe an empty
	// spool; record the first result frame for the payload assertion.
	sent := make(chan writeRequest, 1)
	go func() {
		for req := range writeCh {
			if req.ack != nil {
				req.ack <- nil
			}
			select {
			case sent <- req:
			default:
			}
		}
	}()

	cancelParent()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("session loop error = %v, want graceful shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session loop did not exit within the shutdown budget")
	}

	select {
	case req := <-sent:
		if !strings.Contains(string(req.data), "flushed") {
			t.Fatalf("written frame = %q, want the queued result payload", req.data)
		}
	case <-time.After(time.Second):
		t.Fatal("no result frame reached the writer before shutdown")
	}

	if !pools.stopAccepting.Load() {
		t.Fatal("shutdown drain did not stop new work intake")
	}
	if len(results.items) != 0 {
		t.Fatalf("spool still holds %d results after the drain", len(results.items))
	}
}

// The flush is bounded by poolShutdownTimeout: when the writer never acks
// the queued frame the budget expires, drainForShutdown logs the lost
// count, and still closes `done` so the session loop exits.
func TestDrainForShutdownTimesOutWithQueuedResults(t *testing.T) {
	logs := agtCaptureLogs(t)
	origTimeout := poolShutdownTimeout
	t.Cleanup(func() { poolShutdownTimeout = origTimeout })
	poolShutdownTimeout = 30 * time.Millisecond

	results := newResultQueue(4)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{"check":"lost"}`)}) {
		t.Fatal("failed to seed result queue")
	}
	results.delayed.Store(1)

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pools := testPools(t)
	s := &session{
		ctx:       sessionCtx,
		cancel:    cancel,
		results:   results,
		pools:     pools,
		scheduler: pools.scheduler,
	}
	s.ackedResults.Store(5)
	t.Cleanup(func() { drainedSession.CompareAndSwap(s, nil) })

	done := make(chan struct{})
	go s.drainForShutdown(done)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("drainForShutdown did not return after the budget expired")
	}

	if got := len(results.items); got != 1 {
		t.Fatalf("spool holds %d results after an abandoned drain, want 1", got)
	}
	if !pools.stopAccepting.Load() {
		t.Fatal("shutdown drain did not stop new work intake")
	}
	if !logs.has("lost=2") {
		t.Fatalf("shutdown drain did not account for both queued and delayed results\nlogged:\n%s", logs.dump())
	}
	if !logs.has("flushed=0") {
		t.Fatalf("shutdown drain counted a preexisting ack as flushed\nlogged:\n%s", logs.dump())
	}
}

func TestDrainForShutdownDoesNotLogZeroLostResults(t *testing.T) {
	logs := agtCaptureLogs(t)
	origTimeout := poolShutdownTimeout
	poolShutdownTimeout = 10 * time.Millisecond
	t.Cleanup(func() { poolShutdownTimeout = origTimeout })

	pools := testPools(t)
	release := make(chan struct{})
	started := make(chan struct{})
	if !pools.snmp.submit(context.Background(), func() {
		close(started)
		<-release
	}) {
		t.Fatal("could not start blocking pool task")
	}
	<-started
	t.Cleanup(func() {
		close(release)
		pools.stop(time.Second)
	})

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:       sessionCtx,
		cancel:    cancel,
		results:   newResultQueue(4),
		pools:     pools,
		scheduler: pools.scheduler,
	}
	done := make(chan struct{})
	s.drainForShutdown(done)
	if got := s.results.depth.Load(); got != 0 {
		t.Fatalf("lost result depth = %d, want 0", got)
	}
	if logs.has("shutdown drain timed out, results lost") {
		t.Fatalf("zero-loss timeout emitted a loss warning\n%s", logs.dump())
	}
}

// A session that never joined has no spool: drainForShutdown returns
// without touching drainedSession, which belongs to the self-update drain.
func TestDrainForShutdownWithoutSpool(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{ctx: sessionCtx, cancel: cancel}

	done := make(chan struct{})
	go s.drainForShutdown(done)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("drainForShutdown did not return on a session without a spool")
	}
	if drainedSession.Load() != nil {
		t.Fatal("shutdown drain marked drainedSession reserved for self-update")
	}
}

// The reader bails through s.ctx.Done() when the session context ends
// while a decoded frame is still waiting on a full msgCh. msgCh has no
// buffer here so the first frame parks the select, and cancelling the
// session context must close readerDone instead of looping back into
// ReadMessage.
func TestSessionReadExitsOnContextDoneWithFullMsgCh(t *testing.T) {
	serverErr := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "done") }()
		serverErr <- conn.Write(r.Context(), websocket.MessageText, []byte("{}"))
		// Keep the peer open until the test finishes so ReadMessage blocks
		// on the socket, not on a close frame.
		<-r.Context().Done()
	}))
	defer srv.Close()

	ws, err := wsDial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"))
	if err != nil {
		t.Fatalf("wsDial: %v", err)
	}
	defer func() { _ = ws.Close() }()

	sessionCtx, cancel := context.WithCancel(context.Background())
	s := &session{
		ws:         ws,
		ctx:        sessionCtx,
		cancel:     cancel,
		msgCh:      make(chan channelMsg),
		errCh:      make(chan error, 1),
		readerDone: make(chan struct{}),
	}
	go s.read()

	// The server frame arrives before the cancel, so the reader is parked
	// in the msgCh select when ctx fires. The write already completed on
	// the server; TCP delivery and the blocked send need a beat.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-s.readerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("read() did not exit on session context cancel")
	}
	select {
	case err := <-s.errCh:
		t.Fatalf("read() reported an error on graceful cancel: %v", err)
	default:
	}
}

// A reader error that lands after the session was cancelled by another
// failure is only the cancellation echo: the reader must exit without
// publishing it, so the real cause (e.g. a self-update abort) survives in
// sessionErr instead of being shadowed by "read: context canceled".
func TestSessionReadSkipsEchoAfterCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		// Keep the peer open so the reader's first failure is the
		// cancellation itself, not a connection error.
		<-r.Context().Done()
		_ = conn.CloseNow()
	}))
	defer srv.Close()

	ws, err := wsDial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"))
	if err != nil {
		t.Fatalf("wsDial: %v", err)
	}
	defer func() { _ = ws.Close() }()

	sessionCtx, cancel := context.WithCancel(context.Background())
	s := &session{
		ws:         ws,
		ctx:        sessionCtx,
		cancel:     cancel,
		msgCh:      make(chan channelMsg, 1),
		errCh:      make(chan error, 1),
		readerDone: make(chan struct{}),
	}
	go s.read()
	// An abort elsewhere (fail(abortCh)) cancels the session first; the
	// in-flight read then fails with the cancellation echo.
	cancel()

	select {
	case <-s.readerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("read() did not exit after cancellation")
	}
	select {
	case err := <-s.errCh:
		t.Fatalf("read() published a cancellation echo: %v", err)
	default:
	}
}

func TestQueueResultWriteReportsWriterFailure(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writeCh := make(chan writeRequest)
	wantErr := errors.New("broken pipe")
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    newResultQueue(1),
	}

	go func() {
		request := <-writeCh
		request.ack <- wantErr
	}()
	w, err := s.queueResultWrite(outbound{event: "result", payload: json.RawMessage(`{}`)}, true)
	if err != nil {
		t.Fatalf("queueResultWrite error = %v", err)
	}
	if err := s.resolveInFlight(w, <-w.ack); !errors.Is(err, wantErr) {
		t.Fatalf("resolveInFlight error = %v, want %v", err, wantErr)
	}
	// The failed spooled result is retained for the next session.
	if retried, ok := s.results.takeRetry(); !ok || retried.event != "result" {
		t.Fatal("failed write did not requeue the spooled result")
	}
}

func TestQueueResultWriteObservesSessionCancellation(t *testing.T) {
	t.Run("before writer accepts request", func(t *testing.T) {
		sessionCtx, cancel := context.WithCancel(context.Background())
		cancel()
		s := &session{
			ctx:        sessionCtx,
			cancel:     cancel,
			writeCh:    make(chan writeRequest),
			errCh:      make(chan error, 1),
			writeErrCh: make(chan error, 1),
		}

		w, err := s.queueResultWrite(outbound{event: "result", payload: json.RawMessage(`{}`)}, true)
		if w != nil || !errors.Is(err, errSessionCancelled) {
			t.Fatalf("queueResultWrite = (%v, %v), want (nil, %v)", w, err, errSessionCancelled)
		}
	})
}

func TestSettleInFlightPrefersCompletedWrite(t *testing.T) {
	results := newResultQueue(1)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to seed result queue")
	}
	result := <-results.items
	s := &session{
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}

	// A write that completed before cancellation frees its spool slot.
	ack := make(chan error, 1)
	ack <- nil
	s.settleInFlight(&inFlightWrite{result: result, ack: ack, spooled: true})
	if results.byteUsage.Load() != 0 {
		t.Fatal("completed write did not release the spool charge")
	}

	// A write still pending at teardown is requeued for the next session.
	result2 := outbound{event: "pending", payload: json.RawMessage(`{}`)}
	results.enqueue(result2)
	<-results.items
	s.settleInFlight(&inFlightWrite{result: result2, ack: make(chan error), spooled: true})
	if retried, ok := results.takeRetry(); !ok || retried.event != "pending" {
		t.Fatal("pending write was not requeued")
	}

	// Notices hold no slot: a pending notice write is dropped, not requeued.
	s.settleInFlight(&inFlightWrite{result: outbound{event: "notice"}, ack: make(chan error), spooled: false})
	if _, ok := results.takeRetry(); ok {
		t.Fatal("notice write must not be requeued into the result spool")
	}
}

func TestSettleInFlightRetainsEarlyRejectionAfterCompletedWrite(t *testing.T) {
	results := newResultQueue(1)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to seed result queue")
	}
	result := <-results.items
	s := &session{results: results}
	ref := "5"
	s.trackPendingFrame(ref, []outbound{result}, true)
	ack := make(chan error, 1)
	ack <- nil
	s.settleInFlight(&inFlightWrite{
		result: result, ack: ack, ref: ref, spooled: true,
		reply: &channelMsg{
			Ref:     &ref,
			Payload: json.RawMessage(`{"status":"error","response":{"reason":"temporary failure"}}`),
		},
	})
	select {
	case retry := <-results.items:
		if retry.attempts != 1 {
			t.Fatalf("retry attempts = %d, want 1", retry.attempts)
		}
		results.ack(retry)
	default:
		t.Fatal("session teardown discarded an early rejection after a completed write")
	}
}

func TestSessionLoopSendsRetriedResultBeforeNewerResult(t *testing.T) {
	results := newResultQueue(2)
	if !results.enqueue(outbound{event: "older", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to queue older result")
	}
	older := <-results.items
	if !results.enqueue(outbound{event: "newer", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to queue newer result")
	}
	results.retryBatch([]outbound{older})

	agentCtx, stopAgent := context.WithCancel(context.Background())
	sessionCtx, stopSession := context.WithCancel(context.Background())
	defer stopSession()
	writeCh := make(chan writeRequest)
	s := &session{
		ctx:        sessionCtx,
		cancel:     stopSession,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(agentCtx) }()

	for _, want := range []string{"older", "newer"} {
		request := <-writeCh
		msg, err := decodePhoenixMessage(websocket.MessageText, request.data)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Event != want {
			t.Fatalf("result event = %q, want %q", msg.Event, want)
		}
		request.ack <- nil
	}

	stopAgent()
	if err := <-done; err != nil {
		t.Fatalf("session loop returned %v after agent shutdown", err)
	}
}

func TestSessionLoopDrainsSpoolOnAgentShutdown(t *testing.T) {
	results := newResultQueue(2)
	if !results.enqueue(outbound{event: "finished", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to queue result")
	}

	agentCtx, stopAgent := context.WithCancel(context.Background())
	sessionCtx, stopSession := context.WithCancel(context.Background())
	defer stopSession()
	writeCh := make(chan writeRequest)
	s := &session{
		ctx:        sessionCtx,
		cancel:     stopSession,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(agentCtx) }()

	// Cancel with a result still queued: the shutdown drain must keep the
	// session delivering it instead of exiting with the spool (issue 2757).
	stopAgent()

	select {
	case request := <-writeCh:
		msg, err := decodePhoenixMessage(websocket.MessageText, request.data)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Event != "finished" {
			t.Fatalf("result event = %q, want finished", msg.Event)
		}
		request.ack <- nil
	case <-time.After(2 * time.Second):
		t.Fatal("queued result was discarded on agent shutdown")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("session loop returned %v after shutdown drain", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("session loop did not exit after the drained spool reported")
	}

	// The shutdown drain must not mark drainedSession — that marker belongs
	// to the self-update drain, whose session abortDrainedSession ends when
	// the re-exec does not happen. A process that is leaving anyway has no
	// abort to run (issue 2757).
	if drainedSession.Load() != nil {
		t.Fatal("shutdown drain marked drainedSession reserved for self-update")
	}
}

func TestSessionLoopShutdownDrainBoundedWhenWriteStalls(t *testing.T) {
	origTimeout := poolShutdownTimeout
	t.Cleanup(func() { poolShutdownTimeout = origTimeout })
	poolShutdownTimeout = 50 * time.Millisecond

	results := newResultQueue(2)
	if !results.enqueue(outbound{event: "finished", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to queue result")
	}

	agentCtx, stopAgent := context.WithCancel(context.Background())
	sessionCtx, stopSession := context.WithCancel(context.Background())
	defer stopSession()
	// The writer accepts the frame but never acks it, so the slot stays held
	// and the spool can never report empty; the loop must still exit when the
	// drain budget expires.
	writeCh := make(chan writeRequest, 1)
	s := &session{
		ctx:        sessionCtx,
		cancel:     stopSession,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(agentCtx) }()

	stopAgent()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("session loop returned %v after shutdown drain timeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("session loop outlived the shutdown drain budget")
	}
}

func TestSessionLoopSendsOverloadNoticeOutsideResultSpool(t *testing.T) {
	notices := make(chan outbound, 1)
	notices <- outbound{event: "error", payload: json.RawMessage(`{}`)}

	agentCtx, stopAgent := context.WithCancel(context.Background())
	sessionCtx, stopSession := context.WithCancel(context.Background())
	defer stopSession()
	writeCh := make(chan writeRequest)
	s := &session{
		ctx:        sessionCtx,
		cancel:     stopSession,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    newResultQueue(1),
		notices:    notices,
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(agentCtx) }()

	request := <-writeCh
	msg, err := decodePhoenixMessage(websocket.MessageText, request.data)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Event != "error" {
		t.Fatalf("notice event = %q, want error", msg.Event)
	}
	request.ack <- nil

	stopAgent()
	if err := <-done; err != nil {
		t.Fatalf("session loop returned %v after agent shutdown", err)
	}
}

func TestSessionLoopReportsOverloadNoticeWriteFailure(t *testing.T) {
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = 5 * time.Millisecond

	notices := make(chan outbound, 1)
	notices <- outbound{event: "error", payload: json.RawMessage(`{}`)}
	writeCh := make(chan writeRequest, 1)
	writeCh <- writeRequest{data: []byte("writer is stalled")}
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    newResultQueue(1),
		notices:    notices,
	}

	err := s.loop(context.Background())
	if err == nil || !strings.Contains(err.Error(), "queue error result") {
		t.Fatalf("session loop error = %v, want overload notice queue timeout", err)
	}
}

// ---------------------------------------------------------------------------
// write channel saturation
// ---------------------------------------------------------------------------

func TestEnqueueWriteFullQueueDoesNotCancelSession(t *testing.T) {
	logs := agtCaptureLogs(t)
	origTimeout := writeQueueTimeout
	defer func() { writeQueueTimeout = origTimeout }()
	writeQueueTimeout = 5 * time.Millisecond

	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	defer sessionCancel()
	writeCh := make(chan writeRequest, 1)
	queued := []byte("already queued")
	writeCh <- writeRequest{data: queued}

	if enqueueWrite(sessionCtx, writeCh, writeRequest{data: []byte("drop me")}, "result") {
		t.Fatal("enqueueWrite accepted a message after the full-queue timeout")
	}
	select {
	case <-sessionCtx.Done():
		t.Fatal("full write queue cancelled the session")
	default:
	}
	if got := <-writeCh; string(got.data) != string(queued) {
		t.Fatalf("queued message = %q, want original %q", got.data, queued)
	}
	if !logs.has("write channel full, dropping message event=result") {
		t.Fatalf("expected a write queue timeout log, got:\n%s", logs.dump())
	}
}

// agtStagedCtx drives enqueueWrite's two-stage select deterministically. The
// select statement evaluates ctx.Done() once per stage, so done(1) governs the
// non-blocking first attempt and done(2) the timed second attempt.
type agtStagedCtx struct {
	context.Context
	stage int
	done  func(stage int) <-chan struct{}
}

func (c *agtStagedCtx) Done() <-chan struct{} {
	c.stage++
	return c.done(c.stage)
}

func agtNeverDone() <-chan struct{} { return make(chan struct{}) }

func agtAlreadyDone() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func TestEnqueueWriteCancelledSessionRefusesImmediately(t *testing.T) {
	logs := agtCaptureLogs(t)
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = time.Minute

	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	sessionCancel()
	writeCh := make(chan writeRequest, 1)
	queued := []byte("already queued")
	writeCh <- writeRequest{data: queued}

	if enqueueWrite(sessionCtx, writeCh, writeRequest{data: []byte("too late")}, "result") {
		t.Fatal("enqueueWrite accepted a message on a cancelled session")
	}
	if got := <-writeCh; string(got.data) != string(queued) {
		t.Fatalf("queued message = %q, want original %q", got.data, queued)
	}
	if logs.has("write channel full, dropping message") {
		t.Fatalf("cancelled session logged a queue-full drop, got:\n%s", logs.dump())
	}
}

func TestEnqueueWriteAcceptedAfterQueueDrains(t *testing.T) {
	logs := agtCaptureLogs(t)
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = time.Minute

	writeCh := make(chan writeRequest, 1)
	writeCh <- writeRequest{data: []byte("already queued")}
	ctx := &agtStagedCtx{Context: context.Background()}
	ctx.done = func(stage int) <-chan struct{} {
		if stage == 2 {
			// The writer drains the queue between the two attempts.
			<-writeCh
		}
		return agtNeverDone()
	}

	data := []byte("accepted on retry")
	if !enqueueWrite(ctx, writeCh, writeRequest{data: data}, "result") {
		t.Fatal("enqueueWrite dropped a message the drained queue could accept")
	}
	if got := <-writeCh; string(got.data) != string(data) {
		t.Fatalf("queued message = %q, want %q", got.data, data)
	}
	if logs.has("write channel full, dropping message") {
		t.Fatalf("accepted message logged a queue-full drop, got:\n%s", logs.dump())
	}
}

func TestEnqueueWriteCancelledWhileWaitingForQueue(t *testing.T) {
	logs := agtCaptureLogs(t)
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = time.Minute

	writeCh := make(chan writeRequest, 1)
	queued := []byte("already queued")
	writeCh <- writeRequest{data: queued}
	ctx := &agtStagedCtx{Context: context.Background()}
	ctx.done = func(stage int) <-chan struct{} {
		if stage == 1 {
			return agtNeverDone()
		}
		// The session is cancelled while the message waits for queue space.
		return agtAlreadyDone()
	}

	if enqueueWrite(ctx, writeCh, writeRequest{data: []byte("abandoned")}, "result") {
		t.Fatal("enqueueWrite accepted a message after the session was cancelled")
	}
	if got := <-writeCh; string(got.data) != string(queued) {
		t.Fatalf("queued message = %q, want original %q", got.data, queued)
	}
	if logs.has("write channel full, dropping message") {
		t.Fatalf("cancelled wait logged a queue-full drop, got:\n%s", logs.dump())
	}
}

// ---------------------------------------------------------------------------
// teardown with a stuck worker pool
// ---------------------------------------------------------------------------

func TestAgtRunSessionPoolShutdownTimeout(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	origTimeout := poolShutdownTimeout
	defer func() { poolShutdownTimeout = origTimeout }()
	poolShutdownTimeout = 20 * time.Millisecond

	blocked := make(chan struct{})
	defer close(blocked)
	entered := make(chan struct{}, 1)

	origDial := mikrotikDial
	defer func() { mikrotikDial = origDial }()
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-blocked
		return nil, fmt.Errorf("released")
	}

	ln := agtListen(t)
	done := make(chan error, 1)
	go func() { done <- runSession(context.Background(), agtURL(ln), "token", nil) }()

	conn, topic := agtAccept(t, ln)
	agtSendEvent(t, conn, topic, "jobs", makeJobPayload(&pb.AgentJob{
		JobId:          "mt-stuck",
		JobType:        pb.JobType_MIKROTIK,
		MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
	}))

	select {
	case <-entered:
	case <-time.After(15 * time.Second):
		t.Fatal("mikrotik job never started")
	}

	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	if err := <-done; !errors.Is(err, errRestartRequested) {
		t.Fatalf("runSession error = %v, want %v", err, errRestartRequested)
	}
	if !logs.has("pool shutdown timed out, abandoning in-flight jobs pool=mikrotik") {
		t.Errorf("expected the mikrotik pool to be reported as abandoned\nlogged:\n%s", logs.dump())
	}
}

// ---------------------------------------------------------------------------
// stalled session: reader blocked handing off, writer blocked mid-write
// ---------------------------------------------------------------------------

// agtStallWriteTimeout is how long a test server write may block before we
// conclude the agent stopped reading the socket.
const agtStallWriteTimeout = 250 * time.Millisecond

type agtStalledSession struct {
	conn    *net.TCPConn
	done    <-chan error
	cancel  context.CancelFunc
	release func()
}

// agtStallSession drives a live session into a fully stalled state:
//   - the writer goroutine is blocked mid-write on an oversized trap, because
//     the test server stops reading after the join,
//   - the session loop is parked while reporting that forwarded trap,
//   - msgCh (cap 100) is full, so the reader goroutine is blocked handing its
//     next message to the session loop instead of watching the socket.
func agtStallSession(t *testing.T, logs *agtLogSink, _ int) *agtStalledSession {
	t.Helper()

	s := &agtStalledSession{}
	hit, release := logs.gateOn("spooled snmp trap")
	s.release = release

	ln := agtListen(t)
	traps := make(chan *pb.SnmpTrap, 1)
	traps <- agtTrap("10.0.0.1", 2<<20)

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	t.Cleanup(func() {
		cancel()
		release()
	})
	done := make(chan error, 1)
	go func() { done <- runSession(ctx, agtURL(ln), "token", traps) }()
	s.done = done

	conn, _ := agtAccept(t, ln)
	s.conn = conn
	_ = conn.SetReadBuffer(4096)
	select {
	case <-hit:
	case <-time.After(15 * time.Second):
		cancel()
		release()
		t.Fatalf("trap was never forwarded\nlogged:\n%s", logs.dump())
	}

	filler := agtFillerFrame(8 << 10)
	stalled := false
	for range 4000 {
		_ = conn.SetWriteDeadline(time.Now().Add(agtStallWriteTimeout))
		if _, err := conn.Write(filler); err != nil {
			stalled = true
			break
		}
	}
	_ = conn.SetWriteDeadline(time.Time{})
	if !stalled {
		cancel()
		release()
		t.Fatal("agent kept reading the socket; msgCh never filled")
	}
	return s
}

func TestAgtRunSessionReaderStopsWhileHandingOffMessage(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	s := agtStallSession(t, logs, 0)
	s.cancel()  // the reader is blocked on the hand-off: it must exit on cancel
	s.release() // let the session loop observe cancellation and return

	err := <-s.done
	if err != nil && strings.Contains(err.Error(), "read:") {
		t.Fatalf("runSession error = %v; the blocked reader should exit on session cancel, not report a read error", err)
	}
}

func TestAgtRunSessionReportsWriteError(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	// Resetting the connection fails the blocked writer while the blocked reader
	// stays off the socket, so the session loop can report the write error. It
	// still picks at random between that error, the cancelled session context
	// the writer sets right after, and the queued inbound messages, so retry
	// until the write error is the one that wins.
	const attempts = 40
	var lastErr error
	for attempt := range attempts {
		s := agtStallSession(t, logs, attempt)
		agtReset(s.conn)
		s.release()

		select {
		case lastErr = <-s.done:
		case <-time.After(30 * time.Second):
			s.cancel()
			t.Fatal("runSession did not return after the connection was reset")
		}
		s.cancel()

		if lastErr == nil {
			t.Fatal("runSession returned nil after the connection was reset")
		}
		if strings.Contains(lastErr.Error(), "write:") {
			t.Logf("writer error reached the session loop on attempt %d", attempt+1)
			// runAgent logs the returned error; the writer must not log it
			// a second time.
			if logs.has("websocket write") {
				t.Errorf("writer logged the failure runAgent already reports\nlogged:\n%s", logs.dump())
			}
			return
		}
	}
	t.Fatalf("session loop never reported the writer error in %d attempts; last error: %v", attempts, lastErr)
}

// ---------------------------------------------------------------------------
// reconnect loop
// ---------------------------------------------------------------------------

func TestAgtRunAgentResetsBackoffAfterLongSession(t *testing.T) {
	logs := agtCaptureLogs(t)

	origThreshold, origRetry := successfulConnectionThreshold, initialRetryDelay
	defer func() {
		successfulConnectionThreshold = origThreshold
		initialRetryDelay = origRetry
	}()
	successfulConnectionThreshold = time.Nanosecond // every session counts as stable
	initialRetryDelay = 20 * time.Millisecond

	ln := agtListen(t)
	connected := make(chan time.Time, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case connected <- time.Now():
			default:
			}
			agtReset(c.(*net.TCPConn))
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() {
		runAgent(ctx, agtURL(ln), "token", nil)
		close(agentDone)
	}()

	const want = 6
	stamps := make([]time.Time, 0, want)
	for len(stamps) < want {
		select {
		case ts := <-connected:
			stamps = append(stamps, ts)
		case <-time.After(15 * time.Second):
			cancel()
			<-agentDone
			t.Fatalf("only %d of %d reconnects happened", len(stamps), want)
		}
	}
	cancel()
	<-agentDone

	// With the backoff reset every gap stays near initialRetryDelay; without it
	// the gaps would double (20ms, 40ms, 80ms, 160ms, ...).
	for i := 1; i < len(stamps); i++ {
		if gap := stamps[i].Sub(stamps[i-1]); gap > 130*time.Millisecond {
			t.Fatalf("reconnect gap %d = %v, want the backoff to stay reset near %v", i, gap, initialRetryDelay)
		}
	}
	if !logs.has("resetting reconnect backoff after successful session") {
		t.Errorf("expected the backoff reset to be reported\nlogged:\n%s", logs.dump())
	}
	if !logs.has("agent disconnected") {
		t.Errorf("transport disconnect was not logged\\n%s", logs.dump())
	}
}

func TestAgtRunAgentStopsWhenCancelledDuringSession(t *testing.T) {
	logs := agtCaptureLogs(t)

	origRetry := initialRetryDelay
	defer func() { initialRetryDelay = origRetry }()
	initialRetryDelay = time.Hour // any retry sleep would hang the test

	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		cancel() // cancelled while the session is still connecting
		agtReset(c.(*net.TCPConn))
	}()

	agentDone := make(chan struct{})
	go func() {
		runAgent(ctx, agtURL(ln), "token", nil)
		close(agentDone)
	}()

	select {
	case <-agentDone:
	case <-time.After(15 * time.Second):
		t.Fatal("runAgent kept retrying after its context was cancelled")
	}
	if logs.has("reconnecting delay=") {
		t.Errorf("runAgent scheduled a reconnect despite the cancelled context\nlogged:\n%s", logs.dump())
	}
}

func TestAgtRunAgentReconnectsImmediatelyAfterRestart(t *testing.T) {
	logs := agtCaptureLogs(t)
	agtSilenceHeartbeats(t)

	origThreshold, origRetry := successfulConnectionThreshold, initialRetryDelay
	defer func() {
		successfulConnectionThreshold = origThreshold
		initialRetryDelay = origRetry
	}()
	successfulConnectionThreshold = time.Hour // only the restart branch may reset
	initialRetryDelay = 3 * time.Second       // a backoff sleep would be obvious

	ln := agtListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() {
		runAgent(ctx, agtURL(ln), "token", nil)
		close(agentDone)
	}()

	conn, topic := agtAccept(t, ln)
	agtSendEvent(t, conn, topic, "restart", json.RawMessage(`{}`))
	restarted := time.Now()

	conn2, _ := agtAccept(t, ln)
	elapsed := time.Since(restarted)
	cancel()
	<-agentDone
	_ = conn2.Close()

	if elapsed >= initialRetryDelay {
		t.Fatalf("reconnect took %v, want an immediate retry well under %v", elapsed, initialRetryDelay)
	}
	if !logs.has("restart requested, reconnecting immediately") {
		t.Errorf("expected the immediate reconnect to be reported\nlogged:\n%s", logs.dump())
	}
}

// ---------------------------------------------------------------------------
// backoff arithmetic
// ---------------------------------------------------------------------------

func TestAgtRetryCeilingEdgeCases(t *testing.T) {
	origRetry, origMax := initialRetryDelay, maxRetryDelay
	defer func() { initialRetryDelay, maxRetryDelay = origRetry, origMax }()
	initialRetryDelay = time.Second
	maxRetryDelay = time.Minute

	for _, current := range []time.Duration{0, -time.Second} {
		if got := retryCeiling(current); got != 2*time.Second {
			t.Errorf("retryCeiling(%v) = %v, want 2s (normalized then doubled)", current, got)
		}
	}
	if got := retryCeiling(time.Nanosecond); got != 2*time.Nanosecond {
		t.Errorf("retryCeiling(1ns) = %v, want exactly 2ns", got)
	}
}

func TestPropAgtRetryCeiling(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		current := time.Duration(rapid.Int64Range(int64(-time.Second), int64(60*time.Second)).Draw(t, "current"))

		// retryCeiling normalizes a non-positive delay to initialRetryDelay,
		// doubles it and caps it at maxRetryDelay.
		base := current
		if base <= 0 {
			base = initialRetryDelay
		}
		want := base * 2
		if want > maxRetryDelay {
			want = maxRetryDelay
		}

		if got := retryCeiling(current); got != want {
			t.Fatalf("retryCeiling(%v) = %v, want exactly %v", current, got, want)
		}
	})
}

func TestPropAgtDecodeBinaryPayload(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		count := rapid.IntRange(0, 4).Draw(t, "jobs")
		id := rapid.StringMatching(`[a-zA-Z0-9_-]{0,16}`)
		list := &pb.AgentJobList{}
		for i := range count {
			list.Jobs = append(list.Jobs, &pb.AgentJob{
				JobId:    id.Draw(t, fmt.Sprintf("job_id_%d", i)),
				DeviceId: id.Draw(t, fmt.Sprintf("device_id_%d", i)),
			})
		}

		bin, err := proto.Marshal(list)
		if err != nil {
			t.Fatalf("marshal job list: %v", err)
		}
		payload, err := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString(bin)})
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}

		var got pb.AgentJobList
		if !decodeBinaryPayload("jobs", payload, &got) {
			t.Fatalf("decodeBinaryPayload rejected a well-formed payload for %v", list)
		}
		if !proto.Equal(list, &got) {
			t.Fatalf("decoded %v, want %v", &got, list)
		}

		// Anything outside the base64 alphabet must be rejected, not panic.
		junk := rapid.SliceOfN(rapid.SampledFrom([]byte("!@#$%^&*()~ ")), 1, 8).Draw(t, "junk")
		bad, err := json.Marshal(map[string]string{"binary": string(junk)})
		if err != nil {
			t.Fatalf("marshal junk payload: %v", err)
		}
		var out pb.AgentJobList
		if decodeBinaryPayload("jobs", bad, &out) {
			t.Fatalf("decodeBinaryPayload accepted %q as base64", junk)
		}
	})
}

// Jobs for the same device target must never run concurrently within a
// protocol family; jobs for different targets — or different protocol families
// on the same target — stay parallel.
func TestJobsForSameTargetSerialize(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })

	t.Run("same pool", func(t *testing.T) {
		conn := tpTNewFakeICMPConn()
		tpTUseFakeICMPConn(t, conn)

		pools := testPools(t)
		out := testQueue()
		job := func(id string) *pb.AgentJob {
			return &pb.AgentJob{
				JobId:         id,
				JobType:       pb.JobType_PING,
				DeviceId:      id,
				SnmpDevice:    &pb.SnmpDevice{Ip: "10.0.0.1"},
				PingTimeoutMs: 1000,
			}
		}
		dispatchJob(context.Background(), job("p1"), pools, out)
		sent := tpTWaitSent(t, conn, 1)
		peTInjectEchoReply(t, conn, sent[0].pkt)

		dispatchJob(context.Background(), job("p2"), pools, out)
		if got := tpTWaitSent(t, conn, 1); len(got) != 1 {
			t.Fatalf("second job for the same target transmitted %d packets after the first", len(got)-1)
		}
		time.Sleep(100 * time.Millisecond)
		if got := tpTWaitSent(t, conn, 1); len(got) != 1 {
			t.Fatal("second job for the same target transmitted concurrently with the first")
		}

		// The gate holds the first job until its full round completes; inject
		// replies as its remaining probes are transmitted.
		for i := 1; i < 3; i++ {
			s := tpTWaitSent(t, conn, i+1)
			peTInjectEchoReply(t, conn, s[i].pkt)
		}

		_ = wantResult[*pb.MonitoringCheck](t, out, "monitoring_check", 3*time.Second)

		// The gate has now released the second round; answer its probes too.
		for i := range 3 {
			sent := tpTWaitSent(t, conn, 4+i)
			peTInjectEchoReply(t, conn, sent[3+i].pkt)
		}
		_ = wantResult[*pb.MonitoringCheck](t, out, "monitoring_check", 3*time.Second)
	})

	t.Run("mikrotik is not gated behind snmp", func(t *testing.T) {
		origDial := mikrotikDial
		origSnmp := snmpDial
		defer func() { mikrotikDial = origDial; snmpDial = origSnmp }()

		release := make(chan struct{})
		var releaseOnce sync.Once
		defer releaseOnce.Do(func() { close(release) })
		mikrotikStarted := make(chan struct{})
		snmpStarted := make(chan struct{})
		mikrotikDial = func(_ context.Context, ip string, port uint32, username, password string, useSSL bool) (*mikrotikClient, error) {
			close(mikrotikStarted)
			<-release
			return nil, fmt.Errorf("not reachable")
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			close(snmpStarted)
			return &mockSnmpQuerier{
				getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					return &gosnmp.SnmpPacket{}, nil
				},
			}, func() {}, nil
		}

		pools := testPools(t)
		out := testQueue()
		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:          "mt-1",
			JobType:        pb.JobType_MIKROTIK,
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
		}, pools, out)
		<-mikrotikStarted
		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:      "disc-1",
			JobType:    pb.JobType_DISCOVER,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}, pools, out)

		// RouterOS API and SNMP are different protocols on different pools: a
		// hung RouterOS call must not pin an SNMP poll to the same device.
		select {
		case <-snmpStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("SNMP job waited on the MikroTik job's gate")
		}
		// Stronger than just starting: the SNMP result must arrive while the
		// MikroTik job is still parked on release.
		_ = wantResult[*pb.SnmpResult](t, out, "result", 2*time.Second)
		releaseOnce.Do(func() { close(release) })
		_ = wantResult[*pb.MikrotikResult](t, out, "mikrotik_result", 2*time.Second)
	})

	t.Run("ping is not gated behind snmp", func(t *testing.T) {
		origDial := snmpDial
		defer func() { snmpDial = origDial }()
		conn := tpTNewFakeICMPConn()
		tpTUseFakeICMPConn(t, conn)

		release := make(chan struct{})
		var releaseOnce sync.Once
		defer releaseOnce.Do(func() { close(release) })
		snmpStarted := make(chan struct{})
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			close(snmpStarted)
			<-release
			return &mockSnmpQuerier{
				getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					return &gosnmp.SnmpPacket{}, nil
				},
			}, func() {}, nil
		}

		pools := testPools(t)
		out := testQueue()
		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:      "disc-1",
			JobType:    pb.JobType_DISCOVER,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}, pools, out)
		<-snmpStarted
		dispatchJob(context.Background(), &pb.AgentJob{
			JobId:         "ping-1",
			JobType:       pb.JobType_PING,
			DeviceId:      "isolated-ping",
			SnmpDevice:    &pb.SnmpDevice{Ip: "10.0.0.1"},
			PingTimeoutMs: 1000,
		}, pools, out)

		// Answer each probe as it is transmitted. The ping completes while
		// the SNMP walk remains parked.
		for i := range 3 {
			s := tpTWaitSent(t, conn, i+1)
			peTInjectEchoReply(t, conn, s[i].pkt)
		}
		_ = wantResult[*pb.MonitoringCheck](t, out, "monitoring_check", 3*time.Second)
		releaseOnce.Do(func() { close(release) })
		_ = wantResult[*pb.SnmpResult](t, out, "result", 2*time.Second)
	})

	t.Run("different targets stay parallel", func(t *testing.T) {
		conn := tpTNewFakeICMPConn()
		tpTUseFakeICMPConn(t, conn)

		pools := testPools(t)
		out := testQueue()
		ips := []string{"10.0.0.1", "10.0.0.2"}
		for i, ip := range ips {
			dispatchJob(context.Background(), &pb.AgentJob{
				JobId:         fmt.Sprintf("p%d", i),
				JobType:       pb.JobType_PING,
				DeviceId:      fmt.Sprintf("parallel-p%d", i),
				SnmpDevice:    &pb.SnmpDevice{Ip: ip},
				PingTimeoutMs: 1000,
			}, pools, out)
		}

		// Answer probes as they are transmitted; both independent targets
		// interleave on the shared socket before either round finishes.
		for i := range 6 {
			sent := tpTWaitSent(t, conn, i+1)
			peTInjectEchoReply(t, conn, sent[i].pkt)
		}
		for range 2 {
			_ = wantResult[*pb.MonitoringCheck](t, out, "monitoring_check", 3*time.Second)
		}
	})
}

// A task the session cancelled before a worker picked it up must unwind
// without executing: the worker still runs the task's bookkeeping (done,
// gate release) but skips execute.
func TestQueuedJobSkipsAfterSessionEnds(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })
	origDial := snmpDial
	defer func() { snmpDial = origDial }()
	firstStarted := make(chan struct{}, 4)
	release := make(chan struct{})
	var ranFor []string
	var mu sync.Mutex
	snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
		mu.Lock()
		ranFor = append(ranFor, job.SnmpDevice.Ip)
		mu.Unlock()
		select {
		case firstStarted <- struct{}{}:
		default:
		}
		<-release
		return nil, func() {}, errors.New("released")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:    newWorkerPool(1),
		targets: &targetGates{},
		notices: make(chan outbound, 8),
	}
	defer pools.snmp.stop()
	out := testQueue()

	// The first discovery occupies the single SNMP worker until release
	// closes.
	submitJob(ctx, &pb.AgentJob{
		JobId:      "held",
		JobType:    pb.JobType_DISCOVER,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}, pools, out, func() {}, false, time.Time{})
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first discovery never ran")
	}

	// The second job must be enqueued (not just submitted) before its
	// session ends, so the cancelled task is what the freed worker picks up.
	// Same-package access: watch the queue depth until the submit lands.
	sess2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	submitJob(sess2, &pb.AgentJob{
		JobId:      "queued",
		JobType:    pb.JobType_DISCOVER,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.2"},
	}, pools, out, func() { close(done2) }, false, time.Time{})
	deadline := time.Now().Add(2 * time.Second)
	for len(pools.snmp.tasks) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("queued discovery never reached the pool queue")
		}
		runtime.Gosched()
	}
	cancel2()
	close(release)

	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled queued job never ran its bookkeeping")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, ip := range ranFor {
		if ip == "10.0.0.2" {
			t.Fatal("cancelled queued job executed")
		}
	}
}

// Reserved and general results share one byte budget: a full spool drops
// the newest result regardless of lane, and freed capacity admits the next
// discovery result.
func TestResultQueueDiscoverySharesByteBudget(t *testing.T) {
	pingResult := &pb.MonitoringCheck{DeviceId: "d", Status: "success"}
	discResult := &pb.SnmpResult{JobType: pb.JobType_DISCOVER}
	ping, ok := encodeOutbound("monitoring_check", pingResult, "ping")
	if !ok {
		t.Fatal("encode ping result")
	}
	out := newResultQueueForAgentBytes(context.Background(), int64(ping.wireSize()))

	sendResult(context.Background(), out, "monitoring_check", pingResult, "ping")
	// The budget is spent: a discovery result drops like any other result.
	sendResult(context.Background(), out, "result", discResult, "d1")
	if got := len(out.items); got != 1 {
		t.Fatalf("queued results = %d, want 1", got)
	}

	// Freeing capacity admits the discovery result.
	out.ack(<-out.items)
	sendResult(context.Background(), out, "result", discResult, "d1")
	if got := len(out.items); got != 1 {
		t.Fatalf("queued results = %d, want 1 after freeing the budget", got)
	}
}

// A result requeued after a server rejection is charged again on re-entry,
// and ack releases exactly that charge, not the charge of another in-flight
// result.
func TestResultQueueRequeuedResultReleasesOnAck(t *testing.T) {
	out := newResultQueueForAgentBytes(context.Background(), 1<<10)
	discResult := &pb.SnmpResult{JobType: pb.JobType_DISCOVER}

	sendResult(context.Background(), out, "result", discResult, "d1")
	sendResult(context.Background(), out, "result", discResult, "d2")

	// Deliver d1: its charge is acked. When the server then rejects d1 and
	// handleResultReply requeues it, the re-entry charges the budget again.
	d1 := <-out.items
	out.ack(d1)
	d1.attempts++
	if !out.enqueue(d1) {
		t.Fatal("requeue of rejected result dropped on an open budget")
	}

	// Drain to the requeued item and ack it: it must release the charge it
	// actually holds while d2 stays in flight.
	d2 := <-out.items
	requeued := <-out.items
	out.ack(requeued)

	if got, want := out.byteUsage.Load(), int64(d2.wireSize()); got != want {
		t.Fatalf("byte usage after ack = %d, want %d (d2 still in flight)", got, want)
	}
}

func TestJobTargetKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		job  *pb.AgentJob
		want string
	}{
		{"snmp ip", &pb.AgentJob{JobId: "j1", SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"}}, "10.0.0.1"},
		{"mikrotik ip", &pb.AgentJob{JobId: "j2", MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.2"}}, "10.0.0.2"},
		{"snmp ip wins over mikrotik", &pb.AgentJob{
			JobId:          "j3",
			SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.3"},
			MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.4"},
		}, "10.0.0.3"},
		{"device id fallback", &pb.AgentJob{JobId: "j4", DeviceId: "dev-9"}, "device:dev-9"},
		{"job id fallback", &pb.AgentJob{JobId: "j5"}, "job:j5"},
		{"empty snmp ip falls through", &pb.AgentJob{
			JobId:      "j6",
			DeviceId:   "dev-6",
			SnmpDevice: &pb.SnmpDevice{},
		}, "device:dev-6"},
		{"ping gets its own namespace", &pb.AgentJob{
			JobId:      "j7",
			JobType:    pb.JobType_PING,
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}, "ping:10.0.0.1"},
		{"ping namespace applies to fallbacks", &pb.AgentJob{
			JobId:    "j8",
			JobType:  pb.JobType_PING,
			DeviceId: "dev-8",
		}, "ping:device:dev-8"},
		{"credential probe keys on candidate ip", &pb.AgentJob{
			JobId:   "j9",
			JobType: pb.JobType_CREDENTIAL_PROBE,
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{{Ip: "10.0.0.5"}, {Ip: "10.0.0.5"}},
			},
		}, "10.0.0.5"},
		{"credential probe without candidates falls through", &pb.AgentJob{
			JobId:           "j10",
			JobType:         pb.JobType_CREDENTIAL_PROBE,
			DeviceId:        "dev-10",
			CredentialProbe: &pb.CredentialProbe{},
		}, "device:dev-10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jobTargetKey(tc.job); got != tc.want {
				t.Fatalf("jobTargetKey = %q, want %q", got, tc.want)
			}
		})
	}
}

// A job cancelled while waiting on a busy target gate must unwind without
// executing or leaking the gate.
func TestJobCancelledWhileGated(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })
	conn := tpTNewFakeICMPConn()
	tpTUseFakeICMPConn(t, conn)

	pools := testPools(t)
	release := pools.targets.acquire(context.Background(), "ping:10.0.0.1")
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	if !submitJob(ctx, &pb.AgentJob{
		JobId:      "gated-cancel",
		JobType:    pb.JobType_PING,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
	}, pools, testQueue(), func() { close(done) }, false, time.Time{}) {
		t.Fatal("pool rejected gated job")
	}
	// Give the worker a moment to reach the gate, then cancel.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled gated job did not complete bookkeeping")
	}
}

// The wait=true path acquires the device gate in the caller's goroutine:
// a cancelled context unwinds with done() and no gate held.
func TestSubmitJobWaitAcquireCancel(t *testing.T) {
	pools := testPools(t)
	releaseGate := pools.targets.acquire(context.Background(), "ping:10.0.0.7")
	defer releaseGate()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	ok := submitJob(ctx, &pb.AgentJob{
		JobId:      "wait-cancel",
		JobType:    pb.JobType_PING,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.7"},
	}, pools, testQueue(), func() { close(done) }, true, time.Time{})
	if ok {
		t.Fatal("submitJob accepted a job whose ctx was already cancelled")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("done never ran")
	}
}

// A wait=true submit onto a closed pool must report the rejection and free
// the gate it took — otherwise the device is blocked for the session.
func TestSubmitJobWaitPoolRejectionFreesGate(t *testing.T) {
	pool := newWorkerPool(1)
	pool.stop()
	pools := &jobPools{
		ping:    pool,
		targets: &targetGates{},
		notices: make(chan outbound, 8),
	}
	done := make(chan struct{})
	job := &pb.AgentJob{
		JobId:      "wait-reject",
		JobType:    pb.JobType_PING,
		DeviceId:   "device-r",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.8"},
	}
	if submitJob(context.Background(), job, pools, testQueue(), func() { close(done) }, true, time.Time{}) {
		t.Fatal("submitJob accepted onto a stopped pool")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("done never ran after rejection")
	}
	gateCtx, gateCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer gateCancel()
	r := pools.targets.acquire(gateCtx, jobTargetKey(job))
	if r == nil {
		t.Fatal("rejection leaked the device gate")
	}
	r()
}

// The dispatch wrapper owns the "run" count: before issue 5168 the SNMP,
// credential and UBNT executors also called recordJobRun on entry, so every
// one of those jobs added two to the job summary and halved the apparent
// failure rate.
func TestSubmitJobCountsOneRunPerPoll(t *testing.T) {
	origDial := snmpDial
	defer func() { snmpDial = origDial }()
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				variables := make([]gosnmp.SnmpPDU, 0, len(oids))
				for _, oid := range oids {
					variables = append(variables, gosnmp.SnmpPDU{
						Name: oid, Type: gosnmp.Integer, Value: 1,
					})
				}
				return &gosnmp.SnmpPacket{Variables: variables}, nil
			},
		}, func() {}, nil
	}

	pools := testPools(t)
	done := make(chan struct{})
	before := jobSummary.run.Load()
	if !submitJob(context.Background(), &pb.AgentJob{
		JobId:      "counted-poll",
		JobType:    pb.JobType_POLL,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.9", Port: 161},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_GET, Oids: []string{"1.3.6.1.2.1.1.3.0"}},
		},
	}, pools, testQueue(), func() { close(done) }, true, time.Time{}) {
		t.Fatal("submitJob refused the poll")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("poll job never finished")
	}
	if got := jobSummary.run.Load() - before; got != 1 {
		t.Fatalf("jobSummary.run advanced %d for one poll, want 1", got)
	}
}

// A finished job must release its device gate, or every later job for that
// device blocks forever. Two sequential pings against the same target both
// run.
func TestSequentialJobsOnSameTargetBothRun(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })
	conn := tpTNewFakeICMPConn()
	tpTUseFakeICMPConn(t, conn)

	pools := testPools(t)
	sent := 0
	for _, id := range []string{"first", "second"} {
		done := make(chan struct{})
		out := testQueue()
		submitJob(context.Background(), &pb.AgentJob{
			JobId:         "seq-" + id,
			JobType:       pb.JobType_PING,
			DeviceId:      "seq-" + id,
			SnmpDevice:    &pb.SnmpDevice{Ip: "10.0.0.9"},
			PingTimeoutMs: 1000,
		}, pools, out, func() { close(done) }, false, time.Time{})
		for range 3 {
			packets := tpTWaitSent(t, conn, sent+1)
			peTInjectEchoReply(t, conn, packets[sent].pkt)
			sent++
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("job %s never ran — the previous job's gate was never released", id)
		}
		_ = wantResult[*pb.MonitoringCheck](t, out, "monitoring_check", 3*time.Second)
	}
}

// Different job kinds on the same device must not serialize: a MikroTik API
// job waits behind no ping. One job per kind runs concurrently on the same
// target.
func TestDifferentKindsOnSameTargetRunConcurrently(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })

	pools := testPools(t)

	// Start a real engine ping, then submit a MikroTik job for the same
	// device: it must not block on the ping's protocol-specific gate.
	conn := tpTNewFakeICMPConn()
	tpTUseFakeICMPConn(t, conn)
	pingDone := make(chan struct{})
	pingOut := testQueue()

	submitJob(context.Background(), &pb.AgentJob{
		JobId:         "conc-ping",
		JobType:       pb.JobType_PING,
		DeviceId:      "conc-ping",
		SnmpDevice:    &pb.SnmpDevice{Ip: "10.0.0.10"},
		PingTimeoutMs: 1000,
	}, pools, pingOut, func() { close(pingDone) }, false, time.Time{})
	_ = tpTWaitSent(t, conn, 1)

	mikrotikRan := make(chan struct{})
	job := &pb.AgentJob{
		JobId:          "conc-mikrotik",
		JobType:        pb.JobType_MIKROTIK,
		MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.10", Username: "u"},
	}
	// The API dial is replaced by an instant failure so the test needs no
	// RouterOS device; reaching the dial is the assertion.
	origDial := mikrotikDial
	defer func() { mikrotikDial = origDial }()
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		close(mikrotikRan)
		return nil, errors.New("dial stubbed")
	}

	mikrotikDone := make(chan struct{})
	submitJob(context.Background(), job, pools, testQueue(), func() { close(mikrotikDone) }, false, time.Time{})
	select {
	case <-mikrotikRan:
	case <-time.After(2 * time.Second):
		t.Fatal("mikrotik job waited on the ping's gate; the kinds must not serialize")
	}
	// Let the coordinator finish before returning so it cannot race the
	// cleanup that restores the package vars above.
	select {
	case <-mikrotikDone:
	case <-time.After(2 * time.Second):
		t.Fatal("mikrotik job never completed")
	}
	select {
	case <-pingDone:
	case <-time.After(2 * time.Second):
		t.Fatal("isolation ping never completed")
	}
	_ = wantResult[*pb.MonitoringCheck](t, pingOut, "monitoring_check", 3*time.Second)
}

// TestHandleResultReplyRetriesRejectedResult covers the phx_reply error path:
// a server rejection requeues the result once, and a second rejection drops it
// instead of retrying forever.
func TestHandleResultReplyRetriesRejectedResult(t *testing.T) {
	logs := agtCaptureLogs(t)
	results := newResultQueue(4)
	s := &session{
		ctx:     context.Background(),
		topic:   "agent:test",
		results: results,
	}
	s.refCounter.Store(1)

	result := outbound{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}
	ref := "42"
	s.trackPendingFrame(ref, []outbound{result}, true)

	reply := channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"timeout"}}`),
	}
	s.handleResultReply(reply)

	if len(s.pending) != 0 {
		t.Fatal("rejected result still tracked as pending")
	}
	if _, ok := results.takeRetry(); ok {
		t.Fatal("rejected result went to the session retry lane, want a fresh spool slot")
	}
	select {
	case queued := <-results.items:
		if queued.attempts != 1 {
			t.Fatalf("requeued result attempts = %d, want 1", queued.attempts)
		}
		results.ack(queued)
	default:
		t.Fatal("rejected result was not requeued")
	}

	if strings.Contains(logs.dump(), "server rejected result twice, dropping") {
		t.Fatalf("first rejection was logged as a second rejection\n%s", logs.dump())
	}

	// A second rejection of the same result drops it.
	s.trackPendingFrame("43", []outbound{{event: "result", payload: result.payload, attempts: 1}}, true)
	ref2 := "43"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref2,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"timeout"}}`),
	})
	select {
	case <-results.items:
		t.Fatal("twice-rejected result was requeued again")
	default:
	}
	if !strings.Contains(logs.dump(), "server rejected result twice, dropping event=result reason=timeout count=1") {
		t.Fatalf("twice-rejected result drop was not logged with its exact count\n%s", logs.dump())
	}
}

// A pending entry recorded without the batch slice (a single send) falls
// back to its lone result when the server rejects the frame.
func TestHandleResultReplyFallsBackToPendingResult(t *testing.T) {
	results := newResultQueue(4)
	s := &session{
		ctx:     context.Background(),
		topic:   "agent:test",
		results: results,
	}
	res := outbound{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}
	ref := "9"
	s.pending = map[string]pendingResult{ref: {result: res}}

	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"timeout"}}`),
	})

	select {
	case queued := <-results.items:
		if queued.event != "result" || queued.attempts != 1 {
			t.Fatalf("requeued result = %+v, want the pending result retried once", queued)
		}
		results.ack(queued)
	default:
		t.Fatal("rejected single result was not requeued")
	}
}

// TestHandleResultReplyIgnoresUnrelatedReplies covers ok replies and refs the
// session never sent (e.g. the channel heartbeat).
func TestHandleResultReplyIgnoresUnrelatedReplies(t *testing.T) {
	results := newResultQueue(4)
	s := &session{
		ctx:     context.Background(),
		topic:   "agent:test",
		results: results,
	}
	s.refCounter.Store(1)

	result := outbound{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}
	s.trackPendingFrame("7", []outbound{result}, true)

	// An ok reply clears the pending entry without requeueing.
	ref := "7"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"ok","response":{}}`),
	})
	if len(s.pending) != 0 {
		t.Fatal("ok reply left a pending entry")
	}
	select {
	case <-results.items:
		t.Fatal("ok reply requeued the result")
	default:
	}

	// Unknown refs (heartbeat replies) are ignored.
	unknown := "99"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &unknown,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"crashed"}}`),
	})
	select {
	case <-results.items:
		t.Fatal("reply for an unknown ref requeued a result")
	default:
	}
}

// TestPrunePendingDropsStaleEntries covers the TTL sweep: the heartbeat-tick
// prune drops a pending result older than pendingReplyTTL while leaving a
// fresh entry in place.
func TestPrunePendingDropsStaleEntries(t *testing.T) {
	s := &session{pending: map[string]pendingResult{}}
	s.pending["stale"] = pendingResult{
		result: outbound{event: "result"},
		sentAt: time.Now().Add(-2 * pendingReplyTTL),
	}
	s.trackPendingFrame("fresh", []outbound{{event: "result"}}, true)

	// Tracking alone no longer prunes: the sweep runs on the channel
	// heartbeat tick, exercised directly here.
	s.prunePending()

	if _, ok := s.pending["stale"]; ok {
		t.Fatal("stale pending entry survived the prune")
	}
	if _, ok := s.pending["fresh"]; !ok {
		t.Fatal("fresh pending entry was pruned")
	}
}

// TestHandleResultReplyEdgeCases covers the early returns: a reply with no
// ref, an unparseable payload, and an error reply with no reason field.
func TestHandleResultReplyEdgeCases(t *testing.T) {
	results := newResultQueue(4)
	s := &session{
		ctx:     context.Background(),
		topic:   "agent:test",
		results: results,
	}

	// No ref: nothing to correlate, ignored.
	s.handleResultReply(channelMsg{Topic: "agent:test", Event: "phx_reply"})

	// Unparseable payload: the pending entry is cleared, nothing requeued.
	s.trackPendingFrame("9", []outbound{{event: "result", payload: json.RawMessage(`{}`)}}, true)
	ref := "9"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(`not json`),
	})
	if len(s.pending) != 0 {
		t.Fatal("unparseable reply left a pending entry")
	}
	select {
	case <-results.items:
		t.Fatal("unparseable reply requeued a result")
	default:
	}

	// A V2 reply carries status outside the payload; malformed response JSON
	// takes the same ignore path.
	s.trackPendingFrame("9v2", []outbound{{event: "result", payload: json.RawMessage(`{}`)}}, true)
	refV2 := "9v2"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &refV2,
		Status:  "error",
		Payload: json.RawMessage(`{"reason":`),
	})
	if len(s.pending) != 0 {
		t.Fatal("unparseable V2 reply left a pending entry")
	}
	select {
	case <-results.items:
		t.Fatal("unparseable V2 reply requeued a result")
	default:
	}

	// Error status with an empty reason: retried once, reason falls back to
	// the status string.
	s.trackPendingFrame("10", []outbound{{event: "result", payload: json.RawMessage(`{}`)}}, true)
	ref2 := "10"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref2,
		Payload: json.RawMessage(`{"status":"error","response":{}}`),
	})
	select {
	case queued := <-results.items:
		if queued.attempts != 1 {
			t.Fatalf("requeued result attempts = %d, want 1", queued.attempts)
		}
		results.ack(queued)
	default:
		t.Fatal("reason-less error reply was not retried")
	}
}

// TestHandleResultReplyDropsRetryWhenSpoolFull covers the loud drop when the
// retry cannot re-enter a full result queue.
func TestHandleResultReplyDropsRetryWhenSpoolFull(t *testing.T) {
	results := newResultQueueForAgentBytes(context.Background(), 2)
	if !results.enqueue(outbound{event: "filler", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to fill the result queue")
	}
	s := &session{
		ctx:     context.Background(),
		topic:   "agent:test",
		results: results,
	}

	s.trackPendingFrame("11", []outbound{{event: "result", payload: json.RawMessage(`{}`)}}, true)
	ref := "11"
	s.handleResultReply(channelMsg{
		Topic:   "agent:test",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"too large"}}`),
	})
	if len(s.pending) != 0 {
		t.Fatal("dropped retry left a pending entry")
	}
	if len(results.items) != 1 {
		t.Fatalf("result queue holds %d items, want just the filler", len(results.items))
	}
}

// TestSessionLoopDispatchesResultReply covers the phx_reply branch of the
// session loop: a rejection reply requeues the result for redelivery.
func TestSessionLoopDispatchesResultReply(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueue(4)
	msgCh := make(chan channelMsg, 1)
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		topic:      "agent:test",
		msgCh:      msgCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}

	s.trackPendingFrame("5", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}}, true)
	reply, _ := json.Marshal(map[string]any{
		"topic":   "agent:test",
		"event":   "phx_reply",
		"ref":     "5",
		"payload": map[string]any{"status": "error", "response": map[string]string{"reason": "too large"}},
	})
	msgCh <- legacyChannelMessage(t, reply)

	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()

	select {
	case queued := <-results.items:
		if queued.attempts != 1 {
			t.Fatalf("requeued result attempts = %d, want 1", queued.attempts)
		}
		results.ack(queued)
	case <-time.After(2 * time.Second):
		t.Fatal("session loop did not requeue the rejected result")
	}
	cancel()
	if err := <-done; !errors.Is(err, errSessionCancelled) {
		t.Fatalf("session loop returned %v after session cancellation", err)
	}
}

// A "Message too large" rejection is deterministic — re-sending the same
// marshalled bytes can only be rejected again — so the result is dropped
// instead of requeued.
func TestSessionLoopRoutesPhoenixTopicReplies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	results := newResultQueue(4)
	msgCh := make(chan channelMsg, 1)
	s := &session{
		ctx:        ctx,
		cancel:     cancel,
		topic:      "agent:test",
		msgCh:      msgCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}
	ref := "phoenix-ref"
	s.trackPendingFrame(ref, []outbound{{
		event: "result", payload: json.RawMessage(`{"binary":"e30="}`),
	}}, true)
	msgCh <- channelMsg{
		Topic:   "phoenix",
		Event:   "phx_reply",
		Ref:     &ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"transient"}}`),
	}

	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	select {
	case queued := <-results.items:
		if queued.attempts != 1 {
			t.Fatalf("Phoenix-topic rejection retry attempts = %d, want 1", queued.attempts)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Phoenix-topic reply was not routed to pending result handling")
	}
	cancel()
	if err := <-done; !errors.Is(err, errSessionCancelled) {
		t.Fatalf("session loop returned %v after cancellation", err)
	}
}

func TestHandleResultReplyDropsOversizedResult(t *testing.T) {
	results := newResultQueue(4)
	s := &session{results: results}

	s.trackPendingFrame("5", []outbound{{event: "result", payload: json.RawMessage(`{"binary":"e30="}`)}}, true)
	payload, _ := json.Marshal(map[string]any{
		"status":   "error",
		"response": map[string]string{"reason": "Message too large (max 10485760 bytes)"},
	})
	ref := "5"
	s.handleResultReply(channelMsg{Ref: &ref, Payload: payload})

	select {
	case queued := <-results.items:
		t.Fatalf("oversized result was requeued: %+v", queued)
	default:
	}
	if _, ok := s.pending["5"]; ok {
		t.Fatal("pending entry for ref 5 was not cleared")
	}
}

func TestDrainResults(t *testing.T) {
	newDrainableSession := func(t *testing.T, results *resultQueue) *session {
		t.Helper()
		pools := testPools(t)
		s := &session{
			results:   results,
			pools:     pools,
			scheduler: pools.scheduler,
		}
		return s
	}

	t.Run("empty spool drains immediately and stops acceptance", func(t *testing.T) {
		s := newDrainableSession(t, newResultQueue(4))

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if !s.drainResults(ctx) {
			t.Fatal("empty spool did not drain")
		}
		if !s.pools.stopAccepting.Load() {
			t.Fatal("drain did not stop job acceptance")
		}
	})

	t.Run("returns true once a sent result is acked", func(t *testing.T) {
		results := newResultQueue(4)
		s := newDrainableSession(t, results)

		if !results.enqueue(outbound{event: "result"}) {
			t.Fatal("enqueue failed")
		}
		// Simulate a sent-but-unacked result: the ring holds it until the
		// server's storage ack.
		inFlight := <-results.items
		inFlight.sequence = 1
		results.hold(inFlight)

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan bool, 1)
		go func() { done <- s.drainResults(ctx) }()

		select {
		case <-done:
			t.Fatal("drain finished while a sent result awaited its ack")
		case <-time.After(50 * time.Millisecond):
		}

		// The storage ack releases the held entry, and the drain sees it.
		results.ack(inFlight)

		select {
		case drained := <-done:
			if !drained {
				t.Fatal("drain returned false after the ack")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("drain did not observe the released ack")
		}
	})

	t.Run("waits for in-flight jobs before reporting drained", func(t *testing.T) {
		results := newResultQueue(4)
		s := newDrainableSession(t, results)

		release := make(chan struct{})
		if !s.pools.snmp.submit(context.Background(), func() {
			<-release
			// Simulate a sent-but-unacked result: the ring holds it until
			// the server's storage ack. Ring entries always carry their
			// spool charge, so admit before holding.
			held := outbound{event: "result", payload: json.RawMessage("{}")}
			if !results.admit(&held) {
				panic("admit failed")
			}
			held.sequence = 1
			results.hold(held)
		}) {
			t.Fatal("submit failed")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan bool, 1)
		go func() { done <- s.drainResults(ctx) }()
		select {
		case <-done:
			t.Fatal("drain finished while a job was still running")
		case <-time.After(50 * time.Millisecond):
		}

		// The job finishes and publishes; the drain must still wait for the
		// sent result to be acked.
		close(release)
		item := outbound{event: "result", sequence: 1}
		select {
		case <-done:
			t.Fatal("drain finished before the job's result was acked")
		case <-time.After(30 * time.Millisecond):
		}
		results.ack(item)
		select {
		case drained := <-done:
			if !drained {
				t.Fatal("drain returned false after the job finished")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("drain did not finish after the job completed")
		}
	})

	t.Run("marks the process poller for rebuild", func(t *testing.T) {
		t.Cleanup(func() { drainedSession.Store(nil) })
		results := newResultQueue(4)
		s := newDrainableSession(t, results)
		poller := &processPoller{}
		s.poller = poller

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if !s.drainResults(ctx) {
			t.Fatal("empty spool did not drain")
		}
		if !poller.drained.Load() {
			t.Fatal("drain did not mark the process poller for rebuild")
		}
	})

	t.Run("returns false when the context expires with slots held", func(t *testing.T) {
		results := newResultQueue(4)
		s := newDrainableSession(t, results)

		if !results.enqueue(outbound{event: "result"}) {
			t.Fatal("enqueue failed")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if s.drainResults(ctx) {
			t.Fatal("drain reported success with an undelivered result")
		}
	})
}

// A self-update whose exec fails after draining must not leave the session
// connected but refusing jobs: the drained session is ended so the reconnect
// rebuilds the scheduler and pools.
func TestAbortDrainedSessionEndsSession(t *testing.T) {
	t.Cleanup(func() { drainedSession.Store(nil) })
	pools := testPools(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:        ctx,
		cancel:     cancel,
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

	abortDrainedSession()
	if s.ctx.Err() == nil {
		t.Fatal("drained session was not cancelled after the update returned")
	}
	if err := s.sessionErr(); !errors.Is(err, errSelfUpdateAborted) {
		t.Fatalf("sessionErr = %v, want %v", err, errSelfUpdateAborted)
	}
	if drainedSession.Load() != nil {
		t.Fatal("drained session was not cleared")
	}
	// A second return (no drain this time) is a no-op.
	abortDrainedSession()
}

func TestPutFrameBufferDropsOversizedBuffers(t *testing.T) {
	small := new(bytes.Buffer)
	small.WriteString("heartbeat")
	putFrameBuffer(small)
	if small.Len() != 0 {
		t.Fatal("small buffer was not reset for reuse")
	}

	big := bytes.NewBuffer(make([]byte, 0, 2*maxPooledFrameBuffer))
	big.WriteString("discovery")
	putFrameBuffer(big)
	// An oversized buffer is left untouched for the GC instead of being
	// reset and pooled.
	if big.Len() == 0 {
		t.Fatal("oversized buffer was reset and pooled")
	}
}

func TestHandleMessageRefusesJobsDuringDrain(t *testing.T) {
	for _, event := range []string{"jobs", "check_jobs", "discovery_job"} {
		t.Run(event, func(t *testing.T) {
			pools := testPools(t)
			pools.stopAccepting.Store(true)
			out := testQueue()

			var payload json.RawMessage
			if event == "check_jobs" {
				list := &pb.CheckList{Checks: []*pb.Check{{Id: "c1", CheckType: "tcp"}}}
				bin, _ := proto.Marshal(list)
				payload, _ = json.Marshal(map[string]string{
					"binary": base64.StdEncoding.EncodeToString(bin),
				})
			} else {
				payload = makeJobPayload(&pb.AgentJob{
					JobId:           "poll:device-1",
					JobType:         pb.JobType_POLL,
					IntervalSeconds: 60,
				})
			}

			end, err := handleMessage(context.Background(),
				channelMsg{Topic: "agent:test", Event: event, Payload: payload},
				"agent:test", pools, out)
			if end || err != nil {
				t.Fatalf("handleMessage = (%v, %v), want (false, nil)", end, err)
			}
			if len(pools.scheduler.jobs) != 0 || len(pools.scheduler.checks) != 0 {
				t.Fatal("draining session retained scheduled work")
			}
		})
	}
}

func TestLocalVantagePoint(t *testing.T) {
	upIface := net.Interface{Name: "eth0", Flags: net.FlagUp}
	downIface := net.Interface{Name: "eth1", Flags: 0}
	loopIface := net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}

	t.Run("filters and dedupes interface addresses", func(t *testing.T) {
		origIfaces, origAddrs := netInterfaces, interfaceAddrs
		defer func() { netInterfaces, interfaceAddrs = origIfaces, origAddrs }()

		netInterfaces = func() ([]net.Interface, error) {
			return []net.Interface{upIface, downIface, loopIface}, nil
		}
		interfaceAddrs = func(iface *net.Interface) ([]net.Addr, error) {
			switch iface.Name {
			case "eth0":
				return []net.Addr{
					// Two addresses on one subnet: the subnet must appear once.
					&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)},
					&net.IPNet{IP: net.ParseIP("192.0.2.11"), Mask: net.CIDRMask(24, 32)},
					&net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)},
					// Link-local and loopback addresses cannot carry a sweep.
					&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
					&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
					// A non-IPNet address is skipped.
					&net.IPAddr{IP: net.ParseIP("203.0.113.9")},
				}, nil
			default:
				return nil, nil
			}
		}

		localIPs, subnets := localVantagePoint()
		wantIPs := []string{"192.0.2.10", "192.0.2.11", "2001:db8::5"}
		wantSubnets := []string{"192.0.2.0/24", "2001:db8::/64"}
		if !reflect.DeepEqual(localIPs, wantIPs) {
			t.Fatalf("localIPs = %v, want %v", localIPs, wantIPs)
		}
		if !reflect.DeepEqual(subnets, wantSubnets) {
			t.Fatalf("subnets = %v, want %v", subnets, wantSubnets)
		}
	})

	t.Run("interface enumeration failure returns nil", func(t *testing.T) {
		origIfaces := netInterfaces
		defer func() { netInterfaces = origIfaces }()

		netInterfaces = func() ([]net.Interface, error) {
			return nil, errors.New("no interfaces")
		}

		localIPs, subnets := localVantagePoint()
		if localIPs != nil || subnets != nil {
			t.Fatalf("localVantagePoint = (%v, %v), want (nil, nil)", localIPs, subnets)
		}
	})

	t.Run("address enumeration failure skips the interface", func(t *testing.T) {
		origIfaces, origAddrs := netInterfaces, interfaceAddrs
		defer func() { netInterfaces, interfaceAddrs = origIfaces, origAddrs }()

		netInterfaces = func() ([]net.Interface, error) {
			return []net.Interface{upIface}, nil
		}
		interfaceAddrs = func(*net.Interface) ([]net.Addr, error) {
			return nil, errors.New("addr lookup failed")
		}

		localIPs, subnets := localVantagePoint()
		if len(localIPs) != 0 || len(subnets) != 0 {
			t.Fatalf("localVantagePoint = (%v, %v), want empty", localIPs, subnets)
		}
	})
}

func TestSendBinaryEnqueueFailure(t *testing.T) {
	origTimeout := writeQueueTimeout
	t.Cleanup(func() { writeQueueTimeout = origTimeout })
	writeQueueTimeout = 5 * time.Millisecond

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writeCh := make(chan writeRequest, 1)
	writeCh <- writeRequest{data: []byte("writer is stalled")}
	s := &session{
		ctx:        sessionCtx,
		topic:      "agent:test",
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
	}

	if s.sendBinary("heartbeat", &pb.AgentHeartbeat{Hostname: "h"}) {
		t.Fatal("sendBinary succeeded on a stalled writer queue")
	}
}

func TestSessionLoopReturnsOnInFlightWriteError(t *testing.T) {
	results := newResultQueue(2)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to seed result queue")
	}
	writeCh := make(chan writeRequest)
	writeErr := errors.New("broken pipe")
	go func() {
		request := <-writeCh
		request.ack <- writeErr
	}()

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
	}

	err := s.loop(context.Background())
	if !errors.Is(err, writeErr) {
		t.Fatalf("session loop error = %v, want %v", err, writeErr)
	}
	retried, ok := results.takeRetry()
	if !ok || retried.event != "result" {
		t.Fatal("failed in-flight write was not requeued")
	}
}

func TestSessionLoopServicesInboundDuringInFlightWrite(t *testing.T) {
	// The write ack arrives only after the loop has already consumed an
	// inbound message: a blocked await would deadlock this test.
	results := newResultQueue(2)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to seed result queue")
	}
	writeCh := make(chan writeRequest, 1)
	msgCh := make(chan channelMsg, 1)
	reply, _ := json.Marshal(channelMsg{
		Topic:   "phoenix",
		Event:   "heartbeat",
		Payload: json.RawMessage(`{}`),
	})

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agentCtx, stopAgent := context.WithCancel(context.Background())
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		writeCh:    writeCh,
		msgCh:      msgCh,
		errCh:      make(chan error, 1),
		writeErrCh: make(chan error, 1),
		results:    results,
		notices:    make(chan outbound, 1),
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(agentCtx) }()

	request := <-writeCh                    // result is now in flight
	msgCh <- legacyChannelMessage(t, reply) // must be processed before the ack lands
	// Wait until the inbound frame has been consumed; only then ack.
	deadline := time.After(2 * time.Second)
	for len(msgCh) > 0 {
		select {
		case <-deadline:
			t.Fatal("loop did not service msgCh while a write was in flight")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	request.ack <- nil

	stopAgent()
	if err := <-done; err != nil {
		t.Fatalf("session loop returned %v after agent shutdown", err)
	}
	if results.byteUsage.Load() != 0 {
		t.Fatal("completed in-flight write did not release its charge")
	}
}

func TestSessionLoopRetriesEarlyRejectionWithFullSpool(t *testing.T) {
	results := newResultQueue(1)
	if !results.enqueue(outbound{event: "result", payload: json.RawMessage(`{}`)}) {
		t.Fatal("failed to seed result queue")
	}
	ctx, cancel := context.WithCancel(context.Background())
	writeCh := make(chan writeRequest, 1)
	msgCh := make(chan channelMsg)
	s := &session{
		ctx: ctx, cancel: cancel, topic: "agent:test",
		writeCh: writeCh, msgCh: msgCh, results: results,
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, errSessionCancelled) {
				t.Errorf("session loop returned %v after session cancellation", err)
			}
		case <-time.After(time.Second):
			t.Error("session loop did not stop")
		}
	})

	var request writeRequest
	select {
	case request = <-writeCh:
	case <-time.After(time.Second):
		t.Fatal("session did not queue the first write")
	}
	frame, err := decodePhoenixMessage(websocket.MessageText, request.data)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := json.Marshal(channelMsg{
		Topic: s.topic, Event: "phx_reply", Ref: frame.Ref,
		Payload: json.RawMessage(`{"status":"error","response":{"reason":"temporary failure"}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// The second unbuffered message proves the rejection has been processed
	// before the writer's acknowledgment is delivered.
	for _, data := range [][]byte{reply, []byte(`{"topic":"phoenix","event":"phx_reply","payload":{}}`)} {
		select {
		case msgCh <- legacyChannelMessage(t, data):
		case <-time.After(time.Second):
			t.Fatal("session did not consume inbound message")
		}
	}
	request.ack <- nil

	select {
	case retry := <-writeCh:
		retriedFrame, err := decodePhoenixMessage(websocket.MessageText, retry.data)
		if err != nil {
			t.Fatal(err)
		}
		if retriedFrame.Event != "result" || *retriedFrame.Ref == *frame.Ref {
			t.Fatalf("retry frame = %v, want result with a fresh ref", retriedFrame)
		}
		retry.ack <- nil
		putFrameBuffer(retry.buf)
	case <-time.After(time.Second):
		t.Fatal("early rejection lost its retry while the spool slot was in flight")
	}
	putFrameBuffer(request.buf)
}

func TestSubmitJobRefusesDuringSelfUpdateDrain(t *testing.T) {
	for _, jobType := range []pb.JobType{pb.JobType_PING, pb.JobType_MIKROTIK} {
		for _, wait := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/wait=%t", jobType, wait), func(t *testing.T) {
				pools := &jobPools{
					ping: newWorkerPool(1), mikrotik: newWorkerPool(1),
					targets: &targetGates{},
				}
				t.Cleanup(func() { pools.ping.stop(); pools.mikrotik.stop() })
				pools.stopAccepting.Store(true)
				done := make(chan struct{}, 1)
				accepted := submitJob(context.Background(), &pb.AgentJob{
					JobId: "drained-job", JobType: jobType,
				}, pools, testQueue(), func() { done <- struct{}{} }, wait, time.Time{})
				if accepted {
					t.Fatal("job was accepted after the self-update drain stopped submissions")
				}
				select {
				case <-done:
				default:
					t.Fatal("refused job did not signal completion")
				}
				if !pools.idle() {
					t.Fatal("refused job consumed worker-pool capacity")
				}
			})
		}
	}
}

func TestSubmitJobDispatchSaturated(t *testing.T) {
	notices := make(chan outbound, 4)
	pools := &jobPools{
		ping:    newWorkerPool(1),
		notices: notices,
		targets: &targetGates{},
	}
	t.Cleanup(func() { pools.ping.stop() })
	// Fill the ping dispatch semaphore and hold the job's target, so the job
	// would have to park on the gate with no slot left: it is rejected
	// instead of spawning an unbounded coordinator.
	for range cap(pools.ping.dispatch) {
		if !pools.ping.acquireDispatch() {
			t.Fatal("dispatch slot unexpectedly unavailable")
		}
	}
	defer func() {
		for range cap(pools.ping.dispatch) {
			pools.ping.releaseDispatch()
		}
	}()

	job := &pb.AgentJob{
		JobId:      "j-saturated",
		JobType:    pb.JobType_PING,
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1"},
		DeviceId:   "dev-sat",
	}
	defer pools.targets.acquire(context.Background(), jobTargetKey(job))()
	done := make(chan struct{})
	// Rejection is reported asynchronously after jitter.
	submitJob(context.Background(), job, pools, testQueue(), func() { close(done) }, false, time.Time{})
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("rejected dispatch did not run done")
	}
	select {
	case notice := <-notices:
		errMsg := decodeQueuedResult[*pb.AgentError](t, notice)
		if errMsg.JobId != "j-saturated" {
			t.Fatalf("notice job id = %q, want j-saturated", errMsg.JobId)
		}
	case <-time.After(time.Second):
		t.Fatal("no AGENT_BUSY notice for saturated dispatch")
	}
}

func TestSubmitCheckRefusedDuringDrain(t *testing.T) {
	pools := testPools(t)
	pools.stopAccepting.Store(true)
	done := make(chan struct{})
	ok := submitCheck(context.Background(), &pb.Check{Id: "c1"}, pools, testQueue(), func() { close(done) }, false, time.Time{})
	if ok {
		t.Fatal("check submission accepted during drain")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("refused check did not run done")
	}
}

// A degenerate uniformDelay window returns the floor instead of feeding a
// non-positive span to Int64N, and refusedError unwraps to its cause
// (issue 5152).
func TestUniformDelayDegenerateWindow(t *testing.T) {
	if got := uniformDelay(time.Second, time.Second); got != time.Second {
		t.Errorf("uniformDelay(1s, 1s) = %v, want the floor", got)
	}
	if got := uniformDelay(5*time.Second, 2*time.Second); got != 5*time.Second {
		t.Errorf("uniformDelay(5s, 2s) = %v, want the floor", got)
	}

	re := refusedError{errors.New("join rejected")}
	if got := re.Error(); got != "join rejected" {
		t.Errorf("refusedError.Error() = %q", got)
	}
	if !errors.Is(re, re.err) {
		t.Error("refusedError does not unwrap to its cause")
	}
}

// A one-shot SNMP job's deadline_ms starts when the agent receives the job,
// because the server's reply window does too: a job that burns its budget
// parked on the target gate must produce one empty partial result and never
// send a request (issue 194).
func TestOneShotSnmpDeadlineStartsAtReceipt(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })

	var dials atomic.Int64
	origDial := snmpDial
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		dials.Add(1)
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{}, nil
			},
		}, func() {}, nil
	}
	t.Cleanup(func() { snmpDial = origDial })

	pools := testPools(t)
	job := &pb.AgentJob{
		JobId:      "oneshot-deadline",
		JobType:    pb.JobType_POLL,
		DeadlineMs: 100,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.9", Port: 161},
	}
	release := pools.targets.acquire(context.Background(), jobTargetKey(job))

	out := testQueue()
	ctx := context.Background()
	if !submitJob(ctx, job, pools, out, func() {}, false, time.Time{}) {
		t.Fatal("pool rejected gated one-shot job")
	}

	// The 100 ms budget expires while the job is parked on the gate.
	time.Sleep(300 * time.Millisecond)
	release()

	result := wantResult[*pb.SnmpResult](t, out, "result", 2*time.Second)
	if !result.Partial {
		t.Error("expired one-shot job must report a partial result")
	}
	if len(result.OidValues) != 0 {
		t.Errorf("expired one-shot job reported %d OID values, want none", len(result.OidValues))
	}
	if got := dials.Load(); got != 0 {
		t.Errorf("snmpDial called %d times after the deadline passed, want 0", got)
	}
}

// The same job with a free gate runs normally against the stub dialer.
func TestOneShotSnmpDeadlineFreeGateRuns(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })

	var dials atomic.Int64
	origDial := snmpDial
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		dials.Add(1)
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				variables := make([]gosnmp.SnmpPDU, 0, len(oids))
				for _, oid := range oids {
					variables = append(variables, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 1})
				}
				return &gosnmp.SnmpPacket{Variables: variables}, nil
			},
		}, func() {}, nil
	}
	t.Cleanup(func() { snmpDial = origDial })

	pools := testPools(t)
	out := testQueue()
	if !submitJob(context.Background(), &pb.AgentJob{
		JobId:      "oneshot-free",
		JobType:    pb.JobType_POLL,
		DeadlineMs: 5000,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.10", Port: 161},
	}, pools, out, func() {}, false, time.Time{}) {
		t.Fatal("pool rejected one-shot job")
	}
	_ = wantResult[*pb.SnmpResult](t, out, "result", 2*time.Second)
	if got := dials.Load(); got == 0 {
		t.Error("uncontended one-shot job never dialed")
	}
}

// A recurring job (wait == true) keeps the execution-anchored deadline: its
// full budget starts when the gate releases, so the dialer still runs.
func TestRecurringSnmpDeadlineStartsAtExecution(t *testing.T) {
	origJitter := dispatchJitterMax
	dispatchJitterMax = 0
	t.Cleanup(func() { dispatchJitterMax = origJitter })

	var dials atomic.Int64
	origDial := snmpDial
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		dials.Add(1)
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{}, nil
			},
		}, func() {}, nil
	}
	t.Cleanup(func() { snmpDial = origDial })

	pools := testPools(t)
	job := &pb.AgentJob{
		JobId:      "recurring-deadline",
		JobType:    pb.JobType_POLL,
		DeadlineMs: 100,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.11", Port: 161},
	}
	release := pools.targets.acquire(context.Background(), jobTargetKey(job))

	out := testQueue()
	done := make(chan struct{})
	go func() {
		submitJob(context.Background(), job, pools, out, func() {}, true, time.Time{})
		close(done)
	}()

	time.Sleep(300 * time.Millisecond)
	release()
	_ = wantResult[*pb.SnmpResult](t, out, "result", 2*time.Second)
	if got := dials.Load(); got == 0 {
		t.Error("recurring job must still dial after the gate releases: its deadline starts at execution")
	}
}

// A ping job submitted with a planned start records its executor-start
// lag inside the gated worker closure (issue 201); the coverage contract
// needs a dispatch through the ping lane with a nonzero planned time.
func TestSubmitPingJobPlannedRecordsLag(t *testing.T) {
	pools := testPools(t)
	done := make(chan struct{})
	if !submitJob(context.Background(), &pb.AgentJob{
		JobId:      "ping-planned",
		JobType:    pb.JobType_PING,
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1"},
	}, pools, testQueue(), func() { close(done) }, false, time.Now().Add(-time.Second)) {
		t.Fatal("pool rejected planned ping job")
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("planned ping job never completed")
	}
}

func TestTakeSentCompactsAndClearsVacatedEntry(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	for seq := uint64(1); seq <= 3; seq++ {
		q.hold(outbound{event: "result", sequence: seq, encodedBytes: 4})
	}

	got, ok := q.takeSent(2)
	if !ok || got.sequence != 2 {
		t.Fatalf("takeSent(2) = %+v, %v; want sequence 2", got, ok)
	}
	if q.sentCount != 2 {
		t.Fatalf("sentCount = %d, want 2", q.sentCount)
	}
	if q.sent[0].sequence != 1 || q.sent[1].sequence != 3 {
		t.Fatalf("remaining order = %d, %d; want 1, 3", q.sent[0].sequence, q.sent[1].sequence)
	}
	if !reflect.DeepEqual(q.sent[2], outbound{}) {
		t.Fatalf("vacated ring entry retains %+v, want zero value", q.sent[2])
	}
}

func TestReleaseCapacityLogsOnlyNegativeBalance(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	q.byteUsage.Store(5)
	q.depth.Store(1)
	q.releaseCapacity(outbound{event: "result", sequence: 1, encodedBytes: 5})
	if got := q.byteUsage.Load(); got != 0 {
		t.Fatalf("byteUsage = %d after balanced release, want 0", got)
	}
	if strings.Contains(logs.String(), "result spool byte usage went negative") {
		t.Fatalf("balanced release logged a negative-balance error: %s", logs.String())
	}

	q.releaseCapacity(outbound{event: "result", sequence: 2, encodedBytes: 1})
	if got := q.byteUsage.Load(); got != -1 {
		t.Fatalf("byteUsage = %d after double release, want -1", got)
	}
	if !strings.Contains(logs.String(), "result spool byte usage went negative") {
		t.Fatalf("negative balance did not log the corruption canary: %s", logs.String())
	}
}

func TestUsesReservedLaneByResultType(t *testing.T) {
	tests := []struct {
		name string
		msg  proto.Message
		want bool
	}{
		{name: "discovery", msg: &pb.SnmpResult{JobType: pb.JobType_DISCOVER}, want: true},
		{name: "ordinary SNMP poll", msg: &pb.SnmpResult{JobType: pb.JobType_POLL}, want: false},
		{name: "completed throughput", msg: &pb.ThroughputTestResult{}, want: true},
		{name: "check result", msg: &pb.CheckResult{}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := usesReservedLane(tt.msg); got != tt.want {
				t.Fatalf("usesReservedLane(%T) = %v, want %v", tt.msg, got, tt.want)
			}
		})
	}
}

func TestResultQueueAdmitsTrapAtExactTrapBudget(t *testing.T) {
	probe := outbound{event: "trap", payload: json.RawMessage(`{"a":1}`)}
	size := int64(probe.wireSize())
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	q.trapLimit = size
	trap := outbound{event: "trap", payload: json.RawMessage(`{"a":1}`)}
	if !q.admit(&trap) {
		t.Fatalf("trap of %d bytes refused with an exactly matching %d-byte trap budget", size, q.trapLimit)
	}
	second := outbound{event: "trap", payload: json.RawMessage(`{"a":1}`)}
	if q.admit(&second) {
		t.Fatal("trap beyond the trap budget was admitted")
	}
}
