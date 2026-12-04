package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func captureMutationTestLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

func mutationPayload(size int) json.RawMessage {
	return json.RawMessage(bytes.Repeat([]byte{'x'}, size))
}

func TestMutationPhoenixV2PushFrameBoundaries(t *testing.T) {
	minimal := []byte{0, 0, 0, '{'}
	got, err := decodePhoenixV2Push(minimal)
	if err != nil {
		t.Fatalf("minimal push rejected: %v", err)
	}
	if got.Topic != "" || got.Event != "" || got.JoinRef != "" || string(got.Payload) != "{" {
		t.Fatalf("minimal push decoded as %+v payload %q", got, got.Payload)
	}

	frame := []byte{1, 1, 1, 'j', 't', 'e', '{'}
	got, err = decodePhoenixV2Push(frame)
	if err != nil {
		t.Fatalf("exact-length push rejected: %v", err)
	}
	if got.JoinRef != "j" || got.Topic != "t" || got.Event != "e" || string(got.Payload) != "{" {
		t.Fatalf("push decoded as %+v payload %q", got, got.Payload)
	}
	if _, err := decodePhoenixV2Push(frame[:len(frame)-1]); err != nil {
		t.Errorf("push with an empty payload rejected: %v", err)
	}
	for _, size := range []int{0, 3, len(frame) - 2} {
		if _, err := decodePhoenixV2Push(frame[:size]); err == nil {
			t.Errorf("%d-byte prefix accepted", size)
		}
	}
}

func TestMutationPhoenixV2ReplyFrameBoundaries(t *testing.T) {
	minimal := []byte{0, 0, 0, 0, '{'}
	got, err := decodePhoenixV2Reply(minimal)
	if err != nil {
		t.Fatalf("minimal reply rejected: %v", err)
	}
	if got.Status != "" || got.Event != "phx_reply" || got.Ref == nil || *got.Ref != "" || string(got.Payload) != "{" {
		t.Fatalf("minimal reply decoded as %+v payload %q", got, got.Payload)
	}

	frame := []byte{1, 1, 1, 2, 'j', 'r', 't', 'o', 'k', '{'}
	got, err = decodePhoenixV2Reply(frame)
	if err != nil {
		t.Fatalf("exact-length reply rejected: %v", err)
	}
	if got.JoinRef != "j" || got.Ref == nil || *got.Ref != "r" || got.Topic != "t" || got.Status != "ok" || string(got.Payload) != "{" {
		t.Fatalf("reply decoded as %+v payload %q", got, got.Payload)
	}
	if _, err := decodePhoenixV2Reply(frame[:len(frame)-1]); err != nil {
		t.Errorf("reply with an empty payload rejected: %v", err)
	}
	for _, size := range []int{0, 4, len(frame) - 2} {
		if _, err := decodePhoenixV2Reply(frame[:size]); err == nil {
			t.Errorf("%d-byte prefix accepted", size)
		}
	}
}

func TestMutationPhoenixV2BroadcastFrameBoundaries(t *testing.T) {
	minimal := []byte{0, 0, '{'}
	got, err := decodePhoenixV2Broadcast(minimal)
	if err != nil {
		t.Fatalf("minimal broadcast rejected: %v", err)
	}
	if got.Topic != "" || got.Event != "" || string(got.Payload) != "{" {
		t.Fatalf("minimal broadcast decoded as %+v payload %q", got, got.Payload)
	}
	emptyPayload := []byte{1, 0, 't'}
	got, err = decodePhoenixV2Broadcast(emptyPayload)
	if err != nil {
		t.Fatalf("empty-payload broadcast rejected: %v", err)
	}
	if got.Topic != "t" || got.Event != "" || len(got.Payload) != 0 {
		t.Fatalf("empty-payload broadcast decoded as %+v payload %q", got, got.Payload)
	}

	frame := []byte{1, 1, 't', 'e', '{'}
	got, err = decodePhoenixV2Broadcast(frame)
	if err != nil {
		t.Fatalf("exact-length broadcast rejected: %v", err)
	}
	if got.Topic != "t" || got.Event != "e" || string(got.Payload) != "{" {
		t.Fatalf("broadcast decoded as %+v payload %q", got, got.Payload)
	}
	if _, err := decodePhoenixV2Broadcast(frame[:len(frame)-1]); err != nil {
		t.Errorf("broadcast with an empty payload rejected: %v", err)
	}
	for _, size := range []int{0, 2, len(frame) - 2} {
		if _, err := decodePhoenixV2Broadcast(frame[:size]); err == nil {
			t.Errorf("%d-byte prefix accepted", size)
		}
	}
}

func TestMutationAppendPhoenixV2PushFieldLimit(t *testing.T) {
	var buf bytes.Buffer
	field := strings.Repeat("t", phoenixV2MaxField)
	if err := appendPhoenixV2Push(&buf, field, "event", "join", "ref", []byte("{}")); err != nil {
		t.Fatalf("255-byte field rejected: %v", err)
	}
	buf.Reset()
	if err := appendPhoenixV2Push(&buf, field+"t", "event", "join", "ref", []byte("{}")); err == nil {
		t.Fatal("256-byte field accepted")
	}
}

func TestMutationEncodePhoenixV2TextTrimsExactlyOneNewline(t *testing.T) {
	ref := "7"
	buf, data, err := encodePhoenixV2Text("topic", "event", "join", &ref, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer putFrameBuffer(buf)
	if len(data) == 0 || data[len(data)-1] == '\n' {
		t.Fatalf("encoded frame keeps its newline: %q", data)
	}
	var fields []json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || len(fields) != 5 {
		t.Fatalf("encoded frame is not a five-field array: %q (%v)", data, err)
	}
}

func exactSizedAckPayload(t *testing.T, target int) []byte {
	t.Helper()
	base, err := proto.Marshal(&pb.AgentResultAck{CumulativeSequence: 1})
	if err != nil {
		t.Fatal(err)
	}
	tagLen := len(protowire.AppendTag(nil, 99, protowire.BytesType))
	filler := target - len(base) - tagLen
	for {
		lenLen := len(protowire.AppendVarint(nil, uint64(filler)))
		next := target - len(base) - tagLen - lenLen
		if next == filler {
			break
		}
		filler = next
	}
	if filler < 0 {
		t.Fatalf("target %d too small for protobuf padding", target)
	}
	raw := append([]byte(nil), base...)
	raw = protowire.AppendTag(raw, 99, protowire.BytesType)
	raw = protowire.AppendBytes(raw, make([]byte, filler))
	if len(raw) != target {
		t.Fatalf("protobuf padding length = %d, want %d", len(raw), target)
	}
	return raw
}

func TestMutationDecodeCapabilityPayloadExactSizeBoundary(t *testing.T) {
	raw := exactSizedAckPayload(t, maxDecodedJobPayloadBytes)
	var ack pb.AgentResultAck
	if !decodeCapabilityPayload(true, "result_ack", raw, &ack) {
		t.Fatal("payload at the decoded size limit rejected")
	}
	if ack.CumulativeSequence != 1 {
		t.Fatalf("ack sequence = %d, want 1", ack.CumulativeSequence)
	}
	oversized := append(append([]byte(nil), raw...), 0)
	if decodeCapabilityPayload(true, "result_ack", oversized, &ack) {
		t.Fatal("payload one byte over the decoded size limit accepted")
	}
}

func mutationBatchResult(event string, size int, lane uint8) outbound {
	return outbound{event: event, payload: mutationPayload(size), lane: lane}
}

func TestMutationNextResultFrameExactByteBudget(t *testing.T) {
	s := &session{resultBatches: true}
	first := resultBatchFlushBytes/2 - 100
	second := resultBatchFlushBytes/2 - 100
	third := resultBatchFlushBytes - first - second
	lanes := [5][]outbound{
		2: {
			mutationBatchResult("result", first, 2),
			mutationBatchResult("result", second, 2),
			mutationBatchResult("result", third, 2),
		},
	}
	batch, event := s.nextResultFrame(&lanes, false)
	if event != "result" || len(batch) != 3 {
		t.Fatalf("exact byte-fit batch = (%d, %q), want 3 results", len(batch), event)
	}
}

func TestMutationNextResultFrameExactEnvelopeBudget(t *testing.T) {
	s := &session{resultBatches: true}
	lanes := [5][]outbound{}
	for range resultBatchMaxEnvelopes {
		lanes[2] = append(lanes[2], mutationBatchResult("result", 1, 2))
	}
	batch, event := s.nextResultFrame(&lanes, false)
	if event != "result" || len(batch) != resultBatchMaxEnvelopes {
		t.Fatalf("exact count batch = (%d, %q), want %d", len(batch), event, resultBatchMaxEnvelopes)
	}
	if len(lanes[2]) != 0 {
		t.Fatalf("%d results left in lane", len(lanes[2]))
	}
}

func TestMutationNextResultFrameHoldsThenFlushesSmallBatch(t *testing.T) {
	s := &session{resultBatches: true}
	lane := []outbound{mutationBatchResult("result", 16, 2), mutationBatchResult("check_result", 16, 1)}
	lane[0].lane, lane[1].lane = 2, 1
	lanes := [5][]outbound{1: {lane[1]}, 2: {lane[0]}}
	if batch, event := s.nextResultFrame(&lanes, false); batch != nil || event != "" {
		t.Fatalf("small batch released before flush: %d %q", len(batch), event)
	}
	if len(lanes[1]) != 1 || len(lanes[2]) != 1 {
		t.Fatalf("held results not restored to lanes: %d %d", len(lanes[1]), len(lanes[2]))
	}
	batch, event := s.nextResultFrame(&lanes, true)
	if len(batch) != 2 || event != "check_result" {
		t.Fatalf("flushed batch = (%d, %q), want 2 check_result", len(batch), event)
	}
}

func TestMutationResultQueueRoomExactBoundaries(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 80)
	q.byteUsage.Store(70)
	if !q.hasRoomFor(10) {
		t.Error("byte usage exactly at the limit rejected")
	}
	if q.hasRoomFor(11) {
		t.Error("byte usage one over the limit accepted")
	}
	q.trapUsage.Store(9)
	if !q.hasTrapRoomFor(1) {
		t.Error("trap usage exactly at the limit rejected")
	}
	if q.hasTrapRoomFor(2) {
		t.Error("trap usage one over the limit accepted")
	}
}

func TestMutationResultQueueTrapExactBudget(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 80) // trap budget: 10 bytes
	if !q.enqueue(outbound{event: "trap", payload: mutationPayload(10)}) {
		t.Fatal("trap exactly at its byte budget rejected")
	}
	if q.enqueue(outbound{event: "trap", payload: mutationPayload(1)}) {
		t.Fatal("trap one byte over its byte budget accepted")
	}
}

func queuedMutationOutbound(t *testing.T, q *resultQueue, event string, sequence uint64) outbound {
	t.Helper()
	if !q.enqueue(outbound{event: event, payload: mutationPayload(4)}) {
		t.Fatal("enqueue failed")
	}
	result := <-q.items
	result.sequence = sequence
	return result
}

func TestMutationResultQueueSentRingOrderingAndAccounting(t *testing.T) {
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	for seq := uint64(1); seq <= 5; seq++ {
		result := queuedMutationOutbound(t, q, "result", seq)
		q.hold(result)
	}
	if len(q.sent) != 8 || q.sentCount != 5 {
		t.Fatalf("sent ring after growth = len %d count %d, want len 8 count 5", len(q.sent), q.sentCount)
	}
	removed, ok := q.takeSent(3)
	if !ok || removed.sequence != 3 {
		t.Fatalf("takeSent(3) = (%d, %t)", removed.sequence, ok)
	}
	for i, want := range []uint64{1, 2, 4, 5} {
		if q.sent[i].sequence != want {
			t.Fatalf("ring slot %d = %d, want %d", i, q.sent[i].sequence, want)
		}
	}
	if q.sentCount != 4 || q.sent[4].sequence != 0 {
		t.Fatalf("compacted ring count/tail = %d/%d", q.sentCount, q.sent[4].sequence)
	}

	released := q.ackThrough(4)
	if released != 4 {
		t.Fatalf("ackThrough(4) released %d", released)
	}
	if q.sentCount != 1 || q.sent[0].sequence != 5 {
		t.Fatalf("remaining ring = count %d first %d, want one entry seq 5", q.sentCount, q.sent[0].sequence)
	}
}

func TestMutationResultQueueReleaseAccountingAndLogs(t *testing.T) {
	logs := captureMutationTestLog(t)
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	q.byteUsage.Store(8)
	q.trapUsage.Store(8)
	q.depth.Store(2)
	buf := bytes.NewBufferString("keep")
	q.releaseLocked(outbound{event: "trap", encodedBytes: 8, sequence: 9, buf: buf}, true)
	if q.byteUsage.Load() != 0 || q.trapUsage.Load() != 0 {
		t.Fatalf("usage after trap release = %d/%d, want zero", q.byteUsage.Load(), q.trapUsage.Load())
	}
	if buf.Len() != 0 {
		t.Fatal("returned frame buffer was not reset")
	}
	if strings.Contains(logs.String(), "went negative") {
		t.Fatal("zero remaining byte usage logged as negative")
	}

	q.releaseLocked(outbound{event: "result", encodedBytes: 1, sequence: 10}, false)
	if q.byteUsage.Load() != -1 {
		t.Fatalf("over-released byte usage = %d, want -1", q.byteUsage.Load())
	}
	if !strings.Contains(logs.String(), "went negative") || !strings.Contains(logs.String(), "sequence=10") {
		t.Fatalf("negative release was not logged with its sequence: %q", logs.String())
	}
}

func TestMutationResultQueueReleaseCapacityMatchesReleaseLocked(t *testing.T) {
	logs := captureMutationTestLog(t)
	q := newResultQueueForAgentBytes(context.Background(), 1<<20)
	q.byteUsage.Store(3)
	q.trapUsage.Store(3)
	q.depth.Store(1)
	buf := bytes.NewBufferString("payload")
	q.releaseCapacity(outbound{event: "trap", encodedBytes: 3, buf: buf}, true)
	if q.byteUsage.Load() != 0 || q.trapUsage.Load() != 0 || buf.Len() != 0 {
		t.Fatalf("releaseCapacity state = bytes %d traps %d buflen %d", q.byteUsage.Load(), q.trapUsage.Load(), buf.Len())
	}
	if strings.Contains(logs.String(), "went negative") {
		t.Fatal("zero releaseCapacity balance logged as negative")
	}
	logs.Reset()
	q.releaseCapacity(outbound{event: "result", encodedBytes: 2}, false)
	if q.byteUsage.Load() != -2 || !strings.Contains(logs.String(), "went negative") {
		t.Fatalf("negative releaseCapacity state/log = %d %q", q.byteUsage.Load(), logs.String())
	}
}

func TestMutationEncodeOutboundResultBytesFixedPoint(t *testing.T) {
	result, ok := encodeOutbound("result", &pb.SnmpResult{}, "job-fixed-point")
	if !ok {
		t.Fatal("encodeOutbound failed")
	}
	var decoded pb.SnmpResult
	if err := proto.Unmarshal(result.protoPayload, &decoded); err != nil {
		t.Fatal(err)
	}
	if int(decoded.ResultBytes) != len(result.protoPayload) {
		t.Fatalf("ResultBytes = %d, marshaled length %d", decoded.ResultBytes, len(result.protoPayload))
	}
}

func TestMutationUsesReservedLaneExactJobType(t *testing.T) {
	if !usesReservedLane(&pb.SnmpResult{JobType: pb.JobType_DISCOVER}) {
		t.Error("DISCOVER result does not use the reserved lane")
	}
	if usesReservedLane(&pb.SnmpResult{JobType: pb.JobType_POLL}) {
		t.Error("POLL result uses the reserved lane")
	}
	if !usesReservedLane(&pb.ThroughputTestResult{}) {
		t.Error("throughput result does not use the reserved lane")
	}
}

func TestMutationAgentMetricsScheduleLagRingBoundary(t *testing.T) {
	m := &agentMetrics{}
	for i := range scheduleLagCapacity {
		m.recordScheduleLag(time.Duration(i) * time.Millisecond)
	}
	m.recordScheduleLag(9000 * time.Millisecond)
	if len(m.scheduleLag) != scheduleLagCapacity {
		t.Fatalf("ring length after first overwrite = %d, want %d", len(m.scheduleLag), scheduleLagCapacity)
	}
	if m.scheduleLagPos != 1 || m.scheduleLag[0] != 9000 {
		t.Fatalf("first overwrite slot/pos = %d/%d", m.scheduleLag[0], m.scheduleLagPos)
	}
	m.recordScheduleLag(9001 * time.Millisecond)
	if m.scheduleLagPos != 2 || m.scheduleLag[1] != 9001 {
		t.Fatalf("second overwrite slot/pos = %d/%d", m.scheduleLag[1], m.scheduleLagPos)
	}
	for range scheduleLagCapacity {
		m.recordScheduleLag(42 * time.Millisecond)
	}
	if m.scheduleLagPos != 2 {
		t.Fatalf("ring position after a full rotation = %d, want 2", m.scheduleLagPos)
	}
}

func TestMutationPoolLoadSnapshotsNilAndInstalledHook(t *testing.T) {
	previous := poolLoadSnapshotHook.Swap(nil)
	t.Cleanup(func() { poolLoadSnapshotHook.Store(previous) })
	if got := poolLoadSnapshots(); got != nil {
		t.Fatalf("nil hook returned %v", got)
	}
	var nilFn func() []poolLoadSnapshot
	poolLoadSnapshotHook.Store(&nilFn)
	if got := poolLoadSnapshots(); got != nil {
		t.Fatalf("nil function hook returned %v", got)
	}
	want := []poolLoadSnapshot{{Name: "snmp", Busy: 2, Queued: 3}}
	fn := func() []poolLoadSnapshot { return want }
	poolLoadSnapshotHook.Store(&fn)
	got := poolLoadSnapshots()
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("installed hook returned %v", got)
	}
}

func TestMutationFormatMetricsInventoryCapacityBoundary(t *testing.T) {
	zero := formatMetrics(metricsSnapshot{}, nil)
	if strings.Contains(zero, "inventory_capacity_devices") {
		t.Fatal("zero inventory capacity emitted")
	}
	one := formatMetrics(metricsSnapshot{InventoryCapacity: 1}, nil)
	if !strings.Contains(one, "inventory_capacity_devices 1\n") {
		t.Fatalf("unit inventory capacity missing: %q", one)
	}
}

func controlledMutationBucket(rate float64, now *time.Time) *tokenBucket {
	return newTokenBucket(rate, func() time.Time { return *now })
}

func TestMutationTokenBucketRatesAndExactTokenBoundaries(t *testing.T) {
	now := time.Unix(100, 0)
	shaped := controlledMutationBucket(15, &now)
	if shaped.burst != 1.5 || shaped.tokens != 1.5 {
		t.Fatalf("initial burst/tokens = %v/%v, want 1.5/1.5", shaped.burst, shaped.tokens)
	}
	now = now.Add(200 * time.Millisecond)
	shaped.refillLocked(now)
	if shaped.tokens != 1.5 {
		t.Fatalf("refill above burst = %v, want capped at 1.5", shaped.tokens)
	}

	b := controlledMutationBucket(10, &now)
	if b.burst != 1 || b.tokens != 1 {
		t.Fatalf("rate-10 initial burst/tokens = %v/%v, want 1/1", b.burst, b.tokens)
	}
	if wait := b.reserve(); wait != 0 {
		t.Fatalf("first reserve wait = %v", wait)
	}
	if b.tokens != 0 {
		t.Fatalf("tokens after exact spend = %v, want zero", b.tokens)
	}
	if wait := b.reserve(); wait != 100*time.Millisecond {
		t.Fatalf("debt reserve wait = %v, want 100ms", wait)
	}
	if b.tokens != -1 {
		t.Fatalf("tokens after debt reserve = %v, want -1", b.tokens)
	}
	b.refund()
	if b.tokens != 0 {
		t.Fatalf("tokens after refund = %v, want zero", b.tokens)
	}
	b.setRate(5)
	if b.burst != 1 || b.tokens != 0 {
		t.Fatalf("low-rate burst/tokens = %v/%v", b.burst, b.tokens)
	}
	b.tokens = 2
	b.setRate(5)
	if b.tokens != 1 {
		t.Fatalf("setRate did not clamp tokens to burst: %v", b.tokens)
	}
}

func TestMutationSNMPDeviceSentHookNilAndNonNilDevice(t *testing.T) {
	now := time.Unix(100, 0)
	previous := struct {
		rate, burst, tokens float64
		last                time.Time
		nowFn               func() time.Time
	}{snmpPDUs.rate, snmpPDUs.burst, snmpPDUs.tokens, snmpPDUs.last, snmpPDUs.now}
	snmpPDUs.now = func() time.Time { return now }
	snmpPDUs.setRate(100)
	t.Cleanup(func() {
		snmpPDUs.now = previous.nowFn
		snmpPDUs.rate = previous.rate
		snmpPDUs.burst = previous.burst
		snmpPDUs.tokens = previous.tokens
		snmpPDUs.last = previous.last
	})
	snmpPDUs.tokens = 10
	snmpDeviceSentHook(nil)(nil)
	if snmpPDUs.tokens != 9 {
		t.Fatalf("global tokens after nil-device send = %v, want 9", snmpPDUs.tokens)
	}
	device := controlledMutationBucket(100, &now)
	device.tokens = 4
	snmpDeviceSentHook(device)(nil)
	if snmpPDUs.tokens != 8 || device.tokens != 3 {
		t.Fatalf("tokens after device send = global %v device %v", snmpPDUs.tokens, device.tokens)
	}
}

func mutationIPv4EchoQuote() []byte {
	data := make([]byte, 28)
	data[0] = 0x45
	data[9] = 1
	copy(data[16:20], []byte{192, 0, 2, 10})
	data[20] = 8
	binary.BigEndian.PutUint16(data[24:26], 1234)
	binary.BigEndian.PutUint16(data[26:28], 77)
	return data
}

func TestMutationQuotedEchoIDSeqExactIPv4AndIPv6Lengths(t *testing.T) {
	v4 := mutationIPv4EchoQuote()
	id, seq, dst, ok := quotedEchoIDSeq(v4, true)
	if !ok || id != 1234 || seq != 77 || dst.String() != "192.0.2.10" {
		t.Fatalf("ipv4 quote = id %d seq %d dst %v ok %t", id, seq, dst, ok)
	}
	if _, _, _, ok := quotedEchoIDSeq(v4[:27], true); ok {
		t.Error("27-byte ipv4 quote accepted")
	}

	v6 := make([]byte, 48)
	v6[0] = 0x60
	v6[6] = 58
	copy(v6[24:40], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	v6[40] = 128
	binary.BigEndian.PutUint16(v6[44:46], 4321)
	binary.BigEndian.PutUint16(v6[46:48], 78)
	id, seq, dst, ok = quotedEchoIDSeq(v6, false)
	if !ok || id != 4321 || seq != 78 || dst.String() != "2001:db8::1" {
		t.Fatalf("ipv6 quote = id %d seq %d dst %v ok %t", id, seq, dst, ok)
	}
	if _, _, _, ok := quotedEchoIDSeq(v6[:47], false); ok {
		t.Error("47-byte ipv6 quote accepted")
	}
}

func TestMutationParsePingTimeLineStartAndDigitBoundaries(t *testing.T) {
	if got, err := parsePingTime("time=2.5 ms"); err != nil || got != 2.5 {
		t.Fatalf("line-start time= parsed as %v, %v", got, err)
	}
	for _, bound := range []string{"0", "9", "0.5", "9.9"} {
		if _, err := parsePingTime("time<" + bound + " ms"); err != nil {
			t.Errorf("time<%s rejected: %v", bound, err)
		}
	}
	if _, err := parsePingTime("time<1x"); err != nil {
		t.Fatalf("time< with a nonnumeric delimiter rejected: %v", err)
	}
	if _, err := parsePingTime("time<1"); err != nil {
		t.Fatalf("time< with an end-of-string bound rejected: %v", err)
	}
}

func TestMutationParsePingSeriesExactFirstReplyForms(t *testing.T) {
	replies, rtt, err := parsePingSeries("time=3.5\ntime<1 ms\ntime=4 ms extra", 3)
	if err != nil || replies != 3 || rtt != 3.5 {
		t.Fatalf("series = replies %d rtt %v err %v", replies, rtt, err)
	}
}

func TestMutationUnregisterOnlyRemovesMatchingWaiter(t *testing.T) {
	s := &icmpSocket{waiters: make(map[pingKey]*pingWaiter)}
	key := pingKey{id: 1, seq: 2}
	registered := &pingWaiter{}
	other := &pingWaiter{}
	s.waiters[key] = registered
	s.unregister(key, other)
	if s.waiters[key] != registered {
		t.Fatal("wrong waiter removed the registration")
	}
	s.unregister(key, registered)
	if _, exists := s.waiters[key]; exists {
		t.Fatal("matching waiter did not remove the registration")
	}
}

func appendUbntTLV(packet []byte, typ byte, value []byte) []byte {
	packet = append(packet, typ, 0, byte(len(value)))
	packet = append(packet, value...)
	return packet
}

func TestMutationParseUbntReplyExactFramingBoundaries(t *testing.T) {
	header := []byte{0x01, 0x00, 0, 0}
	if _, err := parseUbntReply(header, "192.0.2.1"); err == nil || !strings.Contains(err.Error(), "no usable") {
		t.Fatalf("header-only reply error = %v", err)
	}
	if _, err := parseUbntReply(header[:3], "192.0.2.1"); err == nil || !strings.Contains(err.Error(), "short reply") {
		t.Fatalf("three-byte reply error = %v", err)
	}

	mac := []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55}
	payload := appendUbntTLV(nil, ubntTLVMACIP, mac)
	payload = appendUbntTLV(payload, 0x7f, nil)
	packet := []byte{0x01, 0x00, 0, 20}
	packet = append(packet, payload...)
	peer, err := parseUbntReply(packet, "192.0.2.1")
	if err != nil {
		t.Fatalf("reply with exact empty trailing tlv rejected: %v", err)
	}
	if peer.MacAddress != "00:11:22:33:44:55" {
		t.Fatalf("mac = %q", peer.MacAddress)
	}
}

func TestMutationExpandSnmpQueryOIDsExactCrossProduct(t *testing.T) {
	query := &pb.SnmpQuery{
		Oids:       []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"},
		OidColumns: []string{"1.3.6.1.2.1.2.2.1.2.", "1.3.6.1.2.1.2.2.1.3"},
		OidIndexes: []uint32{1, 2, 3},
	}
	got := expandSnmpQueryOIDs(query)
	if len(got) != 7 {
		t.Fatalf("expanded %d oids, want 7: %v", len(got), got)
	}
	if got[0] != "1.3.6.1.2.1.1.1.0" || got[1] != "1.3.6.1.2.1.2.2.1.2.1" || got[6] != "1.3.6.1.2.1.2.2.1.3.3" {
		t.Fatalf("unexpected expansion order: %v", got)
	}
}

func TestMutationExecuteWordsReportsExactEmptyWordIndex(t *testing.T) {
	client := &mikrotikClient{}
	_, err := client.executeWords([]string{"/cmd", "ok", ""})
	if err == nil || !strings.Contains(err.Error(), "index 2") {
		t.Fatalf("empty word error = %v, want index 2", err)
	}
}

func TestMutationBoundedBufferExactRoom(t *testing.T) {
	b := &boundedBuffer{limit: 5}
	if n, err := b.Write([]byte("abcde")); err != nil || n != 5 || string(b.Bytes()) != "abcde" {
		t.Fatalf("exact write = %d %v %q", n, err, b.Bytes())
	}
	if n, err := b.Write([]byte("fg")); err != nil || n != 2 || string(b.Bytes()) != "abcde" {
		t.Fatalf("overflow write = %d %v %q", n, err, b.Bytes())
	}
	b = &boundedBuffer{limit: 5}
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("defgh"))
	if string(b.Bytes()) != "abcde" {
		t.Fatalf("partial write retained %q", b.Bytes())
	}
}

func TestMutationThroughputConfigExactCustomValuesAndTimeout(t *testing.T) {
	job := &pb.AgentJob{ThroughputTest: &pb.ThroughputTestJob{
		Target:           "198.51.100.10",
		DurationSeconds:  7,
		ConnectTimeoutMs: 123,
	}}
	cfg := throughputJobConfig(job.ThroughputTest)
	if cfg.connectTimeout != 123*time.Millisecond || cfg.duration != 7*time.Second {
		t.Fatalf("config windows = connect %v duration %v", cfg.connectTimeout, cfg.duration)
	}
	if got, want := throughputJobTimeout(job), 123*time.Millisecond+7*time.Second+throughputSlack; got != want {
		t.Fatalf("job timeout = %v, want %v", got, want)
	}
}

func TestMutationTCPResponseForOutputExactPrintableAndTruncationBoundaries(t *testing.T) {
	if got := tcpResponseForOutput([]byte{0x1f, 0x20, 0x7e, 0x7f}); got != ". ~." {
		t.Fatalf("printable boundary mapping = %q", got)
	}
	exact := bytes.Repeat([]byte{'a'}, maxTCPOutputBytes)
	if got := tcpResponseForOutput(exact); strings.Contains(got, "truncated") || len(got) != maxTCPOutputBytes {
		t.Fatalf("exact output cap len/truncation = %d %q", len(got), got[len(got)-30:])
	}
	over := append(append([]byte(nil), exact...), 'b')
	got := tcpResponseForOutput(over)
	if !strings.HasSuffix(got, " [truncated; "+strconv.Itoa(maxTCPOutputBytes+1)+" bytes received]") {
		t.Fatalf("over-cap output suffix = %q", got[len(got)-60:])
	}
}

func TestMutationSendResultCancellationAttribution(t *testing.T) {
	agentCtx, stopAgent := context.WithCancel(context.Background())
	out := newResultQueueForAgentBytes(agentCtx, 1)
	out.byteUsage.Store(1)
	logs := captureMutationTestLog(t)

	jobCtx, cancelJob := context.WithCancel(context.Background())
	cancelJob()
	if sendResult(jobCtx, out, "result", &pb.SnmpResult{}, "job-cancelled") {
		t.Fatal("cancelled job result queued")
	}
	if !strings.Contains(logs.String(), "result discarded, job cancelled") ||
		strings.Contains(logs.String(), "result dropped, agent stopped") {
		t.Fatalf("job cancellation misattributed: %q", logs.String())
	}

	logs.Reset()
	stopAgent()
	if sendResult(context.Background(), out, "result", &pb.SnmpResult{JobId: "x"}, "agent-stopped") {
		t.Fatal("result queued into a stopped zero-byte spool")
	}
	if !strings.Contains(logs.String(), "result dropped, agent stopped") {
		t.Fatalf("agent-stop drop misattributed: %q", logs.String())
	}
}
