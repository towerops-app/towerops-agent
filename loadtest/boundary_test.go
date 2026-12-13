// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package loadtest

import (
	"bufio"
	"bytes"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
)

func TestOIDLessOrdersPrefixesAndArcs(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b []uint32
		want bool
	}{
		{"shorter prefix sorts first", []uint32{1, 2}, []uint32{1, 2, 3}, true},
		{"longer extension sorts last", []uint32{1, 2, 3}, []uint32{1, 2}, false},
		{"equal OIDs are not less", []uint32{1, 2}, []uint32{1, 2}, false},
		{"smaller arc", []uint32{1, 2}, []uint32{1, 3}, true},
		{"larger arc", []uint32{1, 3}, []uint32{1, 2}, false},
	} {
		if got := oidLess(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: oidLess(%v, %v) = %t, want %t", tc.name, tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDecodeTLVLengthFieldLimits(t *testing.T) {
	// A length-of-length of exactly four octets is accepted when the data holds
	// them, and a one-octet long form may describe an empty value.
	got, _, err := decodeTLV([]byte{0x04, 0x84, 0x00, 0x00, 0x00, 0x00})
	if err != nil || len(got.value) != 0 {
		t.Fatalf("four-octet length: value=%v err=%v, want empty value", got.value, err)
	}
	got, _, err = decodeTLV([]byte{0x04, 0x81, 0x00})
	if err != nil || len(got.value) != 0 {
		t.Fatalf("one-octet empty length: value=%v err=%v", got.value, err)
	}
	got, _, err = decodeTLV([]byte{0x04, 0x81, 0x01, 'x'})
	if err != nil || string(got.value) != "x" {
		t.Fatalf("exact long-form fit: value=%q err=%v", got.value, err)
	}
	// One byte more than the data holds must be refused.
	if _, _, err := decodeTLV([]byte{0x04, 0x81, 0x02, 'x'}); err == nil {
		t.Fatal("length one past the data was accepted")
	}
}

func TestEncodeIntContentWidths(t *testing.T) {
	for _, tc := range []struct {
		v    int64
		want []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x00, 0x80}},
		{-128, []byte{0x80}},
		{-129, []byte{0xff, 0x7f}},
		{math.MaxInt64, []byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		{math.MinInt64, []byte{0x80, 0, 0, 0, 0, 0, 0, 0}},
	} {
		if got := encodeIntContent(tc.v); !bytes.Equal(got, tc.want) {
			t.Errorf("encodeIntContent(%d) = % x, want % x", tc.v, got, tc.want)
		}
	}
}

func TestEncodeOIDContentBoundaries(t *testing.T) {
	if got := encodeOIDContent([]uint32{1}); got != nil {
		t.Fatalf("one-arc OID encoded to % x, want nil", got)
	}
	if got := encodeOIDContent([]uint32{1, 3}); !bytes.Equal(got, []byte{0x2b}) {
		t.Fatalf("two-arc OID = % x, want 2b", got)
	}
	// 0x7f is the largest single-octet arc; 0x80 needs a continuation octet.
	if got := encodeOIDContent([]uint32{1, 3, 0x7f}); !bytes.Equal(got, []byte{0x2b, 0x7f}) {
		t.Fatalf("arc 127 = % x, want 2b 7f", got)
	}
	if got := encodeOIDContent([]uint32{1, 3, 0x80}); !bytes.Equal(got, []byte{0x2b, 0x81, 0x00}) {
		t.Fatalf("arc 128 = % x, want 2b 81 00", got)
	}
}

func TestBuildMIBSentinelColumnsAndRows(t *testing.T) {
	mib := buildMIB(3, 2)
	var tableObjects, flatObjects int
	for _, obj := range mib.objects {
		oid := joinOID(obj.oid)
		switch {
		case bytes.HasPrefix([]byte(oid), []byte("1.3.6.1.2.1.1.")),
			bytes.HasPrefix([]byte(oid), []byte("1.3.6.1.4.1.50000.")):
			flatObjects++
			if obj.column != -1 || obj.row != -1 {
				t.Errorf("%s has column=%d row=%d, want -1/-1", oid, obj.column, obj.row)
			}
		default:
			tableObjects++
			if obj.column < 0 || obj.row < 1 || obj.row > 3 {
				t.Errorf("%s has column=%d row=%d outside the table", oid, obj.column, obj.row)
			}
		}
	}
	if flatObjects != 4+2*2 || tableObjects != 10*3 {
		t.Fatalf("flat=%d table=%d objects, want 8 and 30", flatObjects, tableObjects)
	}
	for i := 1; i < len(mib.objects); i++ {
		if !oidLess(mib.objects[i-1].oid, mib.objects[i].oid) {
			t.Fatalf("objects %d and %d are out of order", i-1, i)
		}
	}
}

func TestAnswerNextFromBeforeFirstObject(t *testing.T) {
	first := "1.3.6.1.2.1.1.1.0"
	for _, tc := range []struct {
		name string
		req  *snmpRequest
		non  bool
	}{
		{"getnext", &snmpRequest{version: 1, pduType: pduGetNext, varbinds: nullVBs("1.3")}, false},
		{"bulk repeater", &snmpRequest{version: 1, pduType: pduGetBulk, maxRepetitions: 1, varbinds: nullVBs("1.3")}, false},
		{"bulk varbind-major", &snmpRequest{version: 1, pduType: pduGetBulk, maxRepetitions: 1, varbinds: nullVBs("1.3")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Simulator{cfg: SimulatorConfig{DeviceCount: 1, NonInterleavedBulk: tc.non}, mib: buildMIB(2, 1)}
			vbs := s.answer(tc.req, 0)
			if len(vbs) != 1 || vbs[0].oid != first || vbs[0].tag == berEndOfMib {
				t.Fatalf("answer from before the first object = %+v, want %s", vbs, first)
			}
		})
	}
}

func TestShouldShrinkReplyBoundaries(t *testing.T) {
	bulk := func(repetitions int) *snmpRequest {
		return &snmpRequest{pduType: pduGetBulk, maxRepetitions: repetitions}
	}
	atLimit := make([]byte, maxReplyBytes)
	over := make([]byte, maxReplyBytes+1)
	if shouldShrinkReply(atLimit, bulk(2)) {
		t.Error("a reply exactly at the datagram limit was shrunk")
	}
	if !shouldShrinkReply(over, bulk(2)) {
		t.Error("a reply over the limit with repetitions to spare was kept")
	}
	if shouldShrinkReply(over, bulk(1)) {
		t.Error("a single-repetition reply was shrunk below one repetition")
	}
	if shouldShrinkReply(over, &snmpRequest{pduType: pduGet, maxRepetitions: 2}) {
		t.Error("a non-bulk reply was shrunk")
	}
}

func TestSimulatorLowLossStillAnswers(t *testing.T) {
	s := startSim(t, t.Context(), SimulatorConfig{DeviceCount: 1, LossPercent: 1})
	for range 40 {
		send(t, s, 0, buildRequest(1, "public", pduGet, 1, 0, 0, nullVBs("1.3.6.1.2.1.1.1.0")))
	}
	waitFor(t, "requests handled", func() bool { return s.Stats().Requests.Load() == 40 })
	if s.Stats().Dropped.Load() > 10 {
		t.Fatalf("1%% loss dropped %d of 40 requests", s.Stats().Dropped.Load())
	}
}

func TestDecodeBinaryClientPushExactFit(t *testing.T) {
	frame, err := decodeBinaryClientPush([]byte{0, 0, 0, 0})
	if err != nil || len(frame.rawPayload) != 0 {
		t.Fatalf("empty four-byte header: frame=%+v err=%v", frame, err)
	}
	frame, err = decodeBinaryClientPush([]byte{1, 1, 1, 1, 'j', 'r', 't', 'e'})
	if err != nil {
		t.Fatalf("exact-fit header rejected: %v", err)
	}
	if frame.joinRef != "j" || frame.topic != "t" || frame.event != "e" || frame.ref == nil || *frame.ref != "r" {
		t.Fatalf("decoded frame = %+v", frame)
	}
	if _, err := decodeBinaryClientPush([]byte{1, 1, 1, 1, 'j', 'r', 't'}); err == nil {
		t.Fatal("header one byte short was accepted")
	}
}

func TestHeartbeatZeroRevisionKeepsApplied(t *testing.T) {
	s := &ChannelServer{}
	s.applied.Store(7)
	payload, err := proto.Marshal(&pb.AgentHeartbeat{Version: "test", AppliedRevision: 0})
	if err != nil {
		t.Fatal(err)
	}
	s.handleAgentHeartbeat(inboundFrame{rawPayload: payload})
	if got := s.applied.Load(); got != 7 {
		t.Fatalf("zero revision overwrote applied=7 with %d", got)
	}
}

func TestResultLedgerCountsDuplicateFramesAndP95(t *testing.T) {
	l := NewResultLedger()
	now := time.Unix(1_800_000_000, 0)
	l.Record(ResultRecord{Key: "k", Sequence: 1, Arrived: now})
	l.Record(ResultRecord{Key: "k", Sequence: 1, Arrived: now})
	if got := l.byKey["k"].frames[1]; got != 2 {
		t.Fatalf("duplicate frame count = %d, want 2", got)
	}

	p := NewResultLedger()
	for i := 1; i <= 100; i++ {
		p.Record(ResultRecord{Key: "k" + itoa(i), Sequence: 1, Final: true, Arrived: now, Lag: time.Duration(i) * time.Millisecond})
	}
	if p95, n := p.lagP95(); p95 != 96*time.Millisecond || n != 100 {
		t.Fatalf("lagP95 = %v over %d samples, want 96ms over 100", p95, n)
	}
	one := NewResultLedger()
	one.Record(ResultRecord{Key: "a", Sequence: 1, Final: true, Arrived: now, Lag: 5 * time.Millisecond})
	if p95, n := one.lagP95(); p95 != 5*time.Millisecond || n != 1 {
		t.Fatalf("single-sample lagP95 = %v over %d", p95, n)
	}
}

func TestWebsocketDropScenarioDuration(t *testing.T) {
	for _, sc := range DefaultScenarios() {
		if sc.Name == "websocket_drop_60s_3000" {
			if sc.DropFor != 60*time.Second {
				t.Fatalf("drop window = %v, want 60s", sc.DropFor)
			}
			return
		}
	}
	t.Fatal("websocket drop scenario missing")
}

func TestThrottledConnRefillsFromElapsedTime(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	go func() { _, _ = server.Write(bytes.Repeat([]byte{'x'}, 4000)) }()

	conn := newThrottledConn(client, 1000)
	conn.mu.Lock()
	conn.budget = 0
	conn.last = time.Now().Add(-500 * time.Millisecond)
	conn.mu.Unlock()

	start := time.Now()
	buf := make([]byte, 4000)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	// Half a second at 1000 B/s refills about 500 bytes, immediately.
	if n < 400 || n > 600 {
		t.Fatalf("read %d bytes, want about 500 from the elapsed-time refill", n)
	}
	if waited := time.Since(start); waited > 400*time.Millisecond {
		t.Fatalf("read waited %v despite an accumulated budget", waited)
	}
}

type pendingHijacker struct {
	http.ResponseWriter
	conn net.Conn
	brw  *bufio.ReadWriter
}

func (h pendingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, h.brw, nil
}

// Bytes the HTTP layer buffered before the hijack must reach the peer before
// the socket is wrapped.
func TestThrottledHijackFlushesPendingResponse(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	brw := bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server))
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	w := &throttledResponseWriter{
		ResponseWriter: pendingHijacker{ResponseWriter: httptest.NewRecorder(), conn: server, brw: brw},
		bytesPerSec:    1000,
	}
	go func() { _, _, _ = w.Hijack() }()
	buf := make([]byte, 12)
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "HTTP/1.1 101" {
		t.Fatalf("pending response not flushed: %q err=%v", buf, err)
	}
}
