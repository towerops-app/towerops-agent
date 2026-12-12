// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
)

// dialWS opens a websocket connection to a test server whose accepted end is
// immediately closed, so every client write fails.
func dialWS(t *testing.T) (*wsConn, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		<-r.Context().Done() // hold the server side until the client leaves
	}))
	ws, err := wsDial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"))
	if err != nil {
		srv.Close()
		t.Fatalf("wsDial: %v", err)
	}
	return ws, srv.Close
}

func TestSessionWriteReportsWriteError(t *testing.T) {
	run := func(t *testing.T, binary bool) {
		ws, closeSrv := dialWS(t)
		defer closeSrv()
		defer func() { _ = ws.Close() }()
		// Kill the transport: every Write now fails.
		_ = ws.conn.CloseNow()

		s := &session{
			ctx:        context.Background(),
			cancel:     func() {},
			writeCh:    make(chan writeRequest, 4),
			writerDone: make(chan struct{}),
			writeErrCh: make(chan error, 4),
			ws:         ws,
		}
		ack := make(chan error, 1)
		buf := bytes.NewBufferString("frame")
		go s.write()
		s.writeCh <- writeRequest{data: []byte("x"), binary: binary, ack: ack, buf: buf}
		if err := <-ack; err == nil {
			t.Error("write error must reach the ack channel")
		}
		// The writer exits on the error after returning the consumed buffer.
		<-s.writerDone
		if buf.Len() != 0 {
			t.Error("failed write did not reset its pooled buffer")
		}
	}
	t.Run("binary", func(t *testing.T) { run(t, true) })
	t.Run("text", func(t *testing.T) { run(t, false) })
}

func TestSessionWriteDoesNotPublishEchoAfterCancellation(t *testing.T) {
	ws, closeSrv := dialWS(t)
	defer closeSrv()
	defer func() { _ = ws.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ws.Close(); err != nil {
		t.Fatalf("close websocket: %v", err)
	}
	s := &session{
		ctx:        ctx,
		cancel:     cancel,
		writeCh:    make(chan writeRequest, 1),
		writerDone: make(chan struct{}),
		writeErrCh: make(chan error, 1),
		ws:         ws,
	}
	ack := make(chan error, 1)
	s.writeCh <- writeRequest{data: []byte("cancelled"), ack: ack}
	go s.write()

	if err := <-ack; err == nil {
		t.Fatal("cancelled websocket write returned no error")
	}
	<-s.writerDone
	select {
	case err := <-s.writeErrCh:
		t.Fatalf("cancelled write echo was published as a second failure: %v", err)
	default:
	}
}

func TestSessionStopDrainsPools(t *testing.T) {
	orig := poolShutdownTimeout
	poolShutdownTimeout = 1 * time.Millisecond
	t.Cleanup(func() { poolShutdownTimeout = orig })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ws, closeSrv := dialWS(t)
	defer closeSrv()

	writerDone := make(chan struct{})
	readerDone := make(chan struct{})
	close(writerDone)
	close(readerDone)

	s := &session{
		ctx:           ctx,
		cancel:        cancel,
		ws:            ws,
		writeCh:       make(chan writeRequest),
		msgCh:         make(chan channelMsg),
		writerDone:    writerDone,
		readerDone:    readerDone,
		results:       newResultQueueForAgentBytes(ctx, 1<<20),
		inventoryWork: make(chan inventoryDecodeRequest),
	}
	s.scheduler = newRecurringScheduler(ctx, newManualScheduleClock())
	pools := testPools(t)
	s.pools = pools

	done := make(chan struct{})
	go func() { s.stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not finish")
	}
}

func TestSessionJoinErrors(t *testing.T) {
	newJoinSession := func(t *testing.T) *session {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		ws, _ := dialWS(t)
		return &session{
			ctx:   ctx,
			topic: "agent:cov",
			ws:    ws,
			msgCh: make(chan channelMsg, 4),
			errCh: make(chan error, 4),
		}
	}

	t.Run("join reply parse error", func(t *testing.T) {
		s := newJoinSession(t)
		s.msgCh <- channelMsg{Event: "phx_reply", Topic: "other", Payload: json.RawMessage(`{}`)}
		if err := s.join("token"); err == nil {
			t.Error("bad reply must fail the join")
		}
	})

	t.Run("read error during join", func(t *testing.T) {
		s := newJoinSession(t)
		s.errCh <- errors.New("socket died")
		if err := s.join("token"); err == nil || !strings.Contains(err.Error(), "socket died") {
			t.Errorf("read error must fail the join: %v", err)
		}
	})

	t.Run("join timeout", func(t *testing.T) {
		orig := joinTimeout
		joinTimeout = 10 * time.Millisecond
		t.Cleanup(func() { joinTimeout = orig })
		s := newJoinSession(t)
		if err := s.join("token"); err == nil || !strings.Contains(err.Error(), "join timeout") {
			t.Errorf("timeout: %v", err)
		}
	})

	t.Run("write failure", func(t *testing.T) {
		s := newJoinSession(t)
		_ = s.ws.conn.CloseNow()
		if err := s.join("token"); err == nil || !strings.Contains(err.Error(), "send join") {
			t.Errorf("write failure: %v", err)
		}
	})
}

func TestParseJoinReplyV2RejectsMalformedResponse(t *testing.T) {
	ref := "malformed"
	_, err := parseJoinReplyMsg(channelMsg{
		Event: "phx_reply", Topic: "agent:mine", Ref: &ref, Status: "error",
		Payload: json.RawMessage(`{"broken":`),
	}, "agent:mine")
	if err == nil {
		t.Fatal("malformed non-empty V2 response payload was accepted")
	}
}

func TestParseJoinReplyV2AcceptsEmptyAndObjectPayloads(t *testing.T) {
	ref := "1"
	for _, payload := range []string{"", "{}"} {
		t.Run("payload="+payload, func(t *testing.T) {
			capabilities, err := parseJoinReplyMsg(channelMsg{
				Event: "phx_reply", Topic: "agent:mine", Ref: &ref,
				Status: "ok", Payload: json.RawMessage(payload),
			}, "agent:mine")
			if err != nil {
				t.Fatalf("parseJoinReplyMsg(%q): %v", payload, err)
			}
			if len(capabilities) != 0 {
				t.Fatalf("capabilities = %v, want none", capabilities)
			}
		})
	}
}

func TestParseJoinReplyMsgErrors(t *testing.T) {
	// Wrong event.
	if _, err := parseJoinReplyMsg(channelMsg{Event: "push"}, "t"); err == nil {
		t.Error("non-reply event must fail")
	}
	// Empty status: payload parse error.
	if _, err := parseJoinReplyMsg(channelMsg{
		Event:   "phx_reply",
		Payload: json.RawMessage(`{bad`),
	}, "t"); err == nil {
		t.Error("bad payload must fail")
	}
	// Status present but response payload invalid.
	if _, err := parseJoinReplyMsg(channelMsg{
		Event:   "phx_reply",
		Status:  "ok",
		Payload: json.RawMessage(`{bad`),
	}, "t"); err == nil {
		t.Error("bad response payload must fail")
	}
	// Wrong topic.
	if _, err := parseJoinReplyMsg(channelMsg{
		Event: "phx_reply", Status: "ok", Topic: "other",
		Payload: json.RawMessage(`{"response":{"capabilities":[]}}`),
	}, "t"); err == nil {
		t.Error("wrong topic must fail")
	}
	// Missing ref.
	if _, err := parseJoinReplyMsg(channelMsg{
		Event: "phx_reply", Status: "ok", Topic: "t",
		Payload: json.RawMessage(`{"response":{"capabilities":[]}}`),
	}, "t"); err == nil {
		t.Error("missing ref must fail")
	}
	// A matching, successful reply still rejects malformed non-empty payloads.
	ref := "1"
	if _, err := parseJoinReplyMsg(channelMsg{
		Event: "phx_reply", Status: "ok", Topic: "t", Ref: &ref,
		Payload: json.RawMessage(`{bad`),
	}, "t"); err == nil || !strings.Contains(err.Error(), "join reply payload") {
		t.Errorf("malformed matching reply error = %v, want join reply payload error", err)
	}
	// Wrong ref.
	other := "9"
	if _, err := parseJoinReplyMsg(channelMsg{
		Event: "phx_reply", Status: "ok", Topic: "t", Ref: &other,
		Payload: json.RawMessage(`{"response":{"capabilities":[]}}`),
	}, "t"); err == nil {
		t.Error("wrong ref must fail")
	}
}

func TestParseJoinReplyLegacy(t *testing.T) {
	if _, err := decodeChannelFrame([]byte(`{bad`)); err == nil {
		t.Error("bad frame must fail")
	}
}

func TestPutFrameBufferPoolsOnlyAtOrBelowLimit(t *testing.T) {
	exact := bytes.NewBuffer(make([]byte, 0, maxPooledFrameBuffer))
	exact.WriteByte('x')
	if !shouldPoolFrameBuffer(exact) {
		t.Fatal("buffer with capacity exactly at the limit was rejected")
	}
	putFrameBuffer(exact)
	if exact.Len() != 0 {
		t.Fatal("pooled buffer was not reset")
	}

	oversized := bytes.NewBuffer(make([]byte, 0, maxPooledFrameBuffer+1))
	if shouldPoolFrameBuffer(oversized) {
		t.Fatal("buffer above the limit was accepted")
	}
	if shouldPoolFrameBuffer(nil) {
		t.Fatal("nil buffer was accepted")
	}
}

func TestMarshalPhoenixEnvelopeErrors(t *testing.T) {
	longTopic := strings.Repeat("t", 300)
	// Raw push over the field bound fails.
	if _, _, _, err := marshalPhoenixEnvelope(longTopic, "e", "j", []byte("{}"), nil, true); err == nil {
		t.Error("raw envelope must fail on long topic")
	}
	// V2 text envelope fails on invalid JSON payload.
	if _, _, _, err := marshalPhoenixEnvelope("t", "e", "j", []byte("{bad"), nil, false); err == nil {
		t.Error("v2 text envelope must fail on bad payload")
	}
}

func badProtoMessage() proto.Message {
	// 0xFF is invalid UTF-8: proto.Marshal rejects it deterministically.
	return &pb.SnmpResult{JobId: "\xff"}
}

func TestSendBinaryErrorPaths(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("marshal failure on raw lane", func(t *testing.T) {
		s := &session{ctx: ctx, serverCapabilities: map[string]struct{}{"x": {}}}
		if s.sendBinary("result", badProtoMessage()) {
			t.Error("marshal failure must return false")
		}
	})
	t.Run("marshal failure on text lane", func(t *testing.T) {
		s := &session{ctx: ctx}
		if s.sendBinary("result", badProtoMessage()) {
			t.Error("marshal failure must return false")
		}
	})
	t.Run("envelope error", func(t *testing.T) {
		s := &session{ctx: ctx, serverCapabilities: map[string]struct{}{"x": {}},
			topic: strings.Repeat("t", 300)}
		if s.sendBinary("result", &pb.AgentHeartbeat{}) {
			t.Error("envelope failure must return false")
		}
	})
	t.Run("write queue refusal", func(t *testing.T) {
		deadCtx, deadCancel := context.WithCancel(context.Background())
		deadCancel()
		s := &session{ctx: deadCtx, writeCh: make(chan writeRequest)}
		if s.sendBinary("result", &pb.AgentHeartbeat{}) {
			t.Error("refused write must return false")
		}
	})
}

func TestQueueResultFrameErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("cancelled session", func(t *testing.T) {
		deadCtx, deadCancel := context.WithCancel(context.Background())
		deadCancel()
		s := &session{ctx: deadCtx, results: newResultQueue(4)}
		if _, err := s.queueResultFrame([]outbound{{event: "result"}}, "result", true); err == nil {
			t.Error("cancelled session must error")
		}
	})
	t.Run("empty results", func(t *testing.T) {
		s := &session{ctx: ctx, results: newResultQueue(4)}
		if _, err := s.queueResultFrame(nil, "result", true); err == nil {
			t.Error("empty frame must error")
		}
	})
	t.Run("batch marshal error", func(t *testing.T) {
		s := &session{
			ctx: ctx, resultBatches: true,
			results:            newResultQueueForAgentBytes(ctx, 1<<20),
			writeCh:            make(chan writeRequest, 4),
			serverCapabilities: map[string]struct{}{"x": {}},
		}
		_, err := s.queueResultFrame([]outbound{{
			event:        "\xff", // invalid UTF-8: AgentResultEnvelope marshal fails
			protoPayload: []byte("x"),
		}}, "result", true)
		if err == nil {
			t.Error("batch marshal must fail on bad job id")
		}
	})
	t.Run("envelope error", func(t *testing.T) {
		s := &session{
			ctx: ctx, topic: strings.Repeat("t", 300), resultBatches: true,
			results:            newResultQueueForAgentBytes(ctx, 1<<20),
			writeCh:            make(chan writeRequest, 4),
			serverCapabilities: map[string]struct{}{"x": {}},
		}
		_, err := s.queueResultFrame([]outbound{{event: "result", protoPayload: []byte("x")}}, "result", true)
		if err == nil {
			t.Error("envelope failure must error")
		}
	})
	t.Run("write queue refusal", func(t *testing.T) {
		orig := writeQueueTimeout
		writeQueueTimeout = 5 * time.Millisecond
		t.Cleanup(func() { writeQueueTimeout = orig })
		s := &session{
			ctx: ctx, resultBatches: false,
			results:            newResultQueueForAgentBytes(ctx, 1<<20),
			writeCh:            make(chan writeRequest), // unbuffered, no writer
			serverCapabilities: map[string]struct{}{"x": {}},
		}
		if _, err := s.queueResultFrame([]outbound{{event: "result", protoPayload: []byte("x")}}, "result", true); err == nil {
			t.Error("refused write must error")
		}
	})
}

func TestResolveAndSettleInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("write ack updates sentAt", func(t *testing.T) {
		s := &session{
			ctx: ctx, results: newResultQueueForAgentBytes(ctx, 1<<20),
			pending:            map[string]pendingResult{"7": {result: outbound{event: "result", sequence: 3}}},
			serverCapabilities: map[string]struct{}{capabilityResultAck: {}},
		}
		s.ackedResults.Store(0)
		res := outbound{event: "result", sequence: 3, encodedBytes: 10}
		w := &inFlightWrite{ref: "7", spooled: true, results: []outbound{res}}
		if err := s.resolveInFlight(w, nil); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if p := s.pending["7"]; p.sentAt.IsZero() {
			t.Error("sentAt must be stamped")
		}
		if s.ackedResults.Load() != 1 {
			t.Errorf("ackedResults = %d", s.ackedResults.Load())
		}
	})

	t.Run("write failure retries results", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{ctx: ctx, results: results}
		res := outbound{event: "result", sequence: 3, encodedBytes: 10}
		results.hold(res) // pretend it was sent and held
		w := &inFlightWrite{ref: "9", spooled: true, results: []outbound{res}}
		if err := s.resolveInFlight(w, errors.New("write failed")); err == nil {
			t.Error("resolve must surface the write error")
		}
		// The retry is renumbered in send order (issue 5148): its old
		// sequence is already below the server's handled-through mark.
		if got, ok := results.takeRetry(); !ok || got.sequence != 0 {
			t.Errorf("failed write must retry the result renumbered, got %+v %v", got, ok)
		}
	})

	t.Run("inFlightResults falls back to single result", func(t *testing.T) {
		w := &inFlightWrite{result: outbound{event: "trap"}}
		got := inFlightResults(w)
		if len(got) != 1 || got[0].event != "trap" {
			t.Errorf("fallback = %v", got)
		}
	})

	t.Run("settleInFlight retries unfinished write", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{ctx: ctx, results: results}
		res := outbound{event: "result", sequence: 5, encodedBytes: 10}
		w := &inFlightWrite{ack: make(chan error, 1), spooled: true, results: []outbound{res}}
		s.settleInFlight(w)
		if got, ok := results.takeRetry(); !ok || got.sequence != 0 {
			t.Errorf("unfinished write must be retried renumbered, got %+v %v", got, ok)
		}
	})
}

func TestRequeueRejectedPaths(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("byte mode hold released before requeue", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{ctx: ctx, results: results}
		res := outbound{event: "result", sequence: 9, encodedBytes: 10}
		results.hold(res)
		s.requeueRejected([]outbound{res}, 0)
		select {
		case <-results.items:
		default:
			t.Error("rejected result must re-enter the spool")
		}
	})

	t.Run("delayed rejection requeues via timer", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{ctx: ctx, results: results}
		res := outbound{event: "result", sequence: 10, encodedBytes: 10}
		s.requeueRejected([]outbound{res}, 20*time.Millisecond)
		select {
		case <-results.items:
		case <-time.After(2 * time.Second):
			t.Fatal("delayed requeue did not land")
		}
	})

	t.Run("multi-result batch requeues atomically", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{ctx: ctx, results: results}
		batch := []outbound{
			{event: "result", sequence: 11, encodedBytes: 10},
			{event: "result", sequence: 12, encodedBytes: 10},
		}
		s.requeueRejected(batch, 0)
		select {
		case got := <-results.items:
			if got.sequence != 0 {
				t.Errorf("first requeue must be renumbered (issue 5148), got %d", got.sequence)
			}
		default:
			t.Error("batch must requeue")
		}
	})

	t.Run("rejected frame retries intact and clears sequences", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		frame := []outbound{
			{event: "result", sequence: 21, encodedBytes: 10},
			{event: "result", sequence: 22, encodedBytes: 10},
		}
		results.retryFrame(frame)
		got, ok := results.takeRejectedFrame()
		if !ok {
			t.Fatal("rejected frame did not come back")
		}
		if len(got) != 2 {
			t.Fatalf("frame holds %d results, want 2", len(got))
		}
		for i, r := range got {
			if r.sequence != 0 {
				t.Errorf("retried result %d keeps sequence %d, want renumbered (issue 5148)", i, r.sequence)
			}
		}
	})

	t.Run("empty counts the rejected deque", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		results.retryFrame([]outbound{{event: "result", encodedBytes: 1}})
		if results.empty() {
			t.Error("empty() must see a held rejected frame")
		}
		if _, ok := results.takeRejectedFrame(); !ok {
			t.Fatal("frame missing")
		}
	})

	t.Run("full spool drops the batch with an error log", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 40)
		s := &session{ctx: ctx, results: results}
		batch := []outbound{
			{event: "result", sequence: 13, payload: json.RawMessage(strings.Repeat("x", 30))},
			{event: "result", sequence: 14, payload: json.RawMessage(strings.Repeat("x", 30))},
		}
		s.requeueRejected(batch, 0)
		if results.dropped.Load() == 0 {
			t.Error("dropped batch must count")
		}
	})

	t.Run("refused batch requeue leaves nothing queued (issue 152)", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 16)
		s := &session{ctx: ctx, results: results}
		batch := []outbound{
			{event: "result", sequence: 16, payload: json.RawMessage(strings.Repeat("x", 8))},
			{event: "result", sequence: 17, payload: json.RawMessage(strings.Repeat("x", 9))},
		}
		s.requeueRejected(batch, 0)
		if len(results.items) != 0 || results.byteUsage.Load() != 0 || results.depth.Load() != 0 {
			t.Fatalf("dropped requeue left items=%d bytes=%d depth=%d, want all zero",
				len(results.items), results.byteUsage.Load(), results.depth.Load())
		}
		if results.dropped.Load() != 2 {
			t.Errorf("both rejected results must count as dropped, got %d", results.dropped.Load())
		}
	})

	t.Run("single result on a full spool drops", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 10)
		s := &session{ctx: ctx, results: results}
		s.requeueRejected([]outbound{{event: "result", sequence: 15,
			payload: json.RawMessage(strings.Repeat("x", 30))}}, 0)
		if results.dropped.Load() == 0 {
			t.Error("oversized requeue must count as dropped")
		}
	})
}

func TestResultQueueBatchAndRing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("enqueueBatch rolls back on partial failure", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 30)
		batch := []outbound{
			{event: "result", payload: json.RawMessage(strings.Repeat("x", 20))},
			{event: "result", payload: json.RawMessage(strings.Repeat("x", 20))},
		}
		if q.enqueueBatch(batch) {
			t.Error("batch must fail past the budget")
		}
		if q.byteUsage.Load() != 0 {
			t.Errorf("rollback must release the byte charge: %d", q.byteUsage.Load())
		}
	})

	t.Run("refused enqueueBatch leaves nothing queued (issue 152)", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 16)
		batch := []outbound{
			{event: "result", sequence: 3, payload: json.RawMessage(strings.Repeat("x", 8))},
			{event: "result", sequence: 4, payload: json.RawMessage(strings.Repeat("x", 9))},
		}
		if q.enqueueBatch(batch) {
			t.Fatal("17 bytes must not fit a 16-byte spool")
		}
		if len(q.items) != 0 || q.byteUsage.Load() != 0 || q.depth.Load() != 0 {
			t.Fatalf("refused batch left items=%d bytes=%d depth=%d, want all zero",
				len(q.items), q.byteUsage.Load(), q.depth.Load())
		}
		if q.dropped.Load() != 2 {
			t.Errorf("every result of a refused batch must count as dropped, got %d", q.dropped.Load())
		}
	})

	t.Run("refused trap batch releases the trap budget", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 160)
		batch := []outbound{
			{event: "trap", payload: json.RawMessage(strings.Repeat("x", 15))},
			{event: "trap", payload: json.RawMessage(strings.Repeat("x", 15))},
		}
		if q.enqueueBatch(batch) {
			t.Fatal("30 trap bytes must not fit a 20-byte trap budget")
		}
		if len(q.items) != 0 || q.byteUsage.Load() != 0 || q.trapUsage.Load() != 0 || q.depth.Load() != 0 {
			t.Fatalf("refused trap batch left items=%d bytes=%d traps=%d depth=%d",
				len(q.items), q.byteUsage.Load(), q.trapUsage.Load(), q.depth.Load())
		}
	})

	t.Run("accepted enqueueBatch charges every result", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 17)
		batch := []outbound{
			{event: "result", sequence: 5, encodedBytes: 1, payload: json.RawMessage(strings.Repeat("x", 8))},
			{event: "result", sequence: 6, encodedBytes: 1, payload: json.RawMessage(strings.Repeat("x", 9))},
		}
		if !q.enqueueBatch(batch) {
			t.Fatal("17 bytes must fit a 17-byte spool")
		}
		if len(q.items) != 2 || q.byteUsage.Load() != 17 || q.depth.Load() != 2 {
			t.Fatalf("items=%d bytes=%d depth=%d, want 2, 17, 2",
				len(q.items), q.byteUsage.Load(), q.depth.Load())
		}
		for _, want := range []int{8, 9} {
			got := <-q.items
			if got.sequence != 0 || got.encodedBytes != want {
				t.Errorf("queued result sequence=%d charge=%d, want 0 and %d",
					got.sequence, got.encodedBytes, want)
			}
		}
	})

	t.Run("full ingress keeps handed-over results charged", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		q.items = make(chan outbound, 1)
		batch := []outbound{
			{event: "result", payload: json.RawMessage(strings.Repeat("x", 8))},
			{event: "result", payload: json.RawMessage(strings.Repeat("x", 9))},
		}
		if q.enqueueBatch(batch) {
			t.Fatal("batch must fail when the ingress fills")
		}
		if len(q.items) != 1 || q.byteUsage.Load() != 8 || q.depth.Load() != 1 || q.dropped.Load() != 1 {
			t.Fatalf("items=%d bytes=%d depth=%d dropped=%d, want 1, 8, 1, 1",
				len(q.items), q.byteUsage.Load(), q.depth.Load(), q.dropped.Load())
		}
	})

	t.Run("oversized enqueue drops silently in byte mode", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 10)
		q.enqueue(outbound{event: "result", encodedBytes: 100})
		if q.byteUsage.Load() != 0 {
			t.Error("oversized delayed result must not charge the spool")
		}
	})

	t.Run("hold grows the ring", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		for i := uint64(1); i <= 20; i++ {
			q.hold(outbound{event: "result", sequence: i, encodedBytes: 1})
		}
		if q.pendingAckCount() != 20 {
			t.Errorf("held = %d", q.pendingAckCount())
		}
	})

	t.Run("ackThrough releases prefix and keeps tail", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		for i := uint64(1); i <= 6; i++ {
			q.hold(outbound{event: "result", sequence: i, encodedBytes: 1})
		}
		if released := q.ackThrough(4); released != 4 {
			t.Errorf("released = %d", released)
		}
		if q.pendingAckCount() != 2 {
			t.Errorf("kept = %d", q.pendingAckCount())
		}
	})

	t.Run("dropSent compacts the ring", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		for i := uint64(1); i <= 5; i++ {
			q.hold(outbound{event: "result", sequence: i, encodedBytes: 1})
		}
		q.dropSent(3)
		if q.pendingAckCount() != 4 {
			t.Errorf("after drop = %d", q.pendingAckCount())
		}
		q.dropSent(99) // absent sequence is a no-op
	})

	t.Run("unhold frees capacity without the buffer", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		q.hold(outbound{event: "result", sequence: 7, encodedBytes: 10})
		before := q.byteUsage.Load()
		q.unhold(7)
		if got := q.byteUsage.Load(); got != before-10 {
			t.Errorf("byteUsage = %d", got)
		}
		if q.pendingAckCount() != 0 {
			t.Error("unhold must remove the entry")
		}
		q.unhold(77) // absent sequence
	})

	t.Run("ack drops held result in byte mode", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		q.hold(outbound{event: "result", sequence: 3, encodedBytes: 5})
		q.ack(outbound{event: "result", sequence: 3, encodedBytes: 5})
		if q.pendingAckCount() != 0 {
			t.Error("ack must release the held result")
		}
	})

	t.Run("retryBatch preserves order", func(t *testing.T) {
		q := newResultQueue(4)
		q.retryBatch([]outbound{
			{event: "first", sequence: 1},
			{event: "second", sequence: 2},
		})
		first, ok := q.takeRetry()
		if !ok || first.event != "first" {
			t.Errorf("first retry = %+v %v", first, ok)
		}
		second, ok := q.takeRetry()
		if !ok || second.event != "second" {
			t.Errorf("second retry = %+v %v", second, ok)
		}
	})

	t.Run("retry lane holds a full batch frame without blocking", func(t *testing.T) {
		// Issue 5147: a result_batch frame can carry resultBatchMaxEnvelopes
		// results, which overflowed the old bounded retry channel and wedged
		// the session loop that was pushing to it.
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{ctx: ctx, results: results}
		frame := make([]outbound, resultBatchMaxEnvelopes)
		for i := range frame {
			frame[i] = outbound{event: "check_result", sequence: uint64(i + 1),
				payload: json.RawMessage(strconv.Itoa(i)), encodedBytes: 10}
			results.hold(frame[i])
		}

		for _, run := range []struct {
			name string
			call func() error
		}{
			{"resolveInFlight write error", func() error {
				return s.resolveInFlight(
					&inFlightWrite{ref: "w1", spooled: true, results: frame},
					errors.New("write failed"),
				)
			}},
			{"endLoop with write in flight", func() error {
				var lanes [5][]outbound
				return s.endLoop(&lanes, &inFlightWrite{
					ack:     make(chan error, 1),
					spooled: true,
					results: frame,
				}, nil)
			}},
		} {
			done := make(chan struct{})
			go func() { _ = run.call(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s blocked on a full batch frame", run.name)
			}
			for i, want := range frame {
				got, ok := results.takeRetry()
				// Order survives; sequences do not, they are renumbered in
				// send order (issue 5148). The payload marks the slot.
				if !ok || got.sequence != 0 || string(got.payload) != string(want.payload) {
					t.Fatalf("%s: retry %d = %+v %v", run.name, i, got, ok)
				}
			}
		}
	})

	t.Run("requeueLanes byte mode re-enqueues", func(t *testing.T) {
		q := newResultQueueForAgentBytes(ctx, 1<<20)
		var lanes [5][]outbound
		lanes[1] = []outbound{{event: "check_result", encodedBytes: 5}}
		q.requeueLanes(&lanes)
		select {
		case got := <-q.items:
			if got.event != "check_result" {
				t.Errorf("requeued = %q", got.event)
			}
		default:
			t.Error("lane result must re-enter")
		}
		if lanes[1] != nil {
			t.Error("lane must be cleared")
		}
	})

	t.Run("requeueLanes count mode pushes to items", func(t *testing.T) {
		q := newResultQueue(4)
		var lanes [5][]outbound
		lanes[2] = []outbound{{event: "result"}}
		q.requeueLanes(&lanes)
		select {
		case <-q.items:
		default:
			t.Error("count-mode lane must push to items")
		}
	})
}

func TestJobPoolsSnapshots(t *testing.T) {
	// Nil pools are skipped in load snapshots.
	pools := &jobPools{snmp: newWorkerPool(1)}
	defer pools.snmp.stop()
	loads := pools.loadSnapshots()
	found := false
	for _, l := range loads {
		if l.Name == "snmp" {
			found = true
		}
	}
	if !found || len(loads) != 1 {
		t.Errorf("loads = %v", loads)
	}
	var nilPools *jobPools
	if nilPools.loadSnapshots() != nil {
		t.Error("nil pools must not panic")
	}

	// idle() reports false while a pool holds work.
	busyPools := &jobPools{snmp: newWorkerPool(1)}
	defer busyPools.snmp.stop()
	release := make(chan struct{})
	started := make(chan struct{})
	busyPools.snmp.submit(context.Background(), func() { close(started); <-release })
	<-started
	if busyPools.idle() {
		t.Error("busy pool must not report idle")
	}
	close(release)
}

func TestSubmitJobPingPaths(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("refusing ping pool reports rejection", func(t *testing.T) {
		pools := testPools(t)
		pools.ping.paused.Store(true)
		out := newResultQueue(8)
		done := make(chan struct{})
		job := &pb.AgentJob{
			JobId:      "ping-refuse",
			JobType:    pb.JobType_PING,
			DeviceId:   "dev-p",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.1.2.3"},
		}
		// A paused pool's refusing() flag rejects before dispatch.
		if pools.ping.refusing() == false {
			t.Skip("refusing() false")
		}
		ok := submitJob(ctx, job, pools, out, func() { close(done) }, false, time.Time{})
		<-done
		if ok {
			t.Error("refused submit must return false")
		}
		select {
		case n := <-pools.notices:
			if n.event != "pool_overload" {
				t.Errorf("notice = %q", n.event)
			}
		default:
			// Rejection reporting may or may not enqueue depending on notice
			// saturation; the covered path is the refusal itself.
		}
	})

	t.Run("cancelled context skips ping dispatch", func(t *testing.T) {
		pools := testPools(t)
		out := newResultQueue(8)
		done := make(chan struct{})
		deadCtx, deadCancel := context.WithCancel(context.Background())
		deadCancel()
		job := &pb.AgentJob{
			JobId:      "ping-cancel",
			JobType:    pb.JobType_PING,
			DeviceId:   "dev-p2",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.1.2.4"},
		}
		submitJob(deadCtx, job, pools, out, func() { close(done) }, false, time.Time{})
		<-done
	})

	t.Run("unsupported job type reports and completes", func(t *testing.T) {
		pools := testPools(t)
		out := newResultQueue(8)
		done := make(chan struct{})
		job := &pb.AgentJob{JobId: "weird", JobType: pb.JobType(99), DeviceId: "dev-w"}
		ok := submitJob(ctx, job, pools, out, func() { close(done) }, false, time.Time{})
		<-done
		if ok {
			t.Error("unsupported job must not be accepted")
		}
	})
}

// loopSession builds a minimal session for driving loop(). The caller feeds
// msgCh/errCh/traps and ends the loop by cancelling ctx or failing errCh.
func loopSession(ctx context.Context, results *resultQueue) (*session, context.CancelFunc) {
	sessionCtx, cancel := context.WithCancel(ctx)
	s := &session{
		ctx:        sessionCtx,
		cancel:     cancel,
		topic:      "agent:cov",
		writeCh:    make(chan writeRequest, 64),
		msgCh:      make(chan channelMsg),
		errCh:      make(chan error, 8),
		writeErrCh: make(chan error, 8),
		notices:    make(chan outbound, 8),
		results:    results,
	}
	return s, cancel
}

// runLoopFor sends messages, then terminates the loop through the same
// inbound channel. msgCh is unbuffered and FIFO, so once the restart send is
// received every driven message before it has been handled.
func runLoopFor(t *testing.T, s *session, cancel context.CancelFunc, drive func()) error {
	t.Helper()
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	drive()
	select {
	case s.msgCh <- channelMsg{Event: "restart", Topic: s.topic}:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not accept the restart message")
	}
	select {
	case err := <-done:
		if errors.Is(err, errRestartRequested) {
			return nil
		}
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not exit")
		return nil
	}
}

func TestLoopTrapBranches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("nil trap ignored", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s, end := loopSession(ctx, results)
		traps := make(chan *pb.SnmpTrap)
		s.traps = traps
		if err := runLoopFor(t, s, end, func() { traps <- nil }); err != nil &&
			!errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
	})

	t.Run("trap spooled", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s, end := loopSession(ctx, results)
		traps := make(chan *pb.SnmpTrap, 2)
		s.traps = traps
		traps <- &pb.SnmpTrap{SourceIp: "10.2.2.2", TrapOid: ".1.3.6.1.1.5.3"}
		defer end()
		done := make(chan error, 1)
		go func() { done <- s.loop(context.Background()) }()
		select {
		case <-s.writeCh: // trap result staged and written
		case <-time.After(2 * time.Second):
			t.Fatal("trap did not reach the writer")
		}
		end()
		if err := <-done; err != nil && !errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
	})

	t.Run("oversized trap counts a drop", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 4096) // room for the 1KiB room check, not the trap
		s, end := loopSession(ctx, results)
		traps := make(chan *pb.SnmpTrap)
		s.traps = traps
		before := trapDroppedTotal.Load()
		if err := runLoopFor(t, s, end, func() {
			traps <- &pb.SnmpTrap{SourceIp: "10.2.2.2", TrapOid: ".1.3.6.1.6.3.1.1.5.3",
				Varbinds: map[string]string{strings.Repeat("1", 9000): strings.Repeat("x", 8192)}}
		}); err != nil &&
			!errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
		if trapDroppedTotal.Load() == before {
			t.Error("oversized trap must count a spool drop")
		}
	})
}

func TestLoopReplyAndAck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("phx_reply resolves pending", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s, end := loopSession(ctx, results)
		ref := "11"
		s.trackPendingFrame(ref, []outbound{{event: "result", payload: json.RawMessage(`{}`), sequence: 1}}, true)
		if err := runLoopFor(t, s, end, func() {
			payload, _ := json.Marshal(map[string]any{
				"status":   "ok",
				"response": map[string]string{},
			})
			s.msgCh <- channelMsg{Event: "phx_reply", Topic: "agent:cov", Ref: &ref, Payload: payload}
		}); err != nil &&
			!errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
		if _, ok := s.pending[ref]; ok {
			t.Error("reply must clear the pending entry")
		}
	})

	t.Run("phx_reply on phoenix topic also dispatches", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s, end := loopSession(ctx, results)
		ref := "12"
		if err := runLoopFor(t, s, end, func() {
			payload, _ := json.Marshal(map[string]any{"status": "ok", "response": map[string]string{}})
			s.msgCh <- channelMsg{Event: "phx_reply", Topic: "phoenix", Ref: &ref, Payload: payload}
		}); err != nil &&
			!errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
	})

	t.Run("result_ack releases held results", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s, end := loopSession(ctx, results)
		results.hold(outbound{event: "result", sequence: 7, encodedBytes: 5})
		ack := &pb.AgentResultAck{CumulativeSequence: 7}
		raw, err := proto.Marshal(ack)
		if err != nil {
			t.Fatal(err)
		}
		if err := runLoopFor(t, s, end, func() {
			s.msgCh <- channelMsg{Event: "result_ack", Binary: true, Payload: raw}
		}); err != nil &&
			!errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
		if results.pendingAckCount() != 0 {
			t.Error("ack must release the held result")
		}
	})
}

func TestLoopHeartbeatTicks(t *testing.T) {
	origHB, origCHB := heartbeatInterval, channelHeartbeatInterval
	heartbeatInterval = 20 * time.Millisecond
	channelHeartbeatInterval = 20 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval, channelHeartbeatInterval = origHB, origCHB })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	s, end := loopSession(ctx, results)
	defer end()
	s.ws = &wsConn{localAddr: "127.0.0.1:5050"} // heartbeat reads LocalIP

	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()

	// Both tickers fire: the heartbeat result and the channel heartbeat land
	// on writeCh.
	got := 0
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && got < 2 {
		select {
		case <-s.writeCh:
			got++
		case <-time.After(50 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, errSessionCancelled) {
		t.Fatalf("loop: %v", err)
	}
	if got < 1 {
		t.Error("no heartbeat frames written")
	}
}

func TestSessionLoopRoutesUnrelatedReplyWhileWriteIsInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	s, end := loopSession(ctx, results)
	defer end()

	if !results.enqueue(outbound{
		event: "result", payload: json.RawMessage(`{}`), encodedBytes: 2,
	}) {
		t.Fatal("could not enqueue in-flight result")
	}
	otherRef := "unrelated"
	rejected := outbound{event: "result", payload: json.RawMessage(`{"id":2}`), encodedBytes: 8}
	s.trackPendingFrame(otherRef, []outbound{rejected}, true)

	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	select {
	case <-s.writeCh:
	case <-time.After(time.Second):
		t.Fatal("in-flight result was not written")
	}
	reply := channelMsg{
		Event: "phx_reply", Topic: s.topic, Ref: &otherRef, Status: "error",
		Payload: json.RawMessage(`{"reason":"temporary"}`),
	}
	select {
	case s.msgCh <- reply:
	case <-time.After(time.Second):
		t.Fatal("loop did not accept unrelated reply")
	}
	select {
	case got := <-results.items:
		if got.attempts != 1 || string(got.payload) != string(rejected.payload) {
			t.Fatalf("requeued result = %+v, want unrelated rejected result", got)
		}
	case <-time.After(time.Second):
		t.Fatal("unrelated rejection was not handled while another frame was in flight")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("loop did not stop")
	}
}

func TestLoopBatchFlushDoesNotQueueWhileFrameIsInFlight(t *testing.T) {
	orig := resultBatchFlushDelay
	resultBatchFlushDelay = 10 * time.Millisecond
	t.Cleanup(func() { resultBatchFlushDelay = orig })

	ctx, cancel := context.WithCancel(context.Background())
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	s, end := loopSession(ctx, results)
	defer end()
	s.resultBatches = true
	s.serverCapabilities = map[string]struct{}{capabilityResultBatch: {}}

	if !results.enqueue(outbound{
		event: "result", lane: 2, solo: true, payload: json.RawMessage(`{}`), encodedBytes: 2,
	}) {
		t.Fatal("could not enqueue solo fixture")
	}
	if !results.enqueue(outbound{
		event: "result", lane: 2, payload: json.RawMessage(`{}`), encodedBytes: 2,
	}) {
		t.Fatal("could not enqueue second fixture")
	}
	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	select {
	case <-s.writeCh:
	case <-time.After(time.Second):
		t.Fatal("first batch frame was not written")
	}

	// The second result was staged as the first frame was formed. The flush
	// ticker may fire, but it must not queue another frame until the writer
	// acknowledges the first one.
	select {
	case req := <-s.writeCh:
		t.Fatalf("queued another frame while the first was in flight: %s", req.data)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, errSessionCancelled) {
			t.Fatalf("loop: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("loop did not stop")
	}
}

func TestLoopBatchFlush(t *testing.T) {
	orig := resultBatchFlushDelay
	resultBatchFlushDelay = 10 * time.Millisecond
	t.Cleanup(func() { resultBatchFlushDelay = orig })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := newResultQueueForAgentBytes(ctx, 1<<20)
	s, end := loopSession(ctx, results)
	defer end()
	s.resultBatches = true
	s.serverCapabilities = map[string]struct{}{capabilityResultBatch: {}}

	// Park a result so the flush has something to write.
	results.enqueue(outbound{event: "result", protoPayload: []byte("x"), encodedBytes: 1})

	done := make(chan error, 1)
	go func() { done <- s.loop(context.Background()) }()
	select {
	case req := <-s.writeCh:
		if len(req.data) == 0 {
			t.Error("empty batch frame")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("batch flush did not write")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, errSessionCancelled) {
		t.Fatalf("loop: %v", err)
	}
}

func TestDrainSpoolAndResultsDrained(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("empty spool drains immediately", func(t *testing.T) {
		s := &session{ctx: ctx, results: newResultQueue(4)}
		if !s.drainSpool(ctx) {
			t.Error("empty spool must drain")
		}
	})

	t.Run("busy pools block the drain until ctx", func(t *testing.T) {
		pools := testPools(t)
		release := make(chan struct{})
		started := make(chan struct{})
		pools.snmp.submit(context.Background(), func() { close(started); <-release })
		<-started
		s := &session{ctx: ctx, pools: pools, results: newResultQueue(4)}
		drainCtx, drainCancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer drainCancel()
		if s.drainSpool(drainCtx) {
			t.Error("busy pools must block the drain")
		}
		close(release)
		if !pools.stopAccepting.Load() {
			t.Error("drain must stop accepting work")
		}
	})

	t.Run("resultsDrained nil pools", func(t *testing.T) {
		s := &session{ctx: ctx, results: newResultQueue(4)}
		if !s.resultsDrained() {
			t.Error("nil pools must be idle")
		}
	})
}

func TestPrunePendingExpired(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{ctx: ctx, results: newResultQueue(4)}
	s.trackPendingFrame("old", []outbound{{event: "result", payload: json.RawMessage(`{}`)}}, true)
	entry := s.pending["old"]
	entry.sentAt = time.Now().Add(-2 * pendingReplyTTL)
	s.pending["old"] = entry
	s.prunePending()
	if _, ok := s.pending["old"]; ok {
		t.Error("expired pending must be pruned")
	}
}

func TestEvictOldestPending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{ctx: ctx, results: newResultQueue(4)}
	s.trackPendingFrame("first", []outbound{{event: "result"}}, true)
	s.trackPendingFrame("second", []outbound{{event: "result"}}, true)
	s.evictOldestPending()
	if _, ok := s.pending["first"]; ok {
		t.Error("oldest must be evicted")
	}
	if _, ok := s.pending["second"]; !ok {
		t.Error("newest must remain")
	}

	s.serverCapabilities = map[string]struct{}{capabilityResultAck: {}}
	s.trackPendingFrame("notice", []outbound{{event: "overloaded_notice"}}, false)
	s.evictOldestPending()
	if _, ok := s.pending["second"]; !ok {
		t.Error("ack-mode spooled entry was evicted by count")
	}
	if _, ok := s.pending["notice"]; ok {
		t.Error("unspooled entry survived count eviction")
	}

	// Empty map: no-op.
	s.pending = nil
	s.evictOldestPending()
}

// A rejected frame that cannot be queued for the writer goes back to the
// rejected deque intact; a lane-assembled frame goes back to the retry lane
// (issue 214).
func TestStartNextFrameErrorRestoresFrame(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orig := writeQueueTimeout
	writeQueueTimeout = 5 * time.Millisecond
	t.Cleanup(func() { writeQueueTimeout = orig })

	t.Run("rejected frame returns to the deque", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{
			ctx: ctx, results: results,
			writeCh:            make(chan writeRequest), // unbuffered, no writer
			serverCapabilities: map[string]struct{}{"x": {}},
		}
		frame := []outbound{{event: "result", protoPayload: []byte("x"), encodedBytes: 1}}
		results.retryFrame(frame)
		var lanes [5][]outbound
		if _, err := s.startNextFrame(&lanes, true); err == nil {
			t.Fatal("startNextFrame with a dead writer must error")
		}
		back, ok := results.takeRejectedFrame()
		if !ok {
			t.Fatal("rejected frame was not restored to the deque")
		}
		if len(back) != 1 {
			t.Fatalf("restored frame holds %d results, want 1", len(back))
		}
	})

	t.Run("lane frame returns to the retry lane", func(t *testing.T) {
		results := newResultQueueForAgentBytes(ctx, 1<<20)
		s := &session{
			ctx: ctx, results: results,
			writeCh:            make(chan writeRequest),
			serverCapabilities: map[string]struct{}{"x": {}},
		}
		if !results.enqueue(outbound{event: "result", protoPayload: []byte("x")}) {
			t.Fatal("seed enqueue failed")
		}
		var lanes [5][]outbound
		staged := <-results.items
		lanes[staged.lane] = append(lanes[staged.lane], staged)
		if _, err := s.startNextFrame(&lanes, true); err == nil {
			t.Fatal("startNextFrame with a dead writer must error")
		}
		if _, ok := results.takeRetry(); !ok {
			t.Fatal("lane frame was not restored to the retry lane")
		}
	})
}
