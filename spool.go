package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
)

// resultDropLogInterval bounds repeated spool saturation logs.
var resultDropLogInterval = time.Minute

// outbound is one pre-encoded result addressed to a Phoenix channel event.
// The payload is built exactly once into a pooled buffer (B7): no protobuf
// re-marshal, no base64 string, and no JSON map at enqueue time. It survives
// reconnects without retaining mutable executor state. reserved marks results
// on the bulk lane.
type outbound struct {
	event string
	// protoPayload is the exact protobuf bytes. It is the source of truth for
	// result_batch envelopes and is wrapped into base64 JSON only for a
	// single legacy/V2-text frame.
	protoPayload []byte
	// payload is a prebuilt legacy JSON frame payload, used by direct
	// session tests and by inbound notices that do not originate from a
	// proto.Message executor result.
	payload  json.RawMessage
	reserved bool
	// attempts counts server-rejected deliveries; handleResultReply retries
	// the first rejection and drops the second.
	attempts int
	// solo forces the result out as its own frame: a batch refused with
	// batch_too_large or unsupported_batch_event is split so only the
	// offending result is refused again (issue 185).
	solo bool
	// Delivery sequence, assigned in send order. The server acks results by
	// sequence; requeued results are cleared and renumbered in send order
	// (issue 5148).
	sequence uint64
	// Delivery lane. Lower is more urgent; see resultPriority.
	lane uint8
	// encodedBytes is the spool charge: the retained payload length.
	encodedBytes int
	// buf owns payload when it was built in a pooled buffer; release returns
	// it once the server (legacy) or the storage ack (result_batch_v1)
	// frees the result.
	buf *bytes.Buffer
}

// wireSize charges the spool conservatively. A raw protobuf result may be
// sent as raw result_batch now and replayed as base64 JSON after reconnect to
// a legacy server, so charge the larger legacy wire representation.
func (o *outbound) wireSize() int {
	if len(o.protoPayload) > 0 {
		encoded := base64.StdEncoding.EncodedLen(len(o.protoPayload))
		return encoded + len(`{"binary":""}`)
	}
	return len(o.payload)
}

// resultQueue is a bounded process-wide spool. Retained payloads are
// bounded by encoded bytes (default 64 MB, --result-spool-bytes). Depth,
// byte usage and drops ride the heartbeat. Every result keeps a delivery
// sequence and stays in the sent ring until the server's cumulative ack
// arrives.
//
// Failed writes use a dedicated retry lane so they remain ahead of newer
// queued measurements.
type resultQueue struct {
	items    chan outbound
	agentCtx context.Context

	// retryMu guards retries, the lane of failed frames kept ahead of newer
	// spooled work. A slice rather than a channel: the lane must hold a whole
	// result_batch frame (resultBatchMaxEnvelopes), and a bounded channel fed
	// by the session loop itself deadlocks the loop when a frame is larger
	// than the lane (issue 5147). Memory stays bounded because retried
	// results keep the spool charge they already carried.
	retryMu sync.Mutex
	retries []outbound
	// rejectedFrames holds server-rejected frames intact: the server's
	// recovery for a poisoned batch keys on the first result of the retried
	// frame, so the resend must carry the same results in the same order
	// (issue 214). Same mutex and charge rules as retries.
	rejectedFrames [][]outbound

	byteLimit   int64
	byteUsage   atomic.Int64
	depth       atomic.Uint64
	// delayed counts results parked in an enqueueAfter timer: they carry
	// no charge while they wait, so depth cannot see them (issue 219).
	delayed     atomic.Int64
	dropped     atomic.Uint64
	nextSeq     atomic.Uint64
	lastDropLog atomic.Int64

	// trapUsage and trapLimit bound the encoded bytes traps may hold inside
	// the shared spool, so a trap flood cannot evict measurement results
	// (issue 5165). Only byte mode charges traps.
	trapUsage atomic.Int64
	trapLimit int64

	// sent is the pending-ack ring (C4/B8): results the agent sent and the
	// server has not yet acknowledged, ordered by sequence.
	sentMu    sync.Mutex
	sent      []outbound
	sentCount int
}

// resultIngressDepth bounds the queue handoff between producers and the
// session loop in byte mode. The byte budget is the authoritative memory
// bound; this only keeps the channel itself small while allowing the small
// results that dominate a healthy fleet to use their full byte budget.
const resultIngressDepth = 65536

// newResultQueueForAgentBytes creates the byte-bounded spool (C2).
func newResultQueueForAgentBytes(agentCtx context.Context, byteLimit int64) *resultQueue {
	if byteLimit <= 0 {
		byteLimit = defaultResultSpoolBytes
	}
	trapLimit := min(byteLimit/trapSpoolShare, trapSpoolMaxBytes)
	trapLimit = max(trapLimit, 1)
	return &resultQueue{
		items:     make(chan outbound, resultIngressDepth),
		agentCtx:  agentCtx,
		byteLimit: byteLimit,
		trapLimit: trapLimit,
	}
}

const (
	// trapSpoolShare is the fraction of the result spool traps may occupy;
	// trapSpoolMaxBytes caps that budget absolutely. A flood may delay other
	// traps, never measurements (issue 5165).
	trapSpoolShare    = 8
	trapSpoolMaxBytes = 8 << 20
)

// tryEnqueue queues one completed result without reporting a refusal: the
// caller decides whether and how the drop is counted. sendResult uses it so
// one dropped result is reported exactly once, with the job id attached
// (issue 197).
func (q *resultQueue) tryEnqueue(result outbound) bool {
	if !q.admit(&result) {
		return false
	}
	select {
	case q.items <- result:
		return true
	default:
		// The ingress channel is small and fixed; treat it as bound
		// exhaustion rather than blocking a worker.
		q.releaseCapacity(result, true)
		return false
	}
}

// enqueue queues one completed result, dropping the newest when the bound is
// exhausted. The result's lane is recorded before handoff; the session loop
// picks lanes in priority order (C3).
func (q *resultQueue) enqueue(result outbound) bool {
	if q.tryEnqueue(result) {
		return true
	}
	q.reportDrop("", result.event)
	return false
}

// admit prepares result for the spool and charges its byte (and trap)
// budget and depth. It reports no drop: the caller decides how a refusal is
// counted. A charge taken here is undone with releaseCapacity.
func (q *resultQueue) admit(result *outbound) bool {
	// Delivery sequences are assigned in send order (queueResultFrame),
	// not enqueue order: a priority trap that jumps ahead of queued
	// polls must not receive a later sequence than results the server
	// has not been offered yet. Anything re-entering the spool is a
	// replay from an earlier send position; its old sequence is already
	// below the server's handled-through mark, so it is cleared and
	// renumbered in send order (issue 5148).
	result.sequence = 0
	result.lane = resultPriority(result.event, result.reserved)
	result.encodedBytes = result.wireSize()
	trapCharged := false
	if result.event == "trap" {
		for {
			current := q.trapUsage.Load()
			if current+int64(result.encodedBytes) > q.trapLimit {
				return false
			}
			if q.trapUsage.CompareAndSwap(current, current+int64(result.encodedBytes)) {
				trapCharged = true
				break
			}
		}
	}
	for {
		current := q.byteUsage.Load()
		if current+int64(result.encodedBytes) > q.byteLimit {
			if trapCharged {
				q.trapUsage.Add(-int64(result.encodedBytes))
			}
			return false
		}
		if q.byteUsage.CompareAndSwap(current, current+int64(result.encodedBytes)) {
			break
		}
	}
	q.depth.Add(1)
	return true
}

// enqueueBatch charges every result of a batch before any of them reaches
// the ingress channel, so a refused batch leaves nothing queued and nothing
// charged. A result handed to the channel cannot be taken back, and
// releasing its charge there would ship it uncharged and drive byteUsage
// negative on its ack (issue 152). Every result of a refused batch counts as
// a drop. The only partial outcome is the fixed ingress channel filling
// mid-batch: results already handed over stay queued with their charge, and
// the rest are released and dropped. Buffers stay with the payloads.
func (q *resultQueue) enqueueBatch(results []outbound) bool {
	admitted := make([]outbound, 0, len(results))
	for _, result := range results {
		if !q.admit(&result) {
			for _, taken := range admitted {
				q.releaseCapacity(taken, false)
			}
			for _, dropped := range results {
				q.reportDrop("", dropped.event)
			}
			return false
		}
		admitted = append(admitted, result)
	}
	for i, result := range admitted {
		select {
		case q.items <- result:
			continue
		default:
		}
		for _, rest := range admitted[i:] {
			q.releaseCapacity(rest, false)
			q.reportDrop("", rest.event)
		}
		return false
	}
	return true
}

// enqueueAfter queues result once delay has passed. The timer goroutine
// holds the payload outside the spool until then; enqueue is safe from any
// goroutine. The spool is process-wide, so the retry still lands when the
// session that scheduled it has ended.
func (q *resultQueue) enqueueAfter(result outbound, delay time.Duration) {
	q.delayed.Add(1)
	time.AfterFunc(delay, func() {
		q.enqueue(result)
		q.delayed.Add(-1)
	})
}

// hold records a sent result in the pending-ack ring. Byte mode only: the
// result's capacity stays charged until ackThrough/dropSent releases it.
func (q *resultQueue) hold(result outbound) {
	if result.sequence == 0 {
		return
	}
	q.sentMu.Lock()
	defer q.sentMu.Unlock()
	if q.sentCount == len(q.sent) {
		grown := make([]outbound, len(q.sent)*2+8) //nomutant:arithmetic-base allocation capacity is performance-only
		copy(grown, q.sent[:q.sentCount])
		q.sent = grown
	}
	q.sent[q.sentCount] = result
	q.sentCount++
}

// ackThrough releases every held result up to and including the server's
// cumulative storage sequence. Rejections can re-enter a lower sequence after
// newer ones were sent, so the ring may contain holes: release any entry the
// ack covers and compact the remainder. It returns the highest sequence
// actually released.
func (q *resultQueue) ackThrough(cumulative uint64) uint64 {
	if cumulative == 0 {
		return 0
	}
	q.sentMu.Lock()
	defer q.sentMu.Unlock()
	released := uint64(0)
	kept := make([]outbound, 0, q.sentCount)
	for i := range q.sentCount {
		entry := q.sent[i]
		q.sent[i] = outbound{}
		if entry.sequence > cumulative {
			kept = append(kept, entry)
			continue
		}
		q.releaseLocked(entry, true)
		released = max(released, entry.sequence)
	}
	copy(q.sent, kept)
	// Clear the vacated tail so stale payloads never linger in the ring.
	for i := len(kept); i < q.sentCount; i++ {
		q.sent[i] = outbound{}
	}
	q.sentCount = len(kept)
	return released
}

// dropSent releases one held result the server explicitly rejected. Used by
// deterministic rejection handling: the result will never be stored, and
// holding its bytes forever would leak the spool budget. Reports whether a
// held entry was found and released, so a caller can skip a second release
// for results that were never in the ring (issue 5151).
func (q *resultQueue) dropSent(sequence uint64) bool {
	entry, ok := q.takeSent(sequence)
	if !ok {
		return false
	}
	q.releaseLocked(entry, true)
	return true
}

// takeSent removes one held entry from the sent ring and returns it, keeping
// ordering dense. The caller decides the charge's fate: release it (the
// payload is done or re-enters the spool through enqueue, which re-charges)
// or keep it (the payload returns to the retry lane, which carries no charge
// of its own and must keep the one it already holds).
func (q *resultQueue) takeSent(sequence uint64) (outbound, bool) {
	if sequence == 0 {
		return outbound{}, false
	}
	q.sentMu.Lock()
	defer q.sentMu.Unlock()
	for i := range q.sentCount {
		if q.sent[i].sequence == sequence {
			entry := q.sent[i]
			// Keep ordering dense: shift the tail one slot forward.
			copy(q.sent[i:], q.sent[i+1:q.sentCount])
			q.sent[q.sentCount-1] = outbound{}
			q.sentCount--
			return entry, true
		}
	}
	return outbound{}, false
}

// releaseLocked frees a held result's capacity. returnBuf hands the pooled
// payload buffer back to the pool; retry paths must pass false because the
// same buffer carries the payload back into the spool.
func (q *resultQueue) releaseLocked(result outbound, returnBuf bool) {
	if result.event == "trap" {
		q.trapUsage.Add(-int64(result.encodedBytes))
	}
	if remaining := q.byteUsage.Add(-int64(result.encodedBytes)); remaining < 0 {
		// A negative balance means a result was released twice, which is a
		// spool accounting bug, not load. The counter is left negative so the
		// heartbeat reports the corruption rather than hiding it (issue 5151).
		slog.Error("result spool byte usage went negative",
			"remaining_bytes", remaining, "sequence", result.sequence)
	}
	q.depth.Add(^uint64(0))
	if returnBuf && result.buf != nil {
		putFrameBuffer(result.buf)
	}
}

// unhold removes one held sequence before its retry re-enters the spool. The
// charge is released because enqueue re-charges it; the payload buffer is
// retained: the retry sends the exact same bytes.
func (q *resultQueue) unhold(sequence uint64) {
	if entry, ok := q.takeSent(sequence); ok {
		q.releaseLocked(entry, false)
	}
}

// unring removes one held sequence without releasing its charge: the retry
// lane carries no charge of its own, so a result returning to it keeps the
// budget its retained payload already holds. The ack or rejection that
// settles the re-sent result releases it exactly once.
func (q *resultQueue) unring(sequence uint64) {
	_, _ = q.takeSent(sequence)
}

// releaseCapacity frees the retained capacity of a result without the sent
// ring. returnBuf releases the pooled payload buffer only when the payload
// is not about to retry.
func (q *resultQueue) releaseCapacity(result outbound, returnBuf bool) {
	if result.event == "trap" {
		q.trapUsage.Add(-int64(result.encodedBytes))
	}
	if remaining := q.byteUsage.Add(-int64(result.encodedBytes)); remaining < 0 {
		slog.Error("result spool byte usage went negative",
			"remaining_bytes", remaining, "sequence", result.sequence)
	}
	q.depth.Add(^uint64(0))
	if returnBuf && result.buf != nil {
		putFrameBuffer(result.buf)
	}
}

// ack releases a result the writer acknowledged. The charge normally stays
// held for the server's storage ack, but a direct consumer (tests) acks
// without the ring, so the release is exclusive: a result still held in the
// sent ring is freed there, and only a result the ring never saw takes the
// capacity path, or both run and byteUsage dives negative (issue 5151).
func (q *resultQueue) ack(result outbound) {
	if !q.dropSent(result.sequence) {
		q.releaseCapacity(result, true)
	}
}

// retry puts a failed frame's result back at the head of the spool. The lane
// is the session loop's own deque, so it can never block its only consumer.
func (q *resultQueue) retry(result outbound) {
	// The retry goes out after whatever newer work was already framed, so a
	// kept sequence would land below handled-through and the server would
	// refuse the whole frame (issue 5148). It renumbers in send order.
	result.sequence = 0
	q.retryMu.Lock()
	q.retries = append(q.retries, result)
	q.retryMu.Unlock()
}

// retryBatch returns every result of a failed frame to the retry lane ahead
// of newer work. It must never block: a frame can hold
// resultBatchMaxEnvelopes results and the session loop is both the producer
// and the only consumer (issue 5147).
func (q *resultQueue) retryBatch(results []outbound) {
	// Sequences are per-connection and assigned in send order; a retried
	// frame is renumbered like any other requeue (issue 5148).
	for i := range results {
		results[i].sequence = 0
	}
	q.retryMu.Lock()
	q.retries = append(q.retries, results...)
	q.retryMu.Unlock()
}

// retryFrame keeps a server-rejected frame intact at the head of the spool,
// ahead of newer work: the server recognises the retry by its first result
// and stores the healthy results one by one (issue 214). Like retryBatch it
// clears the sequences and keeps the spool charge, and it must never block
// because the session loop is both producer and consumer.
func (q *resultQueue) retryFrame(results []outbound) {
	frame := make([]outbound, len(results))
	copy(frame, results)
	for i := range frame {
		frame[i].sequence = 0
	}
	q.retryMu.Lock()
	q.rejectedFrames = append(q.rejectedFrames, frame)
	q.retryMu.Unlock()
}

// takeRejectedFrame pops the oldest rejected frame, if any. Rejected frames
// go out before any lane selection so the server sees the retry before
// newer results mix into new batches.
func (q *resultQueue) takeRejectedFrame() ([]outbound, bool) {
	q.retryMu.Lock()
	defer q.retryMu.Unlock()
	if len(q.rejectedFrames) == 0 {
		return nil, false
	}
	frame := q.rejectedFrames[0]
	q.rejectedFrames[0] = nil
	q.rejectedFrames = q.rejectedFrames[1:]
	return frame, true
}

func (q *resultQueue) takeRetry() (outbound, bool) {
	q.retryMu.Lock()
	defer q.retryMu.Unlock()
	if len(q.retries) == 0 {
		return outbound{}, false
	}
	result := q.retries[0]
	q.retries[0] = outbound{}
	q.retries = q.retries[1:]
	return result, true
}

// requeueUnacked moves held, unacknowledged results back into the spool so a
// reconnect resends them (C4). Sequences are per-connection, so the queue
// clears them on re-entry and the replay renumbers in send order behind
// whatever the outage already queued (issue 5148). The capacity is already
// charged, so byte mode releases the held entry and re-enqueues the same
// payload; a truly saturated spool drops it instead of leaking the ring.
func (q *resultQueue) requeueUnacked() {
	q.sentMu.Lock()
	held := make([]outbound, 0, q.sentCount)
	for i := range q.sentCount {
		if q.sent[i].sequence != 0 {
			held = append(held, q.sent[i])
		}
		q.sent[i] = outbound{}
	}
	q.sentCount = 0
	q.sentMu.Unlock()
	for _, result := range held {
		q.releaseLocked(result, false)
		q.enqueue(result)
	}
}

// requeueLanes returns results the loop staged but did not send before the
// session ended. The staged charge is released and re-enqueued so a full
// spool applies normal drop accounting.
func (q *resultQueue) requeueLanes(lanes *[5][]outbound) {
	for lane := range lanes {
		for _, result := range lanes[lane] {
			q.releaseCapacity(result, false)
			q.enqueue(result)
		}
		lanes[lane] = nil
	}
}

// empty reports whether nothing is queued, staged in the loop's lanes, in
// flight, awaiting an ack, in the retry lane or parked on a delayed retry.
// depth covers every charged result wherever it sits; delayed covers the
// only uncharged hiding place (issue 219). Shared by the self-update drain
// and the shutdown drain.
func (q *resultQueue) empty() bool {
	q.retryMu.Lock()
	rejected := len(q.rejectedFrames)
	q.retryMu.Unlock()
	return q.depth.Load() == 0 && q.delayed.Load() == 0 && q.pendingAckCount() == 0 && rejected == 0
}

// base64BinaryPayload wraps exact protobuf bytes in the legacy channel object.
// It is only used when an endpoint did not confirm the raw capability lane.
func base64BinaryPayload(raw []byte) []byte {
	encoded := base64.StdEncoding.EncodeToString(raw)
	data := make([]byte, 0, len(encoded)+len(`{"binary":""}`))
	data = append(data, `{"binary":"`...)
	data = append(data, encoded...)
	data = append(data, `"}`...)
	return data
}

// encodeOutbound marshals one result and keeps its exact protobuf bytes.
func encodeOutbound(event string, msg proto.Message, jobID string) (outbound, bool) {
	if result, ok := msg.(*pb.SnmpResult); ok && result != nil {
		result.ResultBytes = 0
		base, err := proto.Marshal(result)
		if err != nil {
			slog.Error("marshal protobuf", "job_id", jobID, "event", event, "error", err)
			return outbound{}, false
		}
		// Field 13 includes its own tag and varint in the reported size.
		// Solve the small fixed point, then marshal the final form.
		size := len(base)
		for {
			next := len(base) + 1 + varintLen(size)
			if next == size {
				break
			}
			size = next
		}
		result.ResultBytes = uint32(size)
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		slog.Error("marshal protobuf", "job_id", jobID, "event", event, "error", err)
		return outbound{}, false
	}
	return outbound{
		event:        event,
		protoPayload: raw,
		reserved:     usesReservedLane(msg),
	}, true
}

// usesReservedLane reports whether a result message carries data the server
// cannot re-request (a discovery report or a completed throughput
// measurement) and therefore qualifies for the reserved spool lane.
func usesReservedLane(msg proto.Message) bool {
	switch m := msg.(type) {
	case *pb.SnmpResult:
		return m.JobType == pb.JobType_DISCOVER
	case *pb.ThroughputTestResult:
		return true
	default:
		return false
	}
}

// sendResult queues a completed measurement for WebSocket delivery:
// at-least-once when the server negotiated result_ack_v1, at-most-once
// otherwise. Cancellation means no measurement was completed and is never
// translated into a failure result.
func sendResult(ctx context.Context, out *resultQueue, event string, msg proto.Message, jobID string) bool {
	if ctx.Err() != nil {
		if out.agentCtx.Err() != nil {
			slog.Debug("result dropped, agent stopped", "job_id", jobID, "event", event)
		} else {
			slog.Debug("result discarded, job cancelled", "job_id", jobID, "event", event)
		}
		return false
	}
	result, ok := encodeOutbound(event, msg, jobID)
	if !ok {
		return false
	}
	if out.tryEnqueue(result) {
		return true
	}
	if out.agentCtx.Err() != nil {
		slog.Debug("result dropped, agent stopped", "job_id", jobID, "event", event)
		return false
	}
	out.reportDrop(jobID, event)
	return false
}

func (q *resultQueue) reportDrop(jobID, event string) {
	dropped := q.dropped.Add(1)
	resultQueueDroppedTotal.Add(1)
	recordJobDropped()
	// Trap spool refusals are counted by the trap path with
	// countTrapSpoolDrop; reportDrop stays generic so the same result is
	// never added twice.
	now := time.Now().UnixNano()
	last := q.lastDropLog.Load()
	if last != 0 && now-last < int64(resultDropLogInterval) { //nomutant:conditionals-boundary exact nanosecond equality is not a meaningful behavioral boundary
		return
	}
	if q.lastDropLog.CompareAndSwap(last, now) {
		slog.Error("result buffer full - agent overloaded",
			"job_id", jobID,
			"event", event,
			"dropped", dropped,
		)
	}
}
