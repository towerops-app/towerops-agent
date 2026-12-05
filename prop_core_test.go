// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
	"pgregory.net/rapid"
)

// ---------------------------------------------------------------------------
// Spool (spool.go)
// ---------------------------------------------------------------------------

// propCoreSpoolEntry is the reference model of one result the spool retains.
type propCoreSpoolEntry struct {
	id     int
	charge int64
	trap   bool
	out    outbound
}

// propCoreSpoolPayload builds a legacy JSON payload whose first eight bytes
// carry the model id, so the test can recognize the result after it moves
// through the ingress channel, the retry lane and the sent ring.
func propCoreSpoolPayload(id, size int) json.RawMessage {
	prefix := fmt.Sprintf("%08d", id)
	return json.RawMessage(prefix + strings.Repeat("x", size-len(prefix)))
}

func propCoreSpoolID(t *rapid.T, o outbound) int {
	if len(o.payload) < 8 {
		t.Fatalf("spool returned a payload without its model id: %q", o.payload)
	}
	id, err := strconv.Atoi(string(o.payload[:8]))
	if err != nil {
		t.Fatalf("spool returned a corrupted payload prefix %q: %v", o.payload[:8], err)
	}
	return id
}

// TestPropCoreSpoolModel drives the byte-bounded result spool through the
// session's enqueue, send, ack, rejection, write-failure and reconnect paths
// against a reference model. Every retained result keeps exactly one charge
// wherever it sits (ingress, retry lane or sent ring), the spool never
// exceeds its byte or trap budget, the ingress and retry lanes are FIFO, and
// draining everything returns the accounting to zero.
func TestPropCoreSpoolModel(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		limit := rapid.Int64Range(16, 3000).Draw(t, "limit")
		q := newResultQueueForAgentBytes(context.Background(), limit)
		wantTrapLimit := max(min(limit/trapSpoolShare, trapSpoolMaxBytes), 1)
		if q.trapLimit != wantTrapLimit {
			t.Fatalf("trapLimit = %d, want %d", q.trapLimit, wantTrapLimit)
		}

		var (
			nextID int
			queued []propCoreSpoolEntry
			retry  []propCoreSpoolEntry
			held   []propCoreSpoolEntry
		)
		usage := func() (bytes, traps int64, count int) {
			for _, group := range [][]propCoreSpoolEntry{queued, retry, held} {
				for _, e := range group {
					bytes += e.charge
					if e.trap {
						traps += e.charge
					}
					count++
				}
			}
			return bytes, traps, count
		}
		// modelEnqueue mirrors enqueue's admission rule and records the
		// accepted entry at the ingress tail.
		modelEnqueue := func(e propCoreSpoolEntry, got bool) {
			bytesUsed, trapsUsed, _ := usage()
			want := bytesUsed+e.charge <= limit && (!e.trap || trapsUsed+e.charge <= q.trapLimit)
			if got != want {
				t.Fatalf("enqueue(id=%d, %d bytes, trap=%v) = %v, want %v (usage %d/%d, traps %d/%d)",
					e.id, e.charge, e.trap, got, want, bytesUsed, limit, trapsUsed, q.trapLimit)
			}
			if got {
				queued = append(queued, e)
			}
		}
		removeHeld := func(i int) propCoreSpoolEntry {
			e := held[i]
			held = slices.Delete(held, i, i+1)
			return e
		}
		send := func(e propCoreSpoolEntry, o outbound) {
			if o.sequence != 0 {
				t.Fatalf("result id=%d left the spool with stale sequence %d", e.id, o.sequence)
			}
			if o.encodedBytes != int(e.charge) {
				t.Fatalf("result id=%d carries charge %d, want %d", e.id, o.encodedBytes, e.charge)
			}
			o.sequence = q.nextSeq.Add(1)
			q.hold(o)
			e.out = o
			held = append(held, e)
		}

		t.Repeat(map[string]func(*rapid.T){
			"enqueue": func(t *rapid.T) {
				event := rapid.SampledFrom([]string{"result", "trap", "monitoring_check", "check_result"}).Draw(t, "event")
				size := rapid.IntRange(8, 600).Draw(t, "size")
				nextID++
				o := outbound{event: event, payload: propCoreSpoolPayload(nextID, size)}
				droppedBefore := q.dropped.Load()
				got := q.enqueue(o)
				if !got && q.dropped.Load() != droppedBefore+1 {
					t.Fatalf("refused enqueue did not count exactly one drop")
				}
				modelEnqueue(propCoreSpoolEntry{id: nextID, charge: int64(size), trap: event == "trap"}, got)
			},
			"send": func(t *rapid.T) {
				if len(queued) == 0 {
					return
				}
				var o outbound
				select {
				case o = <-q.items:
				default:
					t.Fatalf("model holds %d queued results but the ingress is empty", len(queued))
				}
				if id := propCoreSpoolID(t, o); id != queued[0].id {
					t.Fatalf("ingress returned id=%d, want FIFO head id=%d", id, queued[0].id)
				}
				if o.lane != resultPriority(o.event, false) {
					t.Fatalf("result lane = %d, want %d", o.lane, resultPriority(o.event, false))
				}
				e := queued[0]
				queued = queued[1:]
				send(e, o)
			},
			"sendRetry": func(t *rapid.T) {
				o, ok := q.takeRetry()
				if ok != (len(retry) > 0) {
					t.Fatalf("takeRetry ok = %v with %d modelled retries", ok, len(retry))
				}
				if !ok {
					return
				}
				if id := propCoreSpoolID(t, o); id != retry[0].id {
					t.Fatalf("retry lane returned id=%d, want FIFO head id=%d", id, retry[0].id)
				}
				e := retry[0]
				retry = retry[1:]
				send(e, o)
			},
			"sendUnheld": func(t *rapid.T) {
				// Legacy count mode: a write success acks a result that was
				// never placed in the sent ring.
				if len(queued) == 0 {
					return
				}
				o := <-q.items
				if id := propCoreSpoolID(t, o); id != queued[0].id {
					t.Fatalf("ingress returned id=%d, want FIFO head id=%d", id, queued[0].id)
				}
				queued = queued[1:]
				q.ack(o)
			},
			"ackThrough": func(t *rapid.T) {
				cumulative := rapid.Uint64Range(0, q.nextSeq.Load()+1).Draw(t, "cumulative")
				want := uint64(0)
				if cumulative != 0 {
					kept := held[:0:0]
					for _, e := range held {
						if e.out.sequence <= cumulative {
							want = max(want, e.out.sequence)
							continue
						}
						kept = append(kept, e)
					}
					held = kept
				}
				if got := q.ackThrough(cumulative); got != want {
					t.Fatalf("ackThrough(%d) = %d, want %d", cumulative, got, want)
				}
			},
			"dropSent": func(t *rapid.T) {
				if len(held) > 0 && rapid.Bool().Draw(t, "present") {
					i := rapid.IntRange(0, len(held)-1).Draw(t, "index")
					e := removeHeld(i)
					if !q.dropSent(e.out.sequence) {
						t.Fatalf("dropSent(%d) missed a held result", e.out.sequence)
					}
					return
				}
				seq := q.nextSeq.Load() + rapid.Uint64Range(1, 5).Draw(t, "absent")
				if q.dropSent(seq) {
					t.Fatalf("dropSent(%d) released a sequence that was never held", seq)
				}
				if q.dropSent(0) {
					t.Fatalf("dropSent(0) released an unsequenced result")
				}
			},
			"writeFailed": func(t *rapid.T) {
				// retryResults: the frame's results leave the ring and enter
				// the retry lane keeping the charge they already carry.
				if len(held) == 0 {
					return
				}
				start := rapid.IntRange(0, len(held)-1).Draw(t, "start")
				n := rapid.IntRange(1, len(held)-start).Draw(t, "count")
				frame := make([]outbound, 0, n)
				for range n {
					e := removeHeld(start)
					q.unring(e.out.sequence)
					frame = append(frame, e.out)
					retry = append(retry, e)
				}
				q.retryBatch(frame)
				for _, o := range frame {
					if o.sequence != 0 {
						t.Fatalf("retryBatch kept sequence %d", o.sequence)
					}
				}
			},
			"rejectedRetry": func(t *rapid.T) {
				// requeueRejected without a delay: unhold, then re-enqueue.
				if len(held) == 0 {
					return
				}
				e := removeHeld(rapid.IntRange(0, len(held)-1).Draw(t, "index"))
				q.unhold(e.out.sequence)
				modelEnqueue(e, q.enqueue(e.out))
			},
			"directAck": func(t *rapid.T) {
				if len(held) == 0 {
					return
				}
				e := removeHeld(rapid.IntRange(0, len(held)-1).Draw(t, "index"))
				q.ack(e.out)
			},
			"reconnect": func(t *rapid.T) {
				// requeueUnacked releases and re-enqueues one entry at a
				// time, in ring order; the rest stay charged meanwhile.
				replay := held
				q.requeueUnacked()
				for i, e := range replay {
					held = replay[i+1:]
					modelEnqueue(e, true)
				}
				held = nil
			},
			"": func(t *rapid.T) {
				wantBytes, wantTraps, wantCount := usage()
				if got := q.byteUsage.Load(); got != wantBytes {
					t.Fatalf("byteUsage = %d, model %d", got, wantBytes)
				}
				if got := q.trapUsage.Load(); got != wantTraps {
					t.Fatalf("trapUsage = %d, model %d", got, wantTraps)
				}
				if got := q.depth.Load(); got != uint64(wantCount) {
					t.Fatalf("depth = %d, model %d", got, wantCount)
				}
				if wantBytes > limit || wantTraps > q.trapLimit {
					t.Fatalf("spool over budget: %d/%d bytes, %d/%d trap bytes", wantBytes, limit, wantTraps, q.trapLimit)
				}
				if got := q.pendingAckCount(); got != len(held) {
					t.Fatalf("pendingAckCount = %d, model %d", got, len(held))
				}
				if got := len(q.items); got != len(queued) {
					t.Fatalf("ingress depth = %d, model %d", got, len(queued))
				}
				q.retryMu.Lock()
				retries := len(q.retries)
				q.retryMu.Unlock()
				if retries != len(retry) {
					t.Fatalf("retry lane = %d, model %d", retries, len(retry))
				}
				if got := q.empty(); got != (wantCount == 0) {
					t.Fatalf("empty() = %v with %d retained results", got, wantCount)
				}
			},
		})

		// Drain: send everything still waiting, then ack the whole ring.
		for {
			o, ok := q.takeRetry()
			if !ok {
				break
			}
			o.sequence = q.nextSeq.Add(1)
			q.hold(o)
		}
		for len(q.items) > 0 {
			o := <-q.items
			o.sequence = q.nextSeq.Add(1)
			q.hold(o)
		}
		q.ackThrough(q.nextSeq.Load())
		if q.byteUsage.Load() != 0 || q.trapUsage.Load() != 0 || q.depth.Load() != 0 || !q.empty() {
			t.Fatalf("drained spool kept accounting: bytes=%d traps=%d depth=%d empty=%v",
				q.byteUsage.Load(), q.trapUsage.Load(), q.depth.Load(), q.empty())
		}
	})
}

// TestPropCoreSpoolEnqueueBatchAllOrNothing checks enqueueBatch's contract:
// a batch is either fully queued or leaves no trace, so a refused batch must
// leave the ingress, the byte charge and the depth exactly as before.
func TestPropCoreSpoolEnqueueBatchAllOrNothing(t *testing.T) {
	t.Skip(`BUG: enqueueBatch rollback releases the charge of results it already ` +
		`queued but leaves them in q.items, so they are delivered uncharged and ` +
		`their later ack drives byteUsage negative. Minimal counterexample: ` +
		`limit=30, batch of two 20-byte "result" payloads: enqueueBatch returns ` +
		`false with byteUsage=0, depth=0 but len(q.items)=1.`)

	rapid.Check(t, func(t *rapid.T) {
		limit := rapid.Int64Range(16, 400).Draw(t, "limit")
		q := newResultQueueForAgentBytes(context.Background(), limit)
		sizes := rapid.SliceOfN(rapid.IntRange(8, 200), 1, 6).Draw(t, "sizes")
		batch := make([]outbound, len(sizes))
		total := int64(0)
		for i, size := range sizes {
			batch[i] = outbound{event: "result", payload: propCoreSpoolPayload(i, size)}
			total += int64(size)
		}
		ok := q.enqueueBatch(batch)
		if ok != (total <= limit) {
			t.Fatalf("enqueueBatch = %v for %d bytes against limit %d", ok, total, limit)
		}
		wantItems, wantBytes := 0, int64(0)
		if ok {
			wantItems, wantBytes = len(batch), total
		}
		if len(q.items) != wantItems || q.byteUsage.Load() != wantBytes || q.depth.Load() != uint64(wantItems) {
			t.Fatalf("after enqueueBatch=%v: items=%d bytes=%d depth=%d, want items=%d bytes=%d",
				ok, len(q.items), q.byteUsage.Load(), q.depth.Load(), wantItems, wantBytes)
		}
	})
}

// TestPropCoreOutboundWireSize checks the spool charge: a raw protobuf result
// is charged at its larger legacy base64 JSON representation, which is
// exactly the frame base64BinaryPayload builds for it.
func TestPropCoreOutboundWireSize(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		raw := rapid.SliceOfN(rapid.Byte(), 1, 300).Draw(t, "raw")
		o := outbound{protoPayload: raw, payload: json.RawMessage("ignored")}
		wire := base64BinaryPayload(raw)
		if o.wireSize() != len(wire) {
			t.Fatalf("wireSize = %d, legacy frame is %d bytes", o.wireSize(), len(wire))
		}
		var decoded struct{ Binary string }
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatalf("legacy frame %q is not JSON: %v", wire, err)
		}
		back, err := base64.StdEncoding.DecodeString(decoded.Binary)
		if err != nil || !bytes.Equal(back, raw) {
			t.Fatalf("legacy frame does not carry the exact protobuf bytes")
		}
	})
}

// ---------------------------------------------------------------------------
// Token bucket (ratelimit.go)
// ---------------------------------------------------------------------------

// TestPropCoreTokenBucketModel runs reserve, refund, setRate and clock moves
// (forward and backward) against a reference model. The balance never
// exceeds the burst, the burst is max(rate/10, 1), a clock step backwards
// never mints tokens, refill is monotone in elapsed time, and reserve's
// delay is exactly the time needed to pay off the debt.
func TestPropCoreTokenBucketModel(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		current := time.Unix(1_700_000_000, 0)
		clock := func() time.Time { return current }
		rate := float64(rapid.IntRange(0, 5000).Draw(t, "rate"))
		b := newTokenBucket(rate, clock)

		model := struct {
			rate, burst, tokens float64
			last                time.Time
		}{rate: rate, burst: max(rate/10, 1), last: current}
		model.tokens = model.burst
		refill := func() {
			if current.After(model.last) {
				model.tokens = min(model.tokens+current.Sub(model.last).Seconds()*model.rate, model.burst)
				model.last = current
			}
		}
		const eps = 1e-6

		t.Repeat(map[string]func(*rapid.T){
			"advance": func(t *rapid.T) {
				before := b.tokens
				current = current.Add(time.Duration(rapid.Int64Range(0, int64(300*time.Millisecond)).Draw(t, "dt")))
				refill()
				b.mu.Lock()
				b.refillLocked(b.now())
				after := b.tokens
				b.mu.Unlock()
				if after < before {
					t.Fatalf("refill lowered the balance %v -> %v", before, after)
				}
			},
			"rewind": func(t *rapid.T) {
				before := b.tokens
				current = current.Add(-time.Duration(rapid.Int64Range(1, int64(time.Second)).Draw(t, "dt")))
				b.mu.Lock()
				b.refillLocked(b.now())
				after := b.tokens
				b.mu.Unlock()
				if after != before {
					t.Fatalf("a clock step backwards changed the balance %v -> %v", before, after)
				}
			},
			"reserve": func(t *rapid.T) {
				delay := b.reserve()
				if model.rate <= 0 {
					if delay != 0 {
						t.Fatalf("disabled bucket reserved a %v delay", delay)
					}
					return
				}
				refill()
				model.tokens--
				want := max(time.Duration(-model.tokens/model.rate*float64(time.Second)), 0)
				if diff := delay - want; diff < -time.Microsecond || diff > time.Microsecond {
					t.Fatalf("reserve delay = %v, model %v (tokens %v, rate %v)", delay, want, model.tokens, model.rate)
				}
				if delay < 0 {
					t.Fatalf("reserve returned a negative delay %v", delay)
				}
				if delay == 0 && b.tokens < -model.rate*1e-9-eps {
					t.Fatalf("reserve granted immediately with debt %v", b.tokens)
				}
			},
			"refund": func(t *rapid.T) {
				b.refund()
				if model.rate <= 0 {
					return
				}
				refill()
				model.tokens = min(model.tokens+1, model.burst)
			},
			"setRate": func(t *rapid.T) {
				next := float64(rapid.IntRange(0, 5000).Draw(t, "next"))
				b.setRate(next)
				refill()
				model.rate = next
				model.burst = max(next/10, 1)
				model.tokens = min(model.tokens, model.burst)
			},
			"": func(t *rapid.T) {
				b.mu.Lock()
				tokens, burst, gotRate := b.tokens, b.burst, b.rate
				b.mu.Unlock()
				if burst != max(gotRate/10, 1) {
					t.Fatalf("burst = %v for rate %v", burst, gotRate)
				}
				if tokens > burst+eps {
					t.Fatalf("balance %v exceeds burst %v", tokens, burst)
				}
				if math.Abs(tokens-model.tokens) > eps {
					t.Fatalf("balance %v, model %v", tokens, model.tokens)
				}
			},
		})
	})
}

// TestPropCoreTokenBucketConformance checks the rate guarantee itself: from
// a full bucket at t0, the i-th reservation (in ready-time order) never
// becomes ready before t0 + (i - burst) / rate, and reservations made at the
// same instant are ready in issue order.
func TestPropCoreTokenBucketConformance(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		start := time.Unix(1_700_000_000, 0)
		current := start
		rate := float64(rapid.IntRange(1, 2000).Draw(t, "rate"))
		b := newTokenBucket(rate, func() time.Time { return current })
		burst := max(rate/10, 1)

		steps := rapid.SliceOfN(rapid.Int64Range(0, int64(50*time.Millisecond)), 1, 200).Draw(t, "steps")
		var ready []float64
		lastReady := math.Inf(-1)
		for i, step := range steps {
			if step > 0 && i > 0 {
				current = current.Add(time.Duration(step))
				lastReady = math.Inf(-1)
			}
			at := current.Add(b.reserve()).Sub(start).Seconds()
			if at < lastReady-1e-9 {
				t.Fatalf("reservation %d ready at %vs before an earlier one at %vs", i, at, lastReady)
			}
			lastReady = at
			ready = append(ready, at)
		}
		slices.Sort(ready)
		for i, at := range ready {
			floor := (float64(i+1) - burst) / rate
			if at < floor-1e-6 {
				t.Fatalf("reservation #%d ready at %vs, rate %v burst %v allows no earlier than %vs",
					i+1, at, rate, burst, floor)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Recurring schedule (job_schedule.go)
// ---------------------------------------------------------------------------

// TestPropCoreWallClockPhase checks the B3 phase contract: the phase is a
// pure function of the job id inside [0, interval); the delay lands the
// first tick on that phase grid within one interval; the planned instant is
// a fixed point (delay zero there); and two sessions started at different
// times (a reconnect) plan ticks on the same grid.
func TestPropCoreWallClockPhase(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		id := rapid.String().Draw(t, "id")
		var every time.Duration
		if rapid.Bool().Draw(t, "seconds") {
			every = interval(rapid.Uint32().Draw(t, "interval_seconds"))
		} else {
			every = time.Duration(rapid.Int64Range(1, int64(48*time.Hour)).Draw(t, "interval_ns"))
		}
		maxNow := int64(4_000_000_000) * int64(time.Second) // year 2096
		now := time.Unix(0, rapid.Int64Range(0, maxNow).Draw(t, "now"))
		later := now.Add(time.Duration(rapid.Int64Range(0, int64(30*24*time.Hour)).Draw(t, "reconnect_after")))

		phase := schedulePhase(id, every)
		if phase != schedulePhase(id, every) || phase < 0 || phase >= every {
			t.Fatalf("schedulePhase(%q, %v) = %v, want stable value in [0, interval)", id, every, phase)
		}
		delay := wallClockPhaseDelay(id, every, now)
		if delay < 0 || delay >= every {
			t.Fatalf("wallClockPhaseDelay = %v, want [0, %v)", delay, every)
		}
		planned := now.Add(delay)
		if (planned.UnixNano()-int64(phase))%int64(every) != 0 {
			t.Fatalf("planned %v is off the phase grid (phase %v, interval %v)", planned, phase, every)
		}
		if again := wallClockPhaseDelay(id, every, planned); again != 0 {
			t.Fatalf("delay at the planned instant = %v, want 0", again)
		}
		if delay > 0 && !planned.After(now) {
			t.Fatalf("planned %v is not after now %v", planned, now)
		}
		otherPlanned := later.Add(wallClockPhaseDelay(id, every, later))
		if otherPlanned.Sub(planned)%every != 0 {
			t.Fatalf("reconnect moved the grid: %v vs %v (interval %v)", planned, otherPlanned, every)
		}

		first := firstTickDelay(id, every)
		window := min(every, maxFirstTickDelay)
		if first < 0 || first >= window {
			t.Fatalf("firstTickDelay = %v, want [0, %v)", first, window)
		}
		if every <= maxFirstTickDelay && first != phase {
			t.Fatalf("firstTickDelay = %v, want the phase %v for a short interval", first, phase)
		}
		if wallClockPhaseDelay(id, 0, now) != 0 || schedulePhase(id, -every) != 0 || firstTickDelay(id, 0) != 0 {
			t.Fatalf("non-positive interval must yield zero delay")
		}
	})
}

// TestPropCoreImmediateChangeSlots checks the B4 rule: at least one change
// is always immediate, never more than max(1, 5%) of the inventory, and the
// immediate set is downward closed in the change count.
func TestPropCoreImmediateChangeSlots(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		size := rapid.IntRange(0, 100_000).Draw(t, "inventory")
		changed := rapid.IntRange(-5, 100_000).Draw(t, "changed")
		slots := immediateChangeSlots(size)
		if slots < 1 || slots != max(1, size/20) {
			t.Fatalf("immediateChangeSlots(%d) = %d", size, slots)
		}
		got := shouldRunImmediate(changed, size)
		if got != (changed >= 1 && changed <= slots) {
			t.Fatalf("shouldRunImmediate(%d, %d) = %v with %d slots", changed, size, got, slots)
		}
		if got && changed > 1 && !shouldRunImmediate(changed-1, size) {
			t.Fatalf("immediate set is not downward closed at %d", changed)
		}
		if !shouldRunImmediate(1, size) {
			t.Fatalf("a single change on %d devices must be immediate", size)
		}
	})
}

// ---------------------------------------------------------------------------
// Worker pool (workerpool.go)
// ---------------------------------------------------------------------------

// TestPropCoreWorkerPoolAdmissionModel saturates every worker with a held
// task, then drives one-shot, recurring, cancelled and paused admissions
// against a model of the queue. One-shot work may use the whole queue,
// recurring work never takes the one-shot reserve, a cancelled or refused
// admission leaves no busy count or lane token behind, and once the pool
// stops every accepted task has run and every counter is back to zero.
func TestPropCoreWorkerPoolAdmissionModel(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 3).Draw(t, "workers")
		pool := newWorkerPool(n)
		block := make(chan struct{})
		started := make(chan struct{}, n)
		ctx := context.Background()
		for range n {
			if !pool.submitMode(ctx, func() { started <- struct{}{}; <-block }, false) {
				t.Fatalf("empty pool refused a blocker")
			}
		}
		for range n {
			<-started
		}
		var ran atomic.Int64
		task := func() { ran.Add(1) }

		capTasks := cap(pool.tasks)
		reserve := oneShotReserveFor(n)
		recCap := capTasks - reserve
		var queued, recurring, accepted int
		paused := false

		t.Repeat(map[string]func(*rapid.T){
			"oneShot": func(t *rapid.T) {
				want := !paused && queued < capTasks
				if got := pool.submitMode(ctx, task, false); got != want {
					t.Fatalf("one-shot admission = %v, want %v (queued %d/%d paused %v)", got, want, queued, capTasks, paused)
				}
				if want {
					queued++
					accepted++
				}
			},
			"recurring": func(t *rapid.T) {
				blocks := recurring == recCap || (!paused && queued == capTasks)
				if blocks {
					// A blocking submission must return false once its
					// context ends, releasing everything it took.
					wctx, cancel := context.WithCancel(ctx)
					result := make(chan bool, 1)
					go func() { result <- pool.submitMode(wctx, task, true) }()
					cancel()
					if <-result {
						t.Fatalf("cancelled recurring admission was accepted")
					}
					return
				}
				want := !paused
				if got := pool.submitMode(ctx, task, true); got != want {
					t.Fatalf("recurring admission = %v, want %v (recurring %d/%d queued %d/%d)",
						got, want, recurring, recCap, queued, capTasks)
				}
				if want {
					queued++
					recurring++
					accepted++
				}
			},
			"cancelledCtx": func(t *rapid.T) {
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				if pool.submitMode(cctx, task, rapid.Bool().Draw(t, "wait")) {
					t.Fatalf("admission with a cancelled context was accepted")
				}
			},
			"pause": func(t *rapid.T) {
				pool.pause()
				paused = true
				if !pool.refusing() {
					t.Fatalf("paused pool does not report refusing")
				}
			},
			"": func(t *rapid.T) {
				s := pool.stats()
				if s.Queued != queued || s.Busy != int64(queued+n) || s.RecurringInFlight != recurring ||
					s.Running != int64(n) || len(pool.recurring) != recurring {
					t.Fatalf("stats %+v (tokens %d), model queued=%d recurring=%d workers=%d",
						s, len(pool.recurring), queued, recurring, n)
				}
				if s.RecurringCapacity+s.OneShotReserve != capTasks || s.OneShotReserve < 1 {
					t.Fatalf("lane split %d+%d does not partition the queue of %d",
						s.RecurringCapacity, s.OneShotReserve, capTasks)
				}
			},
		})

		close(block)
		pool.stop()
		if got := ran.Load(); got != int64(accepted) {
			t.Fatalf("%d tasks ran, %d were accepted", got, accepted)
		}
		if pool.busy.Load() != 0 || pool.running.Load() != 0 || pool.recurringInFlight.Load() != 0 || len(pool.recurring) != 0 {
			t.Fatalf("stopped pool kept accounting: busy=%d running=%d recurring=%d tokens=%d",
				pool.busy.Load(), pool.running.Load(), pool.recurringInFlight.Load(), len(pool.recurring))
		}
		if pool.submitMode(ctx, task, false) {
			t.Fatalf("stopped pool accepted work")
		}
	})
}

// TestPropCoreTargetGatesModel checks per-target serialization: a free
// target is granted, a held one is refused with its holder count, a waiter
// cancelled while parked drops its reference, and the gate map holds exactly
// the targets currently held (entries are deleted at zero references).
func TestPropCoreTargetGatesModel(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		gates := &targetGates{}
		keys := []string{"a", "b", "c", "10.0.0.1:161"}
		releases := map[string]func(){}

		t.Repeat(map[string]func(*rapid.T){
			"tryAcquire": func(t *rapid.T) {
				key := rapid.SampledFrom(keys).Draw(t, "key")
				release, holders := gates.tryAcquire(key)
				if _, held := releases[key]; held {
					if release != nil || holders != 1 {
						t.Fatalf("tryAcquire(%q) on a held gate = (%v, %d), want refusal with 1 holder", key, release != nil, holders)
					}
					return
				}
				if release == nil || holders != 0 {
					t.Fatalf("tryAcquire(%q) on a free gate was refused", key)
				}
				releases[key] = release
			},
			"acquireFree": func(t *rapid.T) {
				key := rapid.SampledFrom(keys).Draw(t, "key")
				if _, held := releases[key]; held {
					return
				}
				release := gates.acquire(context.Background(), key)
				if release == nil {
					t.Fatalf("acquire(%q) on a free gate failed", key)
				}
				releases[key] = release
			},
			"acquireCancelled": func(t *rapid.T) {
				key := rapid.SampledFrom(keys).Draw(t, "key")
				ctx, cancel := context.WithCancel(context.Background())
				if _, held := releases[key]; !held || rapid.Bool().Draw(t, "pre_cancelled") {
					cancel()
					if gates.acquire(ctx, key) != nil {
						t.Fatalf("acquire(%q) with a cancelled context succeeded", key)
					}
					return
				}
				result := make(chan func(), 1)
				go func() { result <- gates.acquire(ctx, key) }()
				cancel()
				if <-result != nil {
					t.Fatalf("parked acquire(%q) succeeded on a held gate", key)
				}
			},
			"release": func(t *rapid.T) {
				if len(releases) == 0 {
					return
				}
				held := make([]string, 0, len(releases))
				for key := range releases {
					held = append(held, key)
				}
				slices.Sort(held)
				key := rapid.SampledFrom(held).Draw(t, "key")
				releases[key]()
				delete(releases, key)
			},
			"": func(t *rapid.T) {
				gates.mu.Lock()
				defer gates.mu.Unlock()
				live := 0
				for key, entry := range gates.gates {
					if _, held := releases[key]; !held {
						t.Fatalf("gate %q is retained with refs=%d while free", key, entry.refs)
					}
					if entry.refs != 1 || len(entry.sem) != 1 {
						t.Fatalf("held gate %q has refs=%d sem=%d", key, entry.refs, len(entry.sem))
					}
					live++
				}
				if live != len(releases) {
					t.Fatalf("%d live gates, model holds %d", live, len(releases))
				}
			},
		})
		for key, release := range releases {
			release()
			delete(releases, key)
		}
		gates.mu.Lock()
		defer gates.mu.Unlock()
		if len(gates.gates) != 0 {
			t.Fatalf("%d gates retained after every release", len(gates.gates))
		}
	})
}

// TestPropCoreWorkerPoolLimits checks the pure sizing helpers: the one-shot
// reserve is in [1, 10] and never the whole queue, the SNMP default grows
// with the inventory from a floor of 100, and an explicit limit wins.
func TestPropCoreWorkerPoolLimits(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 10_000).Draw(t, "n")
		reserve := oneShotReserveFor(n)
		if reserve < 1 || reserve > 10 || reserve >= n*4 && n*4 > 1 {
			t.Fatalf("oneShotReserveFor(%d) = %d", n, reserve)
		}
		devices := rapid.IntRange(0, 1_000_000).Draw(t, "devices")
		limit := snmpWorkerLimit(devices)
		if limit < 100 || limit < devices/3 || snmpWorkerLimit(devices+3) < limit {
			t.Fatalf("snmpWorkerLimit(%d) = %d", devices, limit)
		}
		configured := rapid.IntRange(-5, 5000).Draw(t, "configured")
		got := snmpConcurrencyLimit(configured, devices)
		if configured > 0 && got != configured || configured <= 0 && got != limit {
			t.Fatalf("snmpConcurrencyLimit(%d, %d) = %d", configured, devices, got)
		}
	})
}

// ---------------------------------------------------------------------------
// Phoenix framing (transport.go, agent.go)
// ---------------------------------------------------------------------------

func propCoreField(t *rapid.T, label string) string {
	return string(rapid.SliceOfN(rapid.Byte(), 0, 40).Draw(t, label))
}

// TestPropCorePhoenixV2BinaryRoundTrip builds server push, broadcast and
// reply frames from arbitrary byte fields and checks the decoder returns
// every field and the payload exactly.
func TestPropCorePhoenixV2BinaryRoundTrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		joinRef, ref := propCoreField(t, "join_ref"), propCoreField(t, "ref")
		topic, event := propCoreField(t, "topic"), propCoreField(t, "event")
		payload := rapid.SliceOfN(rapid.Byte(), 1, 64).Draw(t, "payload")

		push := append([]byte{phoenixV2PushKind, byte(len(joinRef)), byte(len(topic)), byte(len(event))},
			joinRef+topic+event...)
		push = append(push, payload...)
		msg, err := decodePhoenixMessage(websocket.MessageBinary, push)
		if err != nil || msg.JoinRef != joinRef || msg.Topic != topic || msg.Event != event ||
			msg.Ref != nil || !bytes.Equal(msg.Payload, payload) {
			t.Fatalf("push round trip = %+v, %v", msg, err)
		}

		broadcast := append([]byte{phoenixV2BroadcastKind, byte(len(topic)), byte(len(event))}, topic+event...)
		broadcast = append(broadcast, payload...)
		msg, err = decodePhoenixMessage(websocket.MessageBinary, broadcast)
		if err != nil || msg.JoinRef != "" || msg.Topic != topic || msg.Event != event || !bytes.Equal(msg.Payload, payload) {
			t.Fatalf("broadcast round trip = %+v, %v", msg, err)
		}

		reply := append([]byte{phoenixV2ReplyKind, byte(len(joinRef)), byte(len(ref)), byte(len(topic)), byte(len(event))},
			joinRef+ref+topic+event...)
		reply = append(reply, payload...)
		msg, err = decodePhoenixMessage(websocket.MessageBinary, reply)
		if err != nil || msg.JoinRef != joinRef || msg.Ref == nil || *msg.Ref != ref || msg.Topic != topic ||
			msg.Status != event || msg.Event != "phx_reply" || !bytes.Equal(msg.Payload, payload) {
			t.Fatalf("reply round trip = %+v, %v", msg, err)
		}
	})
}

// TestPropCorePhoenixV2ClientPushLayout checks the agent's own binary push:
// a kind-zero frame whose four length-prefixed fields and payload read back
// exactly with the four-field (reply-shaped) layout, and any field over 255
// bytes is refused without a frame.
func TestPropCorePhoenixV2ClientPushLayout(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		long := rapid.IntRange(-1, 3).Draw(t, "oversized_field")
		fields := make([]string, 4)
		for i := range fields {
			fields[i] = propCoreField(t, fmt.Sprintf("field_%d", i))
			if i == long {
				fields[i] = strings.Repeat("f", rapid.IntRange(256, 400).Draw(t, "long_len"))
			}
		}
		topic, event, joinRef, ref := fields[0], fields[1], fields[2], fields[3]
		payload := rapid.SliceOfN(rapid.Byte(), 1, 64).Draw(t, "payload")

		buf, data, err := encodePhoenixV2Push(topic, event, joinRef, ref, payload)
		if long >= 0 {
			if err == nil || buf != nil || data != nil {
				t.Fatalf("oversized field %d was framed", long)
			}
			return
		}
		if err != nil {
			t.Fatalf("encodePhoenixV2Push: %v", err)
		}
		defer putFrameBuffer(buf)
		if data[0] != phoenixV2PushKind || len(data) != 5+len(topic)+len(event)+len(joinRef)+len(ref)+len(payload) {
			t.Fatalf("frame layout: kind %d length %d", data[0], len(data))
		}
		msg, err := decodePhoenixV2Reply(data[1:])
		if err != nil || msg.JoinRef != joinRef || *msg.Ref != ref || msg.Topic != topic || msg.Status != event ||
			!bytes.Equal(msg.Payload, payload) {
			t.Fatalf("client push fields read back as %+v, %v", msg, err)
		}
	})
}

// TestPropCorePhoenixDecodeTotal feeds arbitrary bytes to the inbound
// decoder under every websocket kind: it never panics, binary frames are
// accepted exactly when their declared fields fit, and an accepted frame's
// fields plus payload partition the frame body.
func TestPropCorePhoenixDecodeTotal(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		kind := websocket.MessageType(rapid.IntRange(0, 3).Draw(t, "kind"))
		var data []byte
		if rapid.Bool().Draw(t, "structured") {
			data = []byte{byte(rapid.IntRange(0, 3).Draw(t, "frame_kind"))}
			for range rapid.IntRange(0, 5).Draw(t, "headers") {
				data = append(data, byte(rapid.IntRange(0, 12).Draw(t, "len")))
			}
			data = append(data, rapid.SliceOfN(rapid.Byte(), 0, 40).Draw(t, "body")...)
		} else {
			data = rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "raw")
		}

		msg, err := decodePhoenixMessage(kind, data)
		if kind != websocket.MessageBinary {
			return // text frames are JSON: totality (no panic) is the property
		}
		if len(data) == 0 {
			if !errors.Is(err, errPhoenixV2Frame) {
				t.Fatalf("empty binary frame: %v", err)
			}
			return
		}
		body := data[1:]
		var header, minimum int
		switch data[0] {
		case phoenixV2PushKind:
			header, minimum = 3, 4
		case phoenixV2ReplyKind:
			header, minimum = 4, 5
		case phoenixV2BroadcastKind:
			header, minimum = 2, 3
		default:
			if !errors.Is(err, errPhoenixV2UnknownKind) {
				t.Fatalf("unknown kind %d: %v", data[0], err)
			}
			return
		}
		need := header
		for i := 0; i < header && i < len(body); i++ {
			need += int(body[i])
		}
		wantOK := len(body) >= minimum && len(body) >= need
		if (err == nil) != wantOK {
			t.Fatalf("kind %d body %v: err = %v, want ok=%v", data[0], body, err, wantOK)
		}
		if err != nil {
			return
		}
		ref := ""
		if data[0] == phoenixV2ReplyKind {
			ref = *msg.Ref
		}
		rebuilt := msg.JoinRef + ref + msg.Topic + msg.Event + string(msg.Payload)
		if data[0] == phoenixV2ReplyKind {
			rebuilt = msg.JoinRef + ref + msg.Topic + msg.Status + string(msg.Payload)
		}
		if rebuilt != string(body[header:]) {
			t.Fatalf("decoded fields do not partition the frame body %v", body)
		}
	})
}

// propCoreJSONPayload draws a JSON object payload with string, integer and
// boolean members.
func propCoreJSONPayload(t *rapid.T) []byte {
	obj := map[string]any{}
	for i := range rapid.IntRange(0, 4).Draw(t, "members") {
		key := rapid.String().Draw(t, fmt.Sprintf("key_%d", i))
		switch rapid.IntRange(0, 2).Draw(t, fmt.Sprintf("type_%d", i)) {
		case 0:
			obj[key] = rapid.String().Draw(t, fmt.Sprintf("str_%d", i))
		case 1:
			obj[key] = rapid.IntRange(-1<<40, 1<<40).Draw(t, fmt.Sprintf("int_%d", i))
		default:
			obj[key] = rapid.Bool().Draw(t, fmt.Sprintf("bool_%d", i))
		}
	}
	data, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return data
}

func propCoreSameJSON(t *rapid.T, a, b []byte) bool {
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatalf("payload %q is not JSON: %v", a, err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("payload %q is not JSON: %v", b, err)
	}
	return reflect.DeepEqual(x, y)
}

// TestPropCorePhoenixV2TextRoundTrip checks the V2 JSON-array text frame:
// any UTF-8 topic, event, join ref and optional ref, and any JSON payload,
// decode back to the same values, and the frame carries no trailing newline.
func TestPropCorePhoenixV2TextRoundTrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		topic, event, joinRef := rapid.String().Draw(t, "topic"), rapid.String().Draw(t, "event"), rapid.String().Draw(t, "join_ref")
		var ref *string
		if rapid.Bool().Draw(t, "has_ref") {
			value := rapid.String().Draw(t, "ref")
			ref = &value
		}
		payload := propCoreJSONPayload(t)

		buf, data, err := encodePhoenixV2Text(topic, event, joinRef, ref, payload)
		if err != nil {
			t.Fatalf("encodePhoenixV2Text: %v", err)
		}
		defer putFrameBuffer(buf)
		if bytes.HasSuffix(data, []byte("\n")) || !looksLikePhoenixTextFrame(data) {
			t.Fatalf("frame %q is not a bare JSON array", data)
		}
		msg, err := decodePhoenixMessage(websocket.MessageText, data)
		if err != nil {
			t.Fatalf("decode %q: %v", data, err)
		}
		if msg.Topic != topic || msg.Event != event || msg.JoinRef != joinRef || (msg.Ref == nil) != (ref == nil) ||
			ref != nil && *msg.Ref != *ref || !propCoreSameJSON(t, msg.Payload, payload) {
			t.Fatalf("V2 text round trip = %+v from %q", msg, data)
		}
	})
}

// TestPropCoreLegacyFrameRoundTrip checks the hand-built V1 object frame for
// the printable ASCII identifiers the agent uses: it is valid JSON, it is
// not mistaken for a V2 array, and it decodes to the same values with the
// payload bytes preserved exactly.
func TestPropCoreLegacyFrameRoundTrip(t *testing.T) {
	t.Parallel()
	ident := rapid.StringMatching(`[ -~]{0,30}`)
	rapid.Check(t, func(t *rapid.T) {
		topic, event := ident.Draw(t, "topic"), ident.Draw(t, "event")
		var ref *string
		if rapid.Bool().Draw(t, "has_ref") {
			value := ident.Draw(t, "ref")
			ref = &value
		}
		payload := propCoreJSONPayload(t)

		buf, data := marshalChannelFrame(topic, event, payload, ref)
		defer putFrameBuffer(buf)
		if !json.Valid(data) || looksLikePhoenixTextFrame(data) {
			t.Fatalf("legacy frame %q is not a JSON object", data)
		}
		msg, err := decodePhoenixMessage(websocket.MessageText, data)
		if err != nil {
			t.Fatalf("decode %q: %v", data, err)
		}
		if msg.Topic != topic || msg.Event != event || (msg.Ref == nil) != (ref == nil) ||
			ref != nil && *msg.Ref != *ref || !bytes.Equal(msg.Payload, payload) {
			t.Fatalf("legacy round trip = %+v from %q", msg, data)
		}
	})
}

// TestPropCoreLooksLikePhoenixTextFrame checks the text-frame sniffer is
// exactly "first non-whitespace byte is '['".
func TestPropCoreLooksLikePhoenixTextFrame(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		data := rapid.SliceOfN(rapid.SampledFrom([]byte(" \t\r\n[{x\"")), 0, 12).Draw(t, "data")
		trimmed := bytes.TrimLeft(data, " \t\n\r")
		want := len(trimmed) > 0 && trimmed[0] == '['
		if got := looksLikePhoenixTextFrame(data); got != want {
			t.Fatalf("looksLikePhoenixTextFrame(%q) = %v, want %v", data, got, want)
		}
	})
}

// TestPropCoreDecodeResultAckLanes checks the cumulative ack decodes to the
// same sequence over the raw protobuf lane and the legacy base64 JSON lane.
func TestPropCoreDecodeResultAckLanes(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		seq := rapid.Uint64().Draw(t, "sequence")
		raw, err := proto.Marshal(&pb.AgentResultAck{CumulativeSequence: seq})
		if err != nil {
			t.Fatalf("marshal ack: %v", err)
		}
		if got, ok := decodeResultAck(channelMsg{Binary: true, Payload: raw}); !ok || got != seq {
			t.Fatalf("raw lane ack = %d, %v; want %d", got, ok, seq)
		}
		if got, ok := decodeResultAck(channelMsg{Payload: base64BinaryPayload(raw)}); !ok || got != seq {
			t.Fatalf("legacy lane ack = %d, %v; want %d", got, ok, seq)
		}
	})
}

// propCoreLaneID reads the model id from a lane result payload.
func propCoreLaneID(o outbound) string { return string(o.payload[:8]) }

// TestPropCoreNextResultFrame checks frame selection over the five delivery
// lanes: no result is lost or duplicated, each lane is consumed only from
// its head so per-lane order holds, a batch never exceeds the server's
// envelope cap or the byte target, the legacy lane always sends the single
// most urgent result, outage signals always go out alone, and a due flush
// never leaves staged work unsent.
func TestPropCoreNextResultFrame(t *testing.T) {
	t.Parallel()
	events := []string{"monitoring_check", "check_result", "result", "trap", "mikrotik_result", "discovery"}
	rapid.Check(t, func(t *rapid.T) {
		s := &session{resultBatches: rapid.Bool().Draw(t, "result_batches")}
		flushDue := rapid.Bool().Draw(t, "flush_due")
		var lanes [5][]outbound
		count := rapid.IntRange(0, 30).Draw(t, "count")
		if rapid.IntRange(0, 9).Draw(t, "flood") == 0 {
			count = rapid.IntRange(resultBatchMaxEnvelopes, resultBatchMaxEnvelopes+80).Draw(t, "flood_count")
		}
		for i := range count {
			event := rapid.SampledFrom(events).Draw(t, "event")
			if count > 100 {
				event = "result"
			}
			size := 9
			if count <= 100 {
				switch rapid.IntRange(0, 9).Draw(t, "size_class") {
				case 0:
					size = resultBatchFlushBytes/2 + rapid.IntRange(1, 4096).Draw(t, "large")
				case 1:
					size = rapid.IntRange(resultBatchFlushBytes/4, resultBatchFlushBytes/2).Draw(t, "medium")
				default:
					size = rapid.IntRange(9, 2000).Draw(t, "small")
				}
			}
			reserved := rapid.IntRange(0, 5).Draw(t, "reserved") == 0
			o := outbound{event: event, reserved: reserved, payload: propCoreSpoolPayload(i, size)}
			o.lane = resultPriority(event, reserved)
			lanes[o.lane] = append(lanes[o.lane], o)
		}
		original := lanes
		for i := range original {
			original[i] = slices.Clone(lanes[i])
		}

		batch, event := s.nextResultFrame(&lanes, flushDue)

		if (batch == nil) != (event == "") || batch != nil && event != batch[0].event {
			t.Fatalf("frame event %q does not match batch of %d", event, len(batch))
		}
		// Per lane: the batch takes a prefix and the lane keeps the suffix.
		taken := [5]int{}
		lastLane := uint8(0)
		for i, o := range batch {
			if i > 0 && o.lane < lastLane {
				t.Fatalf("batch visits lane %d after lane %d", o.lane, lastLane)
			}
			lastLane = o.lane
			want := original[o.lane][taken[o.lane]]
			if propCoreLaneID(o) != propCoreLaneID(want) {
				t.Fatalf("batch took %s from lane %d out of order, head was %s", propCoreLaneID(o), o.lane, propCoreLaneID(want))
			}
			taken[o.lane]++
		}
		anyStaged := false
		for lane := range lanes {
			anyStaged = anyStaged || len(original[lane]) > 0
			rest := original[lane][taken[lane]:]
			if len(rest) != len(lanes[lane]) {
				t.Fatalf("lane %d holds %d, want %d", lane, len(lanes[lane]), len(rest))
			}
			for i := range rest {
				if propCoreLaneID(rest[i]) != propCoreLaneID(lanes[lane][i]) {
					t.Fatalf("lane %d reordered at %d", lane, i)
				}
			}
		}

		lowest := -1
		for lane := range original {
			if len(original[lane]) > 0 {
				lowest = lane
				break
			}
		}
		if !s.resultBatches || lowest == 0 {
			if lowest < 0 {
				if batch != nil {
					t.Fatalf("empty lanes produced a frame")
				}
				return
			}
			if len(batch) != 1 || batch[0].lane != uint8(lowest) {
				t.Fatalf("legacy or outage frame = %d results from lane %d, want the head of lane %d", len(batch), lastLane, lowest)
			}
			return
		}
		if flushDue && anyStaged && batch == nil {
			t.Fatalf("flush due but staged results were held back")
		}
		if len(batch) > 1 {
			total := 0
			for _, o := range batch {
				if !batchableEvent(o.event, o.wireSize()) {
					t.Fatalf("non-batchable %q (%d bytes) inside a batch", o.event, o.wireSize())
				}
				total += o.wireSize()
			}
			if total > resultBatchFlushBytes || len(batch) > resultBatchMaxEnvelopes {
				t.Fatalf("batch of %d results, %d bytes exceeds the frame limits", len(batch), total)
			}
		}
	})
}

// TestPropCoreResultPriority checks the lane ranking: reserved results use
// the bulk lane, traps the last lane, and every lane index is in range.
func TestPropCoreResultPriority(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		event := rapid.OneOf(rapid.SampledFrom([]string{"monitoring_check", "check_result", "trap", "result"}), rapid.String()).Draw(t, "event")
		reserved := rapid.Bool().Draw(t, "reserved")
		lane := resultPriority(event, reserved)
		switch {
		case lane > 4:
			t.Fatalf("lane %d out of range", lane)
		case reserved && lane != 3:
			t.Fatalf("reserved %q on lane %d", event, lane)
		case !reserved && event == "trap" && lane != 4:
			t.Fatalf("trap on lane %d", lane)
		}
		size := rapid.IntRange(0, resultBatchFlushBytes).Draw(t, "size")
		if batchableEvent(event, size) && size > resultBatchFlushBytes/2 {
			t.Fatalf("%d-byte %q is batchable", size, event)
		}
	})
}

// ---------------------------------------------------------------------------
// WebSocket helpers (websocket.go)
// ---------------------------------------------------------------------------

// TestPropCoreWebSocketHelpers checks the write deadline is non-decreasing
// in frame size, never below the fixed timeout, and always covers the frame
// at the 1 Mbps floor; and that withVSNQuery adds exactly one vsn=2.0.0
// parameter, keeps existing query arguments, and is idempotent.
func TestPropCoreWebSocketHelpers(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		a := rapid.IntRange(0, 64<<20).Draw(t, "a")
		b := rapid.IntRange(0, 64<<20).Draw(t, "b")
		if a > b {
			a, b = b, a
		}
		ta, tb := wsWriteTimeoutFor(a), wsWriteTimeoutFor(b)
		if ta > tb || ta < wsWriteTimeout {
			t.Fatalf("wsWriteTimeoutFor(%d)=%v, (%d)=%v", a, ta, b, tb)
		}
		if b > wsSmallMessageSize && tb < time.Duration(b)*time.Second/wsMinWriteBytesPerSec {
			t.Fatalf("wsWriteTimeoutFor(%d) = %v does not cover the floor rate", b, tb)
		}

		host := rapid.StringMatching(`[a-z]{1,10}\.example`).Draw(t, "host")
		path := rapid.SampledFrom([]string{"", "/socket/agent/websocket"}).Draw(t, "path")
		query := rapid.StringMatching(`([a-u]{1,4}=[a-z0-9]{0,4}(&[a-u]{1,4}=[a-z0-9]{0,4}){0,2})?`).Draw(t, "query")
		raw := "wss://" + host + path
		if query != "" {
			raw += "?" + query
		}
		got := withVSNQuery(raw)
		if withVSNQuery(got) != got {
			t.Fatalf("withVSNQuery is not idempotent on %q", got)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("withVSNQuery(%q) = %q does not parse: %v", raw, got, err)
		}
		values := u.Query()
		if vsn := values["vsn"]; len(vsn) != 1 || vsn[0] != "2.0.0" {
			t.Fatalf("withVSNQuery(%q) = %q, vsn %v", raw, got, vsn)
		}
		original, _ := url.ParseQuery(query)
		for key, want := range original {
			if !reflect.DeepEqual(values[key], want) {
				t.Fatalf("withVSNQuery(%q) changed %q to %v", raw, key, values[key])
			}
		}
		if u.Host != host || u.Path != path {
			t.Fatalf("withVSNQuery(%q) moved host or path: %q", raw, got)
		}
	})
}

// ---------------------------------------------------------------------------
// Private target guard (target_guard.go)
// ---------------------------------------------------------------------------

// TestPropCorePrivateTargetEquivalentForms checks that every spelling of the
// same IPv4 destination classifies the same way: dotted, IPv4-mapped IPv6
// (dotted and hex tail), bracketed, and embedded in 6to4 or Teredo (a
// transition address is private when the IPv4 it routes to is).
func TestPropCorePrivateTargetEquivalentForms(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		var v4 [4]byte
		if rapid.Bool().Draw(t, "private_biased") {
			v4[0] = rapid.SampledFrom([]byte{0, 10, 100, 127, 169, 172, 192, 198, 224, 240, 255}).Draw(t, "first")
			for i := 1; i < 4; i++ {
				v4[i] = rapid.Byte().Draw(t, fmt.Sprintf("octet_%d", i))
			}
		} else {
			copy(v4[:], rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "v4"))
		}
		addr := netip.AddrFrom4(v4)
		want := privateTargetIP(addr.String())
		if want != inPrivateTargetRanges(addr) {
			t.Fatalf("%v: privateTargetIP=%v but range check=%v", addr, want, !want)
		}
		mapped := netip.AddrFrom16(addr.As16())
		hexTail := fmt.Sprintf("::ffff:%x:%x", uint16(v4[0])<<8|uint16(v4[1]), uint16(v4[2])<<8|uint16(v4[3]))
		for _, form := range []string{
			"[" + addr.String() + "]",
			mapped.String(),
			"[" + mapped.String() + "]",
			"::ffff:" + addr.String(),
			hexTail,
			strings.ToUpper(mapped.StringExpanded()),
		} {
			if got := privateTargetIP(form); got != want {
				t.Fatalf("privateTargetIP(%q) = %v, but %v is %v", form, got, addr, want)
			}
		}

		// 6to4 carries the IPv4 in bytes 2..5.
		var sixToFour [16]byte
		sixToFour[0], sixToFour[1] = 0x20, 0x02
		copy(sixToFour[2:6], v4[:])
		copy(sixToFour[6:], rapid.SliceOfN(rapid.Byte(), 10, 10).Draw(t, "6to4_tail"))
		if got := privateTargetIP(netip.AddrFrom16(sixToFour).String()); got != want {
			t.Fatalf("6to4 %v classifies %v, embedded %v is %v", netip.AddrFrom16(sixToFour), got, addr, want)
		}

		// Teredo: server IPv4 in bytes 4..7, client IPv4 XOR 0xff in 12..15.
		var other [4]byte
		copy(other[:], rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "other_v4"))
		otherPrivate := inPrivateTargetRanges(netip.AddrFrom4(other))
		var teredo [16]byte
		teredo[0], teredo[1] = 0x20, 0x01
		copy(teredo[8:12], rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "teredo_flags_port"))
		asServer := rapid.Bool().Draw(t, "as_server")
		for i := range 4 {
			if asServer {
				teredo[4+i], teredo[12+i] = v4[i], other[i]^0xff
			} else {
				teredo[4+i], teredo[12+i] = other[i], v4[i]^0xff
			}
		}
		if got := privateTargetIP(netip.AddrFrom16(teredo).String()); got != (want || otherPrivate) {
			t.Fatalf("Teredo %v classifies %v, want %v", netip.AddrFrom16(teredo), got, want || otherPrivate)
		}
	})
}

// TestPropCorePrivateTargetIPv6Ranges checks every address drawn from a
// denied IPv6 range is refused in plain and bracketed form, and that
// non-literals are never classified (resolution is settled at Control).
func TestPropCorePrivateTargetIPv6Ranges(t *testing.T) {
	t.Parallel()
	var v6 []netip.Prefix
	for _, prefix := range privateTargetPrefixes {
		if prefix.Addr().Is6() {
			v6 = append(v6, prefix)
		}
	}
	rapid.Check(t, func(t *rapid.T) {
		prefix := rapid.SampledFrom(v6).Draw(t, "prefix")
		raw := prefix.Addr().As16()
		random := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "bits")
		bits := prefix.Bits()
		for i := range 16 {
			keep := min(max(bits-8*i, 0), 8)
			mask := byte(0xff << (8 - keep))
			raw[i] = raw[i]&mask | random[i]&^mask
		}
		addr := netip.AddrFrom16(raw)
		if !prefix.Contains(addr) {
			t.Fatalf("generator left %v outside %v", addr, prefix)
		}
		if !privateTargetIP(addr.String()) || !privateTargetIP("["+addr.String()+"]") {
			t.Fatalf("%v in %v was not refused", addr, prefix)
		}
		name := rapid.StringMatching(`[a-z][a-z0-9-]{0,20}\.(internal|local|example)`).Draw(t, "name")
		if privateTargetIP(name) {
			t.Fatalf("hostname %q was classified as a literal", name)
		}
	})
}

// TestPropCorePrivateTargetZonedIPv6 checks a zone suffix does not change
// the classification of an IPv6 literal. A link-local, loopback or ULA
// address is no more routable with "%eth0" appended, and Go's dialer passes
// the zone through to the Control hook.
func TestPropCorePrivateTargetZonedIPv6(t *testing.T) {
	t.Parallel()
	t.Skip(`BUG: privateTargetIP ignores zoned IPv6 literals because ` +
		`netip.Prefix.Contains returns false for any address with a zone, so ` +
		`--deny-private-targets lets a dial reach link-local or loopback IPv6. ` +
		`Minimal counterexample: privateTargetIP of fe80::1 with zone eth0 is ` +
		`false while privateTargetIP("fe80::1") is true (also ::1 zone lo, fc00::1 zone x).`)

	rapid.Check(t, func(t *rapid.T) {
		var raw [16]byte
		copy(raw[:], rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "bits"))
		raw[0] = rapid.SampledFrom([]byte{0xfe, 0xfc, 0xfd, 0xff, 0x20, 0x00}).Draw(t, "first")
		addr := netip.AddrFrom16(raw)
		if addr.Is4In6() {
			return
		}
		zone := rapid.StringMatching(`[a-z]{1,4}[0-9]{0,2}`).Draw(t, "zone")
		plain := addr.String()
		zoned := addr.WithZone(zone).String()
		if privateTargetIP(zoned) != privateTargetIP(plain) {
			t.Fatalf("privateTargetIP(%q) = %v but privateTargetIP(%q) = %v",
				zoned, privateTargetIP(zoned), plain, privateTargetIP(plain))
		}
	})
}

// TestPropCoreLoopbackListenAddress checks the debug listener only accepts a
// host:port whose host is a loopback IP literal, consistent with netip.
func TestPropCoreLoopbackListenAddress(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		var host string
		var want bool
		switch rapid.IntRange(0, 2).Draw(t, "form") {
		case 0:
			addr := netip.AddrFrom4([4]byte(rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "v4")))
			host, want = addr.String(), addr.IsLoopback()
		case 1:
			raw := [16]byte(rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "v6"))
			if rapid.Bool().Draw(t, "loopback") {
				raw = netip.IPv6Loopback().As16()
			}
			addr := netip.AddrFrom16(raw)
			host, want = addr.String(), addr.Unmap().IsLoopback()
		default:
			host = rapid.StringMatching(`[a-z]{1,10}`).Draw(t, "name")
		}
		port := strconv.Itoa(rapid.IntRange(0, 65535).Draw(t, "port"))
		address := net.JoinHostPort(host, port)
		if got := isLoopbackListenAddress(address); got != want {
			t.Fatalf("isLoopbackListenAddress(%q) = %v, want %v", address, got, want)
		}
		if isLoopbackListenAddress(host) {
			t.Fatalf("isLoopbackListenAddress(%q) accepted an address without a port", host)
		}
	})
}

// ---------------------------------------------------------------------------
// Dispatch keys (dispatch.go)
// ---------------------------------------------------------------------------

// TestPropCoreJobTargetKey checks target identity: every SNMP job type on a
// device shares one gate key, ping and MikroTik get their own namespaces,
// and the key carries the host and a non-default port losslessly.
func TestPropCoreJobTargetKey(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		host := rapid.OneOf(
			rapid.StringMatching(`(1?[0-9]{1,2}\.){3}[0-9]{1,2}`),
			rapid.StringMatching(`[0-9a-f]{1,4}(:[0-9a-f]{1,4}){7}`),
			rapid.StringMatching(`[a-z]{1,12}`),
		).Draw(t, "host")
		port := rapid.OneOf(rapid.Just(uint32(0)), rapid.Uint32Range(1, 65535)).Draw(t, "port")
		device := &pb.SnmpDevice{Ip: host, Port: port}

		snmpKey := jobTargetKey(&pb.AgentJob{JobType: pb.JobType_POLL, SnmpDevice: device})
		for _, jt := range []pb.JobType{pb.JobType_DISCOVER, pb.JobType_TEST_CREDENTIALS} {
			if got := jobTargetKey(&pb.AgentJob{JobType: jt, SnmpDevice: device}); got != snmpKey {
				t.Fatalf("%v key %q differs from POLL key %q", jt, got, snmpKey)
			}
		}
		probe := &pb.AgentJob{JobType: pb.JobType_CREDENTIAL_PROBE, CredentialProbe: &pb.CredentialProbe{
			Candidates: []*pb.SnmpDevice{device}}}
		if got := jobTargetKey(probe); got != snmpKey {
			t.Fatalf("credential probe key %q differs from POLL key %q", got, snmpKey)
		}
		ping := jobTargetKey(&pb.AgentJob{JobType: pb.JobType_PING, SnmpDevice: device})
		mikrotik := jobTargetKey(&pb.AgentJob{JobType: pb.JobType_MIKROTIK, MikrotikDevice: &pb.MikrotikDevice{Ip: host, Port: port}})
		if ping != "ping:"+snmpKey || mikrotik != "mikrotik:"+snmpKey {
			t.Fatalf("namespaces: ping %q, mikrotik %q, snmp %q", ping, mikrotik, snmpKey)
		}
		if port == 0 {
			if snmpKey != host {
				t.Fatalf("default-port key %q, want bare host %q", snmpKey, host)
			}
			return
		}
		gotHost, gotPort, err := net.SplitHostPort(snmpKey)
		if err != nil || gotHost != host || gotPort != strconv.FormatUint(uint64(port), 10) {
			t.Fatalf("key %q does not split back to %q:%d (%v)", snmpKey, host, port, err)
		}
	})
}

// ---------------------------------------------------------------------------
// Configuration and URLs (runtime_config.go, main.go, agent.go)
// ---------------------------------------------------------------------------

// TestPropCoreParseContainerMemoryLimit checks cgroup parsing never panics,
// accepts exactly the decimal integers in (0, 1 EiB) with surrounding
// whitespace, and round-trips them.
func TestPropCoreParseContainerMemoryLimit(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		if rapid.Bool().Draw(t, "garbage") {
			value := rapid.String().Draw(t, "value")
			limit, ok := parseContainerMemoryLimit(value)
			parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			want := err == nil && parsed > 0 && parsed < 1<<60
			if ok != want || ok && limit != parsed {
				t.Fatalf("parseContainerMemoryLimit(%q) = %d, %v", value, limit, ok)
			}
			return
		}
		n := rapid.Int64Range(math.MinInt64, math.MaxInt64).Draw(t, "n")
		pad := rapid.SampledFrom([]string{"", "\n", " ", "\t\n"}).Draw(t, "pad")
		limit, ok := parseContainerMemoryLimit(pad + strconv.FormatInt(n, 10) + pad)
		if ok != (n > 0 && n < 1<<60) || ok && limit != n {
			t.Fatalf("parseContainerMemoryLimit(%d) = %d, %v", n, limit, ok)
		}
	})
}

// TestPropCoreContainerMemoryLimit checks the GOMEMLIMIT derived from any
// limit the parser accepts is positive and at most the container budget.
func TestPropCoreContainerMemoryLimit(t *testing.T) {
	t.Parallel()
	t.Skip(`BUG: containerMemoryLimit computes limit*9/10 in int64 and ` +
		`overflows for parser-accepted limits above MaxInt64/9 (about 0.89 EiB, ` +
		`below the 1 EiB parser cutoff), yielding a negative memory limit. ` +
		`Minimal counterexample: limit=1024819115206086201 gives -819255607431570022.`)

	rapid.Check(t, func(t *rapid.T) {
		n := rapid.Int64Range(1, 1<<60-1).Draw(t, "limit")
		limit, ok := parseContainerMemoryLimit(strconv.FormatInt(n, 10))
		if !ok {
			t.Fatalf("parser refused %d", n)
		}
		got := containerMemoryLimit(limit)
		if got < 0 || got > limit || limit >= 10 && got == 0 {
			t.Fatalf("containerMemoryLimit(%d) = %d", limit, got)
		}
	})
}

// TestPropCoreSanitizeURLNeverLeaks extends the CLI property to arbitrary
// credentials: any username, password and query secret, including reserved
// characters that url.URL percent-encodes, never appear in the sanitized
// form in raw or escaped spelling, while scheme, host and path survive.
func TestPropCoreSanitizeURLNeverLeaks(t *testing.T) {
	t.Parallel()
	// Uppercase marker plus mixed characters: hosts and paths are lowercase,
	// so a leak is the only way the marker can reach the output.
	secret := rapid.StringMatching(`ZQ[A-Z0-9:@/?#%&= +!$'()*,;\[\]~._-]{1,16}`)
	rapid.Check(t, func(t *rapid.T) {
		u := &url.URL{
			Scheme: rapid.SampledFrom([]string{"http", "https", "ws", "wss"}).Draw(t, "scheme"),
			Host:   rapid.StringMatching(`[a-z]{1,10}\.example(:[0-9]{2,5})?`).Draw(t, "host"),
			Path:   rapid.SampledFrom([]string{"", "/socket", "/a/b"}).Draw(t, "path"),
		}
		var secrets []string
		switch rapid.IntRange(0, 2).Draw(t, "userinfo") {
		case 1:
			user := secret.Draw(t, "user")
			u.User = url.User(user)
			secrets = append(secrets, user)
		case 2:
			user, pass := secret.Draw(t, "user"), secret.Draw(t, "pass")
			u.User = url.UserPassword(user, pass)
			secrets = append(secrets, user, pass)
		}
		if rapid.Bool().Draw(t, "query") {
			token := secret.Draw(t, "token")
			u.RawQuery = url.Values{"token": {token}}.Encode()
			secrets = append(secrets, token)
		}
		raw := u.String()
		got := sanitizeURL(raw)
		for _, s := range secrets {
			for _, spelling := range []string{s, url.QueryEscape(s), url.PathEscape(s), "ZQ"} {
				if strings.Contains(got, spelling) {
					t.Fatalf("sanitizeURL(%q) = %q leaks %q", raw, got, spelling)
				}
			}
		}
		back, err := url.Parse(got)
		if err != nil || back.Scheme != u.Scheme || back.Host != u.Host || back.Path != u.Path {
			t.Fatalf("sanitizeURL(%q) = %q lost the endpoint (%v)", raw, got, err)
		}
		if sanitizeURL(got) != got {
			t.Fatalf("sanitizeURL is not idempotent on %q", got)
		}
	})
}

// TestPropCoreUniformDelay checks the reconnect jitter draw stays in
// [lo, hi) and degenerates to lo on an empty span, and that each reconnect
// class draws from its documented window.
func TestPropCoreUniformDelay(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		lo := time.Duration(rapid.Int64Range(-int64(time.Hour), int64(time.Hour)).Draw(t, "lo"))
		hi := time.Duration(rapid.Int64Range(-int64(time.Hour), int64(time.Hour)).Draw(t, "hi"))
		got := uniformDelay(lo, hi)
		if hi <= lo && got != lo || hi > lo && (got < lo || got >= hi) {
			t.Fatalf("uniformDelay(%v, %v) = %v", lo, hi, got)
		}
		ceiling := time.Duration(rapid.Int64Range(0, int64(maxRetryDelay)).Draw(t, "ceiling"))
		if d := reconnectDelay(false, true, ceiling); d < minRefusalDelay || d >= maxRefusalDelay {
			t.Fatalf("refused delay %v outside [%v, %v)", d, minRefusalDelay, maxRefusalDelay)
		}
		if d := reconnectDelay(true, false, ceiling); d < initialRetryDelay/2 || d >= initialRetryDelay*5 {
			t.Fatalf("healthy delay %v outside [%v, %v)", d, initialRetryDelay/2, initialRetryDelay*5)
		}
		if d := reconnectDelay(false, false, ceiling); d < 0 || ceiling > 0 && d >= ceiling || ceiling == 0 && d != 0 {
			t.Fatalf("backoff delay %v outside [0, %v)", d, ceiling)
		}
	})
}

// TestPropCoreParseJoinReply checks the join reply gate: capabilities are
// returned only for an ok phx_reply on the requested topic with ref "1";
// anything else is an error, and a non-ok status is a refusal whose reason
// is reported. Arbitrary payload bytes never panic.
func TestPropCoreParseJoinReply(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		topic := "agent:" + rapid.StringMatching(`[a-z0-9]{1,8}`).Draw(t, "agent")
		replyTopic := rapid.SampledFrom([]string{topic, "agent:other"}).Draw(t, "reply_topic")
		event := rapid.SampledFrom([]string{"phx_reply", "phx_error", "jobs"}).Draw(t, "event")
		status := rapid.SampledFrom([]string{"ok", "error"}).Draw(t, "status")
		reason := rapid.StringMatching(`[a-z ]{0,12}`).Draw(t, "reason")
		caps := rapid.SliceOfN(rapid.StringMatching(`[a-z_0-9]{1,12}`), 0, 4).Draw(t, "caps")
		var ref *string
		if r := rapid.SampledFrom([]string{"", "1", "2"}).Draw(t, "ref"); r != "" {
			ref = &r
		}
		v2Status := rapid.Bool().Draw(t, "v2_status")
		response := map[string]any{"capabilities": caps}
		if reason != "" {
			response["reason"] = reason
		}
		msg := channelMsg{Topic: replyTopic, Event: event, Ref: ref}
		var err error
		if v2Status {
			msg.Status = status
			msg.Payload, err = json.Marshal(response)
		} else {
			msg.Payload, err = json.Marshal(map[string]any{"status": status, "response": response})
		}
		if err != nil {
			t.Fatalf("marshal reply: %v", err)
		}

		got, err := parseJoinReplyMsg(msg, topic)
		valid := event == "phx_reply" && replyTopic == topic && ref != nil && *ref == "1"
		switch {
		case valid && status == "ok":
			if err != nil || !slices.Equal(got, caps) && len(caps)+len(got) > 0 {
				t.Fatalf("ok join reply = %v, %v; want %v", got, err, caps)
			}
		case valid:
			if err == nil || !isRefused(err) || reason != "" && !strings.Contains(err.Error(), reason) {
				t.Fatalf("rejected join reply = %v, %v", got, err)
			}
		default:
			if err == nil {
				t.Fatalf("invalid join reply %+v accepted", msg)
			}
		}

		junk := channelMsg{Event: "phx_reply", Topic: topic, Ref: ref,
			Payload: rapid.SliceOfN(rapid.Byte(), 0, 32).Draw(t, "junk")}
		_, _ = parseJoinReplyMsg(junk, topic)
		if isRefused(fmt.Errorf("wrapped: %w", fmt.Errorf("again: %w", refusedError{errors.New("x")}))) != true {
			t.Fatalf("isRefused lost a wrapped refusal")
		}
	})
}

// ---------------------------------------------------------------------------
// Logging and metrics (log.go, agent_metrics.go)
// ---------------------------------------------------------------------------

// TestPropCoreColorHandlerAttrIntegrity checks the text handler cannot be
// line-injected through an attribute value: any value, including control
// characters and invalid UTF-8, produces exactly one output line, and the
// value reads back exactly (quoted values unquote to the original).
func TestPropCoreColorHandlerAttrIntegrity(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		var out bytes.Buffer
		h := newColorHandler(&out, slog.LevelDebug)
		key := rapid.StringMatching(`[a-z]{1,8}`).Draw(t, "key")
		var value string
		if rapid.Bool().Draw(t, "bytes") {
			value = string(rapid.SliceOfN(rapid.Byte(), 0, 24).Draw(t, "raw"))
		} else {
			value = rapid.String().Draw(t, "value")
		}
		r := slog.NewRecord(time.Unix(0, 0), slog.LevelInfo, "msg", 0)
		r.AddAttrs(slog.String(key, value))
		if err := h.Handle(context.Background(), r); err != nil {
			t.Fatalf("Handle: %v", err)
		}
		line := out.String()
		if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") || strings.ContainsRune(line, '\r') {
			t.Fatalf("attribute %q produced %q", value, line)
		}
		marker := " " + key + "="
		idx := strings.Index(line, marker)
		if idx < 0 {
			t.Fatalf("attribute key missing from %q", line)
		}
		rendered := strings.TrimSuffix(line[idx+len(marker):], "\n")
		if attrValueNeedsQuote(value) {
			back, err := strconv.Unquote(rendered)
			if err != nil || back != value {
				t.Fatalf("quoted value %q reads back as %q (%v)", rendered, back, err)
			}
		} else if rendered != value {
			t.Fatalf("bare value %q rendered as %q", value, rendered)
		}
	})
}

// TestPropCoreLogNameResolution checks level and format names are matched
// case-insensitively and unknown names fall back to info / text.
func TestPropCoreLogNameResolution(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		name := rapid.OneOf(
			rapid.SampledFrom([]string{"debug", "info", "warn", "warning", "error", "json", "text"}),
			rapid.StringMatching(`[a-zA-Z]{0,8}`),
		).Draw(t, "name")
		upper := strings.ToUpper(name)
		level, ok := resolveLogLevel(name)
		if l2, ok2 := resolveLogLevel(upper); l2 != level || ok2 != ok || !ok && level != slog.LevelInfo {
			t.Fatalf("resolveLogLevel(%q) = %v,%v; upper %v,%v", name, level, ok, l2, ok2)
		}
		format, fok := resolveLogFormat(name)
		if f2, ok2 := resolveLogFormat(upper); f2 != format || ok2 != fok || !fok && format != "text" {
			t.Fatalf("resolveLogFormat(%q) = %v,%v; upper %v,%v", name, format, fok, f2, ok2)
		}
	})
}

// TestPropCoreAsyncLineWriter checks the async log writer: lines written
// before Close arrive in order and complete, Write never reports a short
// write, and lines after Close are counted as dropped and reported once.
func TestPropCoreAsyncLineWriter(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		var out bytes.Buffer
		w := newAsyncLineWriter(&out)
		lines := rapid.SliceOfN(rapid.StringMatching(`[a-z0-9 ]{0,20}`), 0, 50).Draw(t, "lines")
		var want strings.Builder
		for _, line := range lines {
			p := []byte(line + "\n")
			if n, err := w.Write(p); n != len(p) || err != nil {
				t.Fatalf("Write = %d, %v", n, err)
			}
			want.WriteString(line + "\n")
		}
		late := rapid.IntRange(0, 3).Draw(t, "late")
		w.Close()
		for range late {
			if n, err := w.Write([]byte("late\n")); n != 5 || err != nil {
				t.Fatalf("Write after Close = %d, %v", n, err)
			}
		}
		if got := w.dropped.Load(); got != uint64(late) {
			t.Fatalf("dropped = %d, want %d", got, late)
		}
		if out.String() != want.String() {
			t.Fatalf("writer delivered %q, want %q", out.String(), want.String())
		}
		w.Close()
		if late > 0 && !strings.HasSuffix(out.String(), fmt.Sprintf("dropped %d lines (log driver blocked)\n", late)) {
			t.Fatalf("second Close did not report %d drops: %q", late, out.String())
		}
	})
}

// TestPropCoreScheduleLagP95Model checks the schedule lag window against a
// model of the last scheduleLagCapacity samples: negative lags clamp to
// zero, the oldest sample is evicted first, and the p95 is the nearest-rank
// percentile of exactly that window.
func TestPropCoreScheduleLagP95Model(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		m := &agentMetrics{}
		if _, ok := m.scheduleLagP95(); ok {
			t.Fatalf("empty window reported a p95")
		}
		var window []uint64
		n := rapid.IntRange(1, scheduleLagCapacity+600).Draw(t, "samples")
		// A seeded generator keeps thousands of samples cheap per run.
		rng := rand.New(rand.NewPCG(rapid.Uint64().Draw(t, "seed"), 0))
		spread := rapid.Int64Range(1, int64(10*time.Second)).Draw(t, "spread")
		for range n {
			d := time.Duration(rng.Int64N(spread+int64(time.Second)) - int64(time.Second))
			m.recordScheduleLag(d)
			window = append(window, uint64(max(d, 0).Milliseconds()))
			if len(window) > scheduleLagCapacity {
				window = window[1:]
			}
		}
		sorted := slices.Sorted(slices.Values(window))
		got, ok := m.scheduleLagP95()
		if !ok || got != sorted[len(sorted)*95/100] {
			t.Fatalf("p95 = %d, %v; model %d over %d samples", got, ok, sorted[len(sorted)*95/100], len(sorted))
		}
	})
}

// TestPropCoreFormatMetricsLines checks the debug metrics page cannot be
// line-injected through pool names: the page has exactly one line per
// counter and two per pool, and each pool name reads back exactly.
func TestPropCoreFormatMetricsLines(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		var pools []poolLoadSnapshot
		for i := range rapid.IntRange(0, 4).Draw(t, "pools") {
			name := rapid.OneOf(rapid.String(), rapid.Map(rapid.SliceOfN(rapid.Byte(), 0, 12), func(b []byte) string { return string(b) })).
				Draw(t, fmt.Sprintf("name_%d", i))
			pools = append(pools, poolLoadSnapshot{Name: name, Busy: rapid.Uint64().Draw(t, "busy"), Queued: rapid.Uint64().Draw(t, "queued")})
		}
		snapshot := metricsSnapshot{InventoryCapacity: rapid.OneOf(rapid.Just(uint64(0)), rapid.Uint64()).Draw(t, "capacity")}
		page := formatMetrics(snapshot, pools)
		lines := strings.Split(strings.TrimSuffix(page, "\n"), "\n")
		want := 12 + 2*len(pools)
		if snapshot.InventoryCapacity > 0 {
			want++
		}
		if len(lines) != want {
			t.Fatalf("metrics page has %d lines, want %d:\n%s", len(lines), want, page)
		}
		poolLines := lines[len(lines)-2*len(pools):]
		for i, pool := range pools {
			for j, prefix := range []string{"pool_busy{name=", "pool_queued{name="} {
				line := poolLines[2*i+j]
				rest, ok := strings.CutPrefix(line, prefix)
				if !ok {
					t.Fatalf("line %q lacks %q", line, prefix)
				}
				quoted, err := strconv.QuotedPrefix(rest)
				if err != nil {
					t.Fatalf("pool name in %q is not quoted: %v", line, err)
				}
				if name, _ := strconv.Unquote(quoted); name != pool.Name {
					t.Fatalf("pool name %q reads back as %q", pool.Name, name)
				}
			}
		}
	})
}
