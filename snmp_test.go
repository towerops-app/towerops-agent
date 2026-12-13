// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
	"pgregory.net/rapid"
)

func TestSnmpResultFrameDurations(t *testing.T) {
	t.Run("split operation apportions rather than repeats cost", func(t *testing.T) {
		values := make(map[string]string, 100_000)
		for i := range 100_000 {
			values["1.3.6.1.2.1.2."+strconv.Itoa(i)] = "value"
		}
		frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL},
			[]snmpResultBucket{{label: "1.3.6.1.2.1.2", values: values, completed: true, duration: 120 * time.Millisecond}}, false)
		if len(frames) != 2 {
			t.Fatalf("got %d frames, want two pieces of one operation", len(frames))
		}
		var total uint32
		for i, frame := range frames {
			if frame.DurationMs != 60 {
				t.Fatalf("frame %d duration = %d, want half the operation's 120ms", i, frame.DurationMs)
			}
			total += frame.DurationMs
		}
		if total != 120 {
			t.Fatalf("merged duration = %d, want 120ms", total)
		}
	})

	t.Run("uneven operation pieces preserve the remainder", func(t *testing.T) {
		values := make(map[string]string, 50_001)
		for i := range 50_001 {
			values["1.3.6.1.2.1.2."+strconv.Itoa(i)] = "value"
		}
		frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL},
			[]snmpResultBucket{{values: values, duration: 50_001 * time.Millisecond}}, false)
		if len(frames) != 2 || frames[0].DurationMs != 50_000 || frames[1].DurationMs != 1 {
			t.Fatalf("uneven frame durations = %v, want 50000ms plus 1ms", frames)
		}
	})
	t.Run("uneven subsecond duration remainder is distributed positively", func(t *testing.T) {
		values := make(map[string]string, 50_001)
		for i := range 50_001 {
			values["1.3.6.1.2.1.2."+strconv.Itoa(i)] = "value"
		}
		const duration = 50_051 * time.Second
		frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL},
			[]snmpResultBucket{{values: values, duration: duration}}, false)
		if len(frames) != 2 || frames[0].DurationMs != 50_049_999 || frames[1].DurationMs != 1_000 {
			t.Fatalf("uneven duration frames = %v, want 50049999ms and 1000ms", frames)
		}
	})

	t.Run("truncation retains failed empty operation cost", func(t *testing.T) {
		frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL, MaxResultBytes: 4096},
			[]snmpResultBucket{
				{label: "1.3.6.1.2.1.2", values: map[string]string{"1.3.6.1.2.1.2.1": strings.Repeat("x", 6000)},
					completed: true, duration: 30 * time.Millisecond},
				{label: "1.3.6.1.2.1.4", duration: 20 * time.Millisecond},
			}, false)
		if len(frames) != 1 || frames[0].DurationMs != 50 {
			t.Fatalf("frames = %v, want one truncated result with all 50ms of work", frames)
		}
	})

	t.Run("GET truncation marks already packed frames partial", func(t *testing.T) {
		frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL, MaxResultBytes: 4096},
			[]snmpResultBucket{
				{label: "1.3.6.1.2.1.2", values: map[string]string{"1.3.6.1.2.1.2.1": strings.Repeat("x", 6000)}, completed: true},
				{values: map[string]string{"1.3.6.1.2.1.1.1.0": strings.Repeat("y", 6000)}},
			}, false)
		if len(frames) < 2 {
			t.Fatalf("got %d frames, want the first root packed before the GET truncation", len(frames))
		}
		for i, frame := range frames {
			if !frame.Partial {
				t.Errorf("frame %d partial = false, want the whole job marked partial", i)
			}
		}
	})

	t.Run("unmeasured buckets stay unset", func(t *testing.T) {
		frames := buildSnmpResultFrames(&pb.AgentJob{}, nil, false)
		if len(frames) != 1 || frames[0].DurationMs != 0 {
			t.Fatalf("unmeasured frames = %v", frames)
		}
	})
}

func TestSnmpOctetsFollowNegotiatedCapability(t *testing.T) {
	previous := snmpOctetsEnabled.Load()
	t.Cleanup(func() { snmpOctetsEnabled.Store(previous) })

	raw := []byte{0x24, 0x5a, 0x4c, 0x41, 0x42}
	pdu := gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.6.7", Type: gosnmp.OctetString, Value: raw}
	values := make(map[string]string)
	octets := make(map[string][]byte)
	snmpStorePDUPair(values, octets, pdu)
	key := canonicalOID(pdu.Name)
	if got := octets[key]; string(got) != string(raw) {
		t.Fatalf("collected octets = %x, want %x", got, raw)
	}
	if values[key] != formatHex(raw) {
		t.Fatalf("ifPhysAddress text = %q, want hex rendering", values[key])
	}

	bucket := snmpResultBucket{label: "1.3.6.1.2.1.2", values: values, octets: octets, completed: true}
	snmpOctetsEnabled.Store(false)
	frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL}, []snmpResultBucket{bucket}, false)
	if len(frames[0].OidOctets) != 0 {
		t.Fatalf("unnegotiated frame carried octets: %v", frames[0].OidOctets)
	}

	snmpOctetsEnabled.Store(true)
	frames = buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL}, []snmpResultBucket{bucket}, false)
	if got := frames[0].OidOctets[key]; string(got) != string(raw) {
		t.Fatalf("frame octets = %x, want %x", got, raw)
	}
	if frames[0].OidValues[key] != values[key] {
		t.Fatalf("frame text value = %q, want %q", frames[0].OidValues[key], values[key])
	}
}

func TestSnmpDurationMillis(t *testing.T) {
	for _, tt := range []struct {
		elapsed time.Duration
		want    uint32
	}{
		{0, 0},
		{-time.Millisecond, 0},
		{time.Nanosecond, 1},
		{999 * time.Microsecond, 1},
		{12 * time.Millisecond, 12},
		{time.Duration(1<<32) * time.Millisecond, 1<<32 - 1},
	} {
		if got := snmpDurationMillis(tt.elapsed); got != tt.want {
			t.Errorf("snmpDurationMillis(%s) = %d, want %d", tt.elapsed, got, tt.want)
		}
	}
}

func TestExecuteSnmpJobEmitsFrameCosts(t *testing.T) {
	logs := agtCaptureLogs(t)
	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	value := strings.Repeat("x", 6000)
	var requestTime time.Duration
	bulkRequests := 0
	mock := &mockSnmpQuerier{
		getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
			start := time.Now()
			time.Sleep(5 * time.Millisecond)
			requestTime += time.Since(start)
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
				Name: oids[0], Type: gosnmp.Integer, Value: 1,
			}}}, nil
		},
		getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
			start := time.Now()
			time.Sleep(15 * time.Millisecond)
			requestTime += time.Since(start)
			bulkRequests++
			if bulkRequests == 1 {
				// Both roots are active in the shared first GETBULK.
				return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.2.1.2.1", Type: gosnmp.OctetString, Value: []byte(value)},
					{Name: ".1.3.6.1.2.1.4.1", Type: gosnmp.OctetString, Value: []byte(value)},
				}}, nil
			}
			// Both roots reached their cursors: the shared second GETBULK ends.
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
				{Name: oids[0], Type: gosnmp.EndOfMibView},
				{Name: oids[1], Type: gosnmp.EndOfMibView},
			}}, nil
		},
	}
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}
	out := newResultQueue(8)
	start := time.Now()
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId: "cost", DeviceId: "dev-1", JobType: pb.JobType_POLL,
		MaxResultBytes: 16 * 1024, SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_GET, Oids: []string{"1.3.6.1.2.1.1.3.0"}},
			{QueryType: pb.QueryType_WALK, Oids: []string{"1.3.6.1.2.1.2", "1.3.6.1.2.1.4"}},
		},
	}, out)
	elapsed := time.Since(start)
	first := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	maxValue := 0
	for _, value := range first.OidValues {
		maxValue = max(maxValue, len(value))
	}
	if len(out.items) != 1 {
		t.Fatalf("got %d result frames, want two (first values=%d max_value=%d sequence=%d final=%t duration=%d bytes=%d)",
			len(out.items)+1, len(first.OidValues), maxValue, first.Sequence, first.Final, first.DurationMs, first.ResultBytes)
	}
	second := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if len(first.OidValues)+len(second.OidValues) != 3 {
		t.Fatalf("frame values = %d/%d, want the GET and one walk row across two frames", len(first.OidValues), len(second.OidValues))
	}
	// The two walk roots share GETBULK packets now, so the second frame
	// carries both roots' work; the GET frame still reports only the GET.
	if first.DurationMs < 5 || second.DurationMs < 15 {
		t.Fatalf("GET plus shared-WALK durations = %d/%d", first.DurationMs, second.DurationMs)
	}
	total := int64(first.DurationMs) + int64(second.DurationMs)
	if total < requestTime.Milliseconds()-1 || total > elapsed.Milliseconds()+2 {
		t.Fatalf("merged duration = %dms, SNMP requests = %s, executor = %s", total, requestTime, elapsed)
	}
	if first.ResultBytes == 0 || second.ResultBytes == 0 ||
		first.Sequence != 1 || second.Sequence != 2 || first.Final || !second.Final {
		t.Fatalf("cost frames lost size or split semantics: %v / %v", first, second)
	}
	if logs.has("snmp job recorded absent OIDs as empty") {
		t.Fatalf("SNMP job logged absent OIDs when none were absent\\n%s", logs.dump())
	}
}

func TestSnmpResultEmptyCompletedRootsAfterTruncation(t *testing.T) {
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "empty-after-truncated", MaxResultBytes: 4096}, []snmpResultBucket{
		{label: "1.3.6.1.2.1.2", values: map[string]string{"1.3.6.1.2.1.2.1": strings.Repeat("x", 6000)}, completed: true},
		{label: "1.3.6.1.2.1.4.22", completed: true},
		{label: "1.3.6.1.2.1.4.24", completed: true},
		{label: "1.3.6.1.2.1.5", completed: false},
	}, false)
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want truncated frame and completed-root metadata frame", len(frames))
	}
	last := frames[1]
	if len(last.OidValues) != 0 || len(last.CompletedRoots) != 2 ||
		last.CompletedRoots[0] != "1.3.6.1.2.1.4.22" || last.CompletedRoots[1] != "1.3.6.1.2.1.4.24" {
		t.Fatalf("metadata frame = %v, want both empty completed roots", last)
	}
	for i, frame := range frames {
		if frame.Sequence != uint32(i+1) || frame.Final != (i == len(frames)-1) {
			t.Fatalf("frame %d sequence/final = %d/%t", i, frame.Sequence, frame.Final)
		}
	}
}

func TestSnmpResultEntryLimit(t *testing.T) {
	for _, count := range []int{50_000, 50_001, 100_001} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			values := make(map[string]string, count)
			for i := range count {
				values["1.3.6.1.2.1.2."+strconv.Itoa(i)] = strconv.Itoa(i)
			}
			frames := buildSnmpResultFrames(&pb.AgentJob{
				JobId: "entry-limit", DeviceId: "dev-1",
			}, []snmpResultBucket{{label: "1.3.6.1.2.1.2", values: values, completed: true}}, false)
			wantFrames := (count + 49_999) / 50_000
			if len(frames) != wantFrames {
				t.Fatalf("got %d frames, want %d for %d entries", len(frames), wantFrames, count)
			}
			seen := make(map[string]string, count)
			for i, frame := range frames {
				wantEntries := min(50_000, count-i*50_000)
				if len(frame.OidValues) != wantEntries {
					t.Fatalf("frame %d has %d entries, want %d", i, len(frame.OidValues), wantEntries)
				}
				wantSequence := uint32(0)
				if wantFrames > 1 {
					wantSequence = uint32(i + 1)
				}
				if frame.Sequence != wantSequence || frame.Final != (i == len(frames)-1) {
					t.Fatalf("frame %d sequence/final = %d/%t", i, frame.Sequence, frame.Final)
				}
				if len(frame.TruncatedRoots) != 0 || frame.Partial {
					t.Fatalf("entry splitting truncated the result: %v", frame)
				}
				wantRoots := 0
				if frame.Final {
					wantRoots = 1
				}
				if len(frame.CompletedRoots) != wantRoots {
					t.Fatalf("frame %d completed roots = %v", i, frame.CompletedRoots)
				}
				for oid, value := range frame.OidValues {
					if _, exists := seen[oid]; exists {
						t.Fatalf("OID %s appears in multiple frames", oid)
					}
					seen[oid] = value
				}
			}
			for oid, want := range values {
				if got, exists := seen[oid]; !exists || got != want {
					t.Fatalf("OID %s = %q/%t, want %q", oid, got, exists, want)
				}
			}
		})
	}
}

func TestSnmpResultEntryLimitAcrossBuckets(t *testing.T) {
	first := make(map[string]string, 30_000)
	second := make(map[string]string, 30_000)
	for i := range 30_000 {
		first["1.3.6.1.2.1.2."+strconv.Itoa(i)] = "first"
		second["1.3.6.1.2.1.4."+strconv.Itoa(i)] = "second"
	}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "bucket-limit"}, []snmpResultBucket{
		{label: "1.3.6.1.2.1.2", values: first, completed: true},
		{label: "1.3.6.1.2.1.4", values: second, completed: true},
	}, false)
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want two receiver-acceptable buckets", len(frames))
	}
	for i, frame := range frames {
		if len(frame.OidValues) != 30_000 || len(frame.CompletedRoots) != 1 {
			t.Fatalf("frame %d entries/roots = %d/%v", i, len(frame.OidValues), frame.CompletedRoots)
		}
		want := "1.3.6.1.2.1.2"
		if i == 1 {
			want = "1.3.6.1.2.1.4"
		}
		if frame.CompletedRoots[0] != want {
			t.Fatalf("frame %d root = %q, want %q", i, frame.CompletedRoots[0], want)
		}
	}
}

func TestSnmpResultBucketsPackAtExactEntryLimit(t *testing.T) {
	first := make(map[string]string, 20_000)
	second := make(map[string]string, 30_000)
	for i := range 20_000 {
		first["1.3.6.1.2.1.2."+strconv.Itoa(i)] = "first"
	}
	for i := range 30_000 {
		second["1.3.6.1.2.1.4."+strconv.Itoa(i)] = "second"
	}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL}, []snmpResultBucket{
		{label: "1.3.6.1.2.1.2", values: first, completed: true},
		{label: "1.3.6.1.2.1.4", values: second, completed: true},
	}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != maxResultOIDValues || len(frames[0].CompletedRoots) != 2 {
		t.Fatalf("exact-limit bucket frames = %d", len(frames))
	}
}
func TestSnmpResultBucketsPackAtExactByteBoundary(t *testing.T) {
	firstOID := "1.3.6.1.4.1.123"
	secondOID := "1.3.6.1.4.1.1234"
	frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL, MaxResultBytes: 1}, []snmpResultBucket{
		{label: "1.3.6.1.4.1.123", values: map[string]string{firstOID: ""}, completed: true},
		{label: "1.3.6.1.4.1.1234", values: map[string]string{secondOID: strings.Repeat("x", 979)}, completed: true},
	}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != 2 || len(frames[0].CompletedRoots) != 2 {
		t.Fatalf("exact-fit bucket frames = %v, want both buckets in one frame", frames)
	}
}
func TestSnmpResultByteTruncationIncludesExactByteLimitEntry(t *testing.T) {
	logs := agtCaptureLogs(t)
	largeOID := "1.3.6.1.4.1.1234"
	smallOID := "1.3.6.1.4.1.1235"
	values := map[string]string{
		largeOID: strings.Repeat("x", 1000),
		smallOID: "y",
	}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobType: pb.JobType_POLL, MaxResultBytes: 1},
		[]snmpResultBucket{{label: "1.3.6.1.4.1", values: values, completed: true}}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != 1 {
		t.Fatalf("exact-limit truncation frames = %v, want one exact-fit entry", frames)
	}
	if got := frames[0].OidValues[largeOID]; got != values[largeOID] {
		t.Fatalf("exact-limit value = %d bytes, want %d", len(got), len(values[largeOID]))
	}
	if !logs.has("dropped=1") {
		t.Fatalf("truncation log = %q, want dropped=1", logs.dump())
	}
}
func TestSnmpResultByteTruncationRespectsEntryLimit(t *testing.T) {
	values := make(map[string]string, 100_001)
	value := strings.Repeat("x", 64)
	for i := range 100_001 {
		values["1.3.6.1.2.1.2."+strconv.Itoa(i)] = value
	}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "truncated-entry-limit"},
		[]snmpResultBucket{{label: "1.3.6.1.2.1.2", values: values, completed: true}}, false)
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want one explicitly truncated bucket", len(frames))
	}
	frame := frames[0]
	if len(frame.OidValues) != 50_000 || !frame.Final ||
		len(frame.TruncatedRoots) != 1 || frame.TruncatedRoots[0] != "1.3.6.1.2.1.2" {
		t.Fatalf("truncated frame entries/final/roots = %d/%t/%v",
			len(frame.OidValues), frame.Final, frame.TruncatedRoots)
	}
	for oid, got := range frame.OidValues {
		if want, exists := values[oid]; !exists || got != want {
			t.Fatalf("retained OID %s = %q, not an original reading", oid, got)
		}
	}
}

// Issue 184: a dial failure ships an AgentError next to the empty result so
// the device page shows the real reason instead of looking powered off.
func TestExecuteSnmpJobConnectErrorReported(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	job := &pb.AgentJob{
		JobId:      "cov-connect-err",
		DeviceId:   "cov-connect-dev",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.6", Community: "public", Version: "2c"},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return nil, nil, errors.New("unsupported SNMPv3 auth protocol \"SHA3\"")
	}

	collect := func() (results, errs int, message string) {
		for {
			select {
			case res := <-out.items:
				switch res.event {
				case "result":
					results++
				case "error":
					errs++
					e := decodeQueuedResult[*pb.AgentError](t, res)
					message = e.Message
					if e.JobId != job.JobId || e.DeviceId != job.DeviceId {
						t.Errorf("error frame ids = %q/%q", e.JobId, e.DeviceId)
					}
				}
			default:
				return
			}
		}
	}

	executeSnmpJob(ctx, job, out)
	results, errs, message := collect()
	if results != 1 {
		t.Errorf("result frames = %d, want 1", results)
	}
	if errs != 1 {
		t.Fatalf("error frames = %d, want 1", errs)
	}
	if !strings.HasPrefix(message, "SNMP connect failed:") {
		t.Errorf("error message %q lacks the connect prefix", message)
	}
	if strings.HasPrefix(message, "SNMP query failed:") {
		t.Error("connect error must not use the per-table query prefix")
	}

	// The same failure must not flood one error frame per tick.
	executeSnmpJob(ctx, job, out)
	_, errs, _ = collect()
	if errs != 0 {
		t.Errorf("repeated failure sent %d more error frames, want 0", errs)
	}
}

// Issue 184: a job without an snmp_device reports why nothing ran.
func TestExecuteSnmpJobMissingDeviceReported(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueueForAgentBytes(ctx, 8<<20)
	job := &pb.AgentJob{JobId: "cov-nodev", DeviceId: "cov-nodev-dev"}
	executeSnmpJob(ctx, job, out)
	var errs int
	var message string
	for {
		select {
		case res := <-out.items:
			if res.event == "error" {
				errs++
				e := decodeQueuedResult[*pb.AgentError](t, res)
				message = e.Message
			}
		default:
			if errs != 1 {
				t.Fatalf("error frames = %d, want 1", errs)
			}
			if message != "SNMP connect failed: job has no snmp_device" {
				t.Errorf("message = %q", message)
			}
			return
		}
	}
}

// Issue 193: one OID answering genErr costs only that OID, not the other
// 59 in the batch, and the result is partial because the failing scalar was
// never actually answered.
func TestExecuteSnmpJobGenErrCostsOnlyFailingOID(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueue(8)
	job := &pb.AgentJob{
		JobId: "generr", DeviceId: "generr-dev", JobType: pb.JobType_POLL,
		MaxResultBytes: 16 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.9", Community: "public", Version: "2c"},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	oids := make([]string, 0, 60)
	for i := range 60 {
		oids = append(oids, ".1.3.6.1.2.1.2.2.1.10."+strconv.Itoa(100+i))
	}
	victim := canonicalOID(oids[30])
	job.Queries = []*pb.SnmpQuery{{QueryType: pb.QueryType_GET, Oids: oids}}

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	mock := &mockSnmpQuerier{
		getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
			for i, oid := range batch {
				if canonicalOID(oid) == victim {
					return &gosnmp.SnmpPacket{Error: gosnmp.GenErr, ErrorIndex: uint8(i + 1)}, nil
				}
			}
			vars := make([]gosnmp.SnmpPDU, len(batch))
			for i, oid := range batch {
				vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 7}
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
	}
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	executeSnmpJob(ctx, job, out)
	var frame *pb.SnmpResult
	errFrames := 0
	for {
		select {
		case res := <-out.items:
			switch res.event {
			case "result":
				frame = decodeQueuedResult[*pb.SnmpResult](t, res)
			case "error":
				errFrames++
			}
		default:
			if frame == nil {
				t.Fatal("no result frame")
			}
			if len(frame.OidValues) != 59 {
				t.Errorf("oid_values = %d entries, want the 59 healthy OIDs", len(frame.OidValues))
			}
			if _, present := frame.OidValues[victim]; present {
				t.Error("failing OID recorded as collected")
			}
			if !frame.Partial {
				t.Error("result is complete although one scalar was never answered")
			}
			if errFrames == 0 {
				t.Error("no error frame queued for the failed singleton")
			}
			return
		}
	}
}

// Issue 193: a non-timeout transport failure on one GET batch makes the
// result partial even though the job runs to its end.
func TestExecuteSnmpJobGetTransportErrorMarksPartial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueue(8)
	job := &pb.AgentJob{
		JobId: "gettrans", DeviceId: "gettrans-dev", JobType: pb.JobType_POLL,
		MaxResultBytes: 16 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.10", Community: "public", Version: "2c"},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	oids := make([]string, 0, 4)
	for i := range 4 {
		oids = append(oids, ".1.3.6.1.2.1.1."+strconv.Itoa(i+1)+".0")
	}
	job.Queries = []*pb.SnmpQuery{{QueryType: pb.QueryType_GET, Oids: oids}}

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	calls := 0
	mock := &mockSnmpQuerier{
		getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("connection reset by peer")
			}
			vars := make([]gosnmp.SnmpPDU, len(batch))
			for i, oid := range batch {
				vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 3}
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
	}
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	executeSnmpJob(ctx, job, out)
	var frame *pb.SnmpResult
	for {
		select {
		case res := <-out.items:
			if res.event == "result" {
				frame = decodeQueuedResult[*pb.SnmpResult](t, res)
			}
		default:
			if frame == nil {
				t.Fatal("no result frame")
			}
			if !frame.Partial {
				t.Error("a lost GET batch must mark the result partial")
			}
			return
		}
	}
}

// Issue 193: a truncated shared GET bucket is a partial result, because the
// dropped scalars are not authoritative absences.
func TestSnmpResultGetBucketTruncationMarksPartial(t *testing.T) {
	values := make(map[string]string, 3000)
	value := strings.Repeat("x", 64)
	for i := range 3000 {
		values["1.3.6.1.2.1.2."+strconv.Itoa(i)] = value
	}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "gettrunc", MaxResultBytes: 64 << 10},
		[]snmpResultBucket{{label: "", values: values, completed: true}}, false)
	if len(frames) == 0 {
		t.Fatal("no frames")
	}
	foundSentinel := false
	for _, frame := range frames {
		if !frame.Partial {
			t.Error("truncated GET bucket frame is not partial")
		}
		for _, root := range frame.TruncatedRoots {
			if root == getBucketTruncatedLabel {
				foundSentinel = true
			}
		}
	}
	if !foundSentinel {
		t.Error("no frame carries the get-batch truncated sentinel")
	}
}

// Issue 192: the AgentError for a failed poll is bounded to the server's
// 1,000-byte message limit so the frame is not refused as undeliverable.
func TestExecuteSnmpJobErrorMessageBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := newResultQueue(8)
	job := &pb.AgentJob{
		JobId: "err-bounded", DeviceId: "err-bounded-dev", JobType: pb.JobType_POLL,
		MaxResultBytes: 16 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.7", Community: "public", Version: "2c"},
	}
	t.Cleanup(func() { resetSNMPDeviceState(job) })

	oids := make([]string, 0, 60)
	for i := range 60 {
		oids = append(oids, "1.3.6.1.2.1.2.2.1.10."+strings.Repeat("1", 3)+strconv.Itoa(10000+i))
	}
	job.Queries = []*pb.SnmpQuery{
		{QueryType: pb.QueryType_GET, Oids: oids},
		{QueryType: pb.QueryType_WALK, Oids: []string{"1.3.6.1.2.1.2", "1.3.6.1.2.1.4", "1.3.6.1.2.1.17"}},
	}

	orig := snmpDial
	t.Cleanup(func() { snmpDial = orig })
	mock := &mockSnmpQuerier{
		getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			return nil, errors.New("request timed out")
		},
		getBulkFunc: func([]string, uint8, uint32) (*gosnmp.SnmpPacket, error) {
			return nil, errors.New("request timed out")
		},
		nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			return nil, errors.New("request timed out")
		},
	}
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	executeSnmpJob(ctx, job, out)
	var errMsg string
	found := false
	for {
		select {
		case res := <-out.items:
			if res.event == "error" {
				e := decodeQueuedResult[*pb.AgentError](t, res)
				errMsg = e.Message
				found = true
			}
		default:
			if !found {
				t.Fatal("no error frame queued")
			}
			if len(errMsg) > 1000 {
				t.Errorf("error message is %d bytes, want at most 1000", len(errMsg))
			}
			if !utf8.ValidString(errMsg) {
				t.Error("error message is not valid UTF-8")
			}
			if !strings.HasPrefix(errMsg, "SNMP query failed: ") {
				t.Errorf("error message lacks the query prefix: %.60q", errMsg)
			}
			if strings.Contains(errMsg, "batch=[") {
				t.Error("error message still carries the full OID batch list")
			}
			return
		}
	}
}

// Issue 204: truncating an oversized bucket keeps a deterministic leading
// prefix of the table in numeric OID order, not a random scatter of rows.
func TestSnmpResultTruncationKeepsLeadingOIDPrefix(t *testing.T) {
	values := make(map[string]string, 4000)
	value := strings.Repeat("x", 64)
	root := "1.3.6.1.2.1.99"
	for i := range 2000 {
		values[root+".1."+strconv.Itoa(i)] = value
		values[root+".2."+strconv.Itoa(i)] = value
	}
	job := &pb.AgentJob{JobId: "truncated-prefix", MaxResultBytes: 160 << 10}
	buckets := []snmpResultBucket{{label: root, values: values, completed: true}}

	first := buildSnmpResultFrames(job, buckets, false)
	second := buildSnmpResultFrames(job, buckets, false)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("frames = %d/%d, want one truncated frame each", len(first), len(second))
	}
	if len(first[0].OidValues) == 0 || len(first[0].OidValues) == len(values) {
		t.Fatalf("kept %d of %d entries, want a strict subset", len(first[0].OidValues), len(values))
	}
	if len(first[0].OidValues) != len(second[0].OidValues) {
		t.Fatalf("two truncations kept %d and %d entries", len(first[0].OidValues), len(second[0].OidValues))
	}
	for k := range first[0].OidValues {
		if _, ok := second[0].OidValues[k]; !ok {
			t.Fatalf("kept key %s missing from the second truncation", k)
		}
	}
	// Every kept key sorts before every dropped key: column .1. completes
	// before any of column .2. appears.
	for kept := range first[0].OidValues {
		for k := range values {
			if _, isKept := first[0].OidValues[k]; !isKept && snmpOIDLess(k, kept) {
				t.Errorf("dropped key %s sorts before kept key %s", k, kept)
			}
		}
	}
}

func TestSnmpValueToString(t *testing.T) {
	tests := []struct {
		name string
		pdu  gosnmp.SnmpPDU
		want string
	}{
		{
			name: "integer",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 42},
			want: "42",
		},
		{
			name: "string",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte("Linux router")},
			want: "Linux router",
		},
		{
			name: "hex bytes",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte{0x00, 0x1a, 0x2b}},
			want: "00:1a:2b",
		},
		{
			name: "printable interface physical address",
			pdu: gosnmp.SnmpPDU{
				Name:  "." + oidIfPhysAddress + ".7",
				Type:  gosnmp.OctetString,
				Value: []byte("Hello!"),
			},
			want: "48:65:6c:6c:6f:21",
		},
		{
			name: "printable arp physical address",
			pdu: gosnmp.SnmpPDU{
				Name:  "." + oidIPNetToMediaPhysAddress + ".1.192.0.2.1",
				Type:  gosnmp.OctetString,
				Value: []byte("$ZLABC"),
			},
			want: "24:5a:4c:41:42:43",
		},
		{
			name: "printable ndp physical address",
			pdu: gosnmp.SnmpPDU{
				Name:  "." + oidIPNetToPhysicalPhysAddress + ".1.2.16",
				Type:  gosnmp.OctetString,
				Value: []byte("$ZLABC"),
			},
			want: "24:5a:4c:41:42:43",
		},
		{
			name: "printable bridge address",
			pdu: gosnmp.SnmpPDU{
				Name:  "." + oidDot1dBaseBridgeAddressInstance,
				Type:  gosnmp.OctetString,
				Value: []byte("$ZLABC"),
			},
			want: "24:5a:4c:41:42:43",
		},
		{
			name: "delete control byte",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte{'a', 0x7f}},
			want: "61:7f",
		},
		{
			name: "oid",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.ObjectIdentifier, Value: "1.3.6.1.2.1.1.1.0"},
			want: "1.3.6.1.2.1.1.1.0",
		},
		{
			name: "oid with gosnmp leading dot",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.14988.1"},
			want: "1.3.6.1.4.1.14988.1",
		},
		{
			name: "oid bytes",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.ObjectIdentifier, Value: []byte{0x2b, 0x06, 0x01}},
			want: "2b:06:01",
		},
		{
			name: "counter32",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Counter32, Value: uint(12345)},
			want: "12345",
		},
		{
			name: "counter64",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: uint64(9876543210)},
			want: "9876543210",
		},
		{
			name: "gauge32",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(999)},
			want: "999",
		},
		{
			name: "timeticks",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: uint32(12345678)},
			want: "12345678",
		},
		{
			name: "uinteger32",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Uinteger32, Value: uint32(4294967295)},
			want: "4294967295",
		},
		{
			name: "ip address",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.IPAddress, Value: "192.168.1.1"},
			want: "192.168.1.1",
		},
		{
			name: "null",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Null, Value: nil},
			want: "null",
		},
		{
			name: "no such object",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject, Value: nil},
			want: "null",
		},
		{
			name: "invalid utf8",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte{0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x80, 0xFE}},
			want: "48:65:6c:6c:6f:80:fe",
		},
		{
			name: "opaque",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Opaque, Value: []byte{0xDE, 0xAD}},
			want: "de:ad",
		},
		{
			name: "end of mib view",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView, Value: nil},
			want: "null",
		},
		{
			name: "no such instance",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.NoSuchInstance, Value: nil},
			want: "null",
		},
		{
			name: "unknown type",
			pdu:  gosnmp.SnmpPDU{Type: gosnmp.Asn1BER(0xFF), Value: "something"},
			want: "something",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := snmpValueToString(tt.pdu)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMapAuthProtocol(t *testing.T) {
	tests := []struct {
		input   string
		want    gosnmp.SnmpV3AuthProtocol
		wantErr bool
	}{
		{"", gosnmp.SHA256, false},
		{"MD5", gosnmp.MD5, false},
		{"SHA", gosnmp.SHA, false},
		{"SHA-1", gosnmp.SHA, false},
		{"SHA-224", gosnmp.SHA224, false},
		{"SHA-256", gosnmp.SHA256, false},
		{"SHA-384", gosnmp.SHA384, false},
		{"SHA-512", gosnmp.SHA512, false},
		{"unknown", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := mapAuthProtocol(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("mapAuthProtocol(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("mapAuthProtocol(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestMapPrivProtocol(t *testing.T) {
	tests := []struct {
		input   string
		want    gosnmp.SnmpV3PrivProtocol
		wantErr bool
	}{
		{"", gosnmp.AES, false},
		{"DES", gosnmp.DES, false},
		{"AES", gosnmp.AES, false},
		{"AES-128", gosnmp.AES, false},
		{"AES-192", gosnmp.AES192, false},
		{"AES-256", gosnmp.AES256, false},
		{"AES-192-C", gosnmp.AES192C, false},
		{"AES-256-C", gosnmp.AES256C, false},
		{"unknown", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := mapPrivProtocol(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("mapPrivProtocol(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("mapPrivProtocol(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestFormatHex(t *testing.T) {
	tests := []struct {
		input []byte
		want  string
	}{
		{nil, ""},
		{[]byte{}, ""},
		{[]byte{0xAB}, "ab"},
		{[]byte{0x00, 0xFF, 0x1A}, "00:ff:1a"},
	}
	for _, tt := range tests {
		got := formatHex(tt.input)
		if got != tt.want {
			t.Errorf("formatHex(%v) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestNewSnmpConn(t *testing.T) {
	tests := []struct {
		name string
		dev  *pb.SnmpDevice
	}{
		{
			name: "v1",
			dev:  &pb.SnmpDevice{Ip: "127.0.0.1", Port: 0, Version: "v1", Community: "public"},
		},
		{
			name: "v2c default",
			dev:  &pb.SnmpDevice{Ip: "127.0.0.1", Port: 0, Version: "2c", Community: "public"},
		},
		{
			name: "v2c empty version",
			dev:  &pb.SnmpDevice{Ip: "127.0.0.1", Port: 0, Community: "public"},
		},
		{
			name: "v3 noAuthNoPriv",
			dev:  &pb.SnmpDevice{Ip: "127.0.0.1", Port: 0, Version: "v3", V3Username: "user", V3SecurityLevel: "noAuthNoPriv"},
		},
		{
			name: "v3 authNoPriv",
			dev: &pb.SnmpDevice{
				Ip: "127.0.0.1", Port: 0, Version: "v3",
				V3Username: "user", V3SecurityLevel: "authNoPriv",
				V3AuthProtocol: "SHA-256", V3AuthPassword: "pass1234",
			},
		},
		{
			name: "v3 authPriv",
			dev: &pb.SnmpDevice{
				Ip: "127.0.0.1", Port: 0, Version: "v3",
				V3Username: "user", V3SecurityLevel: "authPriv",
				V3AuthProtocol: "SHA-256", V3AuthPassword: "pass1234",
				V3PrivProtocol: "AES-256", V3PrivPassword: "priv1234",
			},
		},
		{
			name: "tcp transport",
			dev:  &pb.SnmpDevice{Ip: "127.0.0.1", Port: 0, Version: "2c", Community: "public", Transport: "tcp"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := newSnmpConn(context.Background(), tt.dev)
			if err != nil {
				return
			}
			defer func() { _ = conn.Conn.Close() }()

			// Verify version was set correctly
			switch tt.dev.Version {
			case "1", "v1":
				if conn.Version != gosnmp.Version1 {
					t.Errorf("expected Version1, got %v", conn.Version)
				}
			case "3", "v3":
				if conn.Version != gosnmp.Version3 {
					t.Errorf("expected Version3, got %v", conn.Version)
				}
			default:
				if conn.Version != gosnmp.Version2c {
					t.Errorf("expected Version2c, got %v", conn.Version)
				}
			}
		})
	}
}

// Issue 202: a blank SNMPv3 auth protocol follows the server default of
// SHA-256, not SHA-1; a blank priv protocol stays on AES.
func TestNewSnmpConnV3BlankProtocolsUseServerDefaults(t *testing.T) {
	conn, err := newSnmpConn(context.Background(), &pb.SnmpDevice{
		Ip: "127.0.0.1", Port: 0, Version: "v3",
		V3Username: "user", V3SecurityLevel: "authPriv",
		V3AuthPassword: "pass1234", V3PrivPassword: "priv1234",
	})
	if err != nil {
		t.Fatalf("newSnmpConn: %v", err)
	}
	defer func() { _ = conn.Conn.Close() }()
	params, ok := conn.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok {
		t.Fatalf("security parameters type %T", conn.SecurityParameters)
	}
	if params.AuthenticationProtocol != gosnmp.SHA256 {
		t.Errorf("blank auth protocol = %v, want SHA-256 (server default)", params.AuthenticationProtocol)
	}
	if params.PrivacyProtocol != gosnmp.AES {
		t.Errorf("blank priv protocol = %v, want AES (server default)", params.PrivacyProtocol)
	}
}

func TestNewSnmpConnDefaultsPort(t *testing.T) {
	conn, err := newSnmpConn(context.Background(), &pb.SnmpDevice{
		Ip:        "127.0.0.1",
		Version:   "2c",
		Community: "public",
	})
	if err != nil {
		t.Fatalf("newSnmpConn: %v", err)
	}
	defer func() { _ = conn.Conn.Close() }()

	if conn.Port != 161 {
		t.Fatalf("conn.Port = %d, want 161", conn.Port)
	}
}

func TestNewSnmpConnTCPError(t *testing.T) {
	// TCP transport on port 1 should fail to connect
	_, err := newSnmpConn(context.Background(), &pb.SnmpDevice{Ip: "127.0.0.1", Port: 1, Version: "2c", Community: "public", Transport: "tcp"})
	if err == nil {
		t.Error("expected connection error on TCP port 1")
	}
}

func TestNewSnmpConnRejectsPortOverflow(t *testing.T) {
	_, err := newSnmpConn(context.Background(), &pb.SnmpDevice{Ip: "127.0.0.1", Port: 65536})
	if err == nil || !strings.Contains(err.Error(), "invalid SNMP port") {
		t.Fatalf("newSnmpConn error = %v, want invalid port", err)
	}
}

// TestNewSnmpConnRejectsUnsupportedV3Protocols pins that an authPriv device
// with an unknown auth or privacy protocol is rejected before any socket is
// opened, and that the returned error names the offending protocol.
func TestNewSnmpConnRejectsUnsupportedV3Protocols(t *testing.T) {
	tests := []struct {
		name    string
		dev     *pb.SnmpDevice
		wantErr string
	}{
		{
			name: "authPriv unsupported auth protocol",
			dev: &pb.SnmpDevice{
				Ip: "127.0.0.1", Version: "v3",
				V3Username: "user", V3SecurityLevel: "authPriv",
				V3AuthProtocol: "SHA-3", V3AuthPassword: "pass1234",
				V3PrivProtocol: "AES-256", V3PrivPassword: "priv1234",
			},
			wantErr: `unsupported SNMPv3 auth protocol "SHA-3"`,
		},
		{
			name: "authPriv unsupported privacy protocol",
			dev: &pb.SnmpDevice{
				Ip: "127.0.0.1", Version: "v3",
				V3Username: "user", V3SecurityLevel: "authPriv",
				V3AuthProtocol: "SHA-256", V3AuthPassword: "pass1234",
				V3PrivProtocol: "3DES", V3PrivPassword: "priv1234",
			},
			wantErr: `unsupported SNMPv3 privacy protocol "3DES"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := newSnmpConn(context.Background(), tt.dev)
			if err == nil {
				_ = conn.Conn.Close()
				t.Fatalf("newSnmpConn error = nil, want %s", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("newSnmpConn error = %q, want %q", err.Error(), tt.wantErr)
			}
			if conn != nil {
				t.Errorf("newSnmpConn conn = %v, want nil on error", conn)
			}
		})
	}
}

// snwTFreeUDPPort binds an ephemeral UDP socket on loopback and keeps it open
// for the duration of the test, so the returned port is stable and cannot be
// re-bound by a concurrently running test.
func snwTFreeUDPPort(t *testing.T) uint32 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	addr, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("LocalAddr is %T, want *net.UDPAddr", pc.LocalAddr())
	}
	return uint32(addr.Port)
}

// TestSnmpDialDefault exercises the real snmpDial closure (not a copy of it),
// covering both the newSnmpConn error path and the success path.
func TestSnmpDialDefault(t *testing.T) {
	realDial := snmpDial

	t.Run("newSnmpConn error propagates", func(t *testing.T) {
		job := &pb.AgentJob{SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1", Port: 65536}}
		t.Cleanup(func() { resetSNMPDeviceState(job) })
		q, closeFn, err := realDial(context.Background(), job)
		if err == nil || !strings.Contains(err.Error(), "invalid SNMP port") {
			t.Fatalf("snmpDial error = %v, want invalid SNMP port", err)
		}
		if q != nil {
			t.Errorf("snmpDial querier = %v, want nil on error", q)
		}
		if closeFn != nil {
			t.Error("snmpDial close func non-nil on error")
		}
	})

	t.Run("udp success preserves context and returns closer", func(t *testing.T) {
		// UDP "connect" only binds a socket, so no SNMP server is required.
		port := snwTFreeUDPPort(t)
		job := &pb.AgentJob{SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1", Port: port, Version: "2c", Community: "public"}}
		t.Cleanup(func() { resetSNMPDeviceState(job) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		q, closeFn, err := realDial(ctx, job)
		if err != nil {
			t.Fatalf("snmpDial: %v", err)
		}
		if q == nil {
			t.Fatal("snmpDial querier = nil, want non-nil")
		}
		if closeFn == nil {
			t.Fatal("snmpDial close func = nil, want non-nil")
		}
		wrapped, ok := q.(*rateLimitedQuerier)
		if !ok {
			t.Fatalf("snmpDial querier is %T, want *rateLimitedQuerier", q)
		}
		conn, ok := wrapped.q.(*gosnmp.GoSNMP)
		if !ok {
			t.Fatalf("wrapped querier is %T, want *gosnmp.GoSNMP", wrapped.q)
		}
		if conn.Port != uint16(port) {
			t.Errorf("conn.Port = %d, want %d", conn.Port, port)
		}
		if conn.Context != ctx {
			t.Fatal("dialed connection did not retain caller context")
		}
		// closeFn releases the device session for the next tick; the socket
		// stays in the per-device cache until idle expiry or replacement.
		closeFn()
		if _, err := conn.Conn.Write([]byte("x")); err != nil {
			t.Fatalf("write after session release failed: %v", err)
		}
		reused, reusedClose, err := realDial(ctx, job)
		if err != nil {
			t.Fatalf("second snmpDial: %v", err)
		}
		reusedWrapped, ok := reused.(*rateLimitedQuerier)
		if !ok || reusedWrapped.q.(*gosnmp.GoSNMP) != conn {
			t.Fatalf("second dial did not reuse the cached device session: %T", reused)
		}
		reusedClose()
		defaultSNMPEngine.state(job).closeIdle(time.Now(), true)
		if _, err := conn.Conn.Write([]byte("x")); err == nil {
			t.Error("cache shutdown left the SNMP socket open")
		}
	})

	t.Run("job overrides timeout and retries", func(t *testing.T) {
		port := snwTFreeUDPPort(t)
		q, closeFn, err := realDial(context.Background(), &pb.AgentJob{
			SnmpTimeoutMs: 7_500,
			SnmpRetries:   4,
			SnmpDevice:    &pb.SnmpDevice{Ip: "127.0.0.1", Port: port, Version: "2c", Community: "public"},
		})
		if err != nil {
			t.Fatalf("snmpDial: %v", err)
		}
		defer closeFn()

		rl, ok := q.(*rateLimitedQuerier)
		if !ok {
			t.Fatalf("snmpDial querier is %T, want *rateLimitedQuerier", q)
		}
		conn, ok := rl.q.(*gosnmp.GoSNMP)
		if !ok {
			t.Fatalf("rateLimitedQuerier wraps %T, want *gosnmp.GoSNMP", rl.q)
		}
		if conn.Timeout != 7500*time.Millisecond {
			t.Errorf("conn.Timeout = %v, want 7.5s from snmp_timeout_ms", conn.Timeout)
		}
		if conn.Retries != 4 {
			t.Errorf("conn.Retries = %d, want 4 from snmp_retries", conn.Retries)
		}
	})
}

// mockSnmpQuerier implements snmpQuerier for testing. getFunc/nextFunc/
// getBulkFunc script one response per request; when a walk function is unset,
// the mock answers with a normal end-of-MIB response so GET-only jobs need
// no walk wiring.
type mockSnmpQuerier struct {
	getFunc      func(oids []string) (*gosnmp.SnmpPacket, error)
	nextFunc     func(oids []string) (*gosnmp.SnmpPacket, error)
	getBulkFunc  func(oids []string, nonRepeaters uint8, maxRepetitions uint32) (*gosnmp.SnmpPacket, error)
	closeCalled  bool
	getRequests  []string
	nextRequests []string
	bulkRequests []string
}

func (m *mockSnmpQuerier) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	m.getRequests = append(m.getRequests, oids...)
	if m.getFunc != nil {
		return m.getFunc(oids)
	}
	// A walk whose root is at the end of the MIB view falls back to an
	// exact GET of the root; unscripted, the root is absent.
	vars := make([]gosnmp.SnmpPDU, len(oids))
	for i, oid := range oids {
		vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject}
	}
	return &gosnmp.SnmpPacket{Variables: vars}, nil
}

func (m *mockSnmpQuerier) GetNext(oids []string) (*gosnmp.SnmpPacket, error) {
	m.nextRequests = append(m.nextRequests, oids[0])
	if m.nextFunc != nil {
		return m.nextFunc(oids)
	}
	// SNMPv1 ends its GETNEXT walk with noSuchName.
	return &gosnmp.SnmpPacket{
		Error:      gosnmp.NoSuchName,
		ErrorIndex: 1,
		Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
	}, nil
}

func (m *mockSnmpQuerier) GetBulk(oids []string, nonRepeaters uint8, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
	m.bulkRequests = append(m.bulkRequests, oids[0])
	if m.getBulkFunc != nil {
		return m.getBulkFunc(oids, nonRepeaters, maxRepetitions)
	}
	return endOfMibViewPacket(oids[0]), nil
}

// endOfMibViewPacket answers a walk request with one EndOfMibView varbind,
// the SNMPv2c/v3 end-of-subtree marker.
func endOfMibViewPacket(oid string) *gosnmp.SnmpPacket {
	return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: oid + ".1", Type: gosnmp.EndOfMibView}}}
}

// bulkTable scripts GETBULK walks: a request whose OID has a packet entry
// receives it verbatim; every other request receives an end-of-MIB response,
// which ends the walk cleanly.
func bulkTable(table map[string]*gosnmp.SnmpPacket) func([]string, uint8, uint32) (*gosnmp.SnmpPacket, error) {
	return func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
		if packet, ok := table[oids[0]]; ok {
			return packet, nil
		}
		return endOfMibViewPacket(oids[0]), nil
	}
}

// nextTable adapts a scripted table to the single-OID GETNEXT walker tests.
func nextTable(table map[string]*gosnmp.SnmpPacket) func([]string) (*gosnmp.SnmpPacket, error) {
	bulk := bulkTable(table)
	return func(oids []string) (*gosnmp.SnmpPacket, error) {
		return bulk(oids, 0, 0)
	}
}

func TestExecuteSnmpJob(t *testing.T) {
	t.Run("nil device", func(t *testing.T) {
		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{JobId: "1", JobType: pb.JobType_POLL}, ch)
		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 0 {
			t.Errorf("expected empty oid values for nil device, got %d", len(result.OidValues))
		}
	})

	t.Run("dial error", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return nil, nil, fmt.Errorf("connection refused")
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
		}, ch)
		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 0 {
			t.Errorf("expected empty oid values on dial error, got %d", len(result.OidValues))
		}
	})

	t.Run("GET dotted PDU key is canonicalized", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{
					Variables: []gosnmp.SnmpPDU{
						{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: []byte("Linux")},
					},
				}, nil
			},
		}
		var gotCtx context.Context
		snmpDial = func(ctx context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			gotCtx = ctx
			return mock, func() { mock.closeCalled = true }, nil
		}

		ch := newResultQueue(1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		executeSnmpJob(ctx, &pb.AgentJob{
			JobId:      "1",
			DeviceId:   "dev-1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_GET, Oids: []string{".1.3.6.1.2.1.1.1.0"}},
			},
		}, ch)

		if len(ch.items) != 1 {
			t.Fatal("expected one result")
		}
		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if gotCtx != ctx {
			t.Fatal("snmpDial did not receive the job context")
		}
		if got := result.OidValues["1.3.6.1.2.1.1.1.0"]; got != "Linux" {
			t.Errorf("got %q, want Linux", got)
		}
		if _, ok := result.OidValues[".1.3.6.1.2.1.1.1.0"]; ok {
			t.Error("dotted OID key was not canonicalized")
		}
		if !mock.closeCalled {
			t.Error("expected close to be called")
		}
	})

	t.Run("discovery phase echoed", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{}}, nil
			},
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:          "1",
			JobType:        pb.JobType_DISCOVER,
			DiscoveryPhase: pb.DiscoveryPhase_DISCOVERY_PHASE_IDENTIFY,
			SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_GET, Oids: []string{"1.3.6.1.2.1.1.1.0"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if result.DiscoveryPhase != pb.DiscoveryPhase_DISCOVERY_PHASE_IDENTIFY {
			t.Errorf("discovery phase = %v, want IDENTIFY", result.DiscoveryPhase)
		}
	})

	t.Run("WALK success", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
				".1.3.6.1.2.2.1.1": {Variables: []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.2.2.1.1.1", Type: gosnmp.Integer, Value: 1},
					{Name: ".1.3.6.1.2.2.1.1.2", Type: gosnmp.Integer, Value: 2},
				}},
			}),
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.2.1.1"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 2 {
			t.Errorf("got %d oid values, want 2", len(result.OidValues))
		}
		// A walk that ended on NoError responses claims its root.
		if len(result.CompletedRoots) != 1 || result.CompletedRoots[0] != "1.3.6.1.2.2.1.1" {
			t.Errorf("completed_roots = %v, want [1.3.6.1.2.2.1.1]", result.CompletedRoots)
		}
	})

	t.Run("GET timeout aborts", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()
		resetJob := &pb.AgentJob{JobId: "1", SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"}}
		t.Cleanup(func() { resetSNMPDeviceState(resetJob) })

		mock := &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return nil, fmt.Errorf("timeout")
			},
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(2)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_GET, Oids: []string{".1.3.6.1.2.1.1.1.0"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 0 {
			t.Errorf("got %d oid values, want 0 on error", len(result.OidValues))
		}
		notice := decodeQueuedResult[*pb.AgentError](t, (<-ch.items))
		if !strings.Contains(notice.Message, "GET: timeout") {
			t.Fatalf("GET error message = %q", notice.Message)
		}
	})

	t.Run("WALK error status reaches the server with the partial result", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		requests := 0
		mock := &mockSnmpQuerier{
			getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
				requests++
				if requests == 1 {
					return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
						Name: oids[0] + ".1", Type: gosnmp.OctetString, Value: []byte("partial"),
					}}}, nil
				}
				// The device answers genErr on the second GETBULK: the walk
				// must fail the root, not report the rows collected so far
				// complete.
				return &gosnmp.SnmpPacket{
					Error:      gosnmp.GenErr,
					ErrorIndex: 1,
					Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
				}, nil
			},
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(2)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			DeviceId:   "device-1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.2"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if got := result.OidValues["1.3.6.1.2.1.2.1"]; got != "partial" {
			t.Errorf("partial walk value = %q, want partial", got)
		}
		if len(result.CompletedRoots) != 0 {
			t.Errorf("genErr walk claimed completed roots: %v", result.CompletedRoots)
		}
		notice := decodeQueuedResult[*pb.AgentError](t, (<-ch.items))
		if notice.DeviceId != "device-1" || notice.JobId != "1" {
			t.Fatalf("walk error identity = %+v", notice)
		}
		if !strings.Contains(notice.Message, "1.3.6.1.2.1.2: device answered GenErr") {
			t.Fatalf("walk error message = %q", notice.Message)
		}
	})

	t.Run("NoSuchObject recorded empty", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{
					Variables: []gosnmp.SnmpPDU{
						{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.NoSuchObject, Value: nil},
					},
				}, nil
			},
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_GET, Oids: []string{".1.3.6.1.2.1.1.1.0"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		// The device answered: the OID is absent. An empty value marks it
		// "collected, empty" so the server can prune it — a missing key
		// would read as "never collected" and keep the stored row.
		if v, ok := result.OidValues["1.3.6.1.2.1.1.1.0"]; !ok || v != "" {
			t.Errorf("NoSuchObject should record an empty value, got %v", result.OidValues)
		}
	})

	t.Run("WALK EndOfMibView ends the walk cleanly", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
				".1.3.6.1.2.2.1.1": {Variables: []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.2.2.1.1.1", Type: gosnmp.Integer, Value: 1},
					// The subtree is exhausted: a clean end, not a failure.
					{Name: ".1.3.6.1.2.2.1.1.2", Type: gosnmp.EndOfMibView},
				}},
			}),
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.2.1.1"}},
			},
		}, ch)
		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 1 || result.OidValues["1.3.6.1.2.2.1.1.1"] != "1" {
			t.Errorf("oid values = %v, want the one varbind before EndOfMibView", result.OidValues)
		}
		if len(result.CompletedRoots) != 1 {
			t.Errorf("EndOfMibView walk did not claim its root: %v", result.CompletedRoots)
		}
	})

	t.Run("WALK v1 walks with GETNEXT", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			nextFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				if oids[0] == ".1.3.6.1.2.2.1.1" {
					return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
						{Name: ".1.3.6.1.2.2.1.1.1", Type: gosnmp.Integer, Value: 1},
					}}, nil
				}
				// v1 devices report the end of the MIB with noSuchName.
				return &gosnmp.SnmpPacket{
					Error:      gosnmp.NoSuchName,
					ErrorIndex: 1,
					Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
				}, nil
			},
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Version: "1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.2.1.1"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 1 {
			t.Errorf("got %d oid values, want 1", len(result.OidValues))
		}
		if len(mock.nextRequests) == 0 {
			t.Error("expected GETNEXT requests for v1")
		}
		if len(mock.bulkRequests) != 0 {
			t.Error("GETBULK should not be used for v1")
		}
		if len(result.CompletedRoots) != 1 {
			t.Errorf("v1 noSuchName walk did not claim its root: %v", result.CompletedRoots)
		}
	})

	t.Run("WALK v2c walks with GETBULK", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
				".1.3.6.1.2.2.1.1": {Variables: []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.2.2.1.1.1", Type: gosnmp.Integer, Value: 1},
				}},
			}),
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueue(1)
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Version: "2c"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.2.1.1"}},
			},
		}, ch)

		result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
		if len(result.OidValues) != 1 {
			t.Errorf("got %d oid values, want 1", len(result.OidValues))
		}
		if len(mock.bulkRequests) == 0 {
			t.Error("expected GETBULK requests for v2c")
		}
		if len(mock.nextRequests) != 0 {
			t.Error("GETNEXT should not be used for v2c")
		}
	})

	t.Run("channel full drops", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		mock := &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{}, nil
			},
		}
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return mock, func() {}, nil
		}

		ch := newResultQueueForAgentBytes(context.Background(), 1) // no capacity - will remain full
		executeSnmpJob(context.Background(), &pb.AgentJob{
			JobId:      "1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		}, ch)
		// Should not block - the result is dropped
	})
}

func TestExecuteSnmpJobBatchesGets(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	var getCalls [][]string
	mock := &mockSnmpQuerier{
		getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
			getCalls = append(getCalls, oids)
			var vars []gosnmp.SnmpPDU
			for _, oid := range oids {
				vars = append(vars, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 42})
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
	}
	snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	// Create 150 OIDs - should be split into 3 batches of 60, 60, 30
	oids := make([]string, 150)
	for i := range oids {
		oids[i] = fmt.Sprintf(".1.3.6.1.2.1.1.%d.0", i)
	}

	ch := newResultQueue(1)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:      "batch-test",
		DeviceId:   "dev-1",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_GET, Oids: oids},
		},
	}, ch)

	result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
	if len(result.OidValues) != 150 {
		t.Errorf("got %d oid values, want 150", len(result.OidValues))
	}
	if len(getCalls) != 3 {
		t.Errorf("got %d GET calls, want 3 (batches of 60)", len(getCalls))
	}
	for i, call := range getCalls {
		if i < 2 && len(call) != 60 {
			t.Errorf("batch %d: got %d oids, want 60", i, len(call))
		}
		if i == 2 && len(call) != 30 {
			t.Errorf("batch %d: got %d oids, want 30", i, len(call))
		}
	}
}
func TestExecuteSnmpJobSplitsErrorStatusBatches(t *testing.T) {
	const badOID = ".1.3.6.1.2.1.1.2.0"
	oids := []string{
		".1.3.6.1.2.1.1.1.0",
		badOID,
		".1.3.6.1.2.1.1.3.0",
		".1.3.6.1.2.1.1.4.0",
	}

	tests := []struct {
		name string
		get  func([]string) (*gosnmp.SnmpPacket, error)
		want map[string]string
	}{
		{
			name: "noSuchName",
			get: func(batch []string) (*gosnmp.SnmpPacket, error) {
				containsBadOID := false
				for _, oid := range batch {
					if oid == badOID {
						containsBadOID = true
						break
					}
				}
				if containsBadOID {
					vars := make([]gosnmp.SnmpPDU, len(batch))
					for i, oid := range batch {
						vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null}
					}
					errorIndex := uint8(2)
					if len(batch) == 1 {
						errorIndex = 1
					}
					return &gosnmp.SnmpPacket{
						Error:      gosnmp.NoSuchName,
						ErrorIndex: errorIndex,
						Variables:  vars,
					}, nil
				}
				vars := make([]gosnmp.SnmpPDU, len(batch))
				for i, oid := range batch {
					vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte("resolved")}
				}
				return &gosnmp.SnmpPacket{Variables: vars}, nil
			},
			want: map[string]string{
				"1.3.6.1.2.1.1.1.0": "resolved",
				// The device answered noSuchName for this OID: recorded
				// empty so the server reads "collected, absent" rather
				// than "never collected".
				"1.3.6.1.2.1.1.2.0": "",
				"1.3.6.1.2.1.1.3.0": "resolved",
				"1.3.6.1.2.1.1.4.0": "resolved",
			},
		},
		{
			name: "tooBig",
			get: func(batch []string) (*gosnmp.SnmpPacket, error) {
				if len(batch) > 2 {
					return &gosnmp.SnmpPacket{Error: gosnmp.TooBig, ErrorIndex: 0}, nil
				}
				vars := make([]gosnmp.SnmpPDU, len(batch))
				for i, oid := range batch {
					vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 42}
				}
				return &gosnmp.SnmpPacket{Variables: vars}, nil
			},
			want: map[string]string{
				"1.3.6.1.2.1.1.1.0": "42",
				"1.3.6.1.2.1.1.2.0": "42",
				"1.3.6.1.2.1.1.3.0": "42",
				"1.3.6.1.2.1.1.4.0": "42",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := snmpDial
			defer func() { snmpDial = orig }()
			mock := &mockSnmpQuerier{getFunc: tt.get}
			snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
				return mock, func() {}, nil
			}

			out := newResultQueue(1)
			executeSnmpJob(context.Background(), &pb.AgentJob{
				JobId:      "error-status",
				DeviceId:   "dev-1",
				SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Version: "1"},
				Queries: []*pb.SnmpQuery{
					{QueryType: pb.QueryType_GET, Oids: oids},
				},
			}, out)

			o := <-out.items
			if o.event != "result" {
				t.Fatalf("event = %q, want result", o.event)
			}
			result := decodeQueuedResult[*pb.SnmpResult](t, o)
			if len(result.OidValues) != len(tt.want) {
				t.Fatalf("oid_values = %v, want %v", result.OidValues, tt.want)
			}
			for oid, want := range tt.want {
				if got := result.OidValues[oid]; got != want {
					t.Errorf("oid_values[%q] = %q, want %q", oid, got, want)
				}
			}
			for oid, got := range result.OidValues {
				if got == "null" {
					t.Errorf("oid_values[%q] stored null error-status varbind", oid)
				}
			}
		})
	}
}

func TestSnmpGetIntoSingleOIDTooBigFails(t *testing.T) {
	const oid = ".1.3.6.1.2.1.1.1.0"
	mock := &mockSnmpQuerier{
		getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{
				Error: gosnmp.TooBig,
				Variables: []gosnmp.SnmpPDU{
					{Name: oid, Type: gosnmp.Null},
				},
			}, nil
		},
	}
	values := make(map[string]string)
	absent, err := snmpGetInto(mock, &pb.SnmpDevice{Ip: "192.0.2.1"}, nil, []string{oid}, values)
	if err == nil {
		t.Error("single-OID TooBig response reported successful collection")
	} else if !strings.Contains(err.Error(), fmt.Sprint(gosnmp.TooBig)) {
		t.Errorf("error = %q, want TooBig status", err)
	}
	if absent != 0 || len(values) != 0 {
		t.Fatalf("absent = %d, values = %v; oversized response must not count as an absent OID", absent, values)
	}
}

// A genErr-style status faults one OID, not the batch: with a valid error
// index the batch bisects until the failing scalar is isolated, so the
// healthy OIDs are still collected and only the singleton failure reports
// an error (issue 193).
func TestSnmpGetIntoUnhandledErrorStatus(t *testing.T) {
	oids := []string{".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.3.0"}
	mock := &mockSnmpQuerier{
		getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
			vars := make([]gosnmp.SnmpPDU, len(batch))
			for i, oid := range batch {
				vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte("stale")}
			}
			if len(batch) > 1 {
				return &gosnmp.SnmpPacket{Error: gosnmp.GenErr, ErrorIndex: 1, Variables: vars}, nil
			}
			if batch[0] == ".1.3.6.1.2.1.1.1.0" {
				return &gosnmp.SnmpPacket{Error: gosnmp.GenErr, ErrorIndex: 1, Variables: vars}, nil
			}
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
	}

	into := map[string]string{}
	_, err := snmpGetInto(mock, &pb.SnmpDevice{Ip: "10.0.0.1"}, nil, oids, into)
	if err == nil {
		t.Error("the isolated singleton failure must return an error")
	}
	if _, ok := into["1.3.6.1.2.1.1.1.0"]; ok {
		t.Error("the genErr OID must stay uncollected, not even as an empty value")
	}
	if got := into["1.3.6.1.2.1.1.3.0"]; got != "stale" {
		t.Errorf("healthy OID = %q, want collected despite the batch status", got)
	}
}

// TestSnmpGetIntoAbsentCount pins the absent-OID count the caller logs: a
// varbind the device answered as unusable counts once, a v1 noSuchName
// singleton counts once, and a split batch sums both halves.
func TestSnmpGetIntoAbsentCount(t *testing.T) {
	dev := &pb.SnmpDevice{Ip: "10.0.0.1"}

	t.Run("NoError counts unusable varbinds", func(t *testing.T) {
		mock := &mockSnmpQuerier{
			getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
					{Name: batch[0], Type: gosnmp.NoSuchObject},
					{Name: batch[1], Type: gosnmp.OctetString, Value: []byte("v")},
					{Name: batch[2], Type: gosnmp.NoSuchInstance},
				}}, nil
			},
		}
		into := map[string]string{}
		absent, err := snmpGetInto(mock, dev, nil, []string{".1", ".2", ".3"}, into)
		if err != nil {
			t.Fatalf("snmpGetInto error = %v", err)
		}
		if absent != 2 {
			t.Fatalf("absent = %d, want 2", absent)
		}
	})

	t.Run("v1 noSuchName singleton counts once", func(t *testing.T) {
		mock := &mockSnmpQuerier{
			getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 1}, nil
			},
		}
		into := map[string]string{}
		absent, err := snmpGetInto(mock, dev, nil, []string{".1"}, into)
		if err != nil {
			t.Fatalf("snmpGetInto error = %v", err)
		}
		if absent != 1 {
			t.Fatalf("absent = %d, want 1", absent)
		}
	})

	t.Run("split batch sums both halves", func(t *testing.T) {
		mock := &mockSnmpQuerier{
			getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
				if len(batch) > 1 {
					return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 1}, nil
				}
				return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 1}, nil
			},
		}
		into := map[string]string{}
		absent, err := snmpGetInto(mock, dev, nil, []string{".1", ".2", ".3", ".4"}, into)
		if err != nil {
			t.Fatalf("snmpGetInto error = %v", err)
		}
		if absent != 4 {
			t.Fatalf("absent = %d, want 4 (one per singleton after splits)", absent)
		}
	})
}

func TestExecuteSnmpJobCtxCancelled(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{
			getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{}, nil
			},
		}, func() {}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before queries run

	ch := newResultQueue(1)
	executeSnmpJob(ctx, &pb.AgentJob{
		JobId:      "ctx-test",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Port: 161},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_GET, Oids: []string{".1.3.6.1.2.1.1.1.0"}},
			{QueryType: pb.QueryType_GET, Oids: []string{".1.3.6.1.2.1.1.2.0"}},
		},
	}, ch)

	// With cancelled context, the function should return before processing queries
	// (no result sent because it returns early in the ctx.Err() check)
	select {
	case <-ch.items:
		// Might get a result if the first query ran before ctx check
	default:
		// Expected - returned early
	}
}

func probeSystemPacket() *gosnmp.SnmpPacket {
	return &gosnmp.SnmpPacket{
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: []byte("Cisco IOS 17.3")},
			{Name: ".1.3.6.1.2.1.1.2.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.1.1234"},
			{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: []byte("edge-sw-01")},
			// An unusable varbind must not land in the reported values.
			{Name: ".1.3.6.1.2.1.1.6.0", Type: gosnmp.NoSuchInstance, Value: nil},
		},
	}
}

type cancelOnErrCallContext struct {
	context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	calls  int
	target int
}

func (c *cancelOnErrCallContext) Err() error {
	c.mu.Lock()
	c.calls++
	fire := c.calls == c.target
	c.mu.Unlock()
	if fire {
		c.cancel()
	}
	return c.Context.Err()
}

func TestCredentialProbeFirstCandidateMatchDoesNotCountFailure(t *testing.T) {
	orig := snmpDial
	origJitter := credentialProbeJitter
	jitterCalls := 0
	credentialProbeJitter = func(context.Context, time.Duration) {
		jitterCalls++
	}
	t.Cleanup(func() { credentialProbeJitter = origJitter })
	snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
		return &mockSnmpQuerier{
			getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
				return probeSystemPacket(), nil
			},
		}, func() {}, nil
	}
	t.Cleanup(func() { snmpDial = orig })

	out := newResultQueue(1)
	before := jobSummary.failed.Load()
	executeCredentialProbe(context.Background(), &pb.AgentJob{
		JobId: "p-first-match",
		CredentialProbe: &pb.CredentialProbe{
			Candidates: []*pb.SnmpDevice{{Ip: "192.0.2.1", Community: "working", Version: "2c"}},
		},
	}, out)
	result := decodeQueuedResult[*pb.CredentialProbeResult](t, <-out.items)
	if result.MatchedIndex != 0 || result.ErrorMessage != "" {
		t.Fatalf("first candidate result = (%d, %q), want match 0", result.MatchedIndex, result.ErrorMessage)
	}
	if got := jobSummary.failed.Load() - before; got != 0 {
		t.Fatalf("matched first candidate incremented failures by %d", got)
	}
	if jitterCalls != 0 {
		t.Fatalf("first candidate incurred %d inter-candidate delays", jitterCalls)
	}
}

func TestExecuteCredentialProbe(t *testing.T) {
	t.Run("nil probe", func(t *testing.T) {
		out := newResultQueue(1)
		executeCredentialProbe(context.Background(), &pb.AgentJob{JobId: "p-nil"}, out)

		result := decodeQueuedResult[*pb.CredentialProbeResult](t, (<-out.items))
		if result.MatchedIndex != -1 {
			t.Errorf("MatchedIndex = %d, want -1", result.MatchedIndex)
		}
		if result.ErrorMessage == "" {
			t.Error("expected error message for missing probe")
		}
	})

	t.Run("empty candidates", func(t *testing.T) {
		out := newResultQueue(1)
		executeCredentialProbe(context.Background(), &pb.AgentJob{
			JobId:           "p-empty",
			CredentialProbe: &pb.CredentialProbe{},
		}, out)

		result := decodeQueuedResult[*pb.CredentialProbeResult](t, (<-out.items))
		if result.MatchedIndex != -1 || result.ErrorMessage == "" {
			t.Errorf("expected unmatched result with error, got index=%d err=%q",
				result.MatchedIndex, result.ErrorMessage)
		}
	})

	t.Run("two failing candidates then one answers once each", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		var dialed []string
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			dialed = append(dialed, job.SnmpDevice.Community)
			if job.SnmpDevice.Community != "good" {
				return nil, nil, fmt.Errorf("connection refused")
			}
			return &mockSnmpQuerier{
				getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					return probeSystemPacket(), nil
				},
			}, func() {}, nil
		}

		out := newResultQueue(1)
		executeCredentialProbe(context.Background(), &pb.AgentJob{
			JobId: "p-match",
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{
					{Ip: "10.0.0.9", Community: "bad", Version: "2c"},
					{Ip: "10.0.0.9", Community: "also-bad", Version: "2c"},
					{Ip: "10.0.0.9", Community: "good", Version: "2c"},
				},
			},
		}, out)

		result := decodeQueuedResult[*pb.CredentialProbeResult](t, (<-out.items))
		if result.MatchedIndex != 2 {
			t.Fatalf("MatchedIndex = %d, want 2", result.MatchedIndex)
		}
		if result.SysObjectId != "1.3.6.1.4.1.9.1.1234" {
			t.Errorf("SysObjectId = %q", result.SysObjectId)
		}
		if result.SysDescr != "Cisco IOS 17.3" {
			t.Errorf("SysDescr = %q", result.SysDescr)
		}
		if result.SysName != "edge-sw-01" {
			t.Errorf("SysName = %q", result.SysName)
		}
		if result.ErrorMessage != "" {
			t.Errorf("ErrorMessage = %q, want empty on match", result.ErrorMessage)
		}
		if len(dialed) != 3 {
			t.Errorf("dialed %d candidates, want 3 (each once, stop on first success)", len(dialed))
		}
	})

	t.Run("no candidate answers", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			if job.SnmpDevice.Community == "status-error" {
				return &mockSnmpQuerier{
					getFunc: func(_ []string) (*gosnmp.SnmpPacket, error) {
						return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 2}, nil
					},
				}, func() {}, nil
			}
			return &mockSnmpQuerier{
				getFunc: func(_ []string) (*gosnmp.SnmpPacket, error) {
					return nil, fmt.Errorf("timeout")
				},
			}, func() {}, nil
		}

		out := newResultQueue(1)
		executeCredentialProbe(context.Background(), &pb.AgentJob{
			JobId: "p-none",
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{
					{Ip: "10.0.0.9", Community: "get-error", Version: "2c"},
					{Ip: "10.0.0.9", Community: "status-error", Version: "2c"},
				},
			},
		}, out)

		result := decodeQueuedResult[*pb.CredentialProbeResult](t, (<-out.items))
		if result.MatchedIndex != -1 {
			t.Fatalf("MatchedIndex = %d, want -1", result.MatchedIndex)
		}
		if !strings.Contains(result.ErrorMessage, "NoSuchName") {
			t.Errorf("ErrorMessage = %q, want last attempt's status error", result.ErrorMessage)
		}
	})

	t.Run("cancelled probe stops before the next candidate", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		dialed := make(chan struct{}, 1)
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			dialed <- struct{}{}
			return nil, nil, fmt.Errorf("refused")
		}

		ctx, cancel := context.WithCancel(context.Background())
		out := newResultQueue(1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			executeCredentialProbe(ctx, &pb.AgentJob{
				JobId: "p-cancel",
				CredentialProbe: &pb.CredentialProbe{
					Candidates: []*pb.SnmpDevice{
						{Ip: "10.0.0.9", Community: "x", Version: "2c"},
						{Ip: "10.0.0.9", Community: "y", Version: "2c"},
					},
				},
			}, out)
		}()

		<-dialed
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("probe did not stop after cancellation during delay")
		}
		select {
		case o := <-out.items:
			t.Fatalf("cancelled probe queued result %q", o.event)
		default:
		}
	})

	t.Run("cancelled during inter-candidate pacing", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			return nil, nil, fmt.Errorf("refused")
		}

		base, cancel := context.WithCancel(context.Background())
		defer cancel()
		// Err is consulted on the first candidate, after its failure, at the
		// top of the second iteration, and immediately after the pacing wait.
		// Cancelling on the fourth consultation deterministically exercises the
		// post-jitter cancellation branch.
		ctx := &cancelOnErrCallContext{Context: base, cancel: cancel, target: 4}
		out := newResultQueue(1)
		executeCredentialProbe(ctx, &pb.AgentJob{
			JobId: "p-cancel-paced",
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{
					{Ip: "10.0.0.9", Community: "x", Version: "2c"},
					{Ip: "10.0.0.9", Community: "y", Version: "2c"},
				},
			},
		}, out)
		select {
		case o := <-out.items:
			t.Fatalf("cancelled probe queued result %q", o.event)
		default:
		}
	})

	t.Run("pre-cancelled context sends nothing", func(t *testing.T) {
		orig := snmpDial
		dialed := 0
		snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
			dialed++
			return nil, nil, errors.New("must not dial")
		}
		t.Cleanup(func() { snmpDial = orig })

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		out := newResultQueue(1)
		executeCredentialProbe(ctx, &pb.AgentJob{
			JobId: "p-dead",
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{{Ip: "10.0.0.9", Community: "x", Version: "2c"}},
			},
		}, out)

		select {
		case o := <-out.items:
			t.Fatalf("pre-cancelled probe queued result %q", o.event)
		default:
		}
		if dialed != 0 {
			t.Fatalf("pre-cancelled probe dialed %d candidates, want none", dialed)
		}
	})

	t.Run("cancelled after failed attempt sends nothing", func(t *testing.T) {
		orig := snmpDial
		defer func() { snmpDial = orig }()

		ctx, cancel := context.WithCancel(context.Background())
		snmpDial = func(_ context.Context, job *pb.AgentJob) (snmpQuerier, func(), error) {
			cancel()
			return nil, nil, fmt.Errorf("refused")
		}

		out := newResultQueue(1)
		executeCredentialProbe(ctx, &pb.AgentJob{
			JobId: "p-cancel-err",
			CredentialProbe: &pb.CredentialProbe{
				Candidates: []*pb.SnmpDevice{{Ip: "10.0.0.9", Community: "x", Version: "2c"}},
			},
		}, out)

		select {
		case o := <-out.items:
			t.Fatalf("cancelled probe queued result %q", o.event)
		default:
		}
	})
}

func TestTruncateBytes(t *testing.T) {
	if got := truncateBytes("short", 10); got != "short" {
		t.Errorf("truncateBytes shortened a short string to %q", got)
	}
	if got := truncateBytes("abcdef", 3); got != "abc" {
		t.Errorf("truncateBytes = %q, want %q", got, "abc")
	}
	// A mid-rune cut must back off to the rune boundary.
	if got := truncateBytes("abé", 3); got != "ab" {
		t.Errorf("truncateBytes split a rune: %q", got)
	}
}

// TestSnmpValueToStringTypeMismatchFallbacks covers malformed PDU values.
func TestSnmpValueToStringTypeMismatchFallbacks(t *testing.T) {
	tests := []struct {
		name  string
		typ   gosnmp.Asn1BER
		value any
		want  string
	}{
		{name: "octet string not bytes", typ: gosnmp.OctetString, value: 42, want: "42"},
		{name: "object identifier not string", typ: gosnmp.ObjectIdentifier, value: struct{}{}, want: "{}"},
		{name: "counter32 not numeric", typ: gosnmp.Counter32, value: struct{}{}, want: "0"},
		{name: "counter64 not numeric", typ: gosnmp.Counter64, value: struct{}{}, want: "0"},
		{name: "gauge32 not numeric", typ: gosnmp.Gauge32, value: struct{}{}, want: "0"},
		{name: "timeticks not numeric", typ: gosnmp.TimeTicks, value: struct{}{}, want: "0"},
		{name: "uinteger32 not numeric", typ: gosnmp.Uinteger32, value: struct{}{}, want: "0"},
		{name: "ipaddress not string", typ: gosnmp.IPAddress, value: struct{}{}, want: "{}"},
		{name: "opaque not bytes", typ: gosnmp.Opaque, value: struct{}{}, want: "{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := snmpValueToString(gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.1.1.0", Type: tt.typ, Value: tt.value})
			if got != tt.want {
				t.Errorf("snmpValueToString = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestExecuteSnmpJobWalkSkipsSentinelPDUs asserts the WALK branch drops
// NoSuchObject / NoSuchInstance / EndOfMibView PDUs instead of recording them.
func TestExecuteSnmpJobWalkSkipsSentinelPDUs(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	mock := &mockSnmpQuerier{
		getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
			".1.3.6.1.2.1.2.2.1.2": {Variables: []gosnmp.SnmpPDU{
				{Name: ".1.3.6.1.2.1.2.2.1.2.1", Type: gosnmp.OctetString, Value: []byte("eth0")},
				// Sentinels end the walk: everything after them (and the
				// sentinels themselves) never reaches the result.
				{Name: ".1.3.6.1.2.1.2.2.1.2.2", Type: gosnmp.NoSuchObject},
				{Name: ".1.3.6.1.2.1.2.2.1.2.3", Type: gosnmp.NoSuchInstance},
				{Name: ".1.3.6.1.2.1.2.2.1.2.4", Type: gosnmp.EndOfMibView},
				{Name: ".1.3.6.1.2.1.2.2.1.2.5", Type: gosnmp.OctetString, Value: []byte("unreachable")},
			}},
		}),
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() { mock.closeCalled = true }, nil
	}

	ch := newResultQueue(1)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:      "walk-sentinels",
		JobType:    pb.JobType_POLL,
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Version: "2c"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1.2.1.2.2.1.2"},
		}},
	}, ch)

	result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
	if len(mock.bulkRequests) == 0 {
		t.Fatal("GETBULK was not used for a v2c WALK")
	}
	want := map[string]string{
		"1.3.6.1.2.1.2.2.1.2.1": "eth0",
	}
	if len(result.OidValues) != len(want) {
		t.Fatalf("OidValues = %v, want %v", result.OidValues, want)
	}
	for oid, v := range want {
		if result.OidValues[oid] != v {
			t.Errorf("OidValues[%s] = %q, want %q", oid, result.OidValues[oid], v)
		}
	}
	for _, skipped := range []string{
		"1.3.6.1.2.1.2.2.1.2.2",
		"1.3.6.1.2.1.2.2.1.2.3",
		"1.3.6.1.2.1.2.2.1.2.4",
		"1.3.6.1.2.1.2.2.1.2.5",
	} {
		if got, ok := result.OidValues[skipped]; ok {
			t.Errorf("sentinel OID %s recorded as %q, want absent", skipped, got)
		}
	}
	// The device reported the end of the subtree: the walk completed.
	if len(result.CompletedRoots) != 1 || result.CompletedRoots[0] != "1.3.6.1.2.1.2.2.1.2" {
		t.Errorf("completed_roots = %v, want [1.3.6.1.2.1.2.2.1.2]", result.CompletedRoots)
	}
	if !mock.closeCalled {
		t.Error("close func was not invoked")
	}
}

// gosnmp's walk functions returned a nil error when the device answered with
// an error status, so walks ending in genErr/tooBig/authorizationError/
// resourceUnavailable were reported complete and the server pruned rows the
// agent never collected. snmpWalkV1 must fail the root instead, keeping the
// best-effort varbinds for the partial bucket.
func TestSnmpWalkV1ErrorStatusFailsWalk(t *testing.T) {
	const root = ".1.3.6.1.2.1.2"
	for _, status := range []gosnmp.SNMPError{
		gosnmp.GenErr,
		gosnmp.TooBig,
		gosnmp.AuthorizationError,
		gosnmp.ResourceUnavailable,
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			requests := 0
			mock := &mockSnmpQuerier{
				nextFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
					requests++
					if requests == 1 {
						return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
							{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
							{Name: root + ".2", Type: gosnmp.Integer, Value: 2},
						}}, nil
					}
					return &gosnmp.SnmpPacket{
						Error:      status,
						ErrorIndex: 1,
						Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
					}, nil
				},
			}
			results, err := snmpWalkV1(context.Background(), mock, root)
			if err == nil {
				t.Fatalf("%v walk returned nil error; it must fail the root", status)
			}
			if !strings.Contains(err.Error(), fmt.Sprint(status)) {
				t.Errorf("walk error %q lost status %v", err, status)
			}
			if len(results) != 2 || results[1].Name != root+".2" {
				t.Errorf("collected = %v, want the two varbinds before the failure", results)
			}
		})
	}
}

// SNMPv1 walks end on noSuchName — the normal top-of-MIB marker — and every
// other error status must fail them.
func TestSnmpWalkV1V1Statuses(t *testing.T) {
	const root = ".1.3.6.1.2.1.2"
	t.Run("noSuchName ends the walk cleanly", func(t *testing.T) {
		requests := 0
		mock := &mockSnmpQuerier{
			nextFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				requests++
				if requests == 1 {
					return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
						{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
					}}, nil
				}
				return &gosnmp.SnmpPacket{
					Error:      gosnmp.NoSuchName,
					ErrorIndex: 1,
					Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
				}, nil
			},
		}
		results, err := snmpWalkV1(context.Background(), mock, root)
		if err != nil {
			t.Fatalf("v1 noSuchName walk = %v, want a clean end", err)
		}
		if len(results) != 1 || results[0].Name != root+".1" {
			t.Errorf("collected = %v, want the varbind before end of MIB", results)
		}
		if len(mock.nextRequests) != 2 {
			t.Errorf("GETNEXT requests = %d, want 2", len(mock.nextRequests))
		}
	})

	t.Run("other statuses fail the walk", func(t *testing.T) {
		mock := &mockSnmpQuerier{
			nextFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
				return &gosnmp.SnmpPacket{
					Error:      gosnmp.GenErr,
					ErrorIndex: 1,
					Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
				}, nil
			},
		}
		if _, err := snmpWalkV1(context.Background(), mock, root); err == nil {
			t.Fatal("v1 genErr walk returned nil error; it must fail the root")
		}
	})
}

// gosnmp reported a walk complete when the device answered with an empty
// varbind list; that is not a valid walk end and must fail the root.
func TestSnmpWalkV1EmptyVarbindListFails(t *testing.T) {
	mock := &mockSnmpQuerier{
		nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{}, nil
		},
	}
	if _, err := snmpWalkV1(context.Background(), mock, ".1.3.6.1.2.1.2"); err == nil {
		t.Fatal("empty varbind list returned nil error; it must fail the root")
	}
}

// A GETBULK response can span past the subtree: the walk ends cleanly there
// and the trailing varbind is not collected.
func TestSnmpWalkV1EndsOutsideSubtree(t *testing.T) {
	const root = ".1.3.6.1.2.1.2"
	mock := &mockSnmpQuerier{
		nextFunc: nextTable(map[string]*gosnmp.SnmpPacket{
			root: {Variables: []gosnmp.SnmpPDU{
				{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
				{Name: root + ".2", Type: gosnmp.Integer, Value: 2},
				{Name: ".1.3.6.1.2.1.3.1", Type: gosnmp.Integer, Value: 3},
			}},
		}),
	}
	results, err := snmpWalkV1(context.Background(), mock, root)
	if err != nil {
		t.Fatalf("walk = %v, want completion at the subtree edge", err)
	}
	if len(results) != 2 || results[len(results)-1].Name != root+".2" {
		t.Errorf("collected = %v, want the two in-subtree varbinds", results)
	}
}

// A root that names a leaf cannot be discovered with GETNEXT/GETBULK: the
// first answer escapes the subtree and the loop falls back to one exact GET.
func TestSnmpWalkV1LeafRootUsesExactGet(t *testing.T) {
	const root = ".1.3.6.1.2.1.1.5.0"
	gets := 0
	mock := &mockSnmpQuerier{
		getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			gets++
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
				Name: root, Type: gosnmp.OctetString, Value: []byte("agent"),
			}}}, nil
		},
		nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			// The next object past the leaf: outside the one-OID subtree.
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
				{Name: ".1.3.6.1.2.1.1.6.0", Type: gosnmp.Integer, Value: 42},
			}}, nil
		},
	}
	results, err := snmpWalkV1(context.Background(), mock, root)
	if err != nil {
		t.Fatalf("leaf walk = %v, want the root itself collected", err)
	}
	if gets != 1 {
		t.Errorf("exact GETs = %d, want 1", gets)
	}
	if len(results) != 1 || results[0].Name != root {
		t.Errorf("collected = %v, want the leaf varbind", results)
	}
}

// A device that repeats or winds back OIDs would walk forever; the loop must
// fail the root instead.
func TestSnmpWalkV1RejectsNonIncreasingOID(t *testing.T) {
	const root = ".1.3.6.1.2.1.2"
	for _, tt := range []struct {
		name string
		pdus []gosnmp.SnmpPDU
	}{
		{"repeated OID", []gosnmp.SnmpPDU{
			{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
			{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
		}},
		{"wound-back OID", []gosnmp.SnmpPDU{
			{Name: root + ".2", Type: gosnmp.Integer, Value: 2},
			{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockSnmpQuerier{
				nextFunc: nextTable(map[string]*gosnmp.SnmpPacket{
					root: {Variables: tt.pdus},
				}),
			}
			if _, err := snmpWalkV1(context.Background(), mock, root); err == nil || !strings.Contains(err.Error(), "non-increasing") {
				t.Fatalf("walk error = %v, want a non-increasing OID failure", err)
			}
		})
	}
}

// A cancelled context must stop the walk before another request is sent.
func TestSnmpWalkV1CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mock := &mockSnmpQuerier{
		nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
			t.Error("walk sent a request after cancellation")
			return endOfMibViewPacket(".1.3.6.1"), nil
		},
	}
	if _, err := snmpWalkV1(ctx, mock, ".1.3.6.1.2"); !errors.Is(err, context.Canceled) {
		t.Fatalf("walk error = %v, want context.Canceled", err)
	}
}

// Bug #1 regression at the job level: a walk the device ends with an error
// status must not claim completed_roots, whatever rows it collected first —
// the server prunes rows under roots reported complete.
func TestExecuteSnmpJobWalkErrorStatusNeverCompletes(t *testing.T) {
	const root = ".1.3.6.1.2.1.2"
	for _, status := range []gosnmp.SNMPError{
		gosnmp.GenErr,
		gosnmp.TooBig,
		gosnmp.AuthorizationError,
		gosnmp.ResourceUnavailable,
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			orig := snmpDial
			defer func() { snmpDial = orig }()
			t.Cleanup(func() { resetSNMPDeviceState(&pb.AgentJob{DeviceId: "device-1"}) })

			requests := 0
			mock := &mockSnmpQuerier{
				getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
					requests++
					if requests == 1 {
						return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
							{Name: root + ".1", Type: gosnmp.Integer, Value: 1},
						}}, nil
					}
					return &gosnmp.SnmpPacket{
						Error:      status,
						ErrorIndex: 1,
						Variables:  []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}},
					}, nil
				},
			}
			snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
				return mock, func() {}, nil
			}

			ch := newResultQueue(2)
			executeSnmpJob(context.Background(), &pb.AgentJob{
				JobId:      "status-walk",
				DeviceId:   "device-1",
				SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Version: "2c"},
				Queries: []*pb.SnmpQuery{
					{QueryType: pb.QueryType_WALK, Oids: []string{root}},
				},
			}, ch)

			result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
			if result.OidValues["1.3.6.1.2.1.2.1"] != "1" {
				t.Errorf("best-effort value lost: %v", result.OidValues)
			}
			if len(result.CompletedRoots) != 0 {
				t.Errorf("%v walk claimed completed roots: %v", status, result.CompletedRoots)
			}
			notice := decodeQueuedResult[*pb.AgentError](t, (<-ch.items))
			if !strings.Contains(notice.Message, fmt.Sprint(status)) {
				t.Errorf("notice %q lost status %v", notice.Message, status)
			}
		})
	}
}

// An empty or dot root falls back to the internet subtree, mirroring
// gosnmp's convention.
func TestSnmpWalkV1EmptyRootWalksInternetSubtree(t *testing.T) {
	for _, rootOid := range []string{"", "."} {
		t.Run("root="+rootOid, func(t *testing.T) {
			mock := &mockSnmpQuerier{
				nextFunc: nextTable(map[string]*gosnmp.SnmpPacket{
					".1.3.6.1": {Variables: []gosnmp.SnmpPDU{
						{Name: ".1.3.6.1.2.1.1", Type: gosnmp.Integer, Value: 1},
					}},
				}),
			}
			results, err := snmpWalkV1(context.Background(), mock, rootOid)
			if err != nil {
				t.Fatalf("walk: %v", err)
			}
			if len(mock.nextRequests) == 0 || mock.nextRequests[0] != ".1.3.6.1" {
				t.Fatalf("first request = %v, want [.1.3.6.1]", mock.nextRequests)
			}
			if len(results) != 1 || results[0].Name != ".1.3.6.1.2.1.1" {
				t.Errorf("collected = %v, want the internet-subtree varbind", results)
			}
		})
	}
}

func TestSnmpOIDLess(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"", "", false},
		{"", ".1", true},
		{".1", "", false},
		{"abc", "abd", true},
		{"abd", "abc", false},
		{"same", "same", false},
		{".1.2", ".1.10", true},
		{".1.10", ".1.2", false},
		{".1.2", ".1.2", false},
		{".1.2", ".1.2.3", true},
		{".1.2.3", ".1.2", false},
		{".1.3.x", ".1.3.5", false},
		{".1.3.5", ".1.3.x", true},
		{".1.3.6.1.x", ".1.3.6.1.y", true},
		{".x.10", ".x.2", false},
		{".9999999999999999999999", ".1", false},
	}
	for _, c := range cases {
		if got := snmpOIDLess(c.a, c.b); got != c.want {
			t.Errorf("snmpOIDLess(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseOIDArc(t *testing.T) {
	for _, arc := range []string{"0", "9", "18446744073709551615"} {
		if _, ok := parseOIDArc(arc); !ok {
			t.Errorf("parseOIDArc(%q) rejected a valid arc", arc)
		}
	}
	for _, arc := range []string{"", "x", "12a4", "18446744073709551616", "100000000000000000000", "1234567890123456789012345"} {
		if _, ok := parseOIDArc(arc); ok {
			t.Errorf("parseOIDArc(%q) accepted an invalid or overflowing arc", arc)
		}
	}
}

func TestNextOIDArc(t *testing.T) {
	for _, tc := range []struct {
		oid      string
		at       int
		wantArc  string
		wantNext int
	}{
		{".1.2", 9, "", 9},
		{"1.2.3", 2, "2", 4},
		{"123", 0, "123", 3},
		{".1.30.400", 3, "30", 6},
		{"1.30", 4, "", 4},
		{"1.30", 5, "", 5},
	} {
		arc, next := nextOIDArc(tc.oid, tc.at)
		if arc != tc.wantArc || next != tc.wantNext {
			t.Errorf("nextOIDArc(%q, %d) = %q, %d; want %q, %d", tc.oid, tc.at, arc, next, tc.wantArc, tc.wantNext)
		}
	}
}

// A cancelled context stops the job at the next walk root even when the
// root in flight completed cleanly: the per-root guard marks the run
// cancelled without failing the finished root.
func TestExecuteSnmpJobCancelBetweenWalkRoots(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mock := &mockSnmpQuerier{
		getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
			// The first root's walk still completes cleanly (one row, then
			// end-of-MIB) although the job context ends while it is in
			// flight. A bare end-of-MIB would owe an exact GET of the root.
			cancel()
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
				{Name: oids[0] + ".1", Type: gosnmp.Integer, Value: 1},
				{Name: oids[0] + ".2", Type: gosnmp.EndOfMibView},
			}}, nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	executeSnmpJob(ctx, &pb.AgentJob{
		JobId:      "between-roots",
		DeviceId:   "dev-1",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.2.2.1"}},
			{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.4.22"}},
		},
	}, out)

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if !result.Partial {
		t.Fatal("job cancelled between walk roots did not mark its result partial")
	}
	if len(result.CompletedRoots) != 1 || result.CompletedRoots[0] != "1.3.6.1.2.1.2.2.1" {
		t.Fatalf("completed_roots = %v, want [1.3.6.1.2.1.2.2.1]", result.CompletedRoots)
	}
	if len(mock.bulkRequests) != 1 {
		t.Fatalf("walk issued %d requests, want 1 — the second root must be skipped", len(mock.bulkRequests))
	}
}

// A Null varbind inside the subtree — a device quirk distinct from the v2
// sentinel classes, which end the walk inside snmpWalkV1 — reaches the
// result filter and must be dropped rather than recorded as a value.
func TestExecuteSnmpJobWalkDropsNullVarbinds(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	mock := &mockSnmpQuerier{
		getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
			".1.3.6.1.2.1.2.2.1": {Variables: []gosnmp.SnmpPDU{
				{Name: ".1.3.6.1.2.1.2.2.1.1", Type: gosnmp.Null},
				{Name: ".1.3.6.1.2.1.2.2.1.2", Type: gosnmp.OctetString, Value: []byte("eth0")},
			}},
		}),
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	ch := newResultQueue(1)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:      "walk-null",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1", Version: "2c"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1.2.1.2.2.1"},
		}},
	}, ch)

	result := decodeQueuedResult[*pb.SnmpResult](t, (<-ch.items))
	if len(result.OidValues) != 1 || result.OidValues["1.3.6.1.2.1.2.2.1.2"] != "eth0" {
		t.Fatalf("OidValues = %v, want {1.3.6.1.2.1.2.2.1.2: eth0}", result.OidValues)
	}
	if len(result.CompletedRoots) != 1 {
		t.Errorf("Null varbind walk did not claim its root: %v", result.CompletedRoots)
	}
}

// snwTValueGen draws the Value shapes a real (or hostile) SNMP decoder can
// place in an SnmpPDU.
var snwTValueGen = rapid.OneOf(
	rapid.Custom(func(t *rapid.T) any { return any(rapid.SliceOf(rapid.Byte()).Draw(t, "bytes")) }),
	rapid.Custom(func(t *rapid.T) any { return any(rapid.String().Draw(t, "string")) }),
	rapid.Custom(func(t *rapid.T) any { return any(rapid.Int().Draw(t, "int")) }),
	rapid.Custom(func(t *rapid.T) any { return any(rapid.Uint().Draw(t, "uint")) }),
	rapid.Custom(func(t *rapid.T) any { return any(rapid.Int64().Draw(t, "int64")) }),
	rapid.Custom(func(t *rapid.T) any { return any(rapid.Uint64().Draw(t, "uint64")) }),
	rapid.Custom(func(t *rapid.T) any { return any(rapid.Uint32().Draw(t, "uint32")) }),
	rapid.Just(any(nil)),
	rapid.Just(any(struct{}{})),
)

// TestPropSnwSnmpValueToStringNeverPanics is a robustness invariant: whatever
// type byte and Value shape a device produces, conversion must return a
// deterministic, valid UTF-8 string rather than panicking.
func TestPropSnwSnmpValueToStringNeverPanics(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		typ := gosnmp.Asn1BER(rapid.Byte().Draw(t, "type"))
		value := snwTValueGen.Draw(t, "value")
		pdu := gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.1.1.0", Type: typ, Value: value}

		got := snmpValueToString(pdu)
		if !utf8.ValidString(got) {
			t.Fatalf("snmpValueToString(type=%#x, value=%#v) = %q: not valid UTF-8", byte(typ), value, got)
		}
		if again := snmpValueToString(pdu); again != got {
			t.Fatalf("snmpValueToString not deterministic: %q then %q", got, again)
		}
	})
}

// snwTOctetGen draws byte slices biased towards both the printable path and
// the hex-escape path of the OctetString arm.
var snwTOctetGen = rapid.OneOf(
	rapid.SliceOf(rapid.Byte()),
	rapid.Custom(func(t *rapid.T) []byte { return []byte(rapid.String().Draw(t, "clean")) }),
	rapid.Custom(func(t *rapid.T) []byte {
		s := []byte(rapid.String().Draw(t, "base"))
		ctl := rapid.SampledFrom([]byte{0x00, 0x01, 0x07, 0x0b, 0x1f}).Draw(t, "ctl")
		at := rapid.IntRange(0, len(s)).Draw(t, "at")
		out := make([]byte, 0, len(s)+1)
		out = append(out, s[:at]...)
		out = append(out, ctl)
		return append(out, s[at:]...)
	}),
)

// TestPropSnwOctetStringRoundtrip fully characterises the OctetString arm:
// printable UTF-8 passes through byte-for-byte, everything else is hex escaped.
func TestPropSnwOctetStringRoundtrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		b := snwTOctetGen.Draw(t, "b")
		got := snmpValueToString(gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: b})

		printable := utf8.Valid(b)
		if printable {
			for _, c := range b {
				if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f {
					printable = false
					break
				}
			}
		}
		if printable {
			if got != string(b) {
				t.Fatalf("snmpValueToString(%#v) = %q, want verbatim %q", b, got, string(b))
			}
			return
		}
		if got != formatHex(b) {
			t.Fatalf("snmpValueToString(%#v) = %q, want hex %q", b, got, formatHex(b))
		}
	})
}

// TestPropSnwFormatHex pins formatHex's output shape: deterministic, length a
// pure function of the input length, and losslessly decodable.
func TestPropSnwFormatHex(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		b := rapid.SliceOf(rapid.Byte()).Draw(t, "b")
		got := formatHex(b)

		if again := formatHex(b); again != got {
			t.Fatalf("formatHex not deterministic: %q then %q", got, again)
		}

		wantLen := 0
		wantColons := 0
		if len(b) > 0 {
			wantLen = 3*len(b) - 1
			wantColons = len(b) - 1
		}
		if len(got) != wantLen {
			t.Fatalf("len(formatHex(%d bytes)) = %d, want %d", len(b), len(got), wantLen)
		}
		if n := strings.Count(got, ":"); n != wantColons {
			t.Fatalf("formatHex(%#v) has %d colons, want %d", b, n, wantColons)
		}
		if lower := strings.ToLower(got); lower != got {
			t.Fatalf("formatHex(%#v) = %q, want lowercase hex", b, got)
		}

		decoded, err := hex.DecodeString(strings.ReplaceAll(got, ":", ""))
		if err != nil {
			t.Fatalf("hex.DecodeString(%q): %v", got, err)
		}
		if string(decoded) != string(b) {
			t.Fatalf("formatHex round-trip = %#v, want %#v", decoded, b)
		}
	})
}

// TestPropSnwIntegerRoundtrip asserts the Integer arm is a lossless decimal
// rendering for both Go types gosnmp may carry.
func TestPropSnwIntegerRoundtrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		v := rapid.Int64().Draw(t, "int64")
		got := snmpValueToString(gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: v})
		back, err := strconv.ParseInt(got, 10, 64)
		if err != nil {
			t.Fatalf("ParseInt(%q): %v", got, err)
		}
		if back != v {
			t.Fatalf("int64 round-trip: got %d, want %d", back, v)
		}

		// gosnmp decodes Integer PDUs into a plain int.
		n := rapid.Int().Draw(t, "int")
		gotN := snmpValueToString(gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: n})
		backN, err := strconv.ParseInt(gotN, 10, 64)
		if err != nil {
			t.Fatalf("ParseInt(%q): %v", gotN, err)
		}
		if backN != int64(n) {
			t.Fatalf("int round-trip: got %d, want %d", backN, n)
		}
	})
}

func TestExecuteSnmpJobOperationCancellationBeforeContext(t *testing.T) {
	for _, queryType := range []pb.QueryType{pb.QueryType_GET, pb.QueryType_WALK} {
		for _, terminal := range []error{context.DeadlineExceeded, context.Canceled} {
			t.Run(queryType.String()+"/"+terminal.Error(), func(t *testing.T) {
				orig := snmpDial
				t.Cleanup(func() { snmpDial = orig })
				const firstOID = "1.3.6.1.2.1.1.3.0"
				const failedOID = "1.3.6.1.2.1.2"
				calls := 0
				mock := &mockSnmpQuerier{
					getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
						calls++
						if oids[0] == firstOID {
							return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
								Name: firstOID, Type: gosnmp.Integer, Value: 123,
							}}}, nil
						}
						return nil, fmt.Errorf("request stopped: %w", terminal)
					},
					getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
						calls++
						if calls == 2 { // the walk's first GETBULK
							return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
								Name: oids[0] + ".1", Type: gosnmp.Integer, Value: 456,
							}}}, nil
						}
						return nil, fmt.Errorf("walk stopped: %w", terminal)
					},
				}
				snmpDial = func(context.Context, *pb.AgentJob) (snmpQuerier, func(), error) {
					return mock, func() {}, nil
				}
				out := newResultQueue(8)
				// gosnmp can return DeadlineExceeded from the socket deadline
				// before the context timer fires. Keep Err nil deterministically.
				ctx := context.Background()
				executeSnmpJob(ctx, &pb.AgentJob{
					JobId: "operation-cancelled", JobType: pb.JobType_POLL,
					SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
					Queries: []*pb.SnmpQuery{
						{QueryType: pb.QueryType_GET, Oids: []string{firstOID}},
						{QueryType: queryType, Oids: []string{failedOID}},
						{QueryType: pb.QueryType_GET, Oids: []string{"1.3.6.1.2.1.99"}},
					},
				}, out)
				// The GET query after the failing one must never run. The
				// walk variant issues two GETBULKs: one answered, one
				// interrupted by the terminal error.
				wantCalls := 2
				if queryType == pb.QueryType_WALK {
					wantCalls = 3
				}
				if calls != wantCalls || ctx.Err() != nil {
					t.Fatalf("requests = %d, context error = %v; want %d requests before stopping", calls, ctx.Err(), wantCalls)
				}
				if len(out.items) != 1 {
					t.Fatalf("queued %d messages, want the partial result without a query-failure notice", len(out.items))
				}
				result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
				if !result.Partial || !result.Final || len(result.CompletedRoots) != 0 ||
					result.OidValues[firstOID] != "123" || result.DurationMs == 0 {
					t.Fatalf("cancelled operation lost partial-result semantics or prior work: %v", result)
				}
				if queryType == pb.QueryType_WALK && result.OidValues[failedOID+".1"] != "456" {
					t.Fatalf("interrupted walk observations were dropped: %v", result)
				}
			})
		}
	}
}

// TestExecuteSnmpJobDeadline runs a job against a UDP socket that never
// answers and asserts the job's deadline_ms — not the SNMP request timeout —
// is what ends the walk.
func TestExecuteSnmpJobDeadline(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()
	port := uint32(pc.LocalAddr().(*net.UDPAddr).Port)

	out := newResultQueue(8)
	start := time.Now()
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:      "deadline",
		DeviceId:   "dev-1",
		DeadlineMs: 300,
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1", Port: port, Version: "2c", Community: "public"},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.2.2.1"}},
			{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.4.22"}},
		},
	}, out)
	elapsed := time.Since(start)

	if elapsed > 5*time.Second {
		t.Fatalf("job ran %v, want it bounded by the 300ms deadline", elapsed)
	}
	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if !result.Partial {
		t.Fatal("deadline-expired job did not mark its result partial")
	}
	if len(result.CompletedRoots) != 0 {
		t.Fatalf("completed_roots = %v, want none when the device never answers", result.CompletedRoots)
	}
}

// TestExecuteSnmpJobPartialOnCancel cancels mid-walk and asserts the result
// ships with partial: true naming only the roots that finished.
func TestExecuteSnmpJobPartialOnCancel(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mock := &mockSnmpQuerier{
		getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
			if strings.HasSuffix(oids[0], ".4.22") {
				// The second root hangs until the job context ends, like a
				// device that stops answering mid-walk.
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if oids[0] == ".1.3.6.1.2.1.2.2.1" {
				return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
					Name:  ".1.3.6.1.2.1.2.2.1.1.1",
					Type:  gosnmp.OctetString,
					Value: []byte("eth0"),
				}}}, nil
			}
			return endOfMibViewPacket(oids[0]), nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		executeSnmpJob(ctx, &pb.AgentJob{
			JobId:      "partial",
			DeviceId:   "dev-1",
			SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
			Queries: []*pb.SnmpQuery{
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.2.2.1"}},
				{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.4.22"}},
			},
		}, out)
	}()

	// Let the first root complete, then cancel while the second is in flight.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("job did not stop after cancellation")
	}

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if !result.Partial {
		t.Fatal("cancelled job did not mark its result partial")
	}
	if len(result.CompletedRoots) != 1 || result.CompletedRoots[0] != "1.3.6.1.2.1.2.2.1" {
		t.Fatalf("completed_roots = %v, want [1.3.6.1.2.1.2.2.1]", result.CompletedRoots)
	}
	if got := result.OidValues["1.3.6.1.2.1.2.2.1.1.1"]; got != "eth0" {
		t.Fatalf("completed root value = %q, want eth0", got)
	}
}

// TestSnmpResultSplitFrames packs a result that exceeds max_result_bytes and
// asserts it splits along walk-root boundaries into sequenced frames.
func TestSnmpResultSplitFrames(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	// Two roots, each carrying ~6KB of values; an 8KB decoded bound forces
	// two frames.
	bigValue := strings.Repeat("x", 6000)
	// B1 requests both roots together; the first shared response carries one
	// ~6KB value from each, forcing the two-frame root boundary split.
	bulkRequests := 0
	mock := &mockSnmpQuerier{
		getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
			bulkRequests++
			if bulkRequests == 1 {
				return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.2.1.2.2.1.1", Type: gosnmp.OctetString, Value: []byte(bigValue)},
					{Name: ".1.3.6.1.2.1.4.22.1", Type: gosnmp.OctetString, Value: []byte(bigValue)},
				}}, nil
			}
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
				{Name: oids[0], Type: gosnmp.EndOfMibView},
				{Name: oids[1], Type: gosnmp.EndOfMibView},
			}}, nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:          "split",
		DeviceId:       "dev-1",
		MaxResultBytes: 16 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1.2.1.2.2.1", ".1.3.6.1.2.1.4.22"},
		}},
	}, out)

	if len(out.items) != 2 {
		t.Fatalf("queued %d results, want 2 split frames", len(out.items))
	}
	first := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	second := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)

	if first.Sequence != 1 || second.Sequence != 2 {
		t.Fatalf("sequences = %d, %d; want 1, 2", first.Sequence, second.Sequence)
	}
	if first.Final {
		t.Fatal("first frame marked final")
	}
	if !second.Final {
		t.Fatal("last frame not marked final")
	}
	if first.JobId != "split" || second.JobId != "split" {
		t.Fatalf("frames lost job_id: %q, %q", first.JobId, second.JobId)
	}
	if len(first.OidValues)+len(second.OidValues) != 2 {
		t.Fatalf("frames carry %d values total, want 2", len(first.OidValues)+len(second.OidValues))
	}
	// Each frame names only the completed roots it actually carries, so a
	// lost frame cannot claim a root whose bucket never arrived.
	if len(first.CompletedRoots) != 1 || first.CompletedRoots[0] != "1.3.6.1.2.1.2.2.1" {
		t.Fatalf("frame 1 completed_roots = %v, want [1.3.6.1.2.1.2.2.1]", first.CompletedRoots)
	}
	if len(second.CompletedRoots) != 1 || second.CompletedRoots[0] != "1.3.6.1.2.1.4.22" {
		t.Fatalf("frame 2 completed_roots = %v, want [1.3.6.1.2.1.4.22]", second.CompletedRoots)
	}
}

// TestSnmpResultTruncatesOversizedRoot packs a single root larger than the
// whole bound and asserts it is truncated and flagged rather than dropped.
func TestSnmpResultTruncatesOversizedRoot(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	oversized := make([]gosnmp.SnmpPDU, 20)
	for i := range oversized {
		oversized[i] = gosnmp.SnmpPDU{
			Name:  fmt.Sprintf(".1.3.6.1.2.1.2.2.1.%d", i+1),
			Type:  gosnmp.OctetString,
			Value: []byte(strings.Repeat("y", 1000)),
		}
	}
	mock := &mockSnmpQuerier{
		getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
			".1.3.6.1.2.1.2.2.1": {Variables: oversized},
		}),
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:          "truncate",
		DeviceId:       "dev-1",
		MaxResultBytes: 16 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1.2.1.2.2.1"},
		}},
	}, out)

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if len(result.OidValues) == 0 || len(result.OidValues) >= 20 {
		t.Fatalf("truncated frame carries %d values, want a nonzero subset of 20", len(result.OidValues))
	}
	if len(result.TruncatedRoots) != 1 || result.TruncatedRoots[0] != "1.3.6.1.2.1.2.2.1" {
		t.Fatalf("truncated_roots = %v, want [1.3.6.1.2.1.2.2.1]", result.TruncatedRoots)
	}
	if !result.Final {
		t.Fatal("single truncated frame not marked final")
	}
}

// TestExecuteSnmpJobCancelInsideGetBatch cancels the job context while a GET
// batch is in flight and asserts the next batch check stops the job with a
// partial result.
func TestExecuteSnmpJobCancelInsideGetBatch(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	getCalls := 0
	mock := &mockSnmpQuerier{
		getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
			getCalls++
			cancel()
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
				Name:  oids[0],
				Type:  gosnmp.OctetString,
				Value: []byte("v"),
			}}}, nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	// More than one batch (snmpMaxOIDsPerGet) so the loop re-checks ctx.
	oids := make([]string, 0, snmpMaxOIDsPerGet+1)
	for i := 0; i < snmpMaxOIDsPerGet+1; i++ {
		oids = append(oids, fmt.Sprintf("1.3.6.1.2.1.1.%d.0", i+1))
	}

	out := newResultQueue(8)
	executeSnmpJob(ctx, &pb.AgentJob{
		JobId:      "get-cancel",
		DeviceId:   "dev-1",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries:    []*pb.SnmpQuery{{QueryType: pb.QueryType_GET, Oids: oids}},
	}, out)

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if !result.Partial {
		t.Fatal("job cancelled inside a GET batch did not mark its result partial")
	}
	if getCalls != 1 {
		t.Fatalf("GET ran %d batches after cancellation, want 1", getCalls)
	}
}

// TestExecuteSnmpJobCancelInsideWalkLoop cancels during the first walk root
// and asserts the second root is never walked.
func TestExecuteSnmpJobCancelInsideWalkLoop(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	walkRequests := 0
	mock := &mockSnmpQuerier{
		getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
			walkRequests++
			cancel()
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{
				Name:  oids[0] + ".1",
				Type:  gosnmp.OctetString,
				Value: []byte("v"),
			}}}, nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	executeSnmpJob(ctx, &pb.AgentJob{
		JobId:      "partial",
		DeviceId:   "dev-1",
		SnmpDevice: &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{
			{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.2.1"}},
			{QueryType: pb.QueryType_WALK, Oids: []string{".1.3.6.1.2.1.4.22"}},
		},
	}, out)

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if !result.Partial {
		t.Fatal("job cancelled inside the walk loop did not mark its result partial")
	}
	if walkRequests != 1 || len(mock.bulkRequests) != 1 {
		t.Fatalf("walk issued %d requests across %d roots after cancellation, want one request in one root", walkRequests, len(mock.bulkRequests))
	}
}

// TestSnmpResultTruncatesGetBatch packs a GET-only result larger than the
// bound and asserts the shared GET bucket is flagged by sentinel instead of
// silently dropping values.
func TestSnmpResultTruncatesGetBatch(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	mock := &mockSnmpQuerier{
		getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
			var pdus []gosnmp.SnmpPDU
			for _, oid := range oids {
				pdus = append(pdus, gosnmp.SnmpPDU{
					Name:  oid,
					Type:  gosnmp.OctetString,
					Value: []byte(strings.Repeat("g", 2000)),
				})
			}
			return &gosnmp.SnmpPacket{Variables: pdus}, nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	var oids []string
	for i := 0; i < 10; i++ {
		oids = append(oids, fmt.Sprintf("1.3.6.1.4.1.9999.%d", i))
	}

	out := newResultQueue(8)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:          "get-truncate",
		DeviceId:       "dev-1",
		MaxResultBytes: 8 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries:        []*pb.SnmpQuery{{QueryType: pb.QueryType_GET, Oids: oids}},
	}, out)

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if len(result.TruncatedRoots) != 1 || result.TruncatedRoots[0] != getBucketTruncatedLabel {
		t.Fatalf("truncated_roots = %v, want [%s]", result.TruncatedRoots, getBucketTruncatedLabel)
	}
	if len(result.OidValues) == 0 || len(result.OidValues) >= 10 {
		t.Fatalf("truncated GET frame carries %d values, want a nonzero subset of 10", len(result.OidValues))
	}
}

// TestSnmpResultTinyBound exercises the decoded-size floor: a max_result_bytes
// so small the computed bound goes negative still produces a frame.
func TestSnmpResultTinyBound(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	mock := &mockSnmpQuerier{
		getBulkFunc: bulkTable(map[string]*gosnmp.SnmpPacket{
			".1.3.6.1.2.1.2.2.1": {Variables: []gosnmp.SnmpPDU{{
				Name:  ".1.3.6.1.2.1.2.2.1.1",
				Type:  gosnmp.OctetString,
				Value: []byte("v"),
			}}},
		}),
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:          "tiny-bound",
		DeviceId:       "dev-1",
		MaxResultBytes: 1,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1.2.1.2.2.1"},
		}},
	}, out)

	result := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	// The 1024-byte decoded floor keeps the single small value: the frame
	// ships complete rather than truncating to nothing.
	if len(result.OidValues) != 1 {
		t.Fatalf("frame carries %d values, want the floor to fit 1", len(result.OidValues))
	}
	if len(result.TruncatedRoots) != 0 {
		t.Fatalf("truncated_roots = %v, want none under the floor", result.TruncatedRoots)
	}
	if !result.Final {
		t.Fatal("single frame under a tiny bound not marked final")
	}
}

// TestSnmpResultTruncatedRootAfterPackedFrame covers the flush before an
// oversized bucket: a small completed root packs a frame, then a root larger
// than the bound forces that frame out before the truncated one.
func TestSnmpResultTruncatedRootAfterPackedFrame(t *testing.T) {
	orig := snmpDial
	defer func() { snmpDial = orig }()

	// The second root's 20 oversized varbinds ship in one GETBULK response.
	oversized := make([]gosnmp.SnmpPDU, 20)
	for i := range oversized {
		oversized[i] = gosnmp.SnmpPDU{
			Name:  fmt.Sprintf(".1.3.6.1.2.1.4.22.%d", i+1),
			Type:  gosnmp.OctetString,
			Value: []byte(strings.Repeat("z", 1000)),
		}
	}
	// B1 packs both roots into one GETBULK. Bindings interleave by requested
	// root: the small subtree ends immediately, the oversized subtree answers
	// 20 rows, and the final round ends both.
	vars := []gosnmp.SnmpPDU{{
		Name: ".1.3.6.1.2.1.2.2.1.1", Type: gosnmp.OctetString, Value: []byte("small"),
	}}
	for i := 1; i <= 20; i++ {
		vars = append(vars, oversized[i-1])
		if i < 20 {
			vars = append(vars, gosnmp.SnmpPDU{
				Name: ".1.3.6.1.2.1.2.2.1.1", Type: gosnmp.EndOfMibView,
			})
		} else {
			vars = append(vars, gosnmp.SnmpPDU{
				Name: ".1.3.6.1.2.1.2.2.1.1", Type: gosnmp.EndOfMibView,
			})
		}
	}
	vars = append(vars,
		gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.1", Type: gosnmp.EndOfMibView},
		gosnmp.SnmpPDU{Name: oversized[19].Name, Type: gosnmp.EndOfMibView},
	)
	mock := &mockSnmpQuerier{
		getBulkFunc: func([]string, uint8, uint32) (*gosnmp.SnmpPacket, error) {
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		},
	}
	snmpDial = func(_ context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		return mock, func() {}, nil
	}

	out := newResultQueue(8)
	executeSnmpJob(context.Background(), &pb.AgentJob{
		JobId:          "packed-then-truncated",
		DeviceId:       "dev-1",
		MaxResultBytes: 16 * 1024,
		SnmpDevice:     &pb.SnmpDevice{Ip: "10.0.0.1"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_WALK,
			Oids:      []string{".1.3.6.1.2.1.2.2.1", ".1.3.6.1.2.1.4.22"},
		}},
	}, out)

	if len(out.items) != 2 {
		t.Fatalf("queued %d results, want a packed frame plus the truncated one", len(out.items))
	}
	first := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	second := decodeQueuedResult[*pb.SnmpResult](t, <-out.items)
	if len(first.OidValues) != 1 {
		t.Fatalf("first frame carries %d values, want the small root's 1", len(first.OidValues))
	}
	if len(second.TruncatedRoots) != 1 || second.TruncatedRoots[0] != "1.3.6.1.2.1.4.22" {
		t.Fatalf("truncated_roots = %v, want [1.3.6.1.2.1.4.22]", second.TruncatedRoots)
	}
}

func TestSnmpOIDCompare(t *testing.T) {
	if got := snmpOIDCompare(".1.3.6.1.2.1.1.1", ".1.3.6.1.2.1.1.2"); got != -1 {
		t.Fatalf("snmpOIDCompare(less) = %d, want -1", got)
	}
	if got := snmpOIDCompare(".1.3.6.1.2.1.1.2", ".1.3.6.1.2.1.1.1"); got != 1 {
		t.Fatalf("snmpOIDCompare(greater) = %d, want 1", got)
	}
	// Distinct map keys can still be the same OID when one carries a
	// leading dot; the truncation sort must treat them as equal.
	if got := snmpOIDCompare(".1.3.6.1.2.1.1.1", "1.3.6.1.2.1.1.1"); got != 0 {
		t.Fatalf("snmpOIDCompare(dot-variant equal) = %d, want 0", got)
	}
}

func TestExecuteSnmpJobCachedObservationTracksDeadlineAndRTT(t *testing.T) {
	const deviceID = "snmp-mutation-cached-observation"
	job := &pb.AgentJob{
		JobId: deviceID, DeviceId: deviceID, DeadlineMs: 2_000,
		SnmpDevice: &pb.SnmpDevice{Ip: "127.0.0.1", Port: 161, Version: "2c", Community: "public"},
		Queries: []*pb.SnmpQuery{{
			QueryType: pb.QueryType_GET,
			Oids:      []string{".1.3.6.1.2.1.1.1.0"},
		}},
	}
	state := defaultSNMPEngine.state(job)
	mock := &mockSnmpQuerier{getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{intVar(oids[0], 1)}}, nil
	}}
	originalDial := snmpDial
	var deadlineRemaining time.Duration
	snmpDial = func(ctx context.Context, _ *pb.AgentJob) (snmpQuerier, func(), error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("job context has no deadline")
		} else {
			deadlineRemaining = time.Until(deadline)
		}
		return &rateLimitedQuerier{ctx: ctx, q: mock, cached: true}, func() {}, nil
	}
	t.Cleanup(func() { snmpDial = originalDial })

	executeSnmpJob(context.Background(), job, testQueue())
	if deadlineRemaining < 1900*time.Millisecond || deadlineRemaining > 2*time.Second {
		t.Fatalf("job deadline remaining = %v, want about 2s", deadlineRemaining)
	}
	state.mu.Lock()
	rtt := state.rtt
	state.mu.Unlock()
	if rtt <= 0 {
		t.Fatalf("successful cached GET did not update RTT: %v", rtt)
	}
}

func TestSnmpGetErrorLogsBatchWithoutLeadingSeparator(t *testing.T) {
	logs := agtCaptureLogs(t)
	_ = snmpGetError([]string{"1.3.6.1.2", "1.3.6.1.3"}, time.Second, errors.New("timeout"))
	if !logs.has("batch=1.3.6.1.2, 1.3.6.1.3") {
		t.Fatalf("SNMP batch log missing the canonical list\n%s", logs.dump())
	}
	if logs.has("batch=, 1.3.6.1.2") {
		t.Fatalf("SNMP batch log has a leading separator\n%s", logs.dump())
	}
}

func TestRootListsReserveHandlesSharedAndNamedBuckets(t *testing.T) {
	shared := rootListsReserve([]snmpResultBucket{{label: ""}})
	if shared != repeatedStringSize(getBucketTruncatedLabel) {
		t.Fatalf("shared GET reserve = %d, want one sentinel %d", shared, repeatedStringSize(getBucketTruncatedLabel))
	}
	const root = "1.3.6.1.2.1"
	named := rootListsReserve([]snmpResultBucket{{label: root}})
	if named != 2*repeatedStringSize(root) {
		t.Fatalf("named root reserve = %d, want complete plus truncated metadata %d", named, 2*repeatedStringSize(root))
	}
}

func TestNewSnmpConnPortBoundaries(t *testing.T) {
	ctx := context.Background()
	conn, err := newSnmpConn(ctx, &pb.SnmpDevice{Ip: "127.0.0.1", Port: 65535})
	if err != nil || conn.Port != 65535 {
		t.Fatalf("maximum port connection = %v, %v", conn, err)
	}
	if _, err := newSnmpConn(ctx, &pb.SnmpDevice{Ip: "127.0.0.1", Port: 65536}); err == nil {
		t.Fatal("port above uint16 range was accepted")
	}
}

func TestSNMPOctetEntrySizeMatchesProtobufWireSize(t *testing.T) {
	for _, keyLength := range []int{1, 127, 128} {
		for _, valueLength := range []int{0, 1, 127, 128, 16383, 16384} {
			key := strings.Repeat("k", keyLength)
			value := bytes.Repeat([]byte{0xa5}, valueLength)
			got := octetEntrySize(key, value)
			want := int64(proto.Size(&pb.SnmpResult{
				OidOctets: map[string][]byte{key: value},
			}))
			if got != want {
				t.Errorf("octetEntrySize(%d,%d) = %d, proto.Size = %d",
					keyLength, valueLength, got, want)
			}
		}
	}
}

func TestSnmpSilentProbeSkipBoundary(t *testing.T) {
	job := &pb.AgentJob{DeviceId: "snmp-mutation-skip-boundary"}
	publishReachability(job.DeviceId, nil, false)
	t.Cleanup(func() {
		reachabilityMu.Lock()
		delete(reachByDevice, job.DeviceId)
		reachabilityMu.Unlock()
	})

	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.markSilent(false)
	for i := 0; i < snmpSilentMaxSkips; i++ {
		if state.silentProbeDue(job) {
			t.Fatalf("probe was due on suppressed tick %d, want exactly %d skips", i+1, snmpSilentMaxSkips)
		}
	}
	if !state.silentProbeDue(job) {
		t.Fatal("unreachable ping hint suppressed more than the configured number of ticks")
	}
}

func TestSnmpRequestTimeoutUsesMeasuredRTT(t *testing.T) {
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.rtt = 100 * time.Millisecond
	if got, want := state.requestTimeout(), 400*time.Millisecond; got != want {
		t.Fatalf("requestTimeout with 100ms RTT = %v, want %v", got, want)
	}
}

func TestSNMPAdaptiveStateAtHardCeilings(t *testing.T) {
	getState := newSNMPDeviceState(defaultSNMPDevicePDURate)
	getState.getBatchSize = snmpMaxOIDsPerGet
	getState.noteGetBatchOK()
	if getState.getCleanBatches != 0 || getState.getSize() != snmpMaxOIDsPerGet {
		t.Fatalf("GET recovery at its hard ceiling changed state: size=%d clean=%d",
			getState.getSize(), getState.getCleanBatches)
	}

	bulkState := newSNMPDeviceState(defaultSNMPDevicePDURate)
	bulkState.bulkMaxRepetition = 64
	bulkState.bulkCleanReplies = snmpAdaptiveRecoverAfter - 1
	if got := bulkState.noteBulkFull(); got != 64 {
		t.Fatalf("bulk repetitions at hard ceiling = %d, want 64", got)
	}
	if bulkState.bulkCleanReplies != snmpAdaptiveRecoverAfter {
		t.Fatalf("full reply counter at hard ceiling = %d, want %d without a growth step",
			bulkState.bulkCleanReplies, snmpAdaptiveRecoverAfter)
	}
}

func TestSnmpGetRecoveryThresholdAndStep(t *testing.T) {
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.getBatchSize = 4
	state.getFailCeiling = 12
	state.getFailAt = time.Now()

	for i := 1; i < snmpAdaptiveRecoverAfter; i++ {
		state.noteGetBatchOK()
		if got := state.getSize(); got != 4 {
			t.Fatalf("GET size grew to %d after only %d clean batches", got, i)
		}
	}
	state.noteGetBatchOK()
	// The fresh failure at 12 caps growth at 11; four grows halfway to 7.
	if got := state.getSize(); got != 7 {
		t.Fatalf("GET size after the recovery threshold = %d, want exact halfway step 7", got)
	}
	if state.getCleanBatches != 0 {
		t.Fatalf("clean-batch counter = %d after growth, want reset to zero", state.getCleanBatches)
	}
}

func TestSnmpGetCeilingBoundaries(t *testing.T) {
	t.Run("single OID failure does not impose a zero ceiling", func(t *testing.T) {
		state := newSNMPDeviceState(defaultSNMPDevicePDURate)
		state.getFailCeiling = 1
		state.getFailAt = time.Now()
		if got := state.getCeilingAtLocked(state.getFailAt); got != snmpMaxOIDsPerGet {
			t.Fatalf("ceiling after a one-OID failure = %d, want default %d", got, snmpMaxOIDsPerGet)
		}
	})

	t.Run("failure expires exactly at the TTL", func(t *testing.T) {
		state := newSNMPDeviceState(defaultSNMPDevicePDURate)
		state.getFailCeiling = 12
		state.getFailAt = time.Unix(1_000, 0)
		now := state.getFailAt.Add(snmpAdaptiveCeilingTTL)
		if got := state.getCeilingAtLocked(now); got != snmpMaxOIDsPerGet {
			t.Fatalf("ceiling exactly at failure TTL = %d, want default %d", got, snmpMaxOIDsPerGet)
		}
	})
}

func TestSnmpBulkRecoveryThresholdAndCeilingExpiry(t *testing.T) {
	t.Run("one full reply does not grow", func(t *testing.T) {
		state := newSNMPDeviceState(defaultSNMPDevicePDURate)
		state.bulkMaxRepetition = 4
		state.bulkFailCeiling = 12
		state.bulkFailAt = time.Now()
		if got := state.noteBulkFull(); got != 4 {
			t.Fatalf("repetitions after one full reply = %d, want 4 until the recovery threshold", got)
		}
	})

	t.Run("failure expires exactly at the TTL", func(t *testing.T) {
		state := newSNMPDeviceState(defaultSNMPDevicePDURate)
		state.bulkFailCeiling = 12
		state.bulkFailAt = time.Unix(1_000, 0)
		now := state.bulkFailAt.Add(snmpAdaptiveCeilingTTL)
		if got := state.bulkCeilingAtLocked(now, 64); got != 64 {
			t.Fatalf("bulk ceiling exactly at failure TTL = %d, want hard ceiling 64", got)
		}
	})
}

func TestSnmpTimeThresholds(t *testing.T) {
	now := time.Unix(2_000, 0)

	entry := deviceReachability{reachable: false, at: now.Add(-snmpPingHintMaxAge)}
	if reachabilityBlocksProbe(entry, now) {
		t.Fatal("ping hint still blocks a probe exactly at its maximum age")
	}
	entry.at = now.Add(-snmpPingHintMaxAge + time.Nanosecond)
	if !reachabilityBlocksProbe(entry, now) {
		t.Fatal("fresh unreachable ping hint must block a silent-device probe")
	}

	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.lastSeen = now.Add(-snmpDeviceStateIdleTTL)
	if !state.evictable(now, snmpDeviceStateIdleTTL) {
		t.Fatal("device state is not evictable exactly at its idle TTL")
	}
	if !snmpSessionExpired(now.Add(-snmpSessionIdleTimeout), now) {
		t.Fatal("cached session is not expired exactly at its idle timeout")
	}
}

func TestSnmpDialLegacyZeroesUseDefaults(t *testing.T) {
	state := newSNMPDeviceState(1000)
	t.Cleanup(func() { state.closeIdle(time.Now(), true) })
	job := &pb.AgentJob{SnmpDevice: &pb.SnmpDevice{
		Ip: "127.0.0.1", Port: snwTFreeUDPPort(t), Version: "2c", Community: "public",
	}}

	querier, release, err := state.dial(context.Background(), job)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer release()
	conn := querier.(*rateLimitedQuerier).q.(*gosnmp.GoSNMP)
	if conn.Timeout != defaultSNMPRequestTimeout {
		t.Errorf("legacy zero timeout produced %v, want default %v", conn.Timeout, defaultSNMPRequestTimeout)
	}
	if conn.Retries != defaultSNMPRetries {
		t.Errorf("legacy zero retries produced %d, want default %d", conn.Retries, defaultSNMPRetries)
	}
}

func TestSnmpSuccessfulExchangeMarksResponseAndRTT(t *testing.T) {
	observation := &snmpObservation{}
	observation.observe(time.Millisecond, nil)
	if !observation.responded {
		t.Fatal("successful exchange did not mark the job as having received a response")
	}

	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	jobObservation := &snmpObservation{}
	querier := &snmpJobQuerier{state: state, observation: jobObservation}
	querier.observe(time.Now().Add(-100*time.Millisecond), nil)
	if !jobObservation.responded {
		t.Fatal("job querier did not publish its successful response")
	}
	if state.rtt <= 0 {
		t.Fatalf("successful exchange RTT = %v, want a positive sample", state.rtt)
	}
}

func TestSnmpDurationAccounting(t *testing.T) {
	states := []*snmpWalkRootState{{duration: 2 * time.Second}, {duration: 4 * time.Second}}
	scaleDurations(states, 12*time.Second, 6*time.Second)
	if states[0].duration != 4*time.Second || states[1].duration != 8*time.Second {
		t.Fatalf("scaled durations = %v, %v; want 4s, 8s", states[0].duration, states[1].duration)
	}
	if got := batchDuration(12*time.Second, 3); got != 4*time.Second {
		t.Fatalf("batchDuration(12s, 3) = %v, want 4s", got)
	}
}

func TestSnmpResolveExactRootsExactBatchEnd(t *testing.T) {
	root := ".1.3.6.1.2.700.0"
	state := newSnmpWalkRootState(root)
	mock := &mockSnmpQuerier{getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{intVar(oids[0], 7)}}, nil
	}}

	resolveExactRoots(mock, nil, []*snmpWalkRootState{state})
	if len(mock.getRequests) != 1 || mock.getRequests[0] != root {
		t.Fatalf("exact-root GETs = %v, want only %s", mock.getRequests, root)
	}
	if state.err != nil || state.values[root[1:]] != "7" {
		t.Fatalf("exact-root state = error %v, values %v", state.err, state.values)
	}
}

func TestSnmpWalkDoesNotHandoffOrdinaryNestedRow(t *testing.T) {
	const outer = ".1.3.6.1.2"
	const inner = ".1.3.6.1.2.1"
	script := &multiBulkScript{packets: []*gosnmp.SnmpPacket{
		{Variables: []gosnmp.SnmpPDU{intVar(inner+".1", 1), endVar(inner + ".1")}},
		{Variables: []gosnmp.SnmpPDU{endVar(outer)}},
	}}
	mock := &mockSnmpQuerier{getBulkFunc: script.bulk}

	buckets, errs := snmpWalkRoots(context.Background(), mock, []string{outer, inner}, false, nil)
	for _, rootErr := range errs {
		if rootErr.err != nil {
			t.Fatalf("root %s failed: %v", rootErr.root, rootErr.err)
		}
	}
	if got := buckets[0].values[(inner + ".1")[1:]]; got != "1" {
		t.Fatalf("outer root did not retain its ordinary nested row: %v", buckets[0].values)
	}
	if len(buckets[1].values) != 0 {
		t.Fatalf("inner root received a duplicate from the outer root's own slot: %v", buckets[1].values)
	}
}

func TestSnmpWalkReplyBoundaries(t *testing.T) {
	const a = ".1.3.6.1.2.710"
	const b = ".1.3.6.1.2.711"

	t.Run("one row per root keeps the shared walk", func(t *testing.T) {
		script := &multiBulkScript{packets: []*gosnmp.SnmpPacket{
			{Variables: []gosnmp.SnmpPDU{intVar(a+".1", 1), intVar(b+".1", 2)}},
			{Variables: []gosnmp.SnmpPDU{endVar(a + ".1"), endVar(b + ".1")}},
		}}
		mock := &mockSnmpQuerier{getBulkFunc: script.bulk}
		_, errs := snmpWalkRoots(context.Background(), mock, []string{a, b}, false, nil)
		for _, rootErr := range errs {
			if rootErr.err != nil {
				t.Fatalf("root %s failed: %v", rootErr.root, rootErr.err)
			}
		}
		want := [][]string{{a, b}, {a + ".1", b + ".1"}}
		if !reflect.DeepEqual(script.requests, want) {
			t.Fatalf("GETBULK requests = %v, want shared follow-up %v", script.requests, want)
		}
	})

	t.Run("short reply requeues both surviving roots separately", func(t *testing.T) {
		script := &multiBulkScript{packets: []*gosnmp.SnmpPacket{
			{Variables: []gosnmp.SnmpPDU{intVar(a+".1", 1)}},
			{Variables: []gosnmp.SnmpPDU{endVar(a + ".1")}},
			{Variables: []gosnmp.SnmpPDU{endVar(b)}},
		}}
		mock := &mockSnmpQuerier{getBulkFunc: script.bulk}
		buckets, errs := snmpWalkRoots(context.Background(), mock, []string{a, b}, false, nil)
		for _, rootErr := range errs {
			if rootErr.err != nil {
				t.Fatalf("root %s failed: %v", rootErr.root, rootErr.err)
			}
		}
		if !buckets[0].completed || !buckets[1].completed {
			t.Fatal("both roots must complete after a short reply is retried")
		}
		want := [][]string{{a, b}, {a + ".1"}, {b}}
		if !reflect.DeepEqual(script.requests, want) {
			t.Fatalf("GETBULK requests = %v, want split retry %v", script.requests, want)
		}
	})
}

func TestSnmpWalkV1StopsAfterRootError(t *testing.T) {
	const a = ".1.3.6.1.2.720"
	const b = ".1.3.6.1.2.721"
	mock := &mockSnmpQuerier{nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
		return nil, errors.New("request timeout")
	}}

	buckets, errs := snmpWalkRootsV1(context.Background(), mock, []string{a, b}, nil)
	if len(buckets) != 1 || len(errs) != 1 || len(mock.nextRequests) != 1 {
		t.Fatalf("after first root error: buckets %d, errors %d, requests %v; want one of each", len(buckets), len(errs), mock.nextRequests)
	}
	if errs[0].err == nil || !errs[0].noResponse {
		t.Fatalf("first root error = %+v, want a no-response transport error", errs[0])
	}
}

func TestSnmpGetSuccessAdvancesAdaptation(t *testing.T) {
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.getBatchSize = 4
	state.getCleanBatches = snmpAdaptiveRecoverAfter - 1
	state.getFailCeiling = 12
	state.getFailAt = time.Now()
	oids := []string{"1.3.6.1.4.1.730.1", "1.3.6.1.4.1.730.2", "1.3.6.1.4.1.730.3", "1.3.6.1.4.1.730.4"}
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		vars := make([]gosnmp.SnmpPDU, len(batch))
		for i, oid := range batch {
			vars[i] = intVar("."+oid, i+1)
		}
		return &gosnmp.SnmpPacket{Variables: vars}, nil
	}}

	values := make(map[string]string)
	absent, err := snmpGetWithRecovery(context.Background(), mock, &pb.SnmpDevice{}, state, oids, values)
	if err != nil || absent != 0 || len(values) != 4 {
		t.Fatalf("successful GET = absent %d, error %v, values %v", absent, err, values)
	}
	if got := state.getSize(); got != 7 {
		t.Fatalf("successful fourth clean batch left GET size %d, want 7", got)
	}
}

func TestSnmpGetTimeoutWithoutObserverDoesNotRecover(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.731.1", "1.3.6.1.4.1.731.2"}
	mock := &mockSnmpQuerier{getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
		return nil, errors.New("request timeout")
	}}

	absent, err := snmpGetWithRecovery(context.Background(), mock, &pb.SnmpDevice{}, newSNMPDeviceState(defaultSNMPDevicePDURate), oids, make(map[string]string))
	if err == nil || absent != 0 {
		t.Fatalf("plain connection timeout = absent %d, error %v", absent, err)
	}
	if len(mock.getRequests) != len(oids) {
		t.Fatalf("plain connection issued recovery requests without response history: %v", mock.getRequests)
	}
}

func TestSnmpNoSuchNameDoesNotSetTooBigCeiling(t *testing.T) {
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	initialSize := state.getSize()
	oids := []string{"1.3.6.1.4.1.733.1", "1.3.6.1.4.1.733.2"}
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		if len(batch) == 2 {
			return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName}, nil
		}
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{intVar("."+batch[0], 1)}}, nil
	}}
	absent, err := snmpGetIntoOctets(mock, &pb.SnmpDevice{Version: "2c"}, state, oids, make(map[string]string), nil)
	if err != nil || absent != 0 {
		t.Fatalf("GET recovery = absent %d, error %v", absent, err)
	}
	if state.getFailCeiling != 0 {
		t.Fatalf("noSuchName imposed a TooBig ceiling of %d", state.getFailCeiling)
	}
	if got := state.getSize(); got != initialSize {
		t.Fatalf("GET size after noSuchName = %d, want unchanged %d", got, initialSize)
	}
}
func TestSnmpGetRecoveryPreservesPartialAbsentOnLowError(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.732.1", "1.3.6.1.4.1.732.2", "1.3.6.1.4.1.732.3", "1.3.6.1.4.1.732.4"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		calls++
		switch calls {
		case 1:
			return nil, errors.New("request timeout")
		case 2:
			return &gosnmp.SnmpPacket{Error: gosnmp.TooBig}, nil
		case 3:
			return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: "." + batch[0], Type: gosnmp.NoSuchObject}}}, nil
		case 4:
			cancel()
			return nil, errors.New("request timeout")
		default:
			t.Fatalf("unexpected GET %d for %v", calls, batch)
			return nil, errors.New("unexpected GET")
		}
	}}
	conn := &snmpJobQuerier{q: mock, state: newSNMPDeviceState(defaultSNMPDevicePDURate), observation: &snmpObservation{responded: true}}

	absent, err := snmpGetWithRecovery(ctx, conn, &pb.SnmpDevice{}, conn.state, oids, make(map[string]string))
	if err == nil {
		t.Fatal("recovery unexpectedly succeeded after the low half's transport error")
	}
	if absent != 1 {
		t.Fatalf("absent count after low-half error = %d, want the one answered absent OID", absent)
	}
	if calls != 4 {
		t.Fatalf("GET calls = %d, want outer batch, split low batch, and its two singleton requests", calls)
	}
}

func TestSnmpErrorStatusBisectionCountsBothAbsentHalves(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.737.1", "1.3.6.1.4.1.737.2", "1.3.6.1.4.1.737.3", "1.3.6.1.4.1.737.4"}
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		if len(batch) == 4 {
			return &gosnmp.SnmpPacket{Error: gosnmp.GenErr, ErrorIndex: 1}, nil
		}
		vars := make([]gosnmp.SnmpPDU, len(batch))
		for i, oid := range batch {
			vars[i] = gosnmp.SnmpPDU{Name: "." + oid, Type: gosnmp.NoSuchObject}
		}
		return &gosnmp.SnmpPacket{Variables: vars}, nil
	}}
	values := make(map[string]string)
	absent, err := snmpGetIntoOctets(mock, &pb.SnmpDevice{}, newSNMPDeviceState(defaultSNMPDevicePDURate), oids, values, nil)
	if err != nil || absent != 4 || len(values) != 4 {
		t.Fatalf("error-status recovery = absent %d, values %d, error %v; want four accounted absences", absent, len(values), err)
	}
}
func TestSnmpResolveExactRootsIssuesNoEmptyBatch(t *testing.T) {
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.getBatchSize = 1
	calls := 0
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		calls++
		if len(batch) == 0 {
			t.Fatal("exact-root resolution issued an empty GET")
		}
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: batch[0], Type: gosnmp.NoSuchObject}}}, nil
	}}
	resolveExactRoots(mock, state, []*snmpWalkRootState{newSnmpWalkRootState("1.3.6.1.4.1.740")})
	if calls != 1 {
		t.Fatalf("exact-root GET calls = %d, want 1", calls)
	}
}

func TestSnmpRecoveryRecordsFailureCeiling(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.741.1", "1.3.6.1.4.1.741.2", "1.3.6.1.4.1.741.3", "1.3.6.1.4.1.741.4"}
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		if len(batch) == 4 {
			return nil, errors.New("request timeout")
		}
		vars := make([]gosnmp.SnmpPDU, len(batch))
		for i, oid := range batch {
			vars[i] = intVar("."+oid, i+1)
		}
		return &gosnmp.SnmpPacket{Variables: vars}, nil
	}}
	conn := &snmpJobQuerier{q: mock, state: state, observation: &snmpObservation{responded: true}}
	if _, err := snmpGetWithRecovery(context.Background(), conn, &pb.SnmpDevice{}, state, oids, make(map[string]string)); err != nil {
		t.Fatalf("recovery failed: %v", err)
	}
	if state.getFailCeiling != len(oids) {
		t.Fatalf("failure ceiling = %d, want the timed-out batch size %d", state.getFailCeiling, len(oids))
	}
}

func TestSnmpWalkScalesRootDurationsToQueryElapsed(t *testing.T) {
	const root = ".1.3.6.1.4.1.742"
	const rows = 200_000
	vars := make([]gosnmp.SnmpPDU, rows)
	for i := range vars {
		vars[i] = gosnmp.SnmpPDU{Name: root + "." + strconv.Itoa(i+1), Type: gosnmp.Integer, Value: i}
	}
	first := true
	mock := &mockSnmpQuerier{getBulkFunc: func(oids []string, _ uint8, _ uint32) (*gosnmp.SnmpPacket, error) {
		if first {
			first = false
			return &gosnmp.SnmpPacket{Variables: vars}, nil
		}
		return endOfMibViewPacket(oids[0]), nil
	}}
	buckets, errs := snmpWalkRoots(context.Background(), mock, []string{root}, false, nil)
	if len(buckets) != 1 || len(errs) != 1 || errs[0].err != nil {
		t.Fatalf("walk = %d buckets, %d errors (%v)", len(buckets), len(errs), errs)
	}
	if diff := errs[0].elapsed - buckets[0].duration; diff < 0 || diff > time.Microsecond {
		t.Fatalf("root duration %v vs query elapsed %v: durations must be scaled to the wall time", buckets[0].duration, errs[0].elapsed)
	}
}

func TestSnmpLastErrorIndexSplitsErrorStatusBatch(t *testing.T) {
	calls := 0
	oids := []string{"1.3.6.1.4.1.736.1", "1.3.6.1.4.1.736.2"}
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		calls++
		if len(batch) == 2 {
			return &gosnmp.SnmpPacket{Error: gosnmp.GenErr, ErrorIndex: 2}, nil
		}
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{intVar("."+batch[0], 1)}}, nil
	}}
	absent, err := snmpGetIntoOctets(mock, &pb.SnmpDevice{}, newSNMPDeviceState(defaultSNMPDevicePDURate), oids, make(map[string]string), nil)
	if err != nil || absent != 0 {
		t.Fatalf("GET recovery = absent %d, error %v", absent, err)
	}
	if calls != 3 {
		t.Fatalf("valid last error index made %d requests, want batch plus both halves", calls)
	}
}
func TestSnmpZeroErrorIndexDoesNotSplitBatch(t *testing.T) {
	calls := 0
	mock := &mockSnmpQuerier{getFunc: func([]string) (*gosnmp.SnmpPacket, error) {
		calls++
		return &gosnmp.SnmpPacket{Error: gosnmp.GenErr}, nil
	}}
	_, err := snmpGetIntoOctets(mock, &pb.SnmpDevice{}, newSNMPDeviceState(defaultSNMPDevicePDURate),
		[]string{"1.3.6.1.4.1.735.1", "1.3.6.1.4.1.735.2"}, make(map[string]string), nil)
	if err == nil {
		t.Fatal("zero error index unexpectedly recovered")
	}
	if calls != 1 {
		t.Fatalf("zero error index caused %d requests, want one unsplit batch", calls)
	}
}
func TestSnmpTooBigSizeUpdatesRequireBothHalves(t *testing.T) {
	for _, failedHalf := range []string{"low", "high"} {
		t.Run(failedHalf, func(t *testing.T) {
			state := newSNMPDeviceState(defaultSNMPDevicePDURate)
			initialSize := state.getSize()
			oids := []string{"1.3.6.1.4.1.734.1", "1.3.6.1.4.1.734.2", "1.3.6.1.4.1.734.3", "1.3.6.1.4.1.734.4"}
			mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
				if len(batch) == 4 {
					return &gosnmp.SnmpPacket{Error: gosnmp.TooBig}, nil
				}
				if (failedHalf == "low" && batch[0] == oids[0]) || (failedHalf == "high" && batch[0] == oids[2]) {
					return nil, errors.New("half failed")
				}
				vars := make([]gosnmp.SnmpPDU, len(batch))
				for i, oid := range batch {
					vars[i] = intVar("."+oid, i+1)
				}
				return &gosnmp.SnmpPacket{Variables: vars}, nil
			}}
			_, err := snmpGetIntoOctets(mock, &pb.SnmpDevice{}, state, oids, make(map[string]string), nil)
			if err == nil {
				t.Fatal("partial TooBig recovery unexpectedly succeeded")
			}
			if got := state.getSize(); got != initialSize {
				t.Fatalf("GET size after a failed half = %d, want unchanged %d", got, initialSize)
			}
		})
	}
}
func TestSnmpGetRecoveryAddsAbsentFromBothHalves(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.733.1", "1.3.6.1.4.1.733.2", "1.3.6.1.4.1.733.3", "1.3.6.1.4.1.733.4"}
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	mock := &mockSnmpQuerier{getFunc: func(batch []string) (*gosnmp.SnmpPacket, error) {
		if len(batch) == 4 {
			return nil, errors.New("request timeout")
		}
		vars := make([]gosnmp.SnmpPDU, len(batch))
		for i, oid := range batch {
			vars[i] = gosnmp.SnmpPDU{Name: "." + oid, Type: gosnmp.NoSuchObject}
		}
		return &gosnmp.SnmpPacket{Variables: vars}, nil
	}}
	conn := &snmpJobQuerier{q: mock, state: state, observation: &snmpObservation{responded: true}}
	values := make(map[string]string)

	absent, err := snmpGetWithRecovery(context.Background(), conn, &pb.SnmpDevice{}, state, oids, values)
	if err != nil {
		t.Fatalf("split recovery failed: %v", err)
	}
	if absent != 4 || len(values) != 4 {
		t.Fatalf("split recovery = absent %d and %d values, want four absent values accounted from both halves", absent, len(values))
	}
	for _, oid := range oids {
		if value, ok := values[oid]; !ok || value != "" {
			t.Errorf("recovered OID %s = %q, present %t; want an accounted empty value", oid, value, ok)
		}
	}
}

func TestObserveRTTIgnoresZeroSample(t *testing.T) {
	state := newSNMPDeviceState(defaultSNMPDevicePDURate)
	state.observeRTT(100 * time.Millisecond)
	state.observeRTT(0)
	if got := state.requestTimeout(); got != 400*time.Millisecond {
		t.Fatalf("timeout after a zero RTT sample = %v, want 400ms from the unchanged 100ms RTT", got)
	}
}
