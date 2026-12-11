// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
	"pgregory.net/rapid"
)

// Property-based tests for the SNMP, trap and inventory paths. Every helper
// carries the propSnmp prefix so it cannot collide with helpers other test
// files in package main define.

// propSnmpArcs splits a numeric dotted OID (one optional leading dot) into
// its arcs. ok is false when any arc is not a uint64.
func propSnmpArcs(oid string) ([]uint64, bool) {
	oid = strings.TrimPrefix(oid, ".")
	if oid == "" {
		return nil, true
	}
	parts := strings.Split(oid, ".")
	arcs := make([]uint64, len(parts))
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, false
		}
		arcs[i] = v
	}
	return arcs, true
}

// propSnmpRefLess is the reference OID order: arcs compared numerically,
// a proper prefix sorting first.
func propSnmpRefLess(a, b string) bool {
	aa, _ := propSnmpArcs(a)
	ba, _ := propSnmpArcs(b)
	return slices.Compare(aa, ba) < 0
}

// propSnmpArcGen() draws an arc, biased towards small values but reaching the
// uint64 extremes, sometimes with redundant leading zeros.
func propSnmpArcGen() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		var v uint64
		switch rapid.IntRange(0, 3).Draw(t, "arcKind") {
		case 0, 1:
			v = rapid.Uint64Range(0, 12).Draw(t, "small")
		case 2:
			v = rapid.Uint64Range(0, 1<<32).Draw(t, "mid")
		default:
			v = rapid.Uint64().Draw(t, "big")
		}
		s := strconv.FormatUint(v, 10)
		if len(s) < 20 && rapid.IntRange(0, 9).Draw(t, "leadingZero") == 0 {
			s = "0" + s
		}
		return s
	})
}

// propSnmpOIDGen() draws a numeric dotted OID with an optional leading dot.
func propSnmpOIDGen() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		arcs := rapid.SliceOfN(propSnmpArcGen(), 1, 7).Draw(t, "arcs")
		oid := strings.Join(arcs, ".")
		if rapid.Bool().Draw(t, "leadingDot") {
			oid = "." + oid
		}
		return oid
	})
}

// propSnmpLooseOIDGen() draws OID-shaped junk: digits, dots and a few letters,
// covering empty arcs, trailing dots and non-numeric arcs.
func propSnmpLooseOIDGen() *rapid.Generator[string] {
	return rapid.StringOfN(rapid.RuneFrom([]rune("0123456789..ax")), 0, 16, -1)
}

// TestPropSnmpOIDLessMatchesNumericModel checks snmpOIDLess against the
// numeric arc-by-arc reference order for well-formed OIDs, including arcs at
// the uint64 limit and redundant leading zeros.
func TestPropSnmpOIDLessMatchesNumericModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		a := propSnmpOIDGen().Draw(t, "a")
		b := rapid.OneOf(
			propSnmpOIDGen(),
			// Shared-prefix pairs exercise the prefix-sorts-first rule.
			rapid.Custom(func(t *rapid.T) string {
				return a + "." + propSnmpArcGen().Draw(t, "suffix")
			}),
			rapid.Just(a),
		).Draw(t, "b")

		if got, want := snmpOIDLess(a, b), propSnmpRefLess(a, b); got != want {
			t.Fatalf("snmpOIDLess(%q, %q) = %v, want %v", a, b, got, want)
		}
		if got, want := snmpOIDLess(b, a), propSnmpRefLess(b, a); got != want {
			t.Fatalf("snmpOIDLess(%q, %q) = %v, want %v", b, a, got, want)
		}
	})
}

// TestPropSnmpOIDLessSortAgreesWithModel sorts random OID sets with
// snmpOIDLess and checks the result is ordered under the reference order,
// which also proves snmpOIDLess is a consistent strict weak order on them.
func TestPropSnmpOIDLessSortAgreesWithModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		oids := rapid.SliceOfN(propSnmpOIDGen(), 0, 20).Draw(t, "oids")
		got := slices.Clone(oids)
		slices.SortStableFunc(got, func(a, b string) int {
			switch {
			case snmpOIDLess(a, b):
				return -1
			case snmpOIDLess(b, a):
				return 1
			}
			return 0
		})
		for i := 1; i < len(got); i++ {
			if propSnmpRefLess(got[i], got[i-1]) {
				t.Fatalf("sorted %q: %q placed after %q", got, got[i], got[i-1])
			}
		}
	})
}

// TestPropSnmpOIDLessIrreflexiveAsymmetric covers arbitrary OID-shaped junk
// a broken device can send: no panic, never a < a, never both a < b and
// b < a, and one leading dot never changes the answer.
func TestPropSnmpOIDLessIrreflexiveAsymmetric(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		a := propSnmpLooseOIDGen().Draw(t, "a")
		b := propSnmpLooseOIDGen().Draw(t, "b")

		if snmpOIDLess(a, a) {
			t.Fatalf("snmpOIDLess(%q, %q) = true, want irreflexive", a, a)
		}
		if snmpOIDLess(a, b) && snmpOIDLess(b, a) {
			t.Fatalf("snmpOIDLess(%q, %q) and its converse are both true", a, b)
		}
		if !strings.HasPrefix(a, ".") {
			if got, want := snmpOIDLess("."+a, b), snmpOIDLess(a, b); got != want {
				t.Fatalf("snmpOIDLess(%q, %q) = %v, but without the dot = %v", "."+a, b, got, want)
			}
		}
	})
}

// TestPropSnmpParseOIDArcMatchesStrconv checks parseOIDArc against
// strconv.ParseUint for every string of at most 20 bytes, and that longer
// arcs are always refused.
func TestPropSnmpParseOIDArcMatchesStrconv(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		arc := rapid.OneOf(
			rapid.StringOfN(rapid.RuneFrom([]rune("0123456789")), 0, 24, -1),
			rapid.Custom(func(t *rapid.T) string { return strconv.FormatUint(rapid.Uint64().Draw(t, "v"), 10) }),
			rapid.Just("18446744073709551616"), // MaxUint64 + 1
			rapid.String(),
		).Draw(t, "arc")

		got, ok := parseOIDArc(arc)
		want, err := strconv.ParseUint(arc, 10, 64)
		wantOK := err == nil && len(arc) <= 20
		if ok != wantOK {
			t.Fatalf("parseOIDArc(%q) ok = %v, want %v", arc, ok, wantOK)
		}
		if ok && got != want {
			t.Fatalf("parseOIDArc(%q) = %d, want %d", arc, got, want)
		}
		if !ok && got != 0 {
			t.Fatalf("parseOIDArc(%q) = %d on failure, want 0", arc, got)
		}
	})
}

// TestPropSnmpNextOIDArcSplits checks the in-place arc scanner: each arc is
// dot free, the cursor strictly advances, and for OIDs without empty arcs the
// scan reproduces strings.Split.
func TestPropSnmpNextOIDArcSplits(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		oid := rapid.OneOf(propSnmpLooseOIDGen(), propSnmpOIDGen()).Draw(t, "oid")
		start := rapid.IntRange(0, len(oid)+2).Draw(t, "start")

		arc, next := nextOIDArc(oid, start)
		if start >= len(oid) {
			if arc != "" || next != start {
				t.Fatalf("nextOIDArc(%q, %d) = (%q, %d), want (\"\", %d)", oid, start, arc, next, start)
			}
		} else {
			if next <= start || next > len(oid) {
				t.Fatalf("nextOIDArc(%q, %d) next = %d, want in (%d, %d]", oid, start, next, start, len(oid))
			}
			if strings.Contains(arc, ".") || !strings.HasPrefix(oid[start:], arc) {
				t.Fatalf("nextOIDArc(%q, %d) arc = %q, want the dot-free run at %d", oid, start, arc, start)
			}
		}

		canon := strings.TrimPrefix(oid, ".")
		if canon == "" || slices.Contains(strings.Split(canon, "."), "") {
			return
		}
		var arcs []string
		for i := 0; i < len(canon); {
			a, n := nextOIDArc(canon, i)
			arcs = append(arcs, a)
			i = n
		}
		if want := strings.Split(canon, "."); !slices.Equal(arcs, want) {
			t.Fatalf("scanning %q gave %q, want %q", canon, arcs, want)
		}
	})
}

// TestPropSnmpCanonicalAndTrimOIDAgree checks that the SNMP key
// canonicalisation and the trap path's trimOID are the same function and
// strip exactly one leading dot.
func TestPropSnmpCanonicalAndTrimOIDAgree(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		s := rapid.OneOf(rapid.String(), propSnmpLooseOIDGen()).Draw(t, "s")
		got := canonicalOID(s)
		if trimmed := trimOID(s); trimmed != got {
			t.Fatalf("trimOID(%q) = %q, canonicalOID = %q", s, trimmed, got)
		}
		if canonicalOID("."+s) != s {
			t.Fatalf("canonicalOID(%q) = %q, want %q", "."+s, canonicalOID("."+s), s)
		}
		if strings.HasPrefix(s, ".") && "."+got != s {
			t.Fatalf("canonicalOID(%q) = %q, want one dot removed", s, got)
		}
		if !strings.HasPrefix(s, ".") && got != s {
			t.Fatalf("canonicalOID(%q) = %q, want unchanged", s, got)
		}
	})
}

// TestPropSnmpTruncateBytes checks the UTF-8 safe byte truncation: the result
// is a prefix of the input within the bound, is valid UTF-8 for valid input,
// and is the longest such prefix.
func TestPropSnmpTruncateBytes(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		s := rapid.OneOf(rapid.String(), rapid.Custom(func(t *rapid.T) string {
			return string(rapid.SliceOf(rapid.Byte()).Draw(t, "raw"))
		})).Draw(t, "s")
		n := rapid.IntRange(0, len(s)+8).Draw(t, "n")

		got := truncateBytes(s, n)
		if !strings.HasPrefix(s, got) || len(got) > n {
			t.Fatalf("truncateBytes(%q, %d) = %q, want a prefix of at most %d bytes", s, n, got, n)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("truncateBytes(%q, %d) = %q, not valid UTF-8", s, n, got)
		}
		// Maximal: no longer prefix within the bound is valid UTF-8.
		for k := len(got) + 1; k <= min(n, len(s)); k++ {
			if utf8.ValidString(s[:k]) {
				t.Fatalf("truncateBytes(%q, %d) = %q, but the %d byte prefix is valid", s, n, got, k)
			}
		}
		if utf8.ValidString(s) && n >= len(s) && got != s {
			t.Fatalf("truncateBytes(%q, %d) = %q, want the whole string", s, n, got)
		}
	})
}

// TestPropSnmpEncodedSizesMatchProto checks the hand-rolled size accounting
// that bounds result frames against the real protobuf encoder.
func TestPropSnmpEncodedSizesMatchProto(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		v := rapid.OneOf(rapid.IntRange(0, 1<<16), rapid.IntRange(0, 1<<62)).Draw(t, "v")
		if got, want := varintLen(v), len(binary.AppendUvarint(nil, uint64(v))); got != want {
			t.Fatalf("varintLen(%d) = %d, want %d", v, got, want)
		}

		// Lengths around the one/two/three byte varint boundaries.
		key := strings.Repeat("k", rapid.SampledFrom([]int{0, 1, 126, 127, 128, 129, 300}).Draw(t, "keyLen"))
		value := strings.Repeat("v", rapid.IntRange(0, 17000).Draw(t, "valueLen"))
		if got, want := oidEntrySize(key, value), int64(proto.Size(&pb.SnmpResult{OidValues: map[string]string{key: value}})); got != want {
			t.Fatalf("oidEntrySize(len %d, len %d) = %d, proto says %d", len(key), len(value), got, want)
		}
		if got, want := repeatedStringSize(value), int64(proto.Size(&pb.SnmpResult{CompletedRoots: []string{value}})); got != want {
			t.Fatalf("repeatedStringSize(len %d) = %d, proto says %d", len(value), got, want)
		}
		if got, want := repeatedStringSize(value), int64(proto.Size(&pb.SnmpResult{TruncatedRoots: []string{value}})); got != want {
			t.Fatalf("repeatedStringSize(len %d) = %d, truncated_roots proto says %d", len(value), got, want)
		}
	})
}

// TestPropSnmpDurationMillis checks the wire duration: zero only for
// unmeasured work, at least one millisecond otherwise, monotone, and
// saturating at the uint32 limit.
func TestPropSnmpDurationMillis(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		a := time.Duration(rapid.Int64().Draw(t, "a"))
		b := time.Duration(rapid.Int64().Draw(t, "b"))
		if a > b {
			a, b = b, a
		}
		ma, mb := snmpDurationMillis(a), snmpDurationMillis(b)
		if ma > mb {
			t.Fatalf("snmpDurationMillis not monotone: %v -> %d, %v -> %d", a, ma, b, mb)
		}
		if (a <= 0) != (ma == 0) {
			t.Fatalf("snmpDurationMillis(%v) = %d, want zero exactly for non-positive input", a, ma)
		}
		if a > 0 {
			want := min(max(a.Milliseconds(), 1), int64(1<<32-1))
			if int64(ma) != want {
				t.Fatalf("snmpDurationMillis(%v) = %d, want %d", a, ma, want)
			}
		}
	})
}

// propSnmpBucketsGen draws result buckets with distinct labels and disjoint
// keys. At most one bucket is the shared GET bucket (empty label).
func propSnmpBucketsGen(t *rapid.T) []snmpResultBucket {
	n := rapid.IntRange(0, 6).Draw(t, "buckets")
	getBucket := rapid.IntRange(-1, n-1).Draw(t, "getBucket")
	buckets := make([]snmpResultBucket, n)
	for i := range buckets {
		label := "1.3.6.1.4.1." + strconv.Itoa(i+1)
		keyBase := label
		if i == getBucket {
			label = ""
			keyBase = "1.3.6.1.2.1.1"
		}
		entries := rapid.IntRange(0, 40).Draw(t, "entries")
		values := make(map[string]string, entries)
		for j := range entries {
			values[keyBase+"."+strconv.Itoa(j)] = strings.Repeat("x", rapid.IntRange(0, 400).Draw(t, "valueLen"))
		}
		buckets[i] = snmpResultBucket{label: label, values: values, completed: rapid.Bool().Draw(t, "completed")}
	}
	return buckets
}

// TestPropSnmpResultFramesInvariants checks buildSnmpResultFrames against
// its contract: every frame fits the decoded budget (and the base64 payload
// bound whenever the budget is not clamped), buckets that fit are split
// losslessly, oversized buckets are reported in truncated_roots, a completed
// root is claimed exactly once on the frame carrying its last entries, and
// sequencing marks only the last frame final.
func TestPropSnmpResultFramesInvariants(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		buckets := propSnmpBucketsGen(t)
		partial := rapid.Bool().Draw(t, "partial")
		job := &pb.AgentJob{
			JobId:          "job-1",
			DeviceId:       "dev-1",
			JobType:        pb.JobType_POLL,
			MaxResultBytes: uint32(rapid.IntRange(0, 40000).Draw(t, "maxResultBytes")),
		}

		frames := buildSnmpResultFrames(job, buckets, partial)

		maxPayload := int64(job.MaxResultBytes)
		if maxPayload <= 0 {
			maxPayload = defaultMaxResultBytes
		}
		unclamped := maxPayload*3/4 - maxResultPayloadHeadroom - rootListsReserve(buckets)
		maxDecoded := max(unclamped, 1024)

		if len(frames) == 0 {
			t.Fatalf("no frames for %d buckets", len(buckets))
		}
		wantTruncated := []string{}
		wantPartial := partial
		var wantCompleted []string
		for _, b := range buckets {
			size := int64(0)
			for k, v := range b.values {
				size += oidEntrySize(k, v)
			}
			if size > maxDecoded {
				label := b.label
				if label == "" {
					// A truncated GET bucket makes the whole job partial:
					// the dropped scalars are not authoritative absences
					// (issue 193).
					label = getBucketTruncatedLabel
					wantPartial = true
				}
				wantTruncated = append(wantTruncated, label)
			}
			if b.completed && b.label != "" {
				wantCompleted = append(wantCompleted, b.label)
			}
		}

		frameOf := map[string]int{}
		claimedAt := map[string]int{}
		var gotCompleted []string
		for i, f := range frames {
			if len(frames) == 1 {
				if f.Sequence != 0 || !f.Final {
					t.Fatalf("single frame sequence=%d final=%v, want 0/true", f.Sequence, f.Final)
				}
			} else if f.Sequence != uint32(i+1) || f.Final != (i == len(frames)-1) {
				t.Fatalf("frame %d of %d: sequence=%d final=%v", i, len(frames), f.Sequence, f.Final)
			}
			if f.Partial != wantPartial || f.JobId != job.JobId || f.DeviceId != job.DeviceId {
				t.Fatalf("frame %d metadata = partial %v job %q device %q", i, f.Partial, f.JobId, f.DeviceId)
			}
			if !slices.Equal(f.TruncatedRoots, wantTruncated) && (len(f.TruncatedRoots) != 0 || len(wantTruncated) != 0) {
				t.Fatalf("frame %d truncated_roots = %q, want %q", i, f.TruncatedRoots, wantTruncated)
			}
			if len(f.OidValues) > maxResultOIDValues {
				t.Fatalf("frame %d carries %d values, over %d", i, len(f.OidValues), maxResultOIDValues)
			}
			size := int64(0)
			for k, v := range f.OidValues {
				size += oidEntrySize(k, v)
				if prev, dup := frameOf[k]; dup {
					t.Fatalf("key %q shipped in frames %d and %d", k, prev, i)
				}
				frameOf[k] = i
			}
			if size > maxDecoded {
				t.Fatalf("frame %d decoded entries %d bytes, budget %d", i, size, maxDecoded)
			}
			if unclamped >= 1024 {
				if encoded := int64(base64.StdEncoding.EncodedLen(proto.Size(f))); encoded > maxPayload {
					t.Fatalf("frame %d base64 payload %d bytes, max_result_bytes %d", i, encoded, maxPayload)
				}
			}
			for _, root := range f.CompletedRoots {
				claimedAt[root] = i
			}
			gotCompleted = append(gotCompleted, f.CompletedRoots...)
		}
		if !slices.Equal(gotCompleted, wantCompleted) {
			t.Fatalf("completed roots across frames = %q, want %q", gotCompleted, wantCompleted)
		}

		for _, b := range buckets {
			oversized := slices.Contains(wantTruncated, b.label) ||
				(b.label == "" && slices.Contains(wantTruncated, getBucketTruncatedLabel))
			lastFrame := -1
			for k, v := range b.values {
				i, shipped := frameOf[k]
				if !shipped {
					if !oversized {
						t.Fatalf("bucket %q fits but key %q was dropped", b.label, k)
					}
					continue
				}
				if frames[i].OidValues[k] != v {
					t.Fatalf("key %q shipped as %q, want %q", k, frames[i].OidValues[k], v)
				}
				lastFrame = max(lastFrame, i)
			}
			if b.completed && b.label != "" && lastFrame >= 0 && claimedAt[b.label] != lastFrame {
				t.Fatalf("root %q claimed in frame %d, but its last entries are in frame %d", b.label, claimedAt[b.label], lastFrame)
			}
		}
	})
}

// propSnmpGetDevice is a model agent for GET requests. It answers tooBig
// above cap OIDs, and reports absent OIDs either SNMPv1 style (noSuchName
// with an error index, optionally unusable) or SNMPv2 style (an exception
// varbind or an omitted varbind).
type propSnmpGetDevice struct {
	values   map[string]string // canonical OID -> value; absent when missing
	cap      int
	v1       bool
	badIndex bool
	omit     map[string]bool
	calls    [][]string
	fail     error
}

func (d *propSnmpGetDevice) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	d.calls = append(d.calls, slices.Clone(oids))
	if d.fail != nil {
		return nil, d.fail
	}
	if len(oids) > d.cap {
		return &gosnmp.SnmpPacket{Error: gosnmp.TooBig}, nil
	}
	if d.v1 {
		for i, oid := range oids {
			if _, ok := d.values[canonicalOID(oid)]; !ok {
				index := uint8(i + 1) //nolint:gosec // cap bounds batches well below 255
				if d.badIndex {
					index = 0
				}
				return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: index}, nil
			}
		}
	}
	packet := &gosnmp.SnmpPacket{}
	for _, oid := range oids {
		value, ok := d.values[canonicalOID(oid)]
		switch {
		case ok:
			packet.Variables = append(packet.Variables, gosnmp.SnmpPDU{Name: "." + canonicalOID(oid), Type: gosnmp.OctetString, Value: []byte(value)})
		case d.omit[canonicalOID(oid)]:
		default:
			packet.Variables = append(packet.Variables, gosnmp.SnmpPDU{Name: "." + canonicalOID(oid), Type: gosnmp.NoSuchInstance})
		}
	}
	return packet, nil
}

func (d *propSnmpGetDevice) GetNext([]string) (*gosnmp.SnmpPacket, error) {
	return nil, errors.New("propSnmpGetDevice: unexpected GETNEXT")
}

func (d *propSnmpGetDevice) GetBulk([]string, uint8, uint32) (*gosnmp.SnmpPacket, error) {
	return nil, errors.New("propSnmpGetDevice: unexpected GETBULK")
}

// propSnmpIsSubsequence reports whether sub appears in seq in order.
func propSnmpIsSubsequence(sub, seq []string) bool {
	i := 0
	for _, s := range seq {
		if i < len(sub) && sub[i] == s {
			i++
		}
	}
	return i == len(sub)
}

// propSnmpGetScenario draws a distinct OID request and a model device.
func propSnmpGetScenario(t *rapid.T) ([]string, *propSnmpGetDevice) {
	n := rapid.IntRange(1, 24).Draw(t, "oids")
	request := make([]string, n)
	dev := &propSnmpGetDevice{
		values:   map[string]string{},
		omit:     map[string]bool{},
		cap:      rapid.IntRange(1, 10).Draw(t, "cap"),
		v1:       rapid.Bool().Draw(t, "v1"),
		badIndex: rapid.Bool().Draw(t, "badIndex"),
	}
	for i := range request {
		oid := "1.3.6.1.2.1.31.1.1.1." + strconv.Itoa(i+1)
		if rapid.Bool().Draw(t, "leadingDot") {
			request[i] = "." + oid
		} else {
			request[i] = oid
		}
		switch rapid.IntRange(0, 2).Draw(t, "presence") {
		case 0, 1:
			dev.values[oid] = "value-" + strconv.Itoa(i)
		default:
			dev.omit[oid] = rapid.Bool().Draw(t, "omit")
		}
	}
	return request, dev
}

// TestPropSnmpGetIntoMatchesDeviceModel runs snmpGetInto against a model
// device that splits on tooBig and reports absent OIDs in every supported
// way. The result must name every requested OID exactly once (value or the
// empty "collected, absent" marker), count the absent ones exactly, only ever
// send order-preserving sub-batches of the request, and never grow the
// device's remembered GET size.
func TestPropSnmpGetIntoMatchesDeviceModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		request, dev := propSnmpGetScenario(t)
		version := "2c"
		if dev.v1 {
			version = rapid.SampledFrom([]string{"1", "v1"}).Draw(t, "v1Spelling")
		}
		var state *snmpDeviceState
		if rapid.Bool().Draw(t, "withState") {
			state = newSNMPDeviceState(0)
		}
		original := slices.Clone(request)

		into := map[string]string{}
		absent, err := snmpGetInto(dev, &pb.SnmpDevice{Ip: "192.0.2.1", Version: version}, state, request, into)
		if err != nil {
			t.Fatalf("snmpGetInto: %v", err)
		}
		if !slices.Equal(request, original) {
			t.Fatalf("snmpGetInto modified the caller's slice: %q, was %q", request, original)
		}

		wantAbsent := 0
		want := map[string]string{}
		for _, oid := range request {
			key := canonicalOID(oid)
			value, ok := dev.values[key]
			if !ok {
				wantAbsent++
			}
			want[key] = value
		}
		if absent != wantAbsent {
			t.Fatalf("absent = %d, want %d", absent, wantAbsent)
		}
		if len(into) != len(want) {
			t.Fatalf("into has %d keys, want %d: %v", len(into), len(want), into)
		}
		for k, v := range want {
			if got, ok := into[k]; !ok || got != v {
				t.Fatalf("into[%q] = %q (present %v), want %q", k, got, ok, v)
			}
		}
		for _, call := range dev.calls {
			if len(call) == 0 || !propSnmpIsSubsequence(call, request) {
				t.Fatalf("GET %q is not an order-preserving sub-batch of %q", call, request)
			}
		}
		if state != nil {
			if size := state.getSize(); size < 1 || size > snmpMaxOIDsPerGet {
				t.Fatalf("remembered GET size %d outside [1, %d]", size, snmpMaxOIDsPerGet)
			}
		}
	})
}

// TestPropSnmpRecordOmittedOIDsModel checks recordOmittedOIDs against a set
// model: exactly the requested canonical OIDs the reply left out are written
// empty, each once, and the count matches.
func TestPropSnmpRecordOmittedOIDsModel(t *testing.T) {
	t.Parallel()

	oidGen := rapid.Custom(func(t *rapid.T) string {
		oid := "1.3.6." + strconv.Itoa(rapid.IntRange(0, 9).Draw(t, "arc"))
		if rapid.Bool().Draw(t, "dot") {
			oid = "." + oid
		}
		return oid
	})
	rapid.Check(t, func(t *rapid.T) {
		answeredNames := rapid.SliceOfN(oidGen, 0, 8).Draw(t, "answered")
		requested := rapid.SliceOfN(oidGen, 0, 12).Draw(t, "requested")
		answered := make([]gosnmp.SnmpPDU, len(answeredNames))
		names := map[string]bool{}
		for i, name := range answeredNames {
			answered[i] = gosnmp.SnmpPDU{Name: name, Type: gosnmp.Integer, Value: i}
			names[canonicalOID(name)] = true
		}
		into := map[string]string{"sentinel": "kept"}

		got := recordOmittedOIDs(answered, requested, into)

		want := map[string]bool{}
		for _, oid := range requested {
			if key := canonicalOID(oid); !names[key] {
				want[key] = true
			}
		}
		if got != len(want) {
			t.Fatalf("recordOmittedOIDs counted %d, want %d", got, len(want))
		}
		if into["sentinel"] != "kept" || len(into) != len(want)+1 {
			t.Fatalf("into = %v, want sentinel plus %d omitted", into, len(want))
		}
		for key := range want {
			if v, ok := into[key]; !ok || v != "" {
				t.Fatalf("omitted %q recorded as %q (present %v), want empty", key, v, ok)
			}
		}
	})
}

// propSnmpPDUTypeGen() draws a PDU type biased to the ones snmpValueUsable
// rejects.
func propSnmpPDUTypeGen() *rapid.Generator[gosnmp.Asn1BER] {
	return rapid.SampledFrom([]gosnmp.Asn1BER{
		gosnmp.Null, gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView,
		gosnmp.Integer, gosnmp.OctetString, gosnmp.Counter32, gosnmp.TimeTicks, gosnmp.ObjectIdentifier,
	})
}

// TestPropSnmpSystemValuesModel checks systemValues against a reference map
// built from the usable varbinds, later duplicates winning.
func TestPropSnmpSystemValuesModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(0, 10).Draw(t, "n")
		packet := &gosnmp.SnmpPacket{}
		want := map[string]string{}
		for i := range n {
			name := rapid.SampledFrom([]string{"1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.2.0"}).Draw(t, "name")
			typ := propSnmpPDUTypeGen().Draw(t, "type")
			var value any = i
			switch typ {
			case gosnmp.OctetString:
				value = []byte("v" + strconv.Itoa(i))
			case gosnmp.ObjectIdentifier:
				value = ".1.3.6.1.4.1." + strconv.Itoa(i)
			}
			pdu := gosnmp.SnmpPDU{Name: name, Type: typ, Value: value}
			packet.Variables = append(packet.Variables, pdu)
			if typ != gosnmp.Null && typ != gosnmp.NoSuchObject && typ != gosnmp.NoSuchInstance && typ != gosnmp.EndOfMibView {
				want[canonicalOID(name)] = snmpValueToString(pdu)
			}
		}
		got := systemValues(packet)
		if len(got) != len(want) {
			t.Fatalf("systemValues = %v, want %v", got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("systemValues[%q] = %q, want %q", k, got[k], v)
			}
		}
	})
}

// TestPropSnmpGetErrorShape checks the GET failure message: it wraps the
// cause, counts the batch, and names every OID in canonical form and order.
func TestPropSnmpGetErrorShape(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		oids := rapid.SliceOfN(propSnmpOIDGen(), 0, 8).Draw(t, "oids")
		cause := errors.New("cause-" + strconv.Itoa(rapid.Int().Draw(t, "cause")))
		elapsed := time.Duration(rapid.Int64Range(0, int64(time.Hour)).Draw(t, "elapsed"))

		err := snmpGetError(oids, elapsed, cause)
		if !errors.Is(err, cause) {
			t.Fatalf("snmpGetError does not wrap its cause: %v", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "batch_count="+strconv.Itoa(len(oids))+",") {
			t.Fatalf("message %q lacks batch_count=%d", msg, len(oids))
		}
		canon := make([]string, len(oids))
		for i, oid := range oids {
			canon[i] = canonicalOID(oid)
		}
		if strings.Contains(msg, "batch=[") {
			t.Fatalf("message %q carries the batch list, which is local-log detail only (issue 192)", msg)
		}
		if len(oids) > 0 && !strings.Contains(msg, "first="+canon[0]+", last="+canon[len(canon)-1]) {
			t.Fatalf("message %q lacks first/last %q/%q", msg, canon[0], canon[len(canon)-1])
		}
	})
}

// propSnmpSecretGen() draws a credential that cannot occur by accident in OIDs,
// numbers or the fixed words of error and log text.
func propSnmpSecretGen() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		return "PSECRET" + rapid.StringOfN(rapid.RuneFrom([]rune("ABCDEFGHJKLMNPQRSTUVWXYZ")), 8, 16, -1).Draw(t, "secret")
	})
}

// captureDebugLog routes the process-wide slog default into a buffer for the
// test. Callers must not run in parallel.
func captureDebugLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// TestPropSnmpSecretsNeverLoggedOrReturned checks the confidentiality rule:
// GET recovery (splits, v1 index removal, transport and status failures) and
// inventory payload decoding (valid, truncated and corrupted frames) never put
// a community string or SNMPv3 password into an error or a log line. Not
// parallel: it swaps the process-wide slog default.
func TestPropSnmpSecretsNeverLoggedOrReturned(t *testing.T) {
	logs := captureDebugLog(t)

	rapid.Check(t, func(t *rapid.T) {
		logs.Reset()
		community := propSnmpSecretGen().Draw(t, "community")
		authPass := propSnmpSecretGen().Draw(t, "authPass")
		privPass := propSnmpSecretGen().Draw(t, "privPass")
		secrets := []string{community, authPass, privPass}
		snmpDev := &pb.SnmpDevice{
			Ip: "192.0.2.7", Community: community, Version: rapid.SampledFrom([]string{"1", "2c", "3"}).Draw(t, "version"),
			V3Username: "user", V3AuthPassword: authPass, V3PrivPassword: privPass,
		}

		request, dev := propSnmpGetScenario(t)
		dev.v1 = snmpDev.Version == "1"
		switch rapid.IntRange(0, 2).Draw(t, "failure") {
		case 1:
			dev.fail = errors.New("request timeout (after 1 retries)")
		case 2:
			dev.cap = 0 // a singleton tooBig is a hard failure
		}
		_, err := snmpGetWithRecovery(context.Background(), dev, snmpDev, newSNMPDeviceState(0), request, map[string]string{})
		var errText string
		if err != nil {
			errText = err.Error()
		}

		// Inventory decode of a job carrying the same credentials.
		update := &pb.AgentInventoryUpdate{Revision: 1, Upserts: []*pb.AgentJob{{
			JobId: "j", DeviceId: "d", SnmpDevice: snmpDev,
			Queries: []*pb.SnmpQuery{{OidColumns: []string{"1.3.6.1.2.1.2.2.1.10"}, OidIndexes: []uint32{1, 2}}},
		}}}
		raw, merr := proto.Marshal(update)
		if merr != nil {
			t.Fatalf("marshal update: %v", merr)
		}
		switch rapid.IntRange(0, 2).Draw(t, "damage") {
		case 1:
			raw = raw[:rapid.IntRange(0, len(raw)).Draw(t, "cut")]
		case 2:
			raw = slices.Clone(raw)
			raw[rapid.IntRange(0, len(raw)-1).Draw(t, "at")] ^= rapid.Byte().Draw(t, "flip")
		}
		rawProto := rapid.Bool().Draw(t, "rawProto")
		payload := json.RawMessage(raw)
		if !rawProto {
			encoded, _ := json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString(raw)})
			payload = encoded
		}
		_ = decodeInventoryRequest(inventoryDecodeRequest{event: "inventory_update", payload: payload, rawProto: rawProto})

		logged := logs.String()
		for _, secret := range secrets {
			if strings.Contains(errText, secret) {
				t.Fatalf("error leaks a credential: %q", errText)
			}
			if strings.Contains(logged, secret) {
				t.Fatalf("log leaks a credential: %q", logged)
			}
		}
	})
}

// TestPropSnmpAuthPrivProtocolMapping checks the SNMPv3 protocol tables:
// exactly the documented names map, the empty default is SHA/AES, and an
// unknown name is an error with a zero protocol.
func TestPropSnmpAuthPrivProtocolMapping(t *testing.T) {
	t.Parallel()

	auth := map[string]gosnmp.SnmpV3AuthProtocol{
		"MD5": gosnmp.MD5, "": gosnmp.SHA256, "SHA": gosnmp.SHA, "SHA-1": gosnmp.SHA,
		"SHA-224": gosnmp.SHA224, "SHA-256": gosnmp.SHA256, "SHA-384": gosnmp.SHA384, "SHA-512": gosnmp.SHA512,
	}
	priv := map[string]gosnmp.SnmpV3PrivProtocol{
		"DES": gosnmp.DES, "": gosnmp.AES, "AES": gosnmp.AES, "AES-128": gosnmp.AES,
		"AES-192": gosnmp.AES192, "AES-256": gosnmp.AES256, "AES-192-C": gosnmp.AES192C, "AES-256-C": gosnmp.AES256C,
	}
	var names []string
	for name := range auth {
		names = append(names, name)
	}
	for name := range priv {
		names = append(names, name)
	}
	slices.Sort(names)
	rapid.Check(t, func(t *rapid.T) {
		p := rapid.OneOf(rapid.SampledFrom(names), rapid.String(), rapid.Custom(func(t *rapid.T) string {
			return strings.ToLower(rapid.SampledFrom(names).Draw(t, "name"))
		})).Draw(t, "p")

		gotAuth, authErr := mapAuthProtocol(p)
		if want, ok := auth[p]; ok {
			if authErr != nil || gotAuth != want {
				t.Fatalf("mapAuthProtocol(%q) = %v, %v; want %v", p, gotAuth, authErr, want)
			}
		} else if authErr == nil || gotAuth != 0 {
			t.Fatalf("mapAuthProtocol(%q) = %v, %v; want an error", p, gotAuth, authErr)
		}

		gotPriv, privErr := mapPrivProtocol(p)
		if want, ok := priv[p]; ok {
			if privErr != nil || gotPriv != want {
				t.Fatalf("mapPrivProtocol(%q) = %v, %v; want %v", p, gotPriv, privErr, want)
			}
		} else if privErr == nil || gotPriv != 0 {
			t.Fatalf("mapPrivProtocol(%q) = %v, %v; want an error", p, gotPriv, privErr)
		}
	})
}

// TestPropSnmpBulkHelpers checks the GETBULK arithmetic helpers: halving is
// bounded below by one and never grows, and a full response is exactly one
// that filled every requested row.
func TestPropSnmpBulkHelpers(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		r := rapid.IntRange(-4, 1<<20).Draw(t, "repetitions")
		h := halveBulkRepetitions(r)
		if h < 1 || (r >= 1 && h > r) || (r >= 2 && h > r/2) {
			t.Fatalf("halveBulkRepetitions(%d) = %d", r, h)
		}

		roots := rapid.IntRange(1, 64).Draw(t, "roots")
		reps := rapid.IntRange(1, 64).Draw(t, "reps")
		vars := rapid.IntRange(0, roots*reps+roots).Draw(t, "vars")
		if got, want := fullBulkResponse(vars, roots, reps), vars >= roots*reps; got != want {
			t.Fatalf("fullBulkResponse(%d, %d, %d) = %v, want %v", vars, roots, reps, got, want)
		}
		if rows := rowsPerRoot(vars, roots); rows*roots > vars || (rows+1)*roots <= vars {
			t.Fatalf("rowsPerRoot(%d, %d) = %d, not the floor quotient", vars, roots, rows)
		}
	})
}

// TestPropSnmpDurationPiecesConserveElapsed checks that one shared GETBULK
// exchange is apportioned exactly: the pieces sum to the elapsed time, a root
// with no bindings gets nothing, and every other piece is its proportional
// share (the first non-empty root absorbing the rounding remainder).
func TestPropSnmpDurationPiecesConserveElapsed(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		counts := rapid.SliceOfN(rapid.IntRange(0, 2000), 0, 12).Draw(t, "counts")
		elapsed := time.Duration(rapid.Int64Range(0, int64(time.Hour)).Draw(t, "elapsed"))

		pieces := durationPieces(counts, elapsed)
		if len(pieces) != len(counts) {
			t.Fatalf("durationPieces returned %d pieces for %d counts", len(pieces), len(counts))
		}
		total := 0
		for _, c := range counts {
			total += c
		}
		var sum time.Duration
		first := true
		for i, piece := range pieces {
			sum += piece
			if piece < 0 {
				t.Fatalf("piece %d = %v, negative", i, piece)
			}
			if counts[i] == 0 {
				if piece != 0 {
					t.Fatalf("root %d had no bindings but got %v", i, piece)
				}
				continue
			}
			share := elapsed * time.Duration(counts[i]) / time.Duration(total)
			if first {
				first = false
				if piece < share {
					t.Fatalf("first piece %v below its share %v", piece, share)
				}
				continue
			}
			if piece != share {
				t.Fatalf("piece %d = %v, want share %v", i, piece, share)
			}
		}
		if total == 0 && sum != 0 {
			t.Fatalf("no bindings but %v distributed", sum)
		}
		if total > 0 && sum != elapsed {
			t.Fatalf("pieces sum to %v, want %v", sum, elapsed)
		}
	})
}

// TestPropSnmpNewWalkRootStateCanonical checks root normalisation: the
// stored root carries exactly the input's canonical form behind one dot, the
// cursor starts on the root, and empty roots walk the internet subtree.
func TestPropSnmpNewWalkRootStateCanonical(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		root := rapid.OneOf(propSnmpOIDGen(), rapid.SampledFrom([]string{"", "."})).Draw(t, "root")
		st := newSnmpWalkRootState(root)
		wantCanon := canonicalOID(root)
		if root == "" || root == "." {
			wantCanon = "1.3.6.1"
		}
		if st.root != "."+wantCanon || st.last != st.root {
			t.Fatalf("newSnmpWalkRootState(%q) root=%q last=%q, want %q", root, st.root, st.last, "."+wantCanon)
		}
		if st.values == nil || len(st.values) != 0 || st.started || st.done || st.err != nil {
			t.Fatalf("newSnmpWalkRootState(%q) not fresh: %+v", root, st)
		}
	})
}

// propSnmpMIB is a model agent MIB: sorted leaf OIDs (leading dot) and their
// values. It answers GETBULK with gosnmp's interleaved repetition layout,
// GETNEXT with SNMPv1 noSuchName at the end of the MIB, and GET exactly.
type propSnmpMIB struct {
	oids    []string
	values  map[string]int
	pduCap  int
	bulkReq [][]string
}

func (m *propSnmpMIB) successor(oid string) (string, bool) {
	for _, o := range m.oids {
		if propSnmpRefLess(oid, o) {
			return o, true
		}
	}
	return "", false
}

func (m *propSnmpMIB) pdu(name string) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.Integer, Value: m.values[name]}
}

func (m *propSnmpMIB) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	packet := &gosnmp.SnmpPacket{}
	for _, oid := range oids {
		name := "." + canonicalOID(oid)
		if _, ok := m.values[name]; ok {
			packet.Variables = append(packet.Variables, m.pdu(name))
		} else {
			packet.Variables = append(packet.Variables, gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject})
		}
	}
	return packet, nil
}

func (m *propSnmpMIB) GetNext(oids []string) (*gosnmp.SnmpPacket, error) {
	next, ok := m.successor(oids[0])
	if !ok {
		return &gosnmp.SnmpPacket{Error: gosnmp.NoSuchName, ErrorIndex: 1,
			Variables: []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Null}}}, nil
	}
	return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{m.pdu(next)}}, nil
}

func (m *propSnmpMIB) GetBulk(oids []string, _ uint8, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
	m.bulkReq = append(m.bulkReq, slices.Clone(oids))
	if len(oids)*int(maxRepetitions) > m.pduCap {
		return &gosnmp.SnmpPacket{Error: gosnmp.TooBig}, nil
	}
	cursors := slices.Clone(oids)
	packet := &gosnmp.SnmpPacket{}
	for range maxRepetitions {
		for i, cursor := range cursors {
			next, ok := m.successor(cursor)
			if !ok {
				packet.Variables = append(packet.Variables, gosnmp.SnmpPDU{Name: cursor, Type: gosnmp.EndOfMibView})
				continue
			}
			packet.Variables = append(packet.Variables, m.pdu(next))
			cursors[i] = next
		}
	}
	return packet, nil
}

// propSnmpMIBScenario draws a MIB of leaves (no leaf is a prefix of another)
// under a small arc space, plus distinct, non-overlapping walk roots.
func propSnmpMIBScenario(t *rapid.T, maxRoots int) (*propSnmpMIB, []string) {
	arcGen := rapid.IntRange(1, 4)
	leafGen := rapid.Custom(func(t *rapid.T) string {
		arcs := rapid.SliceOfN(arcGen, 2, 4).Draw(t, "leafArcs")
		parts := make([]string, len(arcs))
		for i, a := range arcs {
			parts[i] = strconv.Itoa(a)
		}
		return ".1.3.6.1." + strings.Join(parts, ".")
	})
	drawn := rapid.SliceOfNDistinct(leafGen, 0, 24, rapid.ID[string]).Draw(t, "leaves")
	var leaves []string
	for _, leaf := range drawn {
		prefix := false
		for _, other := range drawn {
			if other != leaf && strings.HasPrefix(other, leaf+".") {
				prefix = true
				break
			}
		}
		if !prefix {
			leaves = append(leaves, leaf)
		}
	}
	slices.SortFunc(leaves, func(a, b string) int {
		aa, _ := propSnmpArcs(a)
		ba, _ := propSnmpArcs(b)
		return slices.Compare(aa, ba)
	})
	mib := &propSnmpMIB{oids: leaves, values: map[string]int{}, pduCap: rapid.IntRange(1, 40).Draw(t, "pduCap")}
	for i, leaf := range leaves {
		mib.values[leaf] = i + 100
	}

	rootGen := rapid.Custom(func(t *rapid.T) string {
		arcs := rapid.SliceOfN(arcGen, 1, 4).Draw(t, "rootArcs")
		parts := make([]string, len(arcs))
		for i, a := range arcs {
			parts[i] = strconv.Itoa(a)
		}
		return "1.3.6.1." + strings.Join(parts, ".")
	})
	candidates := rapid.SliceOfNDistinct(rootGen, 1, maxRoots, rapid.ID[string]).Draw(t, "roots")
	var roots []string
	for _, r := range candidates {
		overlap := false
		for _, kept := range roots {
			kept = canonicalOID(kept)
			if strings.HasPrefix(kept, r+".") || strings.HasPrefix(r, kept+".") {
				overlap = true
				break
			}
		}
		if overlap {
			continue
		}
		if rapid.Bool().Draw(t, "rootDot") {
			r = "." + r
		}
		roots = append(roots, r)
	}
	return mib, roots
}

// propSnmpWantSubtree is the reference walk result for one root: every leaf
// strictly under it, or the root's own value when the root names a leaf.
func propSnmpWantSubtree(mib *propSnmpMIB, root string) map[string]string {
	dotted := "." + canonicalOID(root)
	want := map[string]string{}
	for _, leaf := range mib.oids {
		if strings.HasPrefix(leaf, dotted+".") {
			want[canonicalOID(leaf)] = strconv.Itoa(mib.values[leaf])
		}
	}
	if v, ok := mib.values[dotted]; ok {
		want[canonicalOID(dotted)] = strconv.Itoa(v)
	}
	return want
}

// propSnmpCheckWalk compares walk buckets and errors with the MIB model.
func propSnmpCheckWalk(t *rapid.T, mib *propSnmpMIB, roots []string, buckets []snmpResultBucket, errs []snmpWalkRootError) {
	if len(buckets) != len(roots) || len(errs) != len(roots) {
		t.Fatalf("walk of %d roots returned %d buckets, %d errors", len(roots), len(buckets), len(errs))
	}
	for i, root := range roots {
		b := buckets[i]
		if b.label != canonicalOID(root) || errs[i].root != canonicalOID(root) {
			t.Fatalf("bucket %d label %q / error root %q, want %q", i, b.label, errs[i].root, canonicalOID(root))
		}
		if errs[i].err != nil || !b.completed {
			t.Fatalf("root %q (MIB %q, roots %q) failed: %v", root, mib.oids, roots, errs[i].err)
		}
		want := propSnmpWantSubtree(mib, root)
		if len(b.values) != len(want) {
			t.Fatalf("root %q (MIB %q, roots %q): got %v, want %v", root, mib.oids, roots, b.values, want)
		}
		for k, v := range want {
			if b.values[k] != v {
				t.Fatalf("root %q (MIB %q, roots %q): got %v, want %v", root, mib.oids, roots, b.values, want)
			}
		}
	}
}

// propSnmpCheckBulkWalk runs the shared GETBULK walk over a MIB scenario
// with at most maxRoots roots and compares it with the reference.
func propSnmpCheckBulkWalk(t *rapid.T, maxRoots int) {
	mib, roots := propSnmpMIBScenario(t, maxRoots)
	var state *snmpDeviceState
	if rapid.Bool().Draw(t, "withState") {
		state = newSNMPDeviceState(0)
	}
	buckets, errs := snmpWalkRoots(context.Background(), mib, roots, false, state)
	propSnmpCheckWalk(t, mib, roots, buckets, errs)
	for _, req := range mib.bulkReq {
		if len(req) == 0 || len(req) > len(roots) {
			t.Fatalf("GETBULK request %q for %d roots", req, len(roots))
		}
	}
}

// TestPropSnmpWalkRootsMatchesMIBModel walks random non-overlapping roots of
// a random MIB through the shared GETBULK loop, with tooBig budgets forcing
// repetition halving and group splits. Every root must complete with exactly
// its subtree.
func TestPropSnmpWalkRootsMatchesMIBModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) { propSnmpCheckBulkWalk(t, 6) })
}

// TestPropSnmpWalkSingleRootMatchesMIBModel is the single-root slice of the
// GETBULK model test, without cross-root escape handoffs (#154): tooBig
// halving, end of MIB, escaping and leaf roots must still yield exactly the
// reference subtree.
func TestPropSnmpWalkSingleRootMatchesMIBModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) { propSnmpCheckBulkWalk(t, 1) })
}

// TestPropSnmpWalkRootsV1MatchesMIBModel is the SNMPv1 GETNEXT counterpart:
// the sequential walk must return the same subtrees as the reference.
func TestPropSnmpWalkRootsV1MatchesMIBModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		mib, roots := propSnmpMIBScenario(t, 6)
		buckets, errs := snmpWalkRoots(context.Background(), mib, roots, true, nil)
		propSnmpCheckWalk(t, mib, roots, buckets, errs)
		if len(mib.bulkReq) != 0 {
			t.Fatalf("SNMPv1 walk sent GETBULK %q", mib.bulkReq)
		}
	})
}

// TestPropSnmpEscapeOwnerContract checks escapeOwner never hands a binding
// to the excluded or a finished root, to a root it is not under, or to one
// whose cursor is already at or past it, and never hands on exceptions.
func TestPropSnmpEscapeOwnerContract(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 5).Draw(t, "roots")
		states := make([]*snmpWalkRootState, n)
		for i := range states {
			st := newSnmpWalkRootState("1.3.6.1." + strconv.Itoa(rapid.IntRange(1, 3).Draw(t, "rootArc")))
			if rapid.Bool().Draw(t, "advanced") {
				st.last = st.root + "." + strconv.Itoa(rapid.IntRange(0, 4).Draw(t, "lastArc"))
			}
			st.done = rapid.Bool().Draw(t, "done")
			states[i] = st
		}
		except := states[rapid.IntRange(0, n-1).Draw(t, "except")]
		pdu := gosnmp.SnmpPDU{
			Name: ".1.3.6.1." + strconv.Itoa(rapid.IntRange(0, 4).Draw(t, "a")) + "." + strconv.Itoa(rapid.IntRange(0, 5).Draw(t, "b")),
			Type: rapid.SampledFrom([]gosnmp.Asn1BER{gosnmp.Integer, gosnmp.EndOfMibView, gosnmp.NoSuchObject, gosnmp.NoSuchInstance}).Draw(t, "type"),
		}

		owner := escapeOwner(pdu, states, except)
		if owner == nil {
			return
		}
		switch {
		case pdu.Type != gosnmp.Integer:
			t.Fatalf("exception %v handed to %q", pdu.Type, owner.root)
		case owner == except || owner.done:
			t.Fatalf("binding %q handed to excluded or finished root %q", pdu.Name, owner.root)
		case !strings.HasPrefix(pdu.Name, owner.root+"."):
			t.Fatalf("binding %q handed to unrelated root %q", pdu.Name, owner.root)
		case !propSnmpRefLess(owner.last, pdu.Name):
			t.Fatalf("binding %q handed to root %q whose cursor is at %q", pdu.Name, owner.root, owner.last)
		}
	})
}

// propSnmpDeviceGen() draws an SNMP device with every connection field set.
func propSnmpDeviceGen() *rapid.Generator[*pb.SnmpDevice] {
	return rapid.Custom(func(t *rapid.T) *pb.SnmpDevice {
		field := rapid.StringN(0, 6, -1)
		return &pb.SnmpDevice{
			Ip: field.Draw(t, "ip"), Community: field.Draw(t, "community"), Version: field.Draw(t, "version"),
			Port: rapid.Uint32Range(0, 3).Draw(t, "port"), V3SecurityLevel: field.Draw(t, "level"),
			V3Username: field.Draw(t, "user"), V3AuthProtocol: field.Draw(t, "authProto"),
			V3AuthPassword: field.Draw(t, "authPass"), V3PrivProtocol: field.Draw(t, "privProto"),
			V3PrivPassword: field.Draw(t, "privPass"), Transport: field.Draw(t, "transport"),
		}
	})
}

// TestPropSnmpCredentialsTrackEveryConnectionField checks that the cached
// session key changes whenever any connection-affecting field changes (so a
// rotated credential never reuses a stale session) and that the device-state
// key never embeds a secret.
func TestPropSnmpCredentialsTrackEveryConnectionField(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		dev := propSnmpDeviceGen().Draw(t, "dev")
		same := proto.Clone(dev).(*pb.SnmpDevice)
		if snmpCredentialsFromDevice(dev) != snmpCredentialsFromDevice(same) {
			t.Fatalf("identical devices produced different credentials")
		}

		changed := proto.Clone(dev).(*pb.SnmpDevice)
		mutators := []func(){
			func() { changed.Ip += "x" }, func() { changed.Community += "x" }, func() { changed.Version += "x" },
			func() { changed.Port++ }, func() { changed.V3SecurityLevel += "x" }, func() { changed.V3Username += "x" },
			func() { changed.V3AuthProtocol += "x" }, func() { changed.V3AuthPassword += "x" },
			func() { changed.V3PrivProtocol += "x" }, func() { changed.V3PrivPassword += "x" },
			func() { changed.Transport += "x" },
		}
		which := rapid.IntRange(0, len(mutators)-1).Draw(t, "field")
		mutators[which]()
		if snmpCredentialsFromDevice(dev) == snmpCredentialsFromDevice(changed) {
			t.Fatalf("changing field %d of %v left the session credentials equal", which, dev)
		}

		secretDev := proto.Clone(dev).(*pb.SnmpDevice)
		community := propSnmpSecretGen().Draw(t, "community")
		authPass := propSnmpSecretGen().Draw(t, "authPass")
		privPass := propSnmpSecretGen().Draw(t, "privPass")
		secretDev.Community, secretDev.V3AuthPassword, secretDev.V3PrivPassword = community, authPass, privPass
		key := snmpStateKey(&pb.AgentJob{SnmpDevice: secretDev})
		for _, secret := range []string{community, authPass, privPass} {
			if strings.Contains(key, secret) {
				t.Fatalf("snmpStateKey %q embeds a credential", key)
			}
		}
	})
}

// TestPropSnmpRequestTimeoutBounds feeds random RTT samples and checks the
// adaptive timeout stays in its [250ms, 10s] window once measured, defaults
// to 3s before, and that the RTT estimate stays within the sample range.
func TestPropSnmpRequestTimeoutBounds(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		s := newSNMPDeviceState(0)
		samples := rapid.SliceOfN(rapid.Int64Range(-int64(time.Second), int64(time.Minute)), 0, 20).Draw(t, "samples")
		var lo, hi time.Duration
		measured := false
		for _, raw := range samples {
			sample := time.Duration(raw)
			s.observeRTT(sample)
			if sample <= 0 {
				continue
			}
			if !measured {
				lo, hi, measured = sample, sample, true
			}
			lo, hi = min(lo, sample), max(hi, sample)
		}
		timeout := s.requestTimeout()
		if !measured {
			if timeout != defaultSNMPRequestTimeout {
				t.Fatalf("timeout before any sample = %v, want %v", timeout, defaultSNMPRequestTimeout)
			}
			return
		}
		if timeout < 250*time.Millisecond || timeout > 10*time.Second {
			t.Fatalf("timeout %v outside [250ms, 10s]", timeout)
		}
		s.mu.Lock()
		rtt := s.rtt
		s.mu.Unlock()
		if rtt < lo || rtt > hi {
			t.Fatalf("rtt estimate %v outside sample range [%v, %v]", rtt, lo, hi)
		}
	})
}

// TestPropSnmpGetSizeAdaptationBounds runs random sequences of GET size
// feedback: the size stays in [1, snmpMaxOIDsPerGet], a remembered size
// never grows it, and clean-batch growth never passes the fresh failure
// ceiling.
func TestPropSnmpGetSizeAdaptationBounds(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		s := newSNMPDeviceState(0)
		ops := rapid.SliceOfN(rapid.IntRange(0, 2), 0, 60).Draw(t, "ops")
		for _, op := range ops {
			before := s.getSize()
			switch op {
			case 0:
				s.rememberGETSize(rapid.IntRange(-2, snmpMaxOIDsPerGet+5).Draw(t, "remember"))
				if s.getSize() > before {
					t.Fatalf("rememberGETSize grew the size %d -> %d", before, s.getSize())
				}
			case 1:
				s.noteGetFailure(rapid.IntRange(-2, snmpMaxOIDsPerGet+5).Draw(t, "failed"))
				if s.getSize() != before {
					t.Fatalf("noteGetFailure changed the size %d -> %d", before, s.getSize())
				}
			default:
				s.noteGetBatchOK()
				s.mu.Lock()
				ceiling := s.getCeilingAtLocked(time.Now())
				s.mu.Unlock()
				if after := s.getSize(); after > before && after > ceiling {
					t.Fatalf("noteGetBatchOK grew %d -> %d past ceiling %d", before, after, ceiling)
				}
			}
			if size := s.getSize(); size < 1 || size > snmpMaxOIDsPerGet {
				t.Fatalf("GET size %d outside [1, %d]", size, snmpMaxOIDsPerGet)
			}
		}
	})
}

// TestPropSnmpBulkRepetitionAdaptationBounds runs random tooBig/full reply
// feedback: max-repetitions stays in [1, 64], a tooBig answer never exceeds
// half the failed request, and growth never passes the fresh failure ceiling.
func TestPropSnmpBulkRepetitionAdaptationBounds(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		s := newSNMPDeviceState(0)
		ops := rapid.SliceOfN(rapid.Bool(), 0, 80).Draw(t, "ops")
		for _, tooBig := range ops {
			before := s.bulkRepetitions()
			if tooBig {
				requested := rapid.Uint32Range(0, 200).Draw(t, "requested")
				got := s.noteBulkTooBig(requested)
				if got > max(1, requested/2) || got > before || got != s.bulkRepetitions() {
					t.Fatalf("noteBulkTooBig(%d) from %d = %d", requested, before, got)
				}
			} else {
				got := s.noteBulkFull()
				s.mu.Lock()
				ceiling := s.bulkCeilingAtLocked(time.Now(), 64)
				s.mu.Unlock()
				if got != s.bulkRepetitions() || got < before || (got > before && got > ceiling) {
					t.Fatalf("noteBulkFull from %d = %d, ceiling %d", before, got, ceiling)
				}
			}
			if r := s.bulkRepetitions(); r < 1 || r > 64 {
				t.Fatalf("max-repetitions %d outside [1, 64]", r)
			}
		}
	})
}

// propSnmpTimeoutNetErr is a net.Error with a chosen Timeout answer.
type propSnmpTimeoutNetErr struct{ timeout bool }

func (e propSnmpTimeoutNetErr) Error() string   { return "propSnmp net error" }
func (e propSnmpTimeoutNetErr) Timeout() bool   { return e.timeout }
func (e propSnmpTimeoutNetErr) Temporary() bool { return false }

var _ net.Error = propSnmpTimeoutNetErr{}

// TestPropSnmpIsTimeoutClassification checks the A3 timeout classifier
// against a reference: cancellation anywhere in the chain is never a timeout,
// a deadline or a timing-out net.Error always is, and otherwise only the
// message decides, case-insensitively, through any wrapping.
func TestPropSnmpIsTimeoutClassification(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		words := rapid.SliceOfN(rapid.SampledFrom([]string{"read", "udp", "TimeOut", "timed out", "TIMED OUT", "time", "out", "refused", "timeout"}), 0, 4).Draw(t, "words")
		msg := strings.Join(words, " ")
		var base error
		kind := rapid.IntRange(0, 4).Draw(t, "kind")
		switch kind {
		case 0:
			base = errors.New(msg)
		case 1:
			base = context.DeadlineExceeded
		case 2:
			base = context.Canceled
		case 3:
			base = propSnmpTimeoutNetErr{timeout: true}
		default:
			base = propSnmpTimeoutNetErr{timeout: false}
		}
		err := base
		for range rapid.IntRange(0, 3).Draw(t, "wraps") {
			err = fmt.Errorf("%s: %w", msg, err)
		}
		lower := strings.ToLower(err.Error())
		textual := strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out")
		var want bool
		switch kind {
		case 1, 3:
			want = true
		case 2:
			want = false
		default:
			want = textual
		}
		if got := isSNMPTimeout(err); got != want {
			t.Fatalf("isSNMPTimeout(%q, kind %d) = %v, want %v", err, kind, got, want)
		}
		if isSNMPTimeout(nil) {
			t.Fatalf("isSNMPTimeout(nil) = true")
		}
	})
}

// TestPropSnmpSessionExpiredThreshold checks the idle threshold is exact and
// monotone in the current time.
func TestPropSnmpSessionExpiredThreshold(t *testing.T) {
	t.Parallel()

	base := time.Unix(1_700_000_000, 0)
	rapid.Check(t, func(t *rapid.T) {
		idle := time.Duration(rapid.Int64Range(-int64(time.Hour), int64(time.Hour)).Draw(t, "idle"))
		if got, want := snmpSessionExpired(base, base.Add(idle)), idle >= snmpSessionIdleTimeout; got != want {
			t.Fatalf("snmpSessionExpired(idle %v) = %v, want %v", idle, got, want)
		}
	})
}

// TestPropSnmpValidOIDNameModel checks the trap varbind name filter against
// a character-class reference.
func TestPropSnmpValidOIDNameModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		name := rapid.OneOf(propSnmpLooseOIDGen(), rapid.String(), rapid.Custom(func(t *rapid.T) string {
			return string(rapid.SliceOf(rapid.Byte()).Draw(t, "raw"))
		})).Draw(t, "name")
		want := name != ""
		for i := 0; i < len(name); i++ {
			if c := name[i]; c != '.' && (c < '0' || c > '9') {
				want = false
			}
		}
		if got := validOIDName(name); got != want {
			t.Fatalf("validOIDName(%q) = %v, want %v", name, got, want)
		}
	})
}

// propSnmpTrapNameGen() draws varbind names: the hoisted metadata OIDs, real
// OIDs, and raw undecodable bytes.
func propSnmpTrapNameGen() *rapid.Generator[string] {
	return rapid.OneOf(
		rapid.SampledFrom([]string{oidSysUpTime, oidSnmpTrapOID}),
		propSnmpOIDGen(),
		rapid.Custom(func(t *rapid.T) string { return string(rapid.SliceOfN(rapid.Byte(), 1, 8).Draw(t, "rawName")) }),
	)
}

// TestPropSnmpTrapToProtoInvariants checks the trap conversion over random
// packets: it always encodes as protobuf, never forwards more than
// maxTrapVarbinds bindings, keeps every key valid ASCII (OID or 0x hex), never
// forwards the hoisted metadata bindings, and is lossless below the cap.
func TestPropSnmpTrapToProtoInvariants(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		v1 := rapid.Bool().Draw(t, "v1")
		packet := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, PDUType: gosnmp.SNMPv2Trap}
		if v1 {
			packet.Version, packet.PDUType = gosnmp.Version1, gosnmp.Trap
			packet.Enterprise = propSnmpOIDGen().Draw(t, "enterprise")
			packet.GenericTrap = rapid.IntRange(0, 6).Draw(t, "generic")
			packet.SpecificTrap = rapid.IntRange(0, 1<<20).Draw(t, "specific")
			packet.Timestamp = uint(rapid.Uint32().Draw(t, "timestamp"))
			packet.AgentAddress = rapid.SampledFrom([]string{"", "0.0.0.0", "198.51.100.4", "junk", "::1"}).Draw(t, "agentAddress")
		}
		n := rapid.OneOf(rapid.IntRange(0, 6), rapid.IntRange(maxTrapVarbinds-2, maxTrapVarbinds+6)).Draw(t, "varbinds")
		distinct := map[string]bool{}
		for i := range n {
			name := propSnmpTrapNameGen().Draw(t, "name")
			typ := rapid.SampledFrom([]gosnmp.Asn1BER{gosnmp.Integer, gosnmp.OctetString, gosnmp.ObjectIdentifier, gosnmp.TimeTicks, gosnmp.Null}).Draw(t, "type")
			var value any
			switch typ {
			case gosnmp.OctetString:
				value = rapid.SliceOfN(rapid.Byte(), 0, 8).Draw(t, "octets")
			case gosnmp.ObjectIdentifier:
				value = propSnmpOIDGen().Draw(t, "oidValue")
			case gosnmp.TimeTicks:
				value = rapid.Uint32().Draw(t, "ticks")
			default:
				value = i
			}
			packet.Variables = append(packet.Variables, gosnmp.SnmpPDU{Name: name, Type: typ, Value: value})
			if name != oidSysUpTime && name != oidSnmpTrapOID {
				key := trimOID(name)
				if !validOIDName(key) {
					key = "0x" + hex.EncodeToString([]byte(name))
				}
				distinct[key] = true
			}
		}
		addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, byte(rapid.IntRange(1, 254).Draw(t, "host")))}

		trap := trapToProto(packet, addr)
		if _, err := proto.Marshal(trap); err != nil {
			t.Fatalf("trap does not encode: %v (%+v)", err, trap)
		}
		if trap.SourceIp != addr.IP.String() || trap.Version != trapVersion(packet.Version) {
			t.Fatalf("source %q version %d, want %q %d", trap.SourceIp, trap.Version, addr.IP.String(), trapVersion(packet.Version))
		}
		if len(trap.Varbinds) > maxTrapVarbinds {
			t.Fatalf("forwarded %d varbinds, cap %d", len(trap.Varbinds), maxTrapVarbinds)
		}
		if len(distinct) <= maxTrapVarbinds && len(trap.Varbinds) != len(distinct) {
			t.Fatalf("forwarded %d varbinds, want all %d distinct names", len(trap.Varbinds), len(distinct))
		}
		for key, value := range trap.Varbinds {
			if !validOIDName(key) && (!strings.HasPrefix(key, "0x") || !propSnmpIsHex(key[2:])) {
				t.Fatalf("varbind key %q is neither an OID nor 0x hex", key)
			}
			if !distinct[key] {
				t.Fatalf("varbind key %q matches no forwarded binding (hoisted metadata leaked?)", key)
			}
			if !utf8.ValidString(value) {
				t.Fatalf("varbind %q value %q is not valid UTF-8", key, value)
			}
		}
		if v1 {
			if trap.TrapOid != v1TrapOID(trimOID(packet.Enterprise), packet.GenericTrap, packet.SpecificTrap) {
				t.Fatalf("v1 trap OID %q", trap.TrapOid)
			}
			if trap.UptimeTicks != uint64(packet.Timestamp) || trap.AgentAddress != v1AgentAddress(packet.AgentAddress) {
				t.Fatalf("v1 header fields not taken from the PDU header: %+v", trap)
			}
		}
	})
}

// propSnmpIsHex reports whether s is non-empty lowercase hex of even length.
func propSnmpIsHex(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// TestPropSnmpTrapDecodeMutatedBytes feeds encoded traps with random byte
// damage through gosnmp's decoder and the agent's conversion: nothing panics,
// and every trap that decodes converts to an encodable protobuf.
func TestPropSnmpTrapDecodeMutatedBytes(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		packet := &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			Community: "public",
			PDUType:   gosnmp.SNMPv2Trap,
			RequestID: rapid.Uint32Range(1, 1<<20).Draw(t, "requestID"),
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: rapid.Uint32().Draw(t, "uptime")},
				{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.3"},
				{Name: ".1.3.6.1.2.1.2.2.1.1.1", Type: gosnmp.Integer, Value: rapid.IntRange(0, 1<<20).Draw(t, "ifIndex")},
				{Name: ".1.3.6.1.2.1.2.2.1.2.1", Type: gosnmp.OctetString, Value: rapid.SliceOfN(rapid.Byte(), 0, 12).Draw(t, "ifDescr")},
			},
		}
		raw, err := packet.MarshalMsg()
		if err != nil {
			t.Fatalf("MarshalMsg: %v", err)
		}
		for range rapid.IntRange(0, 4).Draw(t, "mutations") {
			at := rapid.IntRange(0, len(raw)-1).Draw(t, "at")
			raw[at] = rapid.Byte().Draw(t, "byte")
		}
		if rapid.Bool().Draw(t, "truncate") {
			raw = raw[:rapid.IntRange(0, len(raw)).Draw(t, "cut")]
		}

		decoded, err := (&gosnmp.GoSNMP{}).UnmarshalTrap(raw, false)
		if err != nil || decoded == nil {
			return
		}
		trap := trapToProto(decoded, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9)})
		if _, err := proto.Marshal(trap); err != nil {
			t.Fatalf("decoded trap %+v does not encode: %v", decoded, err)
		}
		if len(trap.Varbinds) > maxTrapVarbinds {
			t.Fatalf("forwarded %d varbinds", len(trap.Varbinds))
		}
	})
}

// TestPropSnmpTrapTokenBucketBound checks the lazy token bucket over random
// non-decreasing arrival times: admissions never exceed burst plus rate times
// the elapsed time, and a fresh bucket admits a full burst.
func TestPropSnmpTrapTokenBucketBound(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		rate := float64(rapid.IntRange(1, 50).Draw(t, "rate"))
		burst := float64(rapid.IntRange(1, 20).Draw(t, "burst"))
		gaps := rapid.SliceOfN(rapid.Int64Range(0, int64(200*time.Millisecond)), 1, 120).Draw(t, "gaps")

		var b trapTokenBucket
		start := time.Unix(1_700_000_000, 0)
		now := start
		admitted := 0
		for i, gap := range gaps {
			now = now.Add(time.Duration(gap))
			if b.allow(now, rate, burst) {
				admitted++
			}
			if b.tokens > burst || b.tokens < 0 {
				t.Fatalf("tokens %v outside [0, %v]", b.tokens, burst)
			}
			if limit := burst + rate*now.Sub(start).Seconds(); float64(admitted) > limit+1e-9 {
				t.Fatalf("admitted %d after %d arrivals over %v, limit %v", admitted, i+1, now.Sub(start), limit)
			}
		}

		var fresh trapTokenBucket
		for i := range int(burst) {
			if !fresh.allow(start, rate, burst) {
				t.Fatalf("fresh bucket refused arrival %d of burst %v", i+1, burst)
			}
		}
		if fresh.allow(start, rate, burst) {
			t.Fatalf("fresh bucket admitted past its burst %v with no elapsed time", burst)
		}
	})
}

// TestPropSnmpTrapAdmitBounds drives the listener's admission over random
// sources and arrival times: each source and the process are held to their
// token-bucket envelopes.
func TestPropSnmpTrapAdmitBounds(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		l := &trapListener{}
		start := time.Unix(1_700_000_000, 0)
		now := start
		perSource := map[string]int{}
		total := 0
		arrivals := rapid.IntRange(1, 600).Draw(t, "arrivals")
		for range arrivals {
			now = now.Add(time.Duration(rapid.Int64Range(0, int64(20*time.Millisecond)).Draw(t, "gap")))
			ip := net.IPv4(10, 0, 0, byte(rapid.IntRange(1, 6).Draw(t, "source")))
			if l.admit(&net.UDPAddr{IP: ip}, now) {
				perSource[ip.String()]++
				total++
			}
			elapsed := now.Sub(start).Seconds()
			if float64(total) > trapGlobalBurst+trapGlobalRate*elapsed+1e-9 {
				t.Fatalf("admitted %d in %vs, over the global envelope", total, elapsed)
			}
			if n := perSource[ip.String()]; float64(n) > trapPerSourceBurst+trapPerSourceRate*elapsed+1e-9 {
				t.Fatalf("source %s admitted %d in %vs, over its envelope", ip, n, elapsed)
			}
		}
		if len(l.rateSources) > trapSourceMaxTracked {
			t.Fatalf("tracking %d sources, cap %d", len(l.rateSources), trapSourceMaxTracked)
		}
	})
}

// TestPropSnmpV1AgentAddress checks the v1 agent-addr normalisation: the
// result is empty or a specified dotted IPv4 that round-trips unchanged, and
// any specified IPv4 input is preserved.
func TestPropSnmpV1AgentAddress(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		var raw string
		var want string
		if rapid.Bool().Draw(t, "ipv4") {
			b := rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "octets")
			ip := net.IPv4(b[0], b[1], b[2], b[3])
			raw = ip.String()
			if !ip.IsUnspecified() {
				want = ip.To4().String()
			}
		} else {
			raw = rapid.OneOf(rapid.String(), rapid.SampledFrom([]string{"::", "::1", "::ffff:198.51.100.1", "2001:db8::1", "0.0.0.0"})).Draw(t, "raw")
			want = "-"
		}
		got := v1AgentAddress(raw)
		if want != "-" && got != want {
			t.Fatalf("v1AgentAddress(%q) = %q, want %q", raw, got, want)
		}
		if got == "" {
			return
		}
		ip := net.ParseIP(got)
		if ip == nil || ip.To4() == nil || ip.IsUnspecified() || strings.Contains(got, ":") {
			t.Fatalf("v1AgentAddress(%q) = %q, not a specified dotted IPv4", raw, got)
		}
		if again := v1AgentAddress(got); again != got {
			t.Fatalf("v1AgentAddress not idempotent: %q -> %q -> %q", raw, got, again)
		}
	})
}

// propSnmpQueryGen() draws compact SNMP queries, including empty strings,
// trailing-dot columns, zero indexes and duplicates.
func propSnmpQueryGen() *rapid.Generator[*pb.SnmpQuery] {
	return rapid.Custom(func(t *rapid.T) *pb.SnmpQuery {
		oidGen := rapid.SampledFrom([]string{"", "1.3.6.1.2.1.2.2.1.10.1", "1.3.6.1.2.1.2.2.1.10.2", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.2.2.1.16.3"})
		columnGen := rapid.SampledFrom([]string{"", ".", "1.3.6.1.2.1.2.2.1.10", "1.3.6.1.2.1.2.2.1.10.", "1.3.6.1.2.1.2.2.1.16", "1.3.6.1.2.1.31.1.1.1.6"})
		return &pb.SnmpQuery{
			QueryType:  pb.QueryType_GET,
			Oids:       rapid.SliceOfN(oidGen, 0, 6).Draw(t, "oids"),
			OidColumns: rapid.SliceOfN(columnGen, 0, 4).Draw(t, "columns"),
			OidIndexes: rapid.SliceOfN(rapid.Uint32Range(0, 4), 0, 5).Draw(t, "indexes"),
		}
	})
}

// propSnmpExpandRef is the reference compact-form expansion written as the
// plainest possible loops.
func propSnmpExpandRef(q *pb.SnmpQuery) []string {
	if len(q.OidColumns) == 0 || len(q.OidIndexes) == 0 {
		return q.Oids
	}
	out := []string{}
	add := func(oid string) {
		if oid != "" && !slices.Contains(out, oid) {
			out = append(out, oid)
		}
	}
	for _, oid := range q.Oids {
		add(oid)
	}
	for _, column := range q.OidColumns {
		column = strings.TrimSuffix(column, ".")
		for _, index := range q.OidIndexes {
			if column != "" && index != 0 {
				add(fmt.Sprintf("%s.%d", column, index))
			}
		}
	}
	return out
}

// TestPropSnmpExpandQueryOIDsMatchesModel checks the compact column x index
// expansion against the reference: plain OIDs first, then columns crossed
// with indexes in order, without empties, zero indexes or duplicates.
func TestPropSnmpExpandQueryOIDsMatchesModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		q := propSnmpQueryGen().Draw(t, "query")
		got := expandSnmpQueryOIDs(q)
		if want := propSnmpExpandRef(q); !slices.Equal(got, want) {
			t.Fatalf("expandSnmpQueryOIDs(%v) = %q, want %q", q, got, want)
		}
		if len(q.OidColumns) > 0 && len(q.OidIndexes) > 0 {
			if len(got) > len(q.Oids)+len(q.OidColumns)*len(q.OidIndexes) {
				t.Fatalf("expansion of %v produced %d OIDs, more than the cross product", q, len(got))
			}
		}
		if expandSnmpQueryOIDs(nil) != nil {
			t.Fatalf("expandSnmpQueryOIDs(nil) != nil")
		}
	})
}

// TestPropSnmpExpandJobQueriesIdempotent checks the in-place normalisation:
// expanded queries carry exactly the reference OIDs and no compact fields,
// queries without a complete compact form are untouched, and a second pass
// changes nothing.
func TestPropSnmpExpandJobQueriesIdempotent(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		queries := rapid.SliceOfN(rapid.OneOf(propSnmpQueryGen(), rapid.Just[*pb.SnmpQuery](nil)), 0, 4).Draw(t, "queries")
		job := &pb.AgentJob{JobId: "j", Queries: queries}
		original := make([]*pb.SnmpQuery, len(queries))
		for i, q := range queries {
			if q != nil {
				original[i] = proto.Clone(q).(*pb.SnmpQuery)
			}
		}

		expandInventoryJobs([]*pb.AgentJob{job, nil})
		for i, q := range job.Queries {
			before := original[i]
			if before == nil {
				if q != nil {
					t.Fatalf("nil query %d became %v", i, q)
				}
				continue
			}
			if len(before.OidColumns) == 0 || len(before.OidIndexes) == 0 {
				if !proto.Equal(q, before) {
					t.Fatalf("query %d without a compact form changed: %v -> %v", i, before, q)
				}
				continue
			}
			if q.OidColumns != nil || q.OidIndexes != nil {
				t.Fatalf("query %d kept compact fields: %v", i, q)
			}
			if want := propSnmpExpandRef(before); !slices.Equal(q.Oids, want) {
				t.Fatalf("query %d oids = %q, want %q", i, q.Oids, want)
			}
		}
		once := proto.Clone(job).(*pb.AgentJob)
		expandJobQueries(job)
		if !proto.Equal(job, once) {
			t.Fatalf("second expansion changed the job: %v -> %v", once, job)
		}
	})
}

// propSnmpChunk is one full-sync chunk with recognisable content.
func propSnmpChunk(t *rapid.T, revision uint64, count, index uint32, tag string) *pb.AgentInventoryUpdate {
	jobs := make([]*pb.AgentJob, rapid.IntRange(0, 3).Draw(t, "jobs"))
	for i := range jobs {
		jobs[i] = &pb.AgentJob{JobId: fmt.Sprintf("%s-job-%d-%d", tag, index, i)}
	}
	checks := make([]*pb.Check, rapid.IntRange(0, 2).Draw(t, "checks"))
	for i := range checks {
		checks[i] = &pb.Check{Id: fmt.Sprintf("%s-check-%d-%d", tag, index, i)}
	}
	var removeJobs, removeChecks []string
	for i := range rapid.IntRange(0, 2).Draw(t, "removeJobs") {
		removeJobs = append(removeJobs, fmt.Sprintf("%s-rmjob-%d-%d", tag, index, i))
	}
	for i := range rapid.IntRange(0, 2).Draw(t, "removeChecks") {
		removeChecks = append(removeChecks, fmt.Sprintf("%s-rmcheck-%d-%d", tag, index, i))
	}
	return &pb.AgentInventoryUpdate{
		Revision: revision, FullSync: true, ChunkCount: count, ChunkIndex: index,
		Upserts: jobs, UpsertChecks: checks, RemoveJobIds: removeJobs, RemoveCheckIds: removeChecks,
	}
}

// TestPropSnmpInventoryAssemblerModel delivers a full sync's chunks in a
// random order, with duplicate deliveries carrying different content and
// with stale chunks of an older revision first. The assembly completes
// exactly when every index has arrived, merges first-delivered content in
// chunk-index order with nothing from the stale revision, reports the summed
// encoded size, and resets afterwards.
func TestPropSnmpInventoryAssemblerModel(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		a := newInventoryAssembler()
		count := uint32(rapid.IntRange(1, 6).Draw(t, "count"))
		revision := rapid.Uint64Range(2, 1<<40).Draw(t, "revision")

		for range rapid.IntRange(0, 3).Draw(t, "stale") {
			index := uint32(rapid.IntRange(1, int(count)).Draw(t, "staleIndex"))
			if a.start(propSnmpChunk(t, revision-1, count, index, "stale")) != assemblyAccepted {
				t.Fatalf("stale chunk refused")
			}
		}

		order := rapid.Permutation(func() []uint32 {
			out := make([]uint32, count)
			for i := range out {
				out[i] = uint32(i + 1)
			}
			return out
		}()).Draw(t, "order")
		first := map[uint32]*pb.AgentInventoryUpdate{}
		for _, index := range order {
			chunk := propSnmpChunk(t, revision, count, index, "live")
			first[index] = chunk
			if a.start(chunk) != assemblyAccepted {
				t.Fatalf("chunk %d refused", index)
			}
			// Replay an already delivered chunk with different content.
			if rapid.Bool().Draw(t, "duplicate") {
				seen := make([]uint32, 0, len(first))
				for k := range first {
					seen = append(seen, k)
				}
				slices.Sort(seen)
				dup := rapid.SampledFrom(seen).Draw(t, "dupIndex")
				if a.start(propSnmpChunk(t, revision, count, dup, "dup")) != assemblyAccepted {
					t.Fatalf("duplicate chunk %d refused", dup)
				}
			}
			if got, want := a.complete(), len(first) == int(count); got != want {
				t.Fatalf("complete() = %v after %d of %d chunks", got, len(first), count)
			}
		}

		jobs, checks, removeJobs, removeChecks, encoded := a.merged()
		var wantJobs, wantChecks, wantRemoveJobs, wantRemoveChecks []string
		wantEncoded := 0
		for index := uint32(1); index <= count; index++ {
			c := first[index]
			for _, j := range c.Upserts {
				wantJobs = append(wantJobs, j.JobId)
			}
			for _, ch := range c.UpsertChecks {
				wantChecks = append(wantChecks, ch.Id)
			}
			wantRemoveJobs = append(wantRemoveJobs, c.RemoveJobIds...)
			wantRemoveChecks = append(wantRemoveChecks, c.RemoveCheckIds...)
			wantEncoded += proto.Size(&pb.AgentInventoryUpdate{
				Upserts: c.Upserts, UpsertChecks: c.UpsertChecks, RemoveJobIds: c.RemoveJobIds, RemoveCheckIds: c.RemoveCheckIds,
			})
		}
		gotJobs := make([]string, len(jobs))
		for i, j := range jobs {
			gotJobs[i] = j.JobId
		}
		gotChecks := make([]string, len(checks))
		for i, c := range checks {
			gotChecks[i] = c.Id
		}
		if !slices.Equal(gotJobs, wantJobs) || !slices.Equal(gotChecks, wantChecks) ||
			!slices.Equal(removeJobs, wantRemoveJobs) || !slices.Equal(removeChecks, wantRemoveChecks) {
			t.Fatalf("merged jobs %q checks %q removes %q/%q, want %q %q %q/%q",
				gotJobs, gotChecks, removeJobs, removeChecks, wantJobs, wantChecks, wantRemoveJobs, wantRemoveChecks)
		}
		if encoded != wantEncoded {
			t.Fatalf("encoded bytes = %d, want %d", encoded, wantEncoded)
		}
		if a.revision != 0 || a.chunkCount != 0 || a.bytes != 0 || len(a.seen) != 0 ||
			len(a.upserts)+len(a.upsertChecks)+len(a.removeJobs)+len(a.removeChecks) != 0 {
			t.Fatalf("assembler not reset after merge: %+v", a)
		}
	})
}

// TestPropSnmpDecodeInventoryRequest checks the off-loop decoder: random
// payloads for any event never panic and only known events decode, and a
// valid inventory update round-trips through both payload lanes with its
// compact queries already expanded.
func TestPropSnmpDecodeInventoryRequest(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		event := rapid.SampledFrom([]string{"jobs", "check_jobs", "inventory_update", "other", ""}).Draw(t, "event")
		junk := rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "junk")
		rawProto := rapid.Bool().Draw(t, "rawProto")
		result := decodeInventoryRequest(inventoryDecodeRequest{event: event, payload: junk, rawProto: rawProto})
		if result.event != event {
			t.Fatalf("result event %q, want %q", result.event, event)
		}
		switch {
		case event != "jobs" && event != "check_jobs" && event != "inventory_update":
			if result.decoded {
				t.Fatalf("unknown event %q decoded", event)
			}
		case result.decoded:
			if (result.jobs != nil) != (event == "jobs") || (result.checks != nil) != (event == "check_jobs") ||
				(result.update != nil) != (event == "inventory_update") {
				t.Fatalf("decoded %q into the wrong slot: %+v", event, result)
			}
		}

		queries := rapid.SliceOfN(propSnmpQueryGen(), 0, 3).Draw(t, "queries")
		update := &pb.AgentInventoryUpdate{
			Revision: rapid.Uint64().Draw(t, "revision"),
			Upserts:  []*pb.AgentJob{{JobId: "j", Queries: queries}},
		}
		raw, err := proto.Marshal(update)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		payload := json.RawMessage(raw)
		if !rawProto {
			payload, _ = json.Marshal(map[string]string{"binary": base64.StdEncoding.EncodeToString(raw)})
		}
		got := decodeInventoryRequest(inventoryDecodeRequest{event: "inventory_update", payload: payload, rawProto: rawProto})
		if !got.decoded || got.update == nil {
			t.Fatalf("valid update did not decode (rawProto %v)", rawProto)
		}
		want := proto.Clone(update).(*pb.AgentInventoryUpdate)
		expandInventoryJobs(want.Upserts)
		if !proto.Equal(got.update, want) {
			t.Fatalf("decoded %v, want %v", got.update, want)
		}
	})
}
