package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
)

func TestMutationSNMPWalkArithmeticHelpers(t *testing.T) {
	if got := halveBulkRepetitions(25); got != 12 {
		t.Fatalf("halved repetitions = %d, want 12", got)
	}
	if got := halveBulkRepetitions(1); got != 1 {
		t.Fatalf("one repetition halved to %d, want floor 1", got)
	}
	if !fullBulkResponse(50, 2, 25) {
		t.Fatal("exactly full bulk response was not recognized")
	}
	if fullBulkResponse(49, 2, 25) {
		t.Fatal("one-short bulk response was recognized as full")
	}
	if got := rowsPerRoot(49, 2); got != 24 {
		t.Fatalf("rows per root = %d, want 24", got)
	}
	if got := batchDuration(100*time.Nanosecond, 3); got != 33*time.Nanosecond {
		t.Fatalf("batch duration = %s, want 33ns", got)
	}
}

func TestMutationSNMPWalkDurationApportionment(t *testing.T) {
	pieces := durationPieces([]int{1, 2, 0}, 10*time.Nanosecond)
	want := []time.Duration{4, 6, 0}
	for i := range want {
		if pieces[i] != want[i] {
			t.Fatalf("piece %d = %s, want %s", i, pieces[i], want[i])
		}
	}
	if got := durationPieces([]int{0, 0}, 10*time.Nanosecond); got[0] != 0 || got[1] != 0 {
		t.Fatalf("zero-count pieces = %v, want zero durations", got)
	}
	pieces = durationPieces([]int{0, 1}, 7*time.Nanosecond)
	if pieces[0] != 0 || pieces[1] != 7*time.Nanosecond {
		t.Fatalf("remainder pieces = %v, want all duration on first nonzero root", pieces)
	}
}

func TestMutationSNMPWalkDurationScaling(t *testing.T) {
	states := []*snmpWalkRootState{
		{duration: 2 * time.Nanosecond},
		{duration: 4 * time.Nanosecond},
	}
	scaleDurations(states, 12*time.Nanosecond, 6*time.Nanosecond)
	if states[0].duration != 4*time.Nanosecond || states[1].duration != 8*time.Nanosecond {
		t.Fatalf("scaled durations = %s/%s, want 4ns/8ns", states[0].duration, states[1].duration)
	}
}

func TestMutationResolveExactRootsExactFullBatchBoundary(t *testing.T) {
	pending := make([]*snmpWalkRootState, snmpMaxOIDsPerGet)
	for i := range pending {
		pending[i] = newSnmpWalkRootState(".1.3.6.1.4.1.9999")
	}
	conn := &mockSnmpQuerier{}
	resolveExactRoots(conn, nil, pending)
	if len(conn.getRequests) != snmpMaxOIDsPerGet {
		t.Fatalf("exact GET requests = %d, want exactly one full batch of %d", len(conn.getRequests), snmpMaxOIDsPerGet)
	}
}

func TestMutationSNMPWalkV1ErrorAttributionAndStop(t *testing.T) {
	conn := &mockSnmpQuerier{nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
		return nil, errors.New("request timeout")
	}}
	buckets, errs := snmpWalkRoots(context.Background(), conn, []string{".1.3.6.1.2.1.1", ".1.3.6.1.2.1.2"}, true, nil)
	if len(conn.nextRequests) != 1 {
		t.Fatalf("v1 walk continued after transport error; requests = %d", len(conn.nextRequests))
	}
	if len(errs) != 1 || !errs[0].noResponse {
		t.Fatalf("timeout walk errors = %#v, want one no-response error", errs)
	}
	if len(buckets) != 1 || buckets[0].completed {
		t.Fatalf("timeout walk buckets = %#v, want one incomplete bucket", buckets)
	}

	conn = &mockSnmpQuerier{nextFunc: func([]string) (*gosnmp.SnmpPacket, error) {
		return nil, errors.New("connection refused")
	}}
	_, errs = snmpWalkRoots(context.Background(), conn, []string{".1.3.6.1.2.1.1"}, true, nil)
	if len(errs) != 1 || errs[0].noResponse {
		t.Fatalf("non-timeout walk errors = %#v, want noResponse false", errs)
	}
}

type mutationObservedQuerier struct {
	*mockSnmpQuerier
	answered bool
}

func (q *mutationObservedQuerier) responded() bool { return q.answered }

func TestMutationSNMPGetRecoveryAbsentArithmetic(t *testing.T) {
	conn := &mutationObservedQuerier{answered: true}
	conn.mockSnmpQuerier = &mockSnmpQuerier{getFunc: func(oids []string) (*gosnmp.SnmpPacket, error) {
		if len(oids) == 4 {
			return nil, errors.New("request timeout")
		}
		if len(oids) != 2 {
			t.Fatalf("recursive GET size = %d, want 2", len(oids))
		}
		if oids[0] == ".1" {
			return &gosnmp.SnmpPacket{}, nil
		}
		return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: oids[0], Type: gosnmp.Integer, Value: 1}}}, nil
	}}
	oids := []string{".1", ".2", ".3", ".4"}
	into := make(map[string]string)
	absent, err := snmpGetWithRecovery(context.Background(), conn, &pb.SnmpDevice{Version: "v2c"}, nil, oids, into)
	if err != nil {
		t.Fatalf("recoverable GET failed: %v", err)
	}
	if absent != 3 {
		t.Fatalf("recovered absent count = %d, want 3", absent)
	}
}
