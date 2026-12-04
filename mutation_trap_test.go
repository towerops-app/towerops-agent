package main

import (
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
)

func TestMutationTrapTokenBucketExactTokenAndRefill(t *testing.T) {
	now := time.Unix(100, 0)
	b := &trapTokenBucket{tokens: 0, last: now.Add(-time.Second)}
	if !b.allow(now, 1, 5) {
		t.Fatal("bucket with exactly one token after refill refused admission")
	}
	if b.tokens != 0 {
		t.Fatalf("tokens after exact admission = %v, want zero", b.tokens)
	}
	if b.allow(now, 1, 5) {
		t.Fatal("empty bucket admitted a trap")
	}

	b = &trapTokenBucket{tokens: 4, last: now.Add(-time.Second)}
	if !b.allow(now, 10, 5) {
		t.Fatal("refilled bucket refused admission")
	}
	if b.tokens != 4 {
		t.Fatalf("over-burst refill left %v tokens, want burst minus one", b.tokens)
	}
}

func TestMutationTrapProbeStopsAtExactMissBudget(t *testing.T) {
	tpTFastProbes(t, time.Millisecond, 3)
	original := sendTrapProbe
	t.Cleanup(func() { sendTrapProbe = original })
	var sends atomic.Int64
	sendTrapProbe = func(string, uint16) error {
		sends.Add(1)
		return nil
	}
	tl := &trapListener{bindAddr: "192.0.2.1", port: 162}
	tl.probe(nil, make(chan struct{}))
	if got := sends.Load(); got != 3 {
		t.Fatalf("probe sends before disabling = %d, want exact miss budget 3", got)
	}
}

func TestMutationTrapProbeSendFailureLogged(t *testing.T) {
	logs := captureMutationTestLog(t)
	if err := sendTrapProbeUDP("bad host", 162); err == nil {
		t.Fatal("probe to an unresolvable host unexpectedly succeeded")
	}
	tpTFastProbes(t, time.Millisecond, 1)
	tl := &trapListener{bindAddr: "bad host", port: 162}
	tl.probe(nil, make(chan struct{}))
	if !strings.Contains(logs.String(), "snmp trap probe send failed") {
		t.Fatalf("probe send failure was not logged: %q", logs.String())
	}
}

func TestMutationTrapV1GenericBoundaryValuesAccepted(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	for _, generic := range []int{0, 6} {
		t.Run(strconv.Itoa(generic), func(t *testing.T) {
			tl := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
			tl.handle(&gosnmp.SnmpPacket{
				Version: gosnmp.Version1,
				PDUType: gosnmp.Trap,
				SnmpTrap: gosnmp.SnmpTrap{
					Enterprise:   ".1.3.6.1.4.1.9",
					GenericTrap:  generic,
					AgentAddress: "192.0.2.1",
				},
			}, addr)
			if len(tl.traps) != 1 {
				t.Fatalf("generic trap boundary %d dropped", generic)
			}
		})
	}
}

func TestMutationTrapSourceSweepExactEdges(t *testing.T) {
	oldMax, oldIdle := trapSourceMaxTracked, trapSourceMaxIdle
	trapSourceMaxTracked, trapSourceMaxIdle = 2, time.Minute
	t.Cleanup(func() { trapSourceMaxTracked, trapSourceMaxIdle = oldMax, oldIdle })

	now := time.Unix(1000, 0)
	fullRecent := &trapListener{
		rateSources: map[string]*trapTokenBucket{
			"192.0.2.1": {last: now.Add(-2 * time.Minute)},
			"192.0.2.2": {last: now.Add(-2 * time.Minute)},
		},
		rateLastSweep: now,
	}
	fresh := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 1}
	if !fullRecent.admit(fresh, now) {
		t.Fatal("full map at the exact tracking bound did not sweep idle sources")
	}

	exact := &trapListener{
		rateSources: map[string]*trapTokenBucket{
			"192.0.2.1": {last: now},
		},
		rateLastSweep: now,
	}
	if !exact.admit(fresh, now.Add(time.Minute)) {
		t.Fatal("fresh source refused below the tracking bound")
	}
	if _, present := exact.rateSources["192.0.2.1"]; !present {
		t.Fatal("source idle for exactly the sweep bound was deleted")
	}
	if !exact.admit(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1}, now.Add(time.Minute+time.Nanosecond)) {
		t.Fatal("fresh source refused after the sweep bound")
	}
	if _, present := exact.rateSources["192.0.2.1"]; present {
		t.Fatal("source idle beyond the sweep bound was retained")
	}
}

func TestMutationTrapDropLogSuppressionAndNegativeClockEdge(t *testing.T) {
	logs := captureMutationTestLog(t)
	trapEncodeDropLog.Store(time.Now().UnixNano())
	countTrapEncodeDrop()
	if strings.Contains(logs.String(), "failed protobuf encoding") {
		t.Fatal("drop inside the warning interval was logged")
	}

	logs.Reset()
	trapEncodeDropLog.Store(-time.Now().UnixNano())
	countTrapEncodeDrop()
	if !strings.Contains(logs.String(), "failed protobuf encoding") {
		t.Fatalf("drop outside the warning interval was not logged: %q", logs.String())
	}
	trapEncodeDropLog.Store(0)

	tl := &trapListener{}
	logs.Reset()
	tl.lastDropLog.Store(time.Now().UnixNano())
	tl.reportDrop(1)
	if strings.Contains(logs.String(), "queue full") {
		t.Fatal("queue drop inside the warning interval was logged")
	}
	logs.Reset()
	tl.lastDropLog.Store(-time.Now().UnixNano())
	tl.reportDrop(1)
	if !strings.Contains(logs.String(), "queue full") {
		t.Fatalf("queue drop outside the warning interval was not logged: %q", logs.String())
	}
}

func TestMutationTrapOIDAndUptimeBoundaryValues(t *testing.T) {
	for _, oid := range []string{"0", "9", "0.9"} {
		if !validOIDName(oid) {
			t.Errorf("boundary digit OID %q rejected", oid)
		}
	}
	if got := uptimeTicks(gosnmp.SnmpPDU{Value: 0}); got != 0 {
		t.Fatalf("zero uptime = %d", got)
	}
	if got := uptimeTicks(gosnmp.SnmpPDU{Value: -1}); got != 0 {
		t.Fatalf("negative uptime = %d, want zero", got)
	}
}

func TestMutationTrapListenerLogsCommunityFilter(t *testing.T) {
	port := freeUDPPort(t)
	logs := captureMutationTestLog(t)
	listener, err := startTrapListener("127.0.0.1", port, "secret")
	if err != nil {
		t.Fatalf("startTrapListener: %v", err)
	}
	defer listener.Close()
	if !strings.Contains(logs.String(), "community_filter=true") {
		t.Fatalf("community-filtered listener log = %q", logs.String())
	}
}
