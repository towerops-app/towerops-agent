// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package loadtest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
)

// waitFor polls cond until it holds or a generous deadline passes. It is
// used only where the code under test exposes no completion signal (a
// dropped UDP request produces no reply to wait on).
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// Scenarios and jobs
// ---------------------------------------------------------------------------

func TestDefaultScenariosAndSimulatorConfig(t *testing.T) {
	scenarios := DefaultScenarios()
	if len(scenarios) != 5 {
		t.Fatalf("want 5 scenarios, got %d", len(scenarios))
	}
	names := map[string]bool{}
	for _, s := range scenarios {
		if names[s.Name] {
			t.Fatalf("duplicate scenario %q", s.Name)
		}
		names[s.Name] = true
		if s.Devices != 3000 || s.IntervalSeconds != 60 {
			t.Fatalf("%s: unexpected shape %+v", s.Name, s)
		}
		if s.Warmup <= time.Minute || s.Measure <= time.Minute {
			t.Fatalf("%s: warmup/measure must exceed one interval", s.Name)
		}
	}
	s := Scenario{Devices: 7, DeadSharePercent: 20, LatencyMS: 15, LossPercent: 2.5}
	cfg := s.SimulatorConfig()
	want := SimulatorConfig{
		DeviceCount: 7, Community: "public", DeadSharePercent: 20,
		Latency: 15 * time.Millisecond, LossPercent: 2.5, Interfaces: 30, WalkRoots: 19,
	}
	if cfg != want {
		t.Fatalf("SimulatorConfig = %+v, want %+v", cfg, want)
	}
}

func TestBuildJobs(t *testing.T) {
	cfg := SimulatorConfig{DeviceCount: 4, Community: "c", DeadSharePercent: 25, Interfaces: 3, WalkRoots: 2}
	ports := []int{1001, 1002, 1003, 1004}
	jobs := BuildJobs(cfg, 30, ports)
	// Device 0 is dead and gets no ping job.
	if len(jobs) != 7 {
		t.Fatalf("want 7 jobs, got %d", len(jobs))
	}
	poll := jobs[0]
	if poll.JobId != "poll:sim:sim-0" || poll.JobType != pb.JobType_POLL || poll.IntervalSeconds != 30 {
		t.Fatalf("unexpected poll job %v", poll)
	}
	if poll.SnmpDevice.Port != 1001 || poll.SnmpDevice.Community != "c" || poll.SnmpDevice.Ip != DeviceAddress(0) {
		t.Fatalf("unexpected device %v", poll.SnmpDevice)
	}
	if len(poll.Queries) != 2 || len(poll.Queries[0].OidColumns) != 10 || len(poll.Queries[0].OidIndexes) != 3 {
		t.Fatalf("unexpected GET query %v", poll.Queries)
	}
	if !slices.Equal(poll.Queries[1].Oids, WalkRoots(2)) {
		t.Fatalf("walk roots = %v", poll.Queries[1].Oids)
	}
	if jobs[1].JobId != "poll:sim:sim-1" || jobs[2].JobId != "ping:sim:sim-1" || jobs[2].JobType != pb.JobType_PING {
		t.Fatalf("unexpected order: %s %s", jobs[1].JobId, jobs[2].JobId)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("BuildJobs with too few ports must panic")
		}
	}()
	BuildJobs(cfg, 30, ports[:2])
}

func TestItoaZero(t *testing.T) {
	if itoa(0) != "0" || itoa(1234) != "1234" {
		t.Fatal("itoa mismatch")
	}
}

func TestRaiseFileLimit(t *testing.T) {
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		limit := orig
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			t.Fatalf("restore rlimit: %v", err)
		}
	}
	t.Cleanup(restore)

	if changed, err := RaiseFileLimit(orig.Cur); changed || err != nil {
		t.Fatalf("already satisfied: changed=%v err=%v", changed, err)
	}
	if orig.Cur >= orig.Max {
		t.Skip("soft limit already equals hard limit; raise branches unreachable")
	}

	changed, err := RaiseFileLimit(orig.Cur + 1)
	if !changed || err != nil {
		t.Fatalf("raise within hard: changed=%v err=%v", changed, err)
	}
	var now syscall.Rlimit
	_ = syscall.Getrlimit(syscall.RLIMIT_NOFILE, &now)
	if now.Cur != orig.Cur+1 {
		t.Fatalf("soft limit = %d, want %d", now.Cur, orig.Cur+1)
	}
	restore()

	if orig.Max == ^uint64(0) {
		return
	}
	changed, err = RaiseFileLimit(orig.Max + 1)
	if !changed || err != nil {
		t.Fatalf("clamp to hard: changed=%v err=%v", changed, err)
	}
	_ = syscall.Getrlimit(syscall.RLIMIT_NOFILE, &now)
	if now.Cur != orig.Max {
		t.Fatalf("soft limit = %d, want hard %d", now.Cur, orig.Max)
	}
	if changed, err := RaiseFileLimit(orig.Max + 1); changed || err != nil {
		t.Fatalf("soft already at hard: changed=%v err=%v", changed, err)
	}
}

// ---------------------------------------------------------------------------
// SNMP simulator: raw packet helpers
// ---------------------------------------------------------------------------

func seq(parts ...[]byte) []byte { return encodeTLVBytes(0x30, bytes.Join(parts, nil)) }

// buildRequest encodes a v1/v2c request with the simulator's own encoder.
func buildRequest(version int, community string, pduType byte, id, a, b int, varbinds []snmpVarbind) []byte {
	var list []byte
	for _, vb := range varbinds {
		list = append(list, seq(encodeOID(vb.oid), encodeValue(vb))...)
	}
	pdu := encodeTLVBytes(pduType, bytes.Join([][]byte{encodeInt(id), encodeInt(a), encodeInt(b), seq(list)}, nil))
	return seq(encodeInt(version), encodeTLVBytes(berOctetString, []byte(community)), pdu)
}

func nullVBs(oids ...string) []snmpVarbind {
	out := make([]snmpVarbind, len(oids))
	for i, oid := range oids {
		out[i] = snmpVarbind{oid: oid, tag: berNull}
	}
	return out
}

func exchange(t *testing.T, sim *Simulator, device int, packet []byte) []byte {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(sim.DeviceAddress(device), strconv.Itoa(sim.DevicePort(device))))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return buf[:n]
}

func send(t *testing.T, sim *Simulator, device int, packet []byte) {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(sim.DeviceAddress(device), strconv.Itoa(sim.DevicePort(device))))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
}

func client(sim *Simulator, device int) *gosnmp.GoSNMP {
	return &gosnmp.GoSNMP{
		Target:    sim.DeviceAddress(device),
		Port:      uint16(sim.DevicePort(device)),
		Community: "public",
		Version:   gosnmp.Version2c,
		Timeout:   5 * time.Second,
		Retries:   0,
		MaxOids:   gosnmp.MaxOids,
	}
}

func startSim(t *testing.T, ctx context.Context, cfg SimulatorConfig) *Simulator {
	t.Helper()
	sim, err := StartSimulator(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sim.Close)
	return sim
}

// ---------------------------------------------------------------------------
// SNMP simulator: loopback integration
// ---------------------------------------------------------------------------

func TestStartSimulatorRejectsEmptyFleet(t *testing.T) {
	if _, err := StartSimulator(context.Background(), SimulatorConfig{}); err == nil {
		t.Fatal("expected error for zero devices")
	}
}

// openFDs counts this process's open descriptors.
func openFDs(t *testing.T) uint64 {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot count descriptors: %v", err)
	}
	return uint64(len(entries))
}

// lowestFreeFD returns the highest of the n lowest free descriptor numbers.
func lowestFreeFD(t *testing.T, n int) uint64 {
	t.Helper()
	var highest uint64
	files := make([]*os.File, 0, n)
	for range n {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		highest = max(highest, uint64(f.Fd()))
	}
	for _, f := range files {
		_ = f.Close()
	}
	return highest
}

// TestStartFailuresReleaseResources lowers RLIMIT_NOFILE so binds fail
// part-way: the simulator must tear down the devices it already bound and
// the channel server must surface the listen error.
func TestStartFailuresReleaseResources(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("descriptor accounting uses /proc/self/fd")
	}
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		limit := orig
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			t.Fatalf("restore rlimit: %v", err)
		}
	}
	t.Cleanup(restore)
	setSoft := func(soft uint64) {
		limit := syscall.Rlimit{Cur: soft, Max: orig.Max}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			t.Fatal(err)
		}
	}

	// Initialise the network poller first so its own descriptors are not
	// charged against the budget below.
	warm, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = warm.Close()
	before := openFDs(t)

	// RLIMIT_NOFILE bounds descriptor numbers, not counts, so derive the
	// limit from the lowest free numbers: allow four device sockets, then
	// the fifth bind fails.
	setSoft(lowestFreeFD(t, 4) + 1)
	_, simErr := StartSimulator(context.Background(), SimulatorConfig{DeviceCount: 64})
	restore()
	// With the limit at the lowest free number no socket can be created.
	setSoft(lowestFreeFD(t, 1))
	srv, chanErr := StartChannelServer(context.Background(), ChannelOptions{Jobs: testJobs()})
	restore()
	if srv != nil {
		srv.Stop()
	}

	if simErr == nil || !strings.Contains(simErr.Error(), "bind virtual device") {
		t.Fatalf("simulator error = %v", simErr)
	}
	if chanErr == nil || !strings.Contains(chanErr.Error(), "listen stub channel") {
		t.Fatalf("channel error = %v", chanErr)
	}
	if after := openFDs(t); after > before {
		t.Fatalf("partial bind leaked descriptors: %d before, %d after", before, after)
	}
}

func TestSimulatorGosnmpRoundTrips(t *testing.T) {
	sim := startSim(t, context.Background(), SimulatorConfig{DeviceCount: 2})
	if len(sim.Ports()) != 2 || sim.Ports()[1] != sim.DevicePort(1) {
		t.Fatalf("ports = %v", sim.Ports())
	}
	if sim.IsDead(0) || sim.IsDead(1) {
		t.Fatal("no device should be dead")
	}

	g := client(sim, 1)
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Conn.Close() }()

	_, _, flat := GETOIDColumns(30)
	oids := []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0",
		flat[0], flat[30], flat[150], flat[299], "1.3.6.1.4.1.50000.2.2", "1.3.6.1.9.9.9"}
	pkt, err := g.Get(oids)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt.Variables) != len(oids) {
		t.Fatalf("got %d varbinds", len(pkt.Variables))
	}
	byName := map[string]gosnmp.SnmpPDU{}
	for _, v := range pkt.Variables {
		byName[strings.TrimPrefix(v.Name, ".")] = v
	}
	check := func(oid string, typ gosnmp.Asn1BER, value any) {
		t.Helper()
		v := byName[oid]
		if v.Type != typ {
			t.Fatalf("%s type = %v, want %v", oid, v.Type, typ)
		}
		if value != nil && !equalValue(v.Value, value) {
			t.Fatalf("%s value = %#v, want %#v", oid, v.Value, value)
		}
	}
	check("1.3.6.1.2.1.1.1.0", gosnmp.OctetString, []byte("towerops-load-sim"))
	check("1.3.6.1.2.1.1.2.0", gosnmp.ObjectIdentifier, ".1.3.6.1.4.1.50000.1.1")
	check("1.3.6.1.2.1.1.3.0", gosnmp.TimeTicks, uint32(100_000_001))
	check("1.3.6.1.2.1.1.5.0", gosnmp.OctetString, []byte("sim-1"))
	check(flat[0], gosnmp.Integer, 1000+1+1)
	check(flat[30], gosnmp.OctetString, []byte("eth1"))
	check(flat[150], gosnmp.Counter32, uint(1000+17+5*100+1))
	check(flat[299], gosnmp.Gauge32, uint(1030))
	check("1.3.6.1.4.1.50000.2.2", gosnmp.OctetString, []byte("leaf-1.3.6.1.4.1.50000.2.2"))
	check("1.3.6.1.9.9.9", gosnmp.NoSuchObject, nil)

	next, err := g.GetNext([]string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.50000.19.2"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Variables[0].Name != ".1.3.6.1.2.1.1.2.0" || next.Variables[1].Type != gosnmp.EndOfMibView {
		t.Fatalf("getnext = %+v", next.Variables)
	}

	bulk, err := g.GetBulk([]string{"1.3.6.1.2.1.1", "1.3.6.1.2.1.2.2.1.1"}, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(bulk.Variables) != 6 || bulk.Variables[0].Name != ".1.3.6.1.2.1.1.1.0" ||
		bulk.Variables[1].Name != ".1.3.6.1.2.1.2.2.1.1.1" || bulk.Variables[5].Name != ".1.3.6.1.2.1.2.2.1.1.5" {
		t.Fatalf("getbulk = %+v", bulk.Variables)
	}

	// Repetition-major end to end: with zero non-repeaters the first four
	// bindings of a two-root GetBulk alternate root 1, root 2, root 1,
	// root 2 (issue 226).
	positional, err := g.GetBulk([]string{"1.3.6.1.4.1.50000.1", "1.3.6.1.4.1.50000.2"}, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(positional.Variables) < 4 {
		t.Fatalf("positional getbulk returned %d bindings, want at least 4", len(positional.Variables))
	}
	for i := range 4 {
		wantRoot := fmt.Sprintf(".1.3.6.1.4.1.50000.%d.", i%2+1)
		if !strings.HasPrefix(positional.Variables[i].Name, wantRoot) {
			t.Fatalf("binding %d = %s, want a leaf of root %d (full reply %+v)",
				i, positional.Variables[i].Name, i%2+1, positional.Variables)
		}
	}

	walk, err := g.BulkWalkAll("1.3.6.1.4.1.50000")
	if err != nil {
		t.Fatal(err)
	}
	if len(walk) != 2*19 {
		t.Fatalf("walk returned %d leaves", len(walk))
	}

	stats := sim.Stats()
	if stats.Requests.Load() != stats.Responses.Load() || stats.Malformed.Load() != 0 || stats.Dropped.Load() != 0 {
		t.Fatalf("stats requests=%d responses=%d malformed=%d dropped=%d", stats.Requests.Load(),
			stats.Responses.Load(), stats.Malformed.Load(), stats.Dropped.Load())
	}
}

func equalValue(got, want any) bool {
	if b, ok := want.([]byte); ok {
		g, ok := got.([]byte)
		return ok && bytes.Equal(g, b)
	}
	return got == want
}

func TestSimulatorV1MissingOIDAndRawPaths(t *testing.T) {
	sim := startSim(t, context.Background(), SimulatorConfig{DeviceCount: 1, Latency: time.Millisecond})

	reply := exchange(t, sim, 0, buildRequest(0, "x", pduGet, 77, 0, 0,
		nullVBs("1.3.6.1.2.1.1.5.0", "1.3.9", "1.3.10")))
	resp, err := decodePacket(reply)
	if err != nil {
		t.Fatal(err)
	}
	if resp.pduType != pduResponse || resp.requestID != 77 || string(resp.community) != "x" || resp.version != 0 {
		t.Fatalf("unexpected header %+v", resp)
	}
	if resp.errorStatus != snmpErrNoSuchName || resp.errorIndex != 2 {
		t.Fatalf("v1 miss: status=%d index=%d", resp.errorStatus, resp.errorIndex)
	}
	if resp.varbinds[1].tag != berNull || resp.varbinds[2].tag != berNull {
		t.Fatalf("v1 miss varbinds %+v", resp.varbinds)
	}

	reply = exchange(t, sim, 0, buildRequest(1, "x", pduGetNext, 78, 0, 0, nullVBs("1.3.6.1.2.1.1.1.0")))
	resp, err = decodePacket(reply)
	if err != nil || resp.varbinds[0].oid != "1.3.6.1.2.1.1.2.0" {
		t.Fatalf("getnext reply %+v err=%v", resp, err)
	}

	// A huge GETBULK (10 chains x 200 repetitions over the full 342-object
	// MIB) must be shrink-fit under maxReplyBytes rather than dropped.
	oids := make([]string, 10)
	for i := range oids {
		oids[i] = "1.3"
	}
	reply = exchange(t, sim, 0, buildRequest(1, "x", pduGetBulk, 79, 0, 200, nullVBs(oids...)))
	if len(reply) > maxReplyBytes {
		t.Fatalf("reply %d bytes exceeds cap", len(reply))
	}

	// Garbage and unsupported PDU types count as malformed without a reply.
	send(t, sim, 0, []byte{0xde, 0xad})
	send(t, sim, 0, buildRequest(1, "x", 0xa3, 80, 0, 0, nullVBs("1.3.6")))
	waitFor(t, "malformed count", func() bool { return sim.Stats().Malformed.Load() == 2 })
}

func TestSimulatorDeadAndLoss(t *testing.T) {
	dead := startSim(t, context.Background(), SimulatorConfig{DeviceCount: 2, DeadSharePercent: 50})
	if !dead.IsDead(0) || dead.IsDead(1) {
		t.Fatal("device 0 should be the only dead device")
	}
	send(t, dead, 0, buildRequest(1, "public", pduGet, 1, 0, 0, nullVBs("1.3.6.1.2.1.1.1.0")))
	waitFor(t, "dead drop", func() bool { return dead.Stats().Dropped.Load() == 1 })

	lossy := startSim(t, context.Background(), SimulatorConfig{DeviceCount: 1, LossPercent: 100})
	send(t, lossy, 0, buildRequest(1, "public", pduGet, 1, 0, 0, nullVBs("1.3.6.1.2.1.1.1.0")))
	waitFor(t, "loss drop", func() bool { return lossy.Stats().Dropped.Load() == 1 })
	if lossy.Stats().Responses.Load() != 0 {
		t.Fatal("lossy device answered")
	}
}

func TestSimulatorStopsOnCanceledContextAfterRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sim := startSim(t, ctx, SimulatorConfig{DeviceCount: 1})
	cancel()
	// Sockets stay open, so the goroutine can only exit by reading this
	// packet and then observing the canceled context.
	send(t, sim, 0, buildRequest(1, "public", pduGet, 1, 0, 0, nullVBs("1.3.6.1.2.1.1.1.0")))
	done := make(chan struct{})
	go func() { sim.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("device goroutine did not exit")
	}
	if sim.Stats().Requests.Load() != 0 {
		t.Fatal("a request after cancel must not be counted")
	}
}

func TestSimulatorCloseInterruptsLatency(t *testing.T) {
	sim, err := StartSimulator(context.Background(), SimulatorConfig{DeviceCount: 1, Latency: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	send(t, sim, 0, buildRequest(1, "public", pduGet, 1, 0, 0, nullVBs("1.3.6.1.2.1.1.1.0")))
	waitFor(t, "request accepted", func() bool { return sim.Stats().Requests.Load() == 1 })
	sim.Close() // Must return promptly despite the hour-long latency.
	if sim.Stats().Responses.Load() != 0 {
		t.Fatal("reply sent despite close")
	}
}

// ---------------------------------------------------------------------------
// SNMP simulator: unit level
// ---------------------------------------------------------------------------

func TestAnswerEdgeCases(t *testing.T) {
	s := &Simulator{cfg: SimulatorConfig{DeviceCount: 1}, mib: buildMIB(2, 1)}

	req := &snmpRequest{version: 0, pduType: pduGet, varbinds: nullVBs("1.9", "1.3.6.1.2.1.1.1.0")}
	vbs := s.answer(req, 0)
	if req.errorStatus != snmpErrNoSuchName || req.errorIndex != 1 || vbs[0].tag != berNull || vbs[1].tag != berOctetString {
		t.Fatalf("v1 answer %+v status=%d index=%d", vbs, req.errorStatus, req.errorIndex)
	}

	req = &snmpRequest{version: 1, pduType: pduGet, varbinds: nullVBs("1.9")}
	if vbs := s.answer(req, 0); vbs[0].tag != berNoSuch || req.errorStatus != 0 {
		t.Fatalf("v2c miss %+v", vbs)
	}

	last := joinOID(s.mib.objects[len(s.mib.objects)-1].oid)
	req = &snmpRequest{version: 1, pduType: pduGetNext, varbinds: nullVBs(last)}
	if vbs := s.answer(req, 0); len(vbs) != 1 || vbs[0].tag != berEndOfMib || vbs[0].oid != last {
		t.Fatalf("end of mib %+v", vbs)
	}

	// maxRepetitions 0 is clamped to one repetition; nonRepeaters 1 keeps
	// the first varbind to a single step.
	req = &snmpRequest{version: 1, pduType: pduGetBulk, nonRepeaters: 1, maxRepetitions: 0,
		varbinds: nullVBs("1.3", "1.3.6.1.2.1.2")}
	if vbs := s.answer(req, 0); len(vbs) != 2 || vbs[1].oid != "1.3.6.1.2.1.2.2.1.1.1" {
		t.Fatalf("bulk clamp %+v", vbs)
	}

	req = &snmpRequest{version: 1, pduType: pduGetBulk, maxRepetitions: 3, varbinds: nullVBs(last)}
	if vbs := s.answer(req, 0); len(vbs) != 1 || vbs[0].tag != berEndOfMib {
		t.Fatalf("bulk end %+v", vbs)
	}
}

// GETBULK repeaters interleave repetition-major per RFC 3416: a reply to
// two request OIDs alternates their rows instead of finishing one column
// before starting the next (issue 226). NonInterleavedBulk keeps the old
// varbind-major order to model a non-conforming device.
func TestAnswerGetBulkInterleavesRepeaters(t *testing.T) {
	interleaved := []string{
		"1.3.6.1.4.1.50000.1.1", "1.3.6.1.4.1.50000.2.1",
		"1.3.6.1.4.1.50000.1.2", "1.3.6.1.4.1.50000.2.2",
	}
	varbindMajor := []string{
		"1.3.6.1.4.1.50000.1.1", "1.3.6.1.4.1.50000.1.2",
		"1.3.6.1.4.1.50000.2.1", "1.3.6.1.4.1.50000.2.2",
	}
	for _, tc := range []struct {
		name string
		non  bool
		want []string
	}{
		{"rfc interleaved", false, interleaved},
		{"non-conforming varbind-major", true, varbindMajor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Simulator{cfg: SimulatorConfig{DeviceCount: 1, NonInterleavedBulk: tc.non}, mib: buildMIB(2, 2)}
			req := &snmpRequest{version: 1, pduType: pduGetBulk, nonRepeaters: 0, maxRepetitions: 2,
				varbinds: nullVBs("1.3.6.1.4.1.50000.1", "1.3.6.1.4.1.50000.2")}
			vbs := s.answer(req, 0)
			if len(vbs) < 4 {
				t.Fatalf("answer returned %d bindings, want at least 4: %+v", len(vbs), vbs)
			}
			for i, want := range tc.want {
				if vbs[i].oid != want {
					t.Fatalf("binding %d = %s, want %s (full reply %+v)", i, vbs[i].oid, want, vbs)
				}
			}
		})
	}
}

// TestDecodePacketIntegerVarbindValue guards #157: decodePacket must decode
// an INTEGER request varbind from its content octets, not hand them to a
// whole-TLV decoder that rejects or misreads them.
func TestDecodePacketIntegerVarbindValue(t *testing.T) {
	packet := buildRequest(1, "c", pduGet, 1, 0, 0,
		[]snmpVarbind{{oid: "1.3.6.1.2.1.1.1.0", tag: berInteger, value: int32(-5)}})
	req, err := decodePacket(packet)
	if err != nil {
		t.Fatalf("decodePacket: %v", err)
	}
	if req.varbinds[0].value != int32(-5) {
		t.Fatalf("value = %v, want -5", req.varbinds[0].value)
	}
}

// TestEnterpriseLeafValueMisclassified guards #158: enterprise leaves
// 1.3.6.1.4.1.50000.<root>.2 carry the root number at index 7, so roots 1
// and 5 must still render "leaf-<oid>" rather than the sysDescr or sysName
// text.
func TestEnterpriseLeafValueMisclassified(t *testing.T) {
	m := buildMIB(1, 5)
	for _, oid := range []string{"1.3.6.1.4.1.50000.1.2", "1.3.6.1.4.1.50000.5.2"} {
		vb := m.value(m.byOID[oid], 0)
		if got, _ := vb.value.([]byte); string(got) != "leaf-"+oid {
			t.Errorf("%s = %q, want %q", oid, got, "leaf-"+oid)
		}
	}
}

func TestMIBValueUnknownTag(t *testing.T) {
	m := &simMIB{objects: []simObject{{oid: []uint32{1, 3}, tag: 0x99}}}
	if vb := m.value(0, 0); vb.tag != berNull || vb.oid != "1.3" {
		t.Fatalf("unknown tag renders %+v", vb)
	}
}

func TestEncodeValueBranches(t *testing.T) {
	cases := []struct {
		vb   snmpVarbind
		want []byte
	}{
		{snmpVarbind{tag: berInteger, value: int32(5)}, []byte{berInteger, 1, 5}},
		{snmpVarbind{tag: berInteger, value: 300}, []byte{berInteger, 2, 1, 0x2c}},
		{snmpVarbind{tag: berInteger, value: "x"}, []byte{berNull, 0}},
		{snmpVarbind{tag: berOctetString, value: "ab"}, []byte{berOctetString, 2, 'a', 'b'}},
		{snmpVarbind{tag: berOctetString, value: []byte("c")}, []byte{berOctetString, 1, 'c'}},
		{snmpVarbind{tag: berOctetString, value: 1}, []byte{berNull, 0}},
		{snmpVarbind{tag: berOID, value: "1.3.6"}, []byte{berOID, 2, 0x2b, 6}},
		{snmpVarbind{tag: berOID, value: 1}, []byte{berNull, 0}},
		{snmpVarbind{tag: berTimeTicks, value: uint32(1)}, []byte{berTimeTicks, 1, 1}},
		{snmpVarbind{tag: berTimeTicks, value: 1}, []byte{berNull, 0}},
		{snmpVarbind{tag: berCounter, value: uint64(256)}, []byte{berCounter, 2, 1, 0}},
		{snmpVarbind{tag: berCounter, value: 1}, []byte{berNull, 0}},
		{snmpVarbind{tag: berGauge, value: uint32(0)}, []byte{berGauge, 1, 0}},
		{snmpVarbind{tag: berGauge, value: 1}, []byte{berNull, 0}},
		{snmpVarbind{tag: berNull}, []byte{berNull, 0}},
		{snmpVarbind{tag: berNoSuch}, []byte{berNoSuch, 0}},
		{snmpVarbind{tag: berEndOfMib}, []byte{berEndOfMib, 0}},
		{snmpVarbind{tag: 0x7f}, []byte{berNull, 0}},
	}
	for i, c := range cases {
		if got := encodeValue(c.vb); !bytes.Equal(got, c.want) {
			t.Errorf("case %d: encodeValue(%+v) = % x, want % x", i, c.vb, got, c.want)
		}
	}
	if encodeOIDContent([]uint32{1}) != nil {
		t.Fatal("single-arc OID must encode to nil")
	}
	if got := encodeOIDContent([]uint32{1, 3, 50000}); !bytes.Equal(got, []byte{0x2b, 0x83, 0x86, 0x50}) {
		t.Fatalf("multi-byte arc = % x", got)
	}
}

func TestDecodeTLVErrors(t *testing.T) {
	for _, data := range [][]byte{nil, {0x04}, {0x04, 0x80}, {0x04, 0x83, 1}, {0x04, 5, 1}, {0x04, 0x81, 0x10, 0}} {
		if _, _, err := decodeTLV(data); err == nil {
			t.Errorf("decodeTLV(% x) succeeded", data)
		}
	}
	if v, rest, err := decodeTLV([]byte{0x04, 0x81, 0x01, 'z', 9}); err != nil || string(v.value) != "z" || !bytes.Equal(rest, []byte{9}) {
		t.Fatalf("long form decode v=%+v rest=% x err=%v", v, rest, err)
	}
	for _, data := range [][]byte{{0x04, 1, 1}, {0x02, 0}, {0x02, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		if _, _, err := decodeInt(data); err == nil {
			t.Errorf("decodeInt(% x) succeeded", data)
		}
	}
	for _, data := range [][]byte{nil, {0x2b, 0x81}, append([]byte{0x2b}, bytes.Repeat([]byte{0xff}, 10)...)} {
		if _, err := decodeOIDValue(data); err == nil {
			t.Errorf("decodeOIDValue(% x) succeeded", data)
		}
	}
}

func TestDecodePacketErrors(t *testing.T) {
	ver := encodeInt(1)
	comm := encodeTLVBytes(berOctetString, []byte("c"))
	i0 := encodeInt(0)
	pdu := func(body ...[]byte) []byte { return encodeTLVBytes(pduGet, bytes.Join(body, nil)) }
	withList := func(list []byte) []byte { return seq(ver, comm, pdu(i0, i0, i0, list)) }
	null := []byte{berNull, 0}

	cases := map[string][]byte{
		"not sequence":      {0x04, 0},
		"truncated":         {0x30, 5},
		"no version":        seq(),
		"bad community":     seq(ver, encodeInt(2)),
		"no pdu":            seq(ver, comm),
		"no request id":     seq(ver, comm, pdu()),
		"no error status":   seq(ver, comm, pdu(i0)),
		"no error index":    seq(ver, comm, pdu(i0, i0)),
		"list not sequence": withList(encodeTLVBytes(berOctetString, nil)),
		"entry not seq":     withList(seq(encodeTLVBytes(berOctetString, nil))),
		"empty entry":       withList(seq(seq())),
		"name not OID":      withList(seq(seq(encodeInt(1), null))),
		"empty OID":         withList(seq(seq(encodeTLVBytes(berOID, nil), null))),
		"bad integer value": withList(seq(seq(encodeOID("1.3"), []byte{berInteger, 0}))),
		"missing value":     withList(seq(seq(encodeOID("1.3")))),
	}
	for name, data := range cases {
		if _, err := decodePacket(data); err == nil {
			t.Errorf("%s: decodePacket succeeded", name)
		}
	}

	// GETBULK without varbinds keeps the raw error fields.
	req, err := decodePacket(seq(ver, comm, encodeTLVBytes(pduGetBulk, bytes.Join([][]byte{i0, encodeInt(3), encodeInt(4), seq()}, nil))))
	if err != nil || req.errorStatus != 3 || req.maxRepetitions != 0 {
		t.Fatalf("empty bulk %+v err=%v", req, err)
	}
	req, err = decodePacket(buildRequest(1, "c", pduGetBulk, 9, 2, 25, nullVBs("1.3")))
	if err != nil || req.nonRepeaters != 2 || req.maxRepetitions != 25 || req.errorStatus != 0 || req.errorIndex != 0 {
		t.Fatalf("bulk fields %+v err=%v", req, err)
	}
}

func TestScenarioSchedulePhaseNonPositiveInterval(t *testing.T) {
	now := time.Unix(1_700_000_000, 5)
	if got := ScenarioSchedulePhase("x", 0, now); !got.Equal(now) {
		t.Fatalf("zero interval = %v", got)
	}
	if got := ScenarioSchedulePhase("x", -time.Second, now); !got.Equal(now) {
		t.Fatalf("negative interval = %v", got)
	}
}

func TestDeviceAddressSpread(t *testing.T) {
	sim := &Simulator{}
	if DeviceAddress(0) != sim.DeviceAddress(0) {
		t.Fatal("method and function disagree")
	}
	seen := map[string]bool{}
	for i := range 600 {
		addr := DeviceAddress(i)
		if net.ParseIP(addr) == nil || !net.ParseIP(addr).IsLoopback() {
			t.Fatalf("device %d address %q is not loopback", i, addr)
		}
		seen[addr] = true
	}
	if len(seen) != 600 && len(seen) != 1 {
		t.Fatalf("unexpected address spread %d", len(seen))
	}
}

// ---------------------------------------------------------------------------
// Channel server: wire helpers
// ---------------------------------------------------------------------------

func encodeClientPush(joinRef, ref, topic, event string, payload []byte) []byte {
	out := []byte{0, byte(len(joinRef)), byte(len(ref)), byte(len(topic)), byte(len(event))}
	out = append(out, joinRef...)
	out = append(out, ref...)
	out = append(out, topic...)
	out = append(out, event...)
	return append(out, payload...)
}

type serverPush struct {
	topic, event string
	payload      []byte
}

func decodeServerPush(t *testing.T, data []byte) serverPush {
	t.Helper()
	if len(data) < 4 || data[0] != 0 || data[1] != 0 {
		t.Fatalf("bad server push header % x", data)
	}
	topicLen, eventLen := int(data[2]), int(data[3])
	rest := data[4:]
	return serverPush{
		topic:   string(rest[:topicLen]),
		event:   string(rest[topicLen : topicLen+eventLen]),
		payload: rest[topicLen+eventLen:],
	}
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	data, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func startChannel(t *testing.T, opts ChannelOptions) *ChannelServer {
	t.Helper()
	srv, err := StartChannelServer(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv
}

func dial(t *testing.T, srv *ChannelServer) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, srv.BaseURL()+"/socket/agent/websocket", nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(16 << 20)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func write(t *testing.T, conn *websocket.Conn, kind websocket.MessageType, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.Write(ctx, kind, data); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, conn *websocket.Conn) (websocket.MessageType, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kind, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return kind, data
}

func expectClosed(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			if ctx.Err() != nil {
				t.Fatal("server did not close the connection")
			}
			return
		}
	}
}

func readWire(t *testing.T, conn *websocket.Conn) channelWire {
	t.Helper()
	kind, data := read(t, conn)
	if kind != websocket.MessageText {
		t.Fatalf("want text frame, got %v", kind)
	}
	var msg channelWire
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
	return msg
}

func testJobs() []*pb.AgentJob {
	cfg := SimulatorConfig{DeviceCount: 3, Community: "public", DeadSharePercent: 33, Interfaces: 2, WalkRoots: 1}
	return BuildJobs(cfg, 60, []int{1, 2, 3})
}

// ---------------------------------------------------------------------------
// Channel server: integration
// ---------------------------------------------------------------------------

func TestStartChannelServerRequiresJobs(t *testing.T) {
	if _, err := StartChannelServer(context.Background(), ChannelOptions{}); err == nil {
		t.Fatal("expected error without jobs")
	}
}

func TestChannelModernV2Session(t *testing.T) {
	jobs := testJobs()
	if len(jobs) != 5 {
		t.Fatalf("fixture has %d jobs", len(jobs))
	}
	srv := startChannel(t, ChannelOptions{Jobs: jobs, Revision: 7, ChunkJobs: 2})
	if srv.RevisionApplied() {
		t.Fatal("revision cannot be applied before a heartbeat")
	}
	conn := dial(t, srv)
	const topic = "agent:abc"

	write(t, conn, websocket.MessageText, []byte(`["1","1","`+topic+`","phx_join",`+
		`{"capabilities":["inventory_update_v1","result_batch_v1","result_ack_v1","bogus"]}]`))
	reply := readWire(t, conn)
	if reply.Event != "phx_reply" || reply.Topic != topic || reply.Ref == nil || *reply.Ref != "1" {
		t.Fatalf("join reply %+v", reply)
	}
	var joinPayload struct {
		Status   string `json:"status"`
		Response struct {
			Capabilities []string `json:"capabilities"`
		} `json:"response"`
	}
	if err := json.Unmarshal(reply.Payload, &joinPayload); err != nil {
		t.Fatal(err)
	}
	if joinPayload.Status != "ok" || !slices.Equal(joinPayload.Response.Capabilities, serverCapabilities()) {
		t.Fatalf("join payload %s", reply.Payload)
	}
	if srv.Joins() != 1 {
		t.Fatalf("joins = %d", srv.Joins())
	}

	var upserts int
	for chunk := 1; chunk <= 3; chunk++ {
		kind, data := read(t, conn)
		if kind != websocket.MessageBinary {
			t.Fatalf("chunk %d kind %v", chunk, kind)
		}
		push := decodeServerPush(t, data)
		if push.topic != topic || push.event != "inventory_update" {
			t.Fatalf("chunk push %+v", push)
		}
		var update pb.AgentInventoryUpdate
		if err := proto.Unmarshal(push.payload, &update); err != nil {
			t.Fatal(err)
		}
		if update.Revision != 7 || !update.FullSync || update.ChunkIndex != uint32(chunk) || update.ChunkCount != 3 {
			t.Fatalf("chunk %d header %v", chunk, &update)
		}
		for _, job := range update.Upserts {
			if job.JobType == pb.JobType_POLL && len(job.Queries[0].Oids) != 0 {
				t.Fatal("modern inventory must keep the compact column form")
			}
		}
		upserts += len(update.Upserts)
	}
	if upserts != len(jobs) {
		t.Fatalf("upserts = %d", upserts)
	}

	// Phoenix heartbeat with a ref gets a reply; without one it does not.
	write(t, conn, websocket.MessageText, []byte(`[null,null,"phoenix","heartbeat",{}]`))
	write(t, conn, websocket.MessageText, []byte(`[null,"2","phoenix","heartbeat",{}]`))
	if hb := readWire(t, conn); hb.Topic != "phoenix" || hb.Ref == nil || *hb.Ref != "2" {
		t.Fatalf("phoenix heartbeat reply %+v", hb)
	}

	// Agent heartbeats: undecodable, zero revision, then the applied one.
	write(t, conn, websocket.MessageBinary, encodeClientPush("1", "3", topic, "heartbeat", []byte{0xff}))
	write(t, conn, websocket.MessageBinary, encodeClientPush("1", "", topic, "heartbeat",
		mustMarshal(t, &pb.AgentHeartbeat{Version: "x"})))
	write(t, conn, websocket.MessageBinary, encodeClientPush("1", "4", topic, "heartbeat",
		mustMarshal(t, &pb.AgentHeartbeat{AppliedRevision: 7})))
	// Garbage frames are skipped without closing the session.
	write(t, conn, websocket.MessageText, []byte("not json"))
	write(t, conn, websocket.MessageBinary, []byte{1, 2, 3})
	// A direct V2 binary result event is recorded without an ack.
	write(t, conn, websocket.MessageBinary, encodeClientPush("1", "", topic, "monitoring_check",
		mustMarshal(t, &pb.MonitoringCheck{DeviceId: "sim-2"})))

	batch := &pb.AgentResultBatch{Results: []*pb.AgentResultEnvelope{
		{Event: "result", Sequence: 1, Payload: mustMarshal(t, &pb.SnmpResult{JobId: "poll:sim:sim-1"})},
		{Event: "result", Sequence: 2, Payload: mustMarshal(t, &pb.SnmpResult{JobId: "poll:sim:sim-2", Sequence: 1})},
		{Event: "result", Sequence: 3, Payload: mustMarshal(t, &pb.SnmpResult{JobId: "poll:sim:sim-2", Sequence: 2, Final: true, Partial: true})},
		{Event: "result", Sequence: 4, Payload: mustMarshal(t, &pb.SnmpResult{JobId: "poll:sim:sim-0", Sequence: 2, Final: true})},
		{Event: "monitoring_check", Sequence: 5, Payload: mustMarshal(t, &pb.MonitoringCheck{DeviceId: "sim-1"})},
		{Event: "error", Sequence: 6, Payload: mustMarshal(t, &pb.AgentError{DeviceId: "sim-1", JobId: "j", Message: "boom"})},
		{Event: "error", Sequence: 7, Payload: []byte{0xff}},
		{Event: "weird", Sequence: 8},
		{Event: "result", Sequence: 9, Payload: []byte{0xff}},
		{Event: "monitoring_check", Sequence: 10, Payload: []byte{0xff}},
	}}
	write(t, conn, websocket.MessageBinary, encodeClientPush("1", "5", topic, "result_batch", mustMarshal(t, batch)))
	kind, data := read(t, conn)
	if kind != websocket.MessageBinary {
		t.Fatalf("ack kind %v", kind)
	}
	push := decodeServerPush(t, data)
	var ack pb.AgentResultAck
	if err := proto.Unmarshal(push.payload, &ack); err != nil || push.event != "result_ack" || ack.CumulativeSequence != 10 {
		t.Fatalf("ack %+v %v err=%v", push, &ack, err)
	}

	if !srv.RevisionApplied() {
		t.Fatal("heartbeat revision not applied")
	}
	report := srv.Ledger().Evaluate(map[string]string{
		"snmp:poll:sim:sim-1": "poll 1",
		"snmp:poll:sim:sim-2": "poll 2",
		"snmp:poll:sim:sim-0": "poll 0",
		"ping:sim-1":          "ping 1",
		"ping:sim-2":          "ping 2",
	})
	if report.ReceivedResults != 7 || report.CompletedKeys != 5 || report.PartialResults != 1 {
		t.Fatalf("report %+v", report)
	}
	if !slices.Equal(report.MissingKeys, []string{"poll 0 (snmp:poll:sim:sim-0)"}) {
		t.Fatalf("missing %v", report.MissingKeys)
	}
	if len(report.AgentErrors) != 3 || !slices.Contains(report.AgentErrors, "sim-1/j: boom") {
		t.Fatalf("agent errors %v", report.AgentErrors)
	}
	if report.LagSamples != 6 || report.LagP95 < 0 || report.LagP95 > 2*time.Minute {
		t.Fatalf("lag p95=%v samples=%d", report.LagP95, report.LagSamples)
	}

	srv.ResetLedger()
	if r := srv.Ledger().Evaluate(nil); r.ReceivedResults != 0 || r.LagSamples != 0 {
		t.Fatalf("reset ledger %+v", r)
	}

	// A deliberate outage closes the session and refuses new upgrades.
	srv.StartDrop(time.Hour)
	if !srv.Dropping() || srv.Disconnects() != 1 {
		t.Fatal("drop window not active")
	}
	expectClosed(t, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, srv.BaseURL()+"/socket/agent/websocket", nil)
	if err == nil {
		t.Fatal("dial during outage succeeded")
	}
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("outage response %v", resp)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
}

func TestChannelLegacySession(t *testing.T) {
	jobs := testJobs()
	discover := &pb.AgentJob{JobId: "disc", JobType: pb.JobType_DISCOVER, Queries: []*pb.SnmpQuery{
		{QueryType: pb.QueryType_GET, Oids: []string{"1.3.6.1.2.1.1.1.0"}, OidColumns: []string{"1.3"}, OidIndexes: []uint32{1}},
	}}
	jobs = append(jobs, nil, discover)
	srv := startChannel(t, ChannelOptions{Jobs: jobs, Revision: 0})
	if !srv.RevisionApplied() {
		t.Fatal("revision zero is always applied")
	}
	conn := dial(t, srv)
	const topic = "agent:legacy"

	// A non-object payload yields no capabilities and the legacy jobs frame.
	write(t, conn, websocket.MessageText, []byte(`{"topic":"`+topic+`","event":"phx_join","payload":"x","ref":"1"}`))
	reply := readWire(t, conn)
	if reply.Event != "phx_reply" || strings.Contains(string(reply.Payload), "capabilities") {
		t.Fatalf("legacy join reply %+v", reply)
	}
	msg := readWire(t, conn)
	if msg.Event != "jobs" || msg.Topic != topic {
		t.Fatalf("jobs frame %+v", msg)
	}
	raw, err := decodeBinaryEnvelope(msg.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var list pb.AgentJobList
	if err := proto.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Jobs) != 6 {
		t.Fatalf("legacy jobs = %d", len(list.Jobs))
	}
	for _, job := range list.Jobs {
		switch job.JobId {
		case "disc":
			if !slices.Equal(job.Queries[0].Oids, []string{"1.3.6.1.2.1.1.1.0"}) {
				t.Fatalf("explicit OIDs rewritten: %v", job.Queries[0].Oids)
			}
		case "poll:sim:sim-1":
			if len(job.Queries[0].Oids) != 20 || job.Queries[0].Oids[0] != "1.3.6.1.2.1.2.2.1.1.1" {
				t.Fatalf("expanded OIDs %v", job.Queries[0].Oids)
			}
		}
	}

	envelope := func(m proto.Message) json.RawMessage { return binaryEnvelope(mustMarshal(t, m)) }
	legacy := func(event string, payload json.RawMessage) []byte {
		data, _ := json.Marshal(channelWire{Topic: topic, Event: event, Payload: payload})
		return data
	}
	write(t, conn, websocket.MessageText, legacy("result", envelope(&pb.SnmpResult{JobId: "disc", Sequence: 1, Final: true})))
	write(t, conn, websocket.MessageText, legacy("result", json.RawMessage(`{"binary":"!!!"}`)))
	write(t, conn, websocket.MessageText, legacy("heartbeat", nil))
	write(t, conn, websocket.MessageText, legacy("heartbeat", envelope(&pb.AgentHeartbeat{AppliedRevision: 3})))

	batch := &pb.AgentResultBatch{Results: []*pb.AgentResultEnvelope{
		{Event: "monitoring_check", Sequence: 11, Payload: binaryEnvelope(mustMarshal(t, &pb.MonitoringCheck{DeviceId: "sim-1"}))},
		{Event: "result", Sequence: 12, Payload: []byte("not an envelope")},
	}}
	write(t, conn, websocket.MessageText, legacy("result_batch", envelope(batch)))
	ack := readWire(t, conn)
	if ack.Event != "result_ack" {
		t.Fatalf("ack %+v", ack)
	}
	raw, err = decodeBinaryEnvelope(ack.Payload)
	var resultAck pb.AgentResultAck
	if err != nil || proto.Unmarshal(raw, &resultAck) != nil || resultAck.CumulativeSequence != 12 {
		t.Fatalf("ack payload %s err=%v", ack.Payload, err)
	}

	// An empty batch is consumed without an ack; the next ack proves order.
	write(t, conn, websocket.MessageText, legacy("result_batch", envelope(&pb.AgentResultBatch{})))
	write(t, conn, websocket.MessageText, legacy("result_batch", envelope(&pb.AgentResultBatch{Results: []*pb.AgentResultEnvelope{
		{Event: "error", Sequence: 13, Payload: binaryEnvelope(mustMarshal(t, &pb.AgentError{Message: "m"}))},
	}})))
	if ack := readWire(t, conn); ack.Event != "result_ack" {
		t.Fatalf("second ack %+v", ack)
	}

	report := srv.Ledger().Evaluate(map[string]string{"snmp:disc": "disc", "ping:sim-1": "ping"})
	if report.CompletedKeys != 2 || len(report.MissingKeys) != 0 || len(report.AgentErrors) != 2 {
		t.Fatalf("legacy report %+v", report)
	}
	if !srv.RevisionApplied() {
		t.Fatal("revision zero is always applied")
	}
}

func TestChannelClosesOnBadBatch(t *testing.T) {
	srv := startChannel(t, ChannelOptions{Jobs: testJobs()})
	cases := map[string][]byte{
		"bad envelope": []byte(`{"topic":"t","event":"result_batch","payload":{"binary":"!!!"},"ref":null}`),
		"bad proto":    []byte(`{"topic":"t","event":"result_batch","payload":{"binary":"` + base64.StdEncoding.EncodeToString([]byte{0xff}) + `"},"ref":null}`),
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			conn := dial(t, srv)
			write(t, conn, websocket.MessageText, []byte(`{"topic":"t","event":"phx_join","payload":{},"ref":"1"}`))
			readWire(t, conn) // join reply
			readWire(t, conn) // jobs
			write(t, conn, websocket.MessageText, frame)
			expectClosed(t, conn)
		})
	}
}

func TestChannelRejectsNonJoinAndPlainHTTP(t *testing.T) {
	srv := startChannel(t, ChannelOptions{Jobs: testJobs()})
	conn := dial(t, srv)
	write(t, conn, websocket.MessageText, []byte(`{"topic":"t","event":"heartbeat","payload":{}}`))
	expectClosed(t, conn)
	if srv.Joins() != 0 {
		t.Fatal("non-join counted as join")
	}

	httpURL := "http" + strings.TrimPrefix(srv.BaseURL(), "ws") + "/socket/agent/websocket"
	resp, err := http.Get(httpURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Fatalf("plain HTTP status %d", resp.StatusCode)
	}

	// A client that hangs up before joining ends the handler on read error.
	quiet := dial(t, srv)
	_ = quiet.Close(websocket.StatusNormalClosure, "")
}

func TestChannelThrottledUplink(t *testing.T) {
	const rate = 16 << 10
	srv := startChannel(t, ChannelOptions{Jobs: testJobs(), UplinkBytesPerSec: rate})
	conn := dial(t, srv)
	write(t, conn, websocket.MessageText, []byte(`["1","1","t","phx_join",{"capabilities":["inventory_update_v1"]}]`))
	readWire(t, conn)
	read(t, conn) // inventory chunk

	// More than one second of budget forces the throttle to wait.
	filler := bytes.Repeat([]byte("x"), rate+rate/8)
	start := time.Now()
	write(t, conn, websocket.MessageText, filler)
	write(t, conn, websocket.MessageText, []byte(`[null,"9","phoenix","heartbeat",{}]`))
	if hb := readWire(t, conn); hb.Ref == nil || *hb.Ref != "9" {
		t.Fatalf("heartbeat reply %+v", hb)
	}
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("throttle did not delay the uplink (%v)", elapsed)
	}
}

func TestThrottledPiecesDirect(t *testing.T) {
	w := &throttledResponseWriter{ResponseWriter: httptest.NewRecorder(), bytesPerSec: 10}
	if _, _, err := w.Hijack(); err == nil {
		t.Fatal("recorder cannot hijack")
	}

	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	conn := newThrottledConn(a, 100)
	if n, err := conn.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read n=%d err=%v", n, err)
	}
	conn.budget = 0.5
	go func() { _, _ = b.Write([]byte("hi")) }()
	buf := make([]byte, 2)
	if n, err := conn.Read(buf); n != 1 || err != nil || buf[0] != 'h' {
		t.Fatalf("starved read n=%d err=%v", n, err)
	}
}

// ---------------------------------------------------------------------------
// Channel server: unit level
// ---------------------------------------------------------------------------

func TestUnmarshalFrame(t *testing.T) {
	bad := []struct {
		kind websocket.MessageType
		data string
	}{
		{websocket.MessageText, `[1,2,3]`},
		{websocket.MessageText, `[`},
		{websocket.MessageText, `[null,1,"t","e",{}]`},
		{websocket.MessageText, `[null,null,1,"e",{}]`},
		{websocket.MessageText, `[null,null,"t",1,{}]`},
		{websocket.MessageText, `{`},
		{websocket.MessageBinary, ``},
		{websocket.MessageBinary, "\x01abc"},
		{websocket.MessageBinary, "\x00\x01"},
		{websocket.MessageBinary, "\x00\x05\x00\x00\x00ab"},
		{websocket.MessageType(0), `[]`},
	}
	for _, c := range bad {
		if frame, _ := unmarshalFrame(c.kind, []byte(c.data)); frame.event != "" || frame.topic != "" {
			t.Errorf("unmarshalFrame(%v, %q) = %+v", c.kind, c.data, frame)
		}
	}

	frame, v2 := unmarshalFrame(websocket.MessageText, []byte(`  ["j","r","t","e",{"a":1}]`))
	if !v2 || frame.joinRef != "j" || frame.ref == nil || *frame.ref != "r" || frame.topic != "t" || frame.event != "e" || string(frame.payload) != `{"a":1}` {
		t.Fatalf("v2 text frame %+v", frame)
	}
	frame, v2 = unmarshalFrame(websocket.MessageText, []byte(`{"topic":"t","event":"e","payload":{},"ref":"r"}`))
	if v2 || frame.topic != "t" || frame.event != "e" || *frame.ref != "r" {
		t.Fatalf("legacy frame %+v", frame)
	}
	frame, v2 = unmarshalFrame(websocket.MessageBinary, encodeClientPush("j", "", "t", "e", []byte{1}))
	if !v2 || frame.ref != nil || frame.joinRef != "j" || !bytes.Equal(frame.rawPayload, []byte{1}) {
		t.Fatalf("binary frame %+v", frame)
	}
}

func TestDecodeBinaryEnvelopeAndPayloadProto(t *testing.T) {
	if out, err := decodeBinaryEnvelope(nil); out != nil || err != nil {
		t.Fatal("empty envelope")
	}
	bare, _ := json.Marshal(base64.StdEncoding.EncodeToString([]byte("abc")))
	if out, err := decodeBinaryEnvelope(bare); err != nil || string(out) != "abc" {
		t.Fatalf("bare string out=%q err=%v", out, err)
	}
	for _, raw := range []string{`"unterminated`, `{`, `{"binary":"!!"}`, `"!!"`} {
		if _, err := decodeBinaryEnvelope([]byte(raw)); err == nil {
			t.Errorf("decodeBinaryEnvelope(%s) succeeded", raw)
		}
	}
	if out, err := payloadProto(inboundFrame{rawPayload: []byte{}}); err != nil || out == nil || len(out) != 0 {
		t.Fatal("raw payload must win even when empty")
	}
	if out, err := payloadProto(inboundFrame{}); out != nil || err != nil {
		t.Fatal("absent payload")
	}
}

func TestAgentCapabilitiesBadPayload(t *testing.T) {
	if caps := agentCapabilities(inboundFrame{payload: json.RawMessage(`[`)}); caps != nil {
		t.Fatalf("caps = %v", caps)
	}
}

func TestExpandColumnOIDs(t *testing.T) {
	if expandColumnOIDs(nil, []uint32{1}) != nil || expandColumnOIDs([]string{"1"}, nil) != nil {
		t.Fatal("empty inputs must expand to nil")
	}
	got := expandColumnOIDs([]string{"1.3.", "", "1.4"}, []uint32{0, 2})
	if !slices.Equal(got, []string{"1.3.2", "1.4.2"}) {
		t.Fatalf("expand = %v", got)
	}
}

func TestLagKeysAndDirectHandlers(t *testing.T) {
	s := &ChannelServer{}
	if s.lagFor("snmp:x", time.Now()) != 0 {
		t.Fatal("no lag keys means zero lag")
	}
	s.opts.Jobs = []*pb.AgentJob{
		nil,
		{JobId: "p", JobType: pb.JobType_POLL},
		{JobId: "d", JobType: pb.JobType_DISCOVER, IntervalSeconds: 30},
		{JobId: "g", JobType: pb.JobType_PING, DeviceId: "dev"},
		{JobId: "other", JobType: pb.JobType(99)},
	}
	s.buildLagKeys()
	keys := *s.lagKeys.Load()
	if len(keys) != 3 || keys["snmp:p"].interval != time.Minute || keys["snmp:d"].interval != 30*time.Second || keys["ping:dev"].jobID != "g" {
		t.Fatalf("lag keys %+v", keys)
	}
	now := time.Unix(1_800_000_000, 0)
	if lag := s.lagFor("snmp:p", now); lag < 0 || lag >= time.Minute {
		t.Fatalf("lag %v", lag)
	}
	if s.lagFor("snmp:missing", now) != 0 {
		t.Fatal("unknown key has zero lag")
	}
	if err := s.sendResultAck(nil, true, "t", nil); err != nil {
		t.Fatal(err)
	}
	s.handleAgentHeartbeat(inboundFrame{rawPayload: []byte{0xff}})
	if s.applied.Load() != 0 {
		t.Fatal("bad heartbeat applied a revision")
	}
}

func TestResultLedgerSplitAndP95(t *testing.T) {
	l := NewResultLedger()
	if p95, n := l.lagP95(); p95 != 0 || n != 0 {
		t.Fatal("empty ledger lag")
	}
	l.Record(ResultRecord{Key: "a", Sequence: 3, Final: true, Lag: time.Second})
	l.Record(ResultRecord{Key: "a", Sequence: 1})
	if l.byKey["a"].complete() {
		t.Fatal("frame 2 missing, result must be incomplete")
	}
	l.Record(ResultRecord{Key: "a", Sequence: 2})
	if !l.byKey["a"].complete() {
		t.Fatal("all frames present")
	}
	l.Record(ResultRecord{Key: "b", Sequence: 1})
	if l.byKey["b"].complete() {
		t.Fatal("non-final result complete")
	}
	for i := range 19 {
		l.Record(ResultRecord{Key: "c" + strconv.Itoa(i), Sequence: 1, Final: true, Lag: time.Duration(i) * time.Millisecond})
	}
	p95, n := l.lagP95()
	if n != 20 || p95 != time.Second {
		t.Fatalf("p95=%v n=%d", p95, n)
	}
}
