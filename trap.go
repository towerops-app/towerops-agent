// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
)

const (
	// OIDs hoisted out of a v2c trap's variable bindings into dedicated fields.
	oidSysUpTime     = ".1.3.6.1.2.1.1.3.0"
	oidSnmpTrapOID   = ".1.3.6.1.6.3.1.1.4.1.0"
	oidSnmpTrapsRoot = "1.3.6.1.6.3.1.1.5"

	// genericEnterpriseSpecific is generic-trap 6 in an SNMPv1 PDU: the trap is
	// identified by enterprise + specific-trap rather than by a standard type.
	genericEnterpriseSpecific = 6

	// maxTrapVarbinds bounds how much of a hostile or broken device's trap we
	// forward. Real traps carry a handful of bindings.
	maxTrapVarbinds = 128

	// maxTrapOIDBytes mirrors the server's 255-byte limit on trap_oid and
	// enterprise; a longer trap is rejected there and never stored.
	maxTrapOIDBytes = 255

	// maxTrapUptimeTicks mirrors the server's bound on uptime_ticks:
	// TimeTicks is a 32 bit SNMP type and the server rejects larger values.
	maxTrapUptimeTicks = math.MaxUint32

	// trapQueueSize is how many traps we hold while no session is connected.
	// Traps are unsolicited and bursty (a switch reboot fans out dozens), so the
	// queue absorbs a burst rather than the reconnect window.
	trapQueueSize = 1000

	// trapReadBuffer is the UDP read buffer. gosnmp defaults to 4096, which
	// truncates - and therefore silently discards - larger traps.
	trapReadBuffer = 65535
)

// trapDropLogInterval bounds how often a saturated queue warns. handle runs
// inline in gosnmp's read loop, so warning on every drop during a burst would
// itself slow the reader down and make the loss worse.
var trapDropLogInterval = time.Minute

// The listener health probe. gosnmp's read loop logs and retries every read
// error and returns only after Close, so serve's rebind never runs for a
// socket that has stopped delivering datagrams. The agent sends itself a
// trap every trapProbeInterval and closes the listener after trapProbeMisses
// probes in a row fail to arrive, which hands control back to serve.
var (
	// Atomics: tests shorten the cadence while a leftover probe goroutine
	// may still be reading these on another test's behalf.
	trapProbeInterval atomic.Int64 // nanoseconds
	trapProbeMisses   atomic.Int64
	// trapProbeNonce is the community string that marks a probe. It is random
	// per process, so a packet from anywhere else cannot pass as a probe and
	// hide itself from the server.
	trapProbeNonce = "towerops-probe-" + rand.Text()
)

func init() {
	trapProbeInterval.Store(int64(30 * time.Second))
	trapProbeMisses.Store(3)
}

// Process-wide trap listener telemetry for the heartbeat (issue 2754). The
// session does not know the listener exists, so the state lives here: one
// listener per process makes a package singleton honest.
var (
	// trapsReportingEnabled distinguishes "agent never asked to forward
	// traps" from "traps enabled, listener state follows". proto3 cannot
	// send "absent", so the server reads enabled=true as the only signal
	// that trap_listener_state means anything.
	trapsReportingEnabled atomic.Bool
	// trapListenerState is "listening", "rebinding" or "failed" (the
	// initial bind failed). atomic.Int32 so the heartbeat goroutine reads
	// it without racing the serve loop's transitions — and so a terminal
	// "failed" can never be CAS-overwritten with "rebinding" by a serve
	// loop racing the startup error path (issue 2754 flake).
	trapListenerState atomic.Int32
	// trapDroppedTotal is the cumulative queue-full plus spool-full drop
	// count, summed across rebinds, which is what the heartbeat reports.
	// Packets refused by the rate ceilings count separately in
	// trapRateLimitedTotal and encode failures are not counted at all:
	// neither appears on the heartbeat.
	trapDroppedTotal atomic.Uint64
	// trapRateLimitedTotal counts packets the per-source and global rate
	// ceilings dropped before they could reach the queue (issue 5165).
	trapRateLimitedTotal atomic.Uint64
	// trapEncodeDroppedTotal counts traps whose protobuf encoding failed;
	// kept separate from spool-full drops so a malformed packet is never
	// reported as capacity loss (issue 5165).
	trapEncodeDroppedTotal atomic.Uint64
)

const (
	trapStateUnset int32 = iota
	trapStateListening
	trapStateRebinding
	trapStateFailed
)

func trapListenerStateString() string {
	switch trapListenerState.Load() {
	case trapStateListening:
		return "listening"
	case trapStateRebinding:
		return "rebinding"
	case trapStateFailed:
		return "failed"
	}
	return ""
}

// beginTrapRebind moves the reported listener state to "rebinding", unless
// a failed startup bind already marked the listener terminal. A serve loop
// can race startTrapListener's error path — its Listen call returned before
// the close that would have stopped it — and without the CAS its "rebinding"
// would overwrite the "failed" the heartbeat must report (issue 2754 flake).
func beginTrapRebind() {
	for {
		state := trapListenerState.Load()
		if state == trapStateFailed || trapListenerState.CompareAndSwap(state, trapStateRebinding) {
			return
		}
	}
}

// Trap admission ceilings (issue 5165). Source addresses are spoofable, so a
// per-source bucket alone cannot bound a flood: the global bucket caps total
// intake. Vars rather than consts so tests can tighten them.
var (
	trapPerSourceRate  = 20.0  // packets per second per source address
	trapPerSourceBurst = 40.0  // absorb a reboot fan-out from one device
	trapGlobalRate     = 200.0 // packets per second across all sources
	trapGlobalBurst    = 400.0
	// trapSourceMaxIdle is how long a per-source bucket survives without a
	// packet; trapSourceMaxTracked bounds the source map against spoofed
	// floods.
	trapSourceMaxIdle    = time.Minute
	trapSourceMaxTracked = 4096
)

// trapTokenBucket is a lazy-refill token bucket; admit callers hold rateMu.
type trapTokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *trapTokenBucket) allow(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(b.tokens+now.Sub(b.last).Seconds()*rate, burst)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// trapListener receives SNMP traps on a UDP port and converts them to protobuf.
//
// The listener outlives any single WebSocket session: devices send traps
// whenever they like, and dropping them because the agent happens to be
// reconnecting would lose exactly the events that matter during an outage.
type trapListener struct {
	mu          sync.Mutex
	closeOnce   sync.Once
	listener    *gosnmp.TrapListener
	ready       <-chan struct{}
	done        chan struct{}
	probeDone   chan struct{}
	traps       chan *pb.SnmpTrap
	community   string
	bindAddr    string
	dropped     atomic.Uint64
	lastDropLog atomic.Int64
	closed      chan struct{}
	port        uint16
	// rateMu guards the admission buckets: per-source ceilings plus a
	// process-wide one (issue 5165).
	rateMu        sync.Mutex
	rateGlobal    trapTokenBucket
	rateSources   map[string]*trapTokenBucket
	rateLastSweep time.Time
	// probeSeen is set by handle when a probe arrives and cleared by probe
	// on each check. probeWorks records that any probe ever arrived.
	probeSeen  atomic.Bool
	probeWorks atomic.Bool
}

// startTrapListener binds the trap port and serves until Close is called.
// A non-empty community rejects traps sent with any other community string;
// gosnmp itself performs no community validation on receive.
func startTrapListener(bindAddr string, port uint16, community string) (*trapListener, error) {
	// Normalize an empty address to 0.0.0.0 rather than using :port - the bare
	// form binds dual-stack, which makes the family depend on the host's IPv6
	// configuration.
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}

	t := &trapListener{
		traps:       make(chan *pb.SnmpTrap, trapQueueSize),
		community:   community,
		bindAddr:    bindAddr,
		closed:      make(chan struct{}),
		port:        port,
		rateSources: make(map[string]*trapTokenBucket),
	}

	listener := t.newListener()
	done := make(chan struct{})
	t.listener = listener
	t.done = done
	t.ready = trapReady(listener, done)

	errCh := make(chan error, 1)
	go t.serve(listener, done, errCh)

	select {
	case <-t.ready:
		trapListenerState.Store(trapStateListening)
		slog.Info("snmp trap listener started", "bind_address", bindAddr, "port", port, "community_filter", community != "")
		t.probeDone = make(chan struct{})
		go func() {
			defer close(t.probeDone)
			t.probe(listener, done)
		}()
		return t, nil
	case err := <-errCh:
		trapListenerState.Store(trapStateFailed)
		t.Close()
		return nil, fmt.Errorf("bind trap port %d: %w", port, err)
	}
}

func (t *trapListener) newListener() *gosnmp.TrapListener {
	listener := gosnmp.NewTrapListener().WithBufferSize(trapReadBuffer)
	listener.OnNewTrap = t.handle
	listener.Params = &gosnmp.GoSNMP{
		Port:      t.port,
		Transport: "udp",
		Version:   gosnmp.Version2c,
	}
	return listener
}

// listenCall invokes the listener's blocking read loop. A var so a test can
// make it panic and cover the recovery path (issue 5165).
var listenCall = func(l *gosnmp.TrapListener, addr string) error {
	return l.Listen(addr)
}

// trapRebindDelay is how long the serve loop waits before retrying a
// failed bind. A var so tests can compress the retry loop.
// Atomic: tests shorten the delay while a leftover serve goroutine from
// another test may still be reading it (see trapProbeInterval).
var trapRebindDelay atomic.Int64 // nanoseconds

func init() {
	trapRebindDelay.Store(int64(time.Second))
}

// listenTrap runs the listener, converting a decoder panic into an error the
// serve loop can log and rebind from (issue 5165).
func listenTrap(l *gosnmp.TrapListener, addr string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("snmp trap decoder panic: %v", r)
		}
	}()
	return listenCall(l, addr)
}

func (t *trapListener) serve(listener *gosnmp.TrapListener, done chan struct{}, startupErr chan<- error) {
	addr := net.JoinHostPort(t.bindAddr, strconv.Itoa(int(t.port)))
	for {
		// gosnmp recovers panics only on its request path; a decoder panic
		// on a hostile datagram would otherwise end the process (issue
		// 5165). Treat it like any listen failure: log and rebind.
		err := listenTrap(listener, addr)
		close(done)
		if startupErr != nil {
			startupErr <- err
			startupErr = nil
		}
		select {
		case <-t.closed:
			return
		default:
		}
		// A failed startup bind is terminal, not rebindable: startTrapListener
		// records "failed" and closes the listener, but this loop can race the
		// close and reach the rebind anyway. beginTrapRebind's CAS never
		// overwrites "failed" (issue 2754 flake).
		beginTrapRebind()
		slog.Error("snmp trap listener stopped unexpectedly; rebinding", "error", err, "port", t.port)

		timer := time.NewTimer(time.Duration(trapRebindDelay.Load()))
		select {
		case <-t.closed:
			timer.Stop()
			return
		case <-timer.C:
		}

		listener = t.newListener()
		done = make(chan struct{})
		ready := trapReady(listener, done)
		t.mu.Lock()
		select {
		case <-t.closed:
			t.mu.Unlock()
			return
		default:
			t.listener = listener
			t.ready = ready
			t.done = done
			t.mu.Unlock()
		}
		go t.watchRebind(ready, listener, done)
	}
}

// watchRebind announces a successful rebind and starts probing it. An
// iteration that already ended, whether it bound first or not, is over
// either way and must not report itself listening; checking done before
// select keeps that exit deterministic where a single select would pick
// randomly among ready cases.
func (t *trapListener) watchRebind(currentReady <-chan struct{}, current *gosnmp.TrapListener, currentDone <-chan struct{}) {
	select {
	case <-currentDone:
		return
	default:
	}
	select {
	case <-currentReady:
		trapWatcherReadyHook()
		select {
		case <-currentDone:
			return
		default:
		}
		trapListenerState.Store(trapStateListening)
		slog.Info("snmp trap listener rebound", "port", t.port)
		t.probe(current, currentDone)
	case <-currentDone:
		// The iteration ended without ever binding: nothing else
		// wakes this watcher, and waiting longer leaks it.
	case <-t.closed:
	}
}

// trapWatcherReadyHook runs inside watchRebind after a rebind reports
// ready, before the dead-on-arrival check. Tests use it to close the done
// channel in that narrow window, which the scheduler cannot otherwise
// interleave deterministically.
var trapWatcherReadyHook = func() {}

func trapReady(listener *gosnmp.TrapListener, done <-chan struct{}) <-chan struct{} {
	ready := make(chan struct{})
	go func() {
		select {
		case <-listener.Listening():
			close(ready)
		case <-done:
		}
	}()
	return ready
}

// probe sends a probe trap to listener every trapProbeInterval and closes it
// after trapProbeMisses consecutive probes fail to arrive. It returns when
// listener's serve iteration ends (done) or after it closes the listener.
//
// If no probe has ever arrived, the probe path itself is blocked (a host
// firewall dropping loopback traffic to the trap port, say). Closing would
// then restart a working listener every few intervals, so probe stops instead.
func (t *trapListener) probe(listener *gosnmp.TrapListener, done <-chan struct{}) {
	ticker := time.NewTicker(time.Duration(trapProbeInterval.Load()))
	defer ticker.Stop()
	t.probeSeen.Store(false)
	misses := 0
	for {
		if err := sendTrapProbe(t.bindAddr, t.port); err != nil {
			slog.Debug("snmp trap probe send failed", "error", err)
		}
		select {
		case <-ticker.C:
		case <-done:
			return
		}
		if t.probeSeen.Swap(false) {
			t.probeWorks.Store(true)
			misses = 0
			continue
		}
		misses++
		if misses < int(trapProbeMisses.Load()) {
			continue
		}
		if !t.probeWorks.Load() {
			slog.Warn("snmp trap probe never arrived; listener health check disabled",
				"bind_address", t.bindAddr, "port", t.port)
			return
		}
		slog.Error("snmp trap listener stopped receiving its own probes; restarting",
			"port", t.port, "missed", misses)
		listener.Close()
		return
	}
}

// trapSocketReadBufferBytes is the SO_RCVBUF the trap sockets ask for. A
// burst of traps from a switch reboot can exceed the kernel default; 4 MB
// absorbs it. Best effort: failure to set it logs and continues.
const trapSocketReadBufferBytes = 4 << 20

// sendTrapProbe sends one v2c trap carrying trapProbeNonce to the listener's
// bound address. It resolves the address the way gosnmp's listener does, so a
// hostname that maps to both families probes the family that was bound.
var sendTrapProbe = sendTrapProbeUDP

func sendTrapProbeUDP(bindAddr string, port uint16) error {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bindAddr, strconv.Itoa(int(port))))
	if err != nil {
		return err
	}
	sender := &gosnmp.GoSNMP{
		Target:    trapProbeHost(addr.IP),
		Port:      port,
		Transport: "udp",
		Community: trapProbeNonce,
		Version:   gosnmp.Version2c,
		Timeout:   time.Second,
		MaxOids:   gosnmp.MaxOids,
	}
	if err = sender.Connect(); err == nil {
		if udp, ok := sender.Conn.(*net.UDPConn); ok {
			applySocketReadBuffer(udp, trapSocketReadBufferBytes, "trap probe")
		}
		_, err = sender.SendTrap(gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			// zeroDotZero: the probe identifies itself by community alone.
			{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: "0.0"},
		}})
		_ = sender.Conn.Close()
	}
	return err
}

// trapProbeHost maps a wildcard bind address to the loopback address of the
// same family, which the wildcard socket also receives on.
func trapProbeHost(ip net.IP) string {
	if !ip.IsUnspecified() {
		return ip.String()
	}
	if ip.To4() != nil {
		return "127.0.0.1"
	}
	return "::1"
}

// Close stops the listener. Safe to call from any goroutine.
func (t *trapListener) Close() {
	t.closeOnce.Do(func() {
		close(t.closed)
		t.mu.Lock()
		listener := t.listener
		ready := t.ready
		done := t.done
		t.mu.Unlock()
		select {
		case <-ready:
			listener.Close()
		case <-done:
		}
	})
	if dropped := t.dropped.Load(); dropped > 0 {
		slog.Warn("snmp traps dropped while queue was full", "count", dropped)
	}
}

// Traps returns the channel traps are delivered on.
func (t *trapListener) Traps() <-chan *pb.SnmpTrap {
	return t.traps
}

// handle runs inline in gosnmp's read loop, so it only converts and enqueues:
// blocking here drops traps in the kernel buffer.
func (t *trapListener) handle(packet *gosnmp.SnmpPacket, addr *net.UDPAddr) {
	if packet == nil || addr == nil {
		return
	}
	if packet.Community == trapProbeNonce {
		// Our own health probe: proof the socket still delivers, never a trap.
		t.probeSeen.Store(true)
		return
	}
	if t.community != "" && packet.Community != t.community {
		slog.Debug("dropping trap with unexpected community", "source", addr.IP.String())
		return
	}
	if packet.PDUType == gosnmp.Trap && (packet.GenericTrap < 0 || packet.GenericTrap > genericEnterpriseSpecific) {
		// RFC 1157 bounds generic-trap to 0..6. Out of range it has no trap
		// OID, and a negative value would wrap to 4294967295 in the uint32
		// field, which the server rejects.
		slog.Debug("dropping v1 trap with out-of-range generic trap", "source", addr.IP.String(), "generic_trap", packet.GenericTrap)
		return
	}
	if packet.PDUType == gosnmp.Trap && (packet.SpecificTrap < 0 || packet.SpecificTrap > math.MaxInt32) {
		// The server requires specific_trap to fit a signed 32-bit integer;
		// anything wider is never stored, so it must not consume rate
		// budget or a queue slot either.
		slog.Debug("dropping v1 trap with out-of-range specific trap", "source", addr.IP.String(), "specific_trap", packet.SpecificTrap)
		return
	}

	trap := trapToProto(packet, addr)
	if len(trap.TrapOid) > maxTrapOIDBytes || len(trap.Enterprise) > maxTrapOIDBytes {
		// The server rejects OID strings over 255 bytes. Dropping beats
		// truncating: a cut OID identifies a different trap.
		slog.Debug("dropping trap with over-long oid", "source", addr.IP.String(), "trap_oid_len", len(trap.TrapOid), "enterprise_len", len(trap.Enterprise))
		return
	}

	if !t.admit(addr, time.Now()) {
		trapRateLimitedTotal.Add(1)
		return
	}

	select {
	case t.traps <- trap:
		slog.Debug("received snmp trap", "source", trap.SourceIp, "trap_oid", trap.TrapOid, "varbinds", len(trap.Varbinds))
	default:
		trapDroppedTotal.Add(1)
		t.reportDrop(t.dropped.Add(1))
	}
}

// admit applies the global and per-source admission ceilings (issue 5165).
// A spoofed flood can mint unlimited source keys, so the global bucket is
// checked first and the source map is swept of idle buckets and bounded.
func (t *trapListener) admit(addr *net.UDPAddr, now time.Time) bool {
	ip := addr.IP.String()
	t.rateMu.Lock()
	defer t.rateMu.Unlock()
	if !t.rateGlobal.allow(now, trapGlobalRate, trapGlobalBurst) {
		return false
	}
	src, ok := t.rateSources[ip]
	if !ok {
		if t.rateSources == nil {
			t.rateSources = make(map[string]*trapTokenBucket)
		}
		if len(t.rateSources) >= trapSourceMaxTracked || now.Sub(t.rateLastSweep) >= trapSourceMaxIdle {
			for key, bucket := range t.rateSources {
				if now.Sub(bucket.last) > trapSourceMaxIdle {
					delete(t.rateSources, key)
				}
			}
			t.rateLastSweep = now
		}
		if len(t.rateSources) >= trapSourceMaxTracked {
			// The map is full of live sources; refuse rather than grow
			// without bound on attacker-controlled keys.
			return false
		}
		src = &trapTokenBucket{}
		t.rateSources[ip] = src
	}
	return src.allow(now, trapPerSourceRate, trapPerSourceBurst)
}

// countTrapSpoolDrop increments the heartbeat's trap drop count for a trap
// the result spool could not hold. The session loop calls this when a trap's
// enqueue lands on a full spool, so traps_dropped covers queue-full AND
// spool-full drops rather than only the queue's own count.
func countTrapSpoolDrop() {
	trapDroppedTotal.Add(1)
}

// countTrapEncodeDrop counts a trap whose protobuf encoding failed. Encode
// failures are not capacity loss, so they stay out of traps_dropped (issue
// 5165); the rate-limited warn keeps a broken encoder from spamming the log.
func countTrapEncodeDrop() {
	dropped := trapEncodeDroppedTotal.Add(1)
	now := time.Now().UnixNano()
	last := trapEncodeDropLog.Load()
	if last != 0 && now-last < int64(trapDropLogInterval) { //nomutant:conditionals-boundary exact nanosecond equality is not a meaningful behavioral boundary
		return
	}
	if trapEncodeDropLog.CompareAndSwap(last, now) {
		slog.Warn("snmp traps failed protobuf encoding, dropping", "dropped_total", dropped)
	}
}

var trapEncodeDropLog atomic.Int64

// reportDrop warns about a saturated queue at most once per
// trapDropLogInterval. A long-running agent whose queue keeps overflowing
// otherwise gives no signal at all until it exits.
func (t *trapListener) reportDrop(dropped uint64) {
	now := time.Now().UnixNano()
	last := t.lastDropLog.Load()
	if last != 0 && now-last < int64(trapDropLogInterval) { //nomutant:conditionals-boundary exact nanosecond equality is not a meaningful behavioral boundary
		return
	}
	// Losing the race means another drop is warning right now; one line is
	// the point of the rate limit.
	if !t.lastDropLog.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("snmp trap queue full, dropping traps",
		"dropped_total", dropped, "queue_size", trapQueueSize)
}

// validOIDName reports whether a varbind name is a plain OID string (digits
// and dots). Anything else is raw packet bytes gosnmp could not decode as an
// OBJECT IDENTIFIER (issue 5165).
func validOIDName(name string) bool {
	return name != "" && strings.Trim(name, "0123456789.") == ""
}

// trapToProto converts a received trap packet to its wire representation.
// SNMPv1 header fields are mapped to a v2c-style trap OID per RFC 3584 section
// 3.1 so the server has one identifier to key on regardless of trap version.
func trapToProto(packet *gosnmp.SnmpPacket, addr *net.UDPAddr) *pb.SnmpTrap {
	trap := &pb.SnmpTrap{
		SourceIp:  addr.IP.String(),
		Version:   trapVersion(packet.Version),
		Varbinds:  make(map[string]string, min(len(packet.Variables), maxTrapVarbinds)),
		Timestamp: time.Now().Unix(),
	}
	if snmpOctetsEnabled.Load() {
		trap.VarbindOctets = make(map[string][]byte, min(len(packet.Variables), maxTrapVarbinds))
	}

	if packet.PDUType == gosnmp.Trap {
		trap.Enterprise = trimOID(packet.Enterprise)
		trap.GenericTrap = uint32(packet.GenericTrap)   //nolint:gosec // handle drops values outside 0-6
		trap.SpecificTrap = uint32(packet.SpecificTrap) //nolint:gosec // handle drops values outside 0 to MaxInt32
		trap.UptimeTicks = min(uint64(packet.Timestamp), maxTrapUptimeTicks)
		trap.TrapOid = v1TrapOID(trap.Enterprise, packet.GenericTrap, packet.SpecificTrap)
		trap.AgentAddress = v1AgentAddress(packet.AgentAddress)
	}

	truncated := false
	for _, pdu := range packet.Variables {
		switch pdu.Name {
		case oidSysUpTime:
			// v1 carries uptime in the PDU header instead, and that value wins.
			if packet.PDUType != gosnmp.Trap && trap.UptimeTicks == 0 {
				trap.UptimeTicks = uptimeTicks(pdu)
			}
			continue
		case oidSnmpTrapOID:
			if trap.TrapOid == "" {
				trap.TrapOid = trimOID(snmpValueToString(pdu))
			}
			continue
		}
		if len(trap.Varbinds) >= maxTrapVarbinds {
			// Keep scanning for metadata even after the forwarded map is full.
			truncated = true
			continue
		}
		name := trimOID(pdu.Name)
		if !validOIDName(name) {
			// gosnmp returns the raw bytes as the name when the varbind's
			// tag is not OBJECT IDENTIFIER; those bytes can be invalid
			// UTF-8 and make proto.Marshal fail (issue 5165). Hex keeps
			// the key ASCII and still records which binding arrived.
			name = "0x" + hex.EncodeToString([]byte(pdu.Name))
		}
		trap.Varbinds[name] = snmpValueToString(pdu)
		if raw, ok := snmpValueRawOctets(pdu); ok && snmpOctetsEnabled.Load() {
			trap.VarbindOctets[name] = raw
		}
	}
	if truncated {
		slog.Warn("truncating trap varbinds", "source", trap.SourceIp, "limit", maxTrapVarbinds)
	}

	return trap
}

// trapVersion maps gosnmp's wire version bytes to the protocol version numbers
// the wire contract uses (gosnmp's Version1 is 0x0, which would be ambiguous).
func trapVersion(v gosnmp.SnmpVersion) uint32 {
	switch v {
	case gosnmp.Version1:
		return 1
	case gosnmp.Version2c:
		return 2
	case gosnmp.Version3:
		return 3
	default:
		// 0 means unknown; the server rejects a trap whose version is
		// outside 1 to 3, so an undecodable version is dropped there.
		return 0
	}
}

// v1TrapOID applies the RFC 3584 section 3.1 mapping: a generic trap becomes
// snmpTraps.<generic+1>, and an enterprise-specific trap becomes
// <enterprise>.0.<specific>.
func v1TrapOID(enterprise string, generic, specific int) string {
	if generic == genericEnterpriseSpecific {
		if enterprise == "" {
			return ""
		}
		return enterprise + ".0." + strconv.Itoa(specific)
	}
	if generic < 0 || generic > 5 {
		return ""
	}
	return oidSnmpTrapsRoot + "." + strconv.Itoa(generic+1)
}

// v1AgentAddress returns a v1 PDU's agent-addr as dotted IPv4, or "" when the
// device left it unset or sent 0.0.0.0. A relay forwards traps from its own
// address, so this is the only field that names the originating device.
func v1AgentAddress(raw string) string {
	ip := net.ParseIP(raw).To4()
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// uptimeTicks reads a sysUpTime binding, which devices send as TimeTicks but
// occasionally as a plain integer type.
func uptimeTicks(pdu gosnmp.SnmpPDU) uint64 {
	switch v := pdu.Value.(type) {
	case uint32:
		return uint64(v)
	case uint:
		return min(uint64(v), maxTrapUptimeTicks)
	case uint64:
		return min(v, maxTrapUptimeTicks)
	case int:
		return uint64(max(v, 0))
	default:
		ticks, err := strconv.ParseUint(snmpValueToString(pdu), 10, 64)
		if err != nil {
			return 0
		}
		return min(ticks, maxTrapUptimeTicks)
	}
}

// trimOID strips the leading dot gosnmp puts on decoded OIDs so stored OIDs
// match the undotted form the protocol uses for every OID map.
func trimOID(oid string) string {
	if len(oid) > 0 && oid[0] == '.' {
		return oid[1:]
	}
	return oid
}
