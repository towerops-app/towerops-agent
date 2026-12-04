package main

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

func mutationEngineSNMPJob(deviceID, ip string) *pb.AgentJob {
	return &pb.AgentJob{
		DeviceId:   deviceID,
		SnmpDevice: &pb.SnmpDevice{Ip: ip},
	}
}

func mutationClearReachability(deviceID, ip string) {
	reachabilityMu.Lock()
	delete(reachByDevice, deviceID)
	delete(reachByIP, ip)
	reachabilityMu.Unlock()
}

func TestMutationSNMPSilentProbeExactSkipBudget(t *testing.T) {
	deviceID := "mutation-silent-budget"
	job := mutationEngineSNMPJob(deviceID, "192.0.2.71")
	t.Cleanup(func() { mutationClearReachability(deviceID, "192.0.2.71") })
	publishReachability(deviceID, nil, false, 0, 100)

	state := newSNMPDeviceState(1)
	state.silentSkips = snmpSilentMaxSkips - 1
	if state.silentProbeDue(job) {
		t.Fatal("last skip before the budget expired started a probe")
	}
	if state.silentSkips != snmpSilentMaxSkips {
		t.Fatalf("silent skips = %d, want %d", state.silentSkips, snmpSilentMaxSkips)
	}
	if !state.silentProbeDue(job) {
		t.Fatal("skip budget did not force a recovery probe")
	}
}

func TestMutationSNMPRTTArithmeticAndTimeoutClamp(t *testing.T) {
	state := newSNMPDeviceState(1)
	state.observeRTT(0)
	state.observeRTT(-time.Millisecond)
	if state.rtt != 0 {
		t.Fatalf("invalid RTT sample changed state to %s", state.rtt)
	}
	if got := state.requestTimeout(); got != defaultSNMPRequestTimeout {
		t.Fatalf("zero RTT timeout = %s, want %s", got, defaultSNMPRequestTimeout)
	}

	state.observeRTT(100 * time.Millisecond)
	state.observeRTT(200 * time.Millisecond)
	if got := state.rtt; got != 125*time.Millisecond {
		t.Fatalf("EWMA RTT = %s, want 125ms", got)
	}

	state.rtt = time.Millisecond
	if got := state.requestTimeout(); got != 250*time.Millisecond {
		t.Fatalf("short RTT timeout = %s, want 250ms floor", got)
	}
	state.rtt = 4 * time.Second
	if got := state.requestTimeout(); got != 10*time.Second {
		t.Fatalf("long RTT timeout = %s, want 10s ceiling", got)
	}
}

func TestMutationSNMPRememberGETSizeBoundaries(t *testing.T) {
	state := newSNMPDeviceState(1)
	state.rememberGETSize(0)
	state.rememberGETSize(-1)
	state.rememberGETSize(snmpMaxOIDsPerGet + 1)
	if got := state.getSize(); got != snmpMaxOIDsPerGet {
		t.Fatalf("invalid remembered sizes changed batch size to %d", got)
	}
	state.rememberGETSize(1)
	if got := state.getSize(); got != 1 {
		t.Fatalf("minimum valid GET batch size = %d, want 1", got)
	}
	state.rememberGETSize(snmpMaxOIDsPerGet)
	if got := state.getSize(); got != 1 {
		t.Fatalf("larger remembered GET size regrew batch size to %d", got)
	}
}

func TestMutationSNMPAdaptiveGETRecoveryAndCeiling(t *testing.T) {
	state := newSNMPDeviceState(1)
	state.getBatchSize = 10
	for i := 0; i < snmpAdaptiveRecoverAfter-1; i++ {
		state.noteGetBatchOK()
		if got := state.getSize(); got != 10 {
			t.Fatalf("clean batch %d regrew GET size to %d", i+1, got)
		}
	}
	state.noteGetBatchOK()
	if got := state.getSize(); got != 35 {
		t.Fatalf("halfway GET recovery = %d, want 35", got)
	}

	now := time.Unix(1000, 0)
	state.getFailCeiling = 20
	state.getFailAt = now
	if got := state.getCeilingAtLocked(now.Add(snmpAdaptiveCeilingTTL)); got != snmpMaxOIDsPerGet {
		t.Fatalf("failure ceiling at exact TTL = %d, want %d", got, snmpMaxOIDsPerGet)
	}
	if got := state.getCeilingAtLocked(now.Add(snmpAdaptiveCeilingTTL - time.Nanosecond)); got != 19 {
		t.Fatalf("fresh failure ceiling = %d, want 19", got)
	}
	state.getFailCeiling = 1
	if got := state.getCeilingAtLocked(now); got != snmpMaxOIDsPerGet {
		t.Fatalf("one-sized failure ceiling = %d, want %d", got, snmpMaxOIDsPerGet)
	}
}

func TestMutationSNMPAdaptiveBulkRecoveryAndCeiling(t *testing.T) {
	state := newSNMPDeviceState(1)
	state.bulkMaxRepetition = 10
	for i := 0; i < snmpAdaptiveRecoverAfter-1; i++ {
		if got := state.noteBulkFull(); got != 10 {
			t.Fatalf("clean bulk %d regrew repetitions to %d", i+1, got)
		}
	}
	if got := state.noteBulkFull(); got != 37 {
		t.Fatalf("halfway bulk recovery = %d, want 37", got)
	}

	state = newSNMPDeviceState(1)
	state.bulkFailCeiling = 20
	now := time.Unix(1000, 0)
	state.bulkFailAt = now
	if got := state.bulkCeilingAtLocked(now.Add(snmpAdaptiveCeilingTTL), 64); got != 64 {
		t.Fatalf("bulk ceiling at exact TTL = %d, want expired ceiling 64", got)
	}
	if got := state.bulkCeilingAtLocked(now.Add(snmpAdaptiveCeilingTTL-time.Nanosecond), 64); got != 19 {
		t.Fatalf("fresh bulk ceiling = %d, want 19", got)
	}
	state.bulkFailCeiling = 1
	if got := state.bulkCeilingAtLocked(now, 64); got != 64 {
		t.Fatalf("one-sized bulk ceiling = %d, want 64", got)
	}

}

func TestMutationSNMPHintAndSessionExactAges(t *testing.T) {
	now := time.Unix(1000, 0)
	entry := deviceReachability{reachable: false, at: now.Add(-snmpPingHintMaxAge)}
	if reachabilityBlocksProbe(entry, now) {
		t.Fatal("ping hint at exactly its maximum age still blocked a probe")
	}
	entry.at = now.Add(-snmpPingHintMaxAge + time.Nanosecond)
	if !reachabilityBlocksProbe(entry, now) {
		t.Fatal("fresh unreachable ping hint did not block a probe")
	}
	entry.reachable = true
	if reachabilityBlocksProbe(entry, now) {
		t.Fatal("reachable ping hint blocked a probe")
	}

	lastUsed := now.Add(-snmpSessionIdleTimeout)
	if snmpSessionExpired(lastUsed, now) != true {
		t.Fatal("session at exactly the idle timeout was not expired")
	}
	if snmpSessionExpired(lastUsed.Add(time.Nanosecond), now) {
		t.Fatal("session just inside the idle timeout expired")
	}
}

func TestMutationSNMPStateEvictionExactAgeAndObservation(t *testing.T) {
	now := time.Unix(1000, 0)
	state := newSNMPDeviceState(1)
	state.lastSeen = now.Add(-time.Minute)
	if !state.evictable(now, time.Minute) {
		t.Fatal("state idle for exactly the TTL was not evictable")
	}
	if state.evictable(now.Add(-time.Nanosecond), time.Minute) {
		t.Fatal("state younger than the TTL was evictable")
	}

	observation := &snmpObservation{}
	observation.observe(time.Millisecond, nil)
	if !observation.responded {
		t.Fatal("successful SNMP exchange was not recorded as a response")
	}
	observation = &snmpObservation{}
	observation.observe(time.Millisecond, errors.New("read error"))
	if observation.responded {
		t.Fatal("failed SNMP exchange was recorded as a response")
	}

	querier := &snmpJobQuerier{observation: &snmpObservation{}}
	querier.observe(time.Now(), nil)
	if !querier.observation.responded {
		t.Fatal("nil-state successful querier exchange was not observed")
	}
}

func TestMutationSNMPTimeoutClassifier(t *testing.T) {
	timeoutErr := net.Error(&net.DNSError{IsTimeout: true})
	if !isSNMPTimeout(timeoutErr) {
		t.Fatal("net timeout was not classified as an SNMP timeout")
	}
	if !isSNMPTimeout(errors.New("request timeout")) {
		t.Fatal("timeout text was not classified as an SNMP timeout")
	}
	if isSNMPTimeout(errors.New("connection refused")) {
		t.Fatal("non-timeout error was classified as an SNMP timeout")
	}
}
