// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const interopDeviceID = "11111111-2222-3333-4444-555555555555"
const interopJobID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func interopFixtures(t *testing.T, name string) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]string
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func interopBytes(t *testing.T, fixtures map[string]string, name string) []byte {
	t.Helper()
	encoded, ok := fixtures[name]
	if !ok {
		t.Fatalf("missing fixture %s", name)
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// These are the exact source values used by a standalone Go producer with
// proto.MarshalOptions{Deterministic:true} to generate go_messages.json.
// The server keeps the same bytes in test/fixtures/proto/go_messages.json and
// checks their meaning with its actual decoder, following the trap golden test.
func agentInteropMessages() map[string]proto.Message {
	return map[string]proto.Message{
		"heartbeat": interopHeartbeatWithRetiredFields(),
		"heartbeat_full": &pb.AgentHeartbeat{
			Version: "1.6.0", Hostname: "interop-full", UptimeSeconds: 7200,
			UpdateTargetVersion: "1.6.1", UpdateError: "signature unavailable", UpdateAttemptedAt: 1700000100,
			TrapsEnabled: true, TrapListenerState: "listening", TrapsDropped: 7,
			AppliedRevision: 42, InventoryRejected: "inventory_update",
			SupportsThroughputTest: true, Capabilities: inventoryCapabilities(),
			ResultsDropped: 3, SpoolDepth: 4, SpoolBytes: 4096, ScheduleLagMsP95: 17,
			SnmpTimeouts: 2, RateLimitWaitMs: 11, SkippedTicks: 1,
			Pools:                    []*pb.PoolLoad{{Name: "snmp", Busy: 2, Queued: 3}, {Name: "ping", Busy: 1, Queued: 0}},
			InventoryCapacityDevices: 128, SpoolLimitBytes: 8388608,
		},
		"heartbeat_legacy": &pb.AgentHeartbeat{Version: "1.4.0", Hostname: "legacy"},
		"snmp_first": &pb.SnmpResult{
			DeviceId: interopDeviceID, JobId: interopJobID, JobType: pb.JobType_DISCOVER,
			OidValues: map[string]string{"1.3.6.1.2.1.2.1": ""}, Timestamp: 1700000000,
			Sequence: 1, DiscoveryPhase: pb.DiscoveryPhase_DISCOVERY_PHASE_WALK,
		},
		"snmp_last": &pb.SnmpResult{
			DeviceId: interopDeviceID, JobId: interopJobID, JobType: pb.JobType_DISCOVER,
			OidValues: map[string]string{"1.3.6.1.2.1.2.2": "two"}, Timestamp: 1700000001,
			Sequence: 2, Final: true, Partial: true, CompletedRoots: []string{"1.3.6.1.2.1.2"},
			TruncatedRoots: []string{"<get-batch>"}, DiscoveryPhase: pb.DiscoveryPhase_DISCOVERY_PHASE_WALK,
		},
		"mikrotik": &pb.MikrotikResult{
			DeviceId: interopDeviceID, JobId: interopJobID, Timestamp: 1700000000,
			Sentences:       []*pb.MikrotikSentence{{Attributes: map[string]string{"name": "ether1", "comment": ""}}},
			CommandFailures: []*pb.MikrotikCommandFailure{{Command: "/routing/bgp/session/print", Message: "not enough permissions"}},
		},
		"check": &pb.CheckResult{CheckId: interopDeviceID, Output: "HTTP 200", ResponseTimeMs: 12.5, Timestamp: 1700000000},
		"monitoring": &pb.MonitoringCheck{
			DeviceId: interopDeviceID, Status: "failure", Timestamp: 1700000000,
		},
		"monitoring_zero_loss": &pb.MonitoringCheck{
			DeviceId: interopDeviceID, Status: "success", ResponseTimeMs: 12.5,
			PacketLossPercent: proto.Float64(0), Timestamp: 1700000000,
		},
		"monitoring_loss": &pb.MonitoringCheck{
			DeviceId: interopDeviceID, Status: "success", ResponseTimeMs: 12.5,
			PacketLossPercent: proto.Float64(25), Timestamp: 1700000000,
		},
		"snmp_metrics": &pb.SnmpResult{
			DeviceId: interopDeviceID, JobId: interopJobID, JobType: pb.JobType_POLL,
			OidValues: map[string]string{"1.3.6.1.2.1.1.3.0": "123"}, Timestamp: 1700000000,
			DurationMs: 12, ResultBytes: 345,
		},
		"error_inventory_rejection": &pb.AgentError{
			DeviceId: interopDeviceID, JobId: interopJobID, Message: "inventory refused",
			Timestamp: 1700000000, InventoryRejection: "inventory_update",
		},
		"throughput_result": &pb.ThroughputTestResult{
			DeviceId: interopDeviceID, JobId: interopJobID, Ok: true,
			Protocol:       pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_TCP,
			Direction:      pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD,
			ThroughputMbps: 943.25, Retransmits: 3, DurationMs: 10000, Timestamp: 1700000000,
		},
		"result_batch": &pb.AgentResultBatch{Results: []*pb.AgentResultEnvelope{
			{Event: "result", Payload: mustInteropPayload(&pb.SnmpResult{
				DeviceId: interopDeviceID, JobId: interopJobID, JobType: pb.JobType_POLL,
				OidValues: map[string]string{"1.3.6.1.2.1.1.3.0": "123"}, Timestamp: 1700000000,
			}), Sequence: 41},
			{Event: "check_result", Payload: mustInteropPayload(&pb.CheckResult{
				CheckId: interopDeviceID, Output: "HTTP 200", ResponseTimeMs: 12.5, Timestamp: 1700000000,
			}), Sequence: 42},
		}},
		"credential_zero":     &pb.CredentialProbeResult{ProbeId: interopJobID, SysName: "first", Timestamp: 1700000000},
		"credential_negative": &pb.CredentialProbeResult{ProbeId: interopJobID, MatchedIndex: -1, ErrorMessage: "timeout", Timestamp: 1700000000, DurationMs: 500},
		"credential_min":      &pb.CredentialProbeResult{ProbeId: interopJobID, MatchedIndex: -2147483648},
		"credential_max":      &pb.CredentialProbeResult{ProbeId: interopJobID, MatchedIndex: 2147483647},
	}
}

func mustInteropPayload(message proto.Message) []byte {
	data, err := (proto.MarshalOptions{Deterministic: true}).Marshal(message)
	if err != nil {
		panic(err)
	}
	return data
}

// interopHeartbeatWithRetiredFields builds the "heartbeat" fixture as the
// last build with config backups sent it: fields 11 (supports_config_backup)
// and 12 (config_backup_features) are now reserved, so they ride as unknown
// fields. Every known field set here is numbered below 11, so the unknown
// fields marshal last and the bytes match the server's fixture, which proves
// the server skips them.
func interopHeartbeatWithRetiredFields() *pb.AgentHeartbeat {
	hb := &pb.AgentHeartbeat{
		Version: "1.5.2", Hostname: "interop-agent", UptimeSeconds: 3600,
		IpAddress: "192.0.2.10", Arch: "arm64", Container: true,
		InterfaceSubnets: []string{"192.0.2.0/24"}, SchedulesJobs: true,
		ReportsVantagePoint: true, SupportsThroughputTest: true, SupportsUbntDiscovery: true,
		Capabilities: inventoryCapabilities(),
	}
	retired := protowire.AppendTag(nil, 11, protowire.VarintType)
	retired = protowire.AppendVarint(retired, 1)
	retired = protowire.AppendTag(retired, 12, protowire.BytesType)
	retired = protowire.AppendString(retired, "plan_v1")
	hb.ProtoReflect().SetUnknown(retired)
	return hb
}

// Raw field 2 values exercise int32's low-32-bit signed interpretation, not
// merely the normal typed producer's -1 sentinel. Generated by Go protowire.
func credentialWireFixtures() map[string][]byte {
	raws := map[string]uint64{
		"wire_zero": 0, "wire_high_bit": 0x80000000, "wire_low32_negative": 0xffffffff,
		"wire_wrap_zero": 0x100000000, "wire_wrap_one": 0x100000001,
		"wire_wrap_negative": 0x180000000, "wire_canonical_negative": 0xffffffffffffffff,
	}
	fixtures := make(map[string][]byte, len(raws))
	for name, raw := range raws {
		data := protowire.AppendTag(nil, 1, protowire.BytesType)
		data = protowire.AppendString(data, interopJobID)
		data = protowire.AppendTag(data, 2, protowire.VarintType)
		fixtures[name] = protowire.AppendVarint(data, raw)
	}
	return fixtures
}

func TestAgentProducedInteropFixtures(t *testing.T) {
	fixtures := interopFixtures(t, "go_messages")
	for name, message := range agentInteropMessages() {
		t.Run(name, func(t *testing.T) {
			actual, err := (proto.MarshalOptions{Deterministic: true}).Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, interopBytes(t, fixtures, name)) {
				t.Fatal("Go producer changed; regenerate peer fixture from these source values")
			}
		})
	}
	for name, wire := range credentialWireFixtures() {
		if !bytes.Equal(wire, interopBytes(t, fixtures, name)) {
			t.Fatalf("wire fixture %s changed", name)
		}
	}
}

func TestMonitoringZeroLossInteropWirePresence(t *testing.T) {
	fixtures := interopFixtures(t, "go_messages")
	zeroLoss := interopBytes(t, fixtures, "monitoring_zero_loss")
	if !bytes.Contains(zeroLoss, []byte{0x29, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("zero-loss fixture omits optional packet_loss_percent field: %x", zeroLoss)
	}
	var check pb.MonitoringCheck
	if err := proto.Unmarshal(zeroLoss, &check); err != nil {
		t.Fatal(err)
	}
	if check.PacketLossPercent == nil || check.GetPacketLossPercent() != 0 {
		t.Fatalf("decoded packet loss = %v, want explicit zero", check.PacketLossPercent)
	}

	unmeasured := interopBytes(t, fixtures, "monitoring")
	if bytes.Contains(unmeasured, []byte{0x29}) {
		t.Fatalf("unmeasured loss encoded optional packet_loss_percent field: %x", unmeasured)
	}
}

func TestCredentialProbeInt32Interop(t *testing.T) {
	fixtures := interopFixtures(t, "go_messages")
	for name, expected := range map[string]int32{
		"wire_zero": 0, "wire_high_bit": -2147483648, "wire_low32_negative": -1,
		"wire_wrap_zero": 0, "wire_wrap_one": 1, "wire_wrap_negative": -2147483648,
		"wire_canonical_negative": -1,
	} {
		t.Run(name, func(t *testing.T) {
			var result pb.CredentialProbeResult
			if err := proto.Unmarshal(interopBytes(t, fixtures, name), &result); err != nil {
				t.Fatal(err)
			}
			if result.GetMatchedIndex() != expected || result.GetProbeId() != interopJobID {
				t.Fatalf("decoded %v, want index %d", &result, expected)
			}
		})
	}
}

func TestServerProducedInteropFixtures(t *testing.T) {
	// Actual Elixir producer: Towerops.Proto.Encode, with the source structs in
	// towerops-web/test/towerops/proto/interop_test.exs server_messages/0.
	// testdata/elixir_messages.json is a byte-for-byte copy of the server's
	// test/fixtures/proto/elixir_messages.json. Never regenerate it from Go:
	// proto.Marshal orders oneof fields last and writes empty map values, so a
	// Go-written file would not prove that Go decodes the server's bytes. When
	// the server fixture changes, copy the server file here unchanged.
	// This consumer asserts full message semantics, including absence/defaults,
	// rather than comparing schemas or round-tripping through a local encoder.
	fixtures := interopFixtures(t, "elixir_messages")
	for name, expected := range serverInteropMessages() {
		t.Run(name, func(t *testing.T) {
			actual := expected.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(interopBytes(t, fixtures, name), actual); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(actual, expected) {
				t.Fatalf("decoded %v\nwant %v", actual, expected)
			}
		})
	}
}

func serverInteropMessages() map[string]proto.Message {
	snmp := &pb.SnmpDevice{Ip: "192.0.2.1", Version: "3", Port: 161,
		V3SecurityLevel: "authPriv", V3Username: "fixture", V3AuthProtocol: "SHA-256",
		V3AuthPassword: "auth-fixture", V3PrivProtocol: "AES", V3PrivPassword: "priv-fixture", Transport: "tcp"}
	return map[string]proto.Message{
		"jobs": &pb.AgentJobList{Jobs: []*pb.AgentJob{
			{JobId: "discover:fixture", DeviceId: interopDeviceID, SnmpDevice: snmp,
				Queries:       []*pb.SnmpQuery{{Oids: []string{"1.3.6.1.2.1.1.1.0"}}, {QueryType: pb.QueryType_WALK, Oids: []string{"1.3.6.1.2.1.2"}}},
				SnmpTimeoutMs: 1500, SnmpRetries: 2, DeadlineMs: 30000, MaxResultBytes: 8192,
				DiscoveryPhase: pb.DiscoveryPhase_DISCOVERY_PHASE_WALK},
			{JobId: "ping:fixture", JobType: pb.JobType_PING, DeviceId: interopDeviceID, IntervalSeconds: 60, PingTimeoutMs: 1234, PingCount: 5},
			{JobId: interopJobID, JobType: pb.JobType_CREDENTIAL_PROBE, DeviceId: interopDeviceID,
				CredentialProbe: &pb.CredentialProbe{Candidates: []*pb.SnmpDevice{{Ip: "192.0.2.1", Community: "public", Version: "2c", Port: 161}, snmp}}},
			{JobId: "mikrotik:fixture", JobType: pb.JobType_MIKROTIK, DeviceId: interopDeviceID, IntervalSeconds: 30,
				MikrotikDevice:   &pb.MikrotikDevice{Ip: "192.0.2.2", Port: 8729, Username: "fixture", Password: "fixture-password", UseSsl: true},
				MikrotikCommands: []*pb.MikrotikCommand{{Command: "/interface/print", Args: map[string]string{"detail": ""}, Words: []string{"?disabled=false", "?name=ether1", "?#|", "?name=ether1"}}}},
		}},
		"throughput_job": &pb.AgentJobList{Jobs: []*pb.AgentJob{
			{JobId: "throughput:fixture", JobType: pb.JobType_THROUGHPUT_TEST, DeviceId: interopDeviceID,
				ThroughputTest: &pb.ThroughputTestJob{Target: "192.0.2.8", Port: 5201, Protocol: pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP, Direction: pb.ThroughputDirection_THROUGHPUT_DIRECTION_UPLOAD, DurationSeconds: 5, ParallelStreams: 2, ConnectTimeoutMs: 1000, BandwidthMbps: 50}},
		}},
		"inventory_incremental": &pb.AgentInventoryUpdate{
			Revision:     42,
			Upserts:      []*pb.AgentJob{{JobId: "ping:fixture", JobType: pb.JobType_PING, DeviceId: interopDeviceID, IntervalSeconds: 60, PingCount: 5}},
			RemoveJobIds: []string{"ping:retired"},
			UpsertChecks: []*pb.Check{{Id: interopDeviceID, CheckType: "tcp", IntervalSeconds: 30, RetryIntervalSeconds: 60,
				Config: &pb.Check_Tcp{Tcp: &pb.TcpCheckConfig{Host: "192.0.2.4", Port: 443}}}},
			RemoveCheckIds: []string{"check-retired"},
			ChunkIndex:     0, ChunkCount: 1,
		},
		"inventory_full_sync": &pb.AgentInventoryUpdate{
			Revision: 41, FullSync: true, ChunkIndex: 0, ChunkCount: 2,
			Upserts: []*pb.AgentJob{{JobId: "discover:fixture", DeviceId: interopDeviceID, SnmpDevice: snmp,
				Queries: []*pb.SnmpQuery{{
					QueryType:  pb.QueryType_WALK,
					OidColumns: []string{"1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.31.1.1.1.1"},
					OidIndexes: []uint32{1, 2},
				}},
				SnmpTimeoutMs: 1500, SnmpRetries: 0, SnmpRetriesSet: true,
				DeadlineMs: 30000, MaxResultBytes: 8192,
				DiscoveryPhase: pb.DiscoveryPhase_DISCOVERY_PHASE_WALK,
			}},
		},
		"result_ack": &pb.AgentResultAck{CumulativeSequence: 42},
		"checks": &pb.CheckList{Checks: []*pb.Check{
			{Id: interopDeviceID, CheckType: "http", IntervalSeconds: 60, TimeoutMs: 3000, RetryIntervalSeconds: 60, MaxCheckAttempts: 3, RecoveryAttempts: 2,
				Config: &pb.Check_Http{Http: &pb.HttpCheckConfig{Url: "https://example.invalid/health", Method: "GET", ExpectedStatus: 200, VerifySsl: true, Headers: map[string]string{"X-Fixture": "yes"}, Regex: "^ok", FollowRedirects: true}}},
			{Id: interopJobID, CheckType: "tcp", IntervalSeconds: 30, Config: &pb.Check_Tcp{Tcp: &pb.TcpCheckConfig{Host: "192.0.2.4", Port: 443, Send: "hello", Expect: "world"}}},
			{Id: interopDeviceID, CheckType: "dns", Config: &pb.Check_Dns{Dns: &pb.DnsCheckConfig{Hostname: "example.invalid", RecordType: "AAAA"}}},
			{Id: interopJobID, CheckType: "ssl", Config: &pb.Check_Ssl{Ssl: &pb.SslCheckConfig{Host: "example.invalid", Port: 443, WarningDays: 14}}},
		}},
		"credential_zero":     &pb.CredentialProbeResult{ProbeId: interopJobID},
		"credential_negative": &pb.CredentialProbeResult{ProbeId: interopJobID, MatchedIndex: -1},
		"credential_min":      &pb.CredentialProbeResult{ProbeId: interopJobID, MatchedIndex: -2147483648},
		"credential_max":      &pb.CredentialProbeResult{ProbeId: interopJobID, MatchedIndex: 2147483647},
	}
}
