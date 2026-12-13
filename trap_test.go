// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/towerops-app/towerops-agent/pb"
	"pgregory.net/rapid"
)

func TestTrapToProtoV2c(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 41234}
	packet := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		PDUType:   gosnmp.SNMPv2Trap,
		Community: "public",
		Variables: []gosnmp.SnmpPDU{
			{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(987654)},
			{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.4"},
			{Name: ".1.3.6.1.2.1.2.2.1.1.7", Type: gosnmp.Integer, Value: 7},
			{Name: ".1.3.6.1.2.1.2.2.1.2.7", Type: gosnmp.OctetString, Value: []byte("ether7")},
		},
	}

	trap := trapToProto(packet, addr)

	if trap.Version != 2 {
		t.Errorf("Version = %d, want 2", trap.Version)
	}
	if trap.SourceIp != "192.0.2.10" {
		t.Errorf("SourceIp = %q, want %q", trap.SourceIp, "192.0.2.10")
	}
	if trap.UptimeTicks != 987654 {
		t.Errorf("UptimeTicks = %d, want 987654", trap.UptimeTicks)
	}
	if trap.TrapOid != "1.3.6.1.6.3.1.1.5.4" {
		t.Errorf("TrapOid = %q, want %q", trap.TrapOid, "1.3.6.1.6.3.1.1.5.4")
	}

	// v1-only header fields must stay zero for a v2c trap.
	if trap.Enterprise != "" {
		t.Errorf("Enterprise = %q, want empty", trap.Enterprise)
	}
	if trap.GenericTrap != 0 {
		t.Errorf("GenericTrap = %d, want 0", trap.GenericTrap)
	}
	if trap.SpecificTrap != 0 {
		t.Errorf("SpecificTrap = %d, want 0", trap.SpecificTrap)
	}

	want := map[string]string{
		"1.3.6.1.2.1.2.2.1.1.7": "7",
		"1.3.6.1.2.1.2.2.1.2.7": "ether7",
	}
	if len(trap.Varbinds) != len(want) {
		t.Fatalf("Varbinds = %v, want %d entries", trap.Varbinds, len(want))
	}
	for k, v := range want {
		if got := trap.Varbinds[k]; got != v {
			t.Errorf("Varbinds[%q] = %q, want %q", k, got, v)
		}
	}
	// The hoisted OIDs must not be duplicated into the varbind map, in either
	// the dotted or the trimmed form.
	for _, absent := range []string{oidSysUpTime, oidSnmpTrapOID, trimOID(oidSysUpTime), trimOID(oidSnmpTrapOID)} {
		if _, ok := trap.Varbinds[absent]; ok {
			t.Errorf("Varbinds contains hoisted OID %q", absent)
		}
	}
	if trap.Timestamp == 0 {
		t.Error("Timestamp = 0, want the receive time")
	}
}

func TestTrapOctetsFollowNegotiatedCapability(t *testing.T) {
	previous := snmpOctetsEnabled.Load()
	t.Cleanup(func() { snmpOctetsEnabled.Store(previous) })

	raw := []byte{0x00, 0x1f, 0x90}
	packet := &gosnmp.SnmpPacket{
		Version: gosnmp.Version2c,
		PDUType: gosnmp.SNMPv2Trap,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.2.2.1.6.7", Type: gosnmp.OctetString, Value: raw},
		},
	}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 41234}
	key := "1.3.6.1.2.1.2.2.1.6.7"

	snmpOctetsEnabled.Store(false)
	if trap := trapToProto(packet, addr); len(trap.VarbindOctets) != 0 {
		t.Fatalf("unnegotiated trap carried octets: %v", trap.VarbindOctets)
	}

	snmpOctetsEnabled.Store(true)
	trap := trapToProto(packet, addr)
	if got := trap.VarbindOctets[key]; string(got) != string(raw) {
		t.Fatalf("trap octets = %x, want %x", got, raw)
	}
	if trap.Varbinds[key] != formatHex(raw) {
		t.Fatalf("trap text value = %q, want hex rendering", trap.Varbinds[key])
	}
}

func TestTrapToProtoV1(t *testing.T) {
	tests := []struct {
		name         string
		generic      int
		specific     int
		enterprise   string
		wantTrapOid  string
		wantSpecific uint32
	}{
		{
			name:        "generic link down",
			generic:     2,
			enterprise:  ".1.3.6.1.4.1.9",
			wantTrapOid: "1.3.6.1.6.3.1.1.5.3",
		},
		{
			name:         "enterprise specific",
			generic:      genericEnterpriseSpecific,
			specific:     42,
			enterprise:   ".1.3.6.1.4.1.9",
			wantTrapOid:  "1.3.6.1.4.1.9.0.42",
			wantSpecific: 42,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 32100}
			packet := &gosnmp.SnmpPacket{
				Version:   gosnmp.Version1,
				PDUType:   gosnmp.Trap,
				Community: "public",
				SnmpTrap: gosnmp.SnmpTrap{
					Enterprise:   tt.enterprise,
					AgentAddress: "192.0.2.20",
					GenericTrap:  tt.generic,
					SpecificTrap: tt.specific,
					Timestamp:    4242,
				},
				Variables: []gosnmp.SnmpPDU{
					// A v1 trap carries uptime in the header; a stray sysUpTime
					// binding must not override it.
					{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(999)},
					{Name: ".1.3.6.1.2.1.2.2.1.1.3", Type: gosnmp.Integer, Value: 3},
				},
			}

			trap := trapToProto(packet, addr)

			if trap.Version != 1 {
				t.Errorf("Version = %d, want 1", trap.Version)
			}
			if trap.Enterprise != "1.3.6.1.4.1.9" {
				t.Errorf("Enterprise = %q, want %q", trap.Enterprise, "1.3.6.1.4.1.9")
			}
			if trap.UptimeTicks != 4242 {
				t.Errorf("UptimeTicks = %d, want 4242 (from the v1 header)", trap.UptimeTicks)
			}
			if trap.TrapOid != tt.wantTrapOid {
				t.Errorf("TrapOid = %q, want %q", trap.TrapOid, tt.wantTrapOid)
			}
			if trap.GenericTrap != uint32(tt.generic) { //nolint:gosec // fixed test input
				t.Errorf("GenericTrap = %d, want %d", trap.GenericTrap, tt.generic)
			}
			if trap.SpecificTrap != tt.wantSpecific {
				t.Errorf("SpecificTrap = %d, want %d", trap.SpecificTrap, tt.wantSpecific)
			}
			if trap.SourceIp != "192.0.2.20" {
				t.Errorf("SourceIp = %q, want %q", trap.SourceIp, "192.0.2.20")
			}
			if len(trap.Varbinds) != 1 || trap.Varbinds["1.3.6.1.2.1.2.2.1.1.3"] != "3" {
				t.Errorf("Varbinds = %v, want the single ordinary binding", trap.Varbinds)
			}
		})
	}
}

func TestTrapToProtoV1AgentAddress(t *testing.T) {
	// A relay forwards a device's v1 trap from its own address, so source_ip
	// names the relay and only agent-addr names the device.
	relay := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 162}
	tests := []struct {
		name    string
		version gosnmp.SnmpVersion
		pduType gosnmp.PDUType
		agent   string
		want    string
	}{
		{"relayed v1 trap keeps the device address", gosnmp.Version1, gosnmp.Trap, "192.0.2.20", "192.0.2.20"},
		{"v1 unspecified address is empty", gosnmp.Version1, gosnmp.Trap, "0.0.0.0", ""},
		{"v1 missing address is empty", gosnmp.Version1, gosnmp.Trap, "", ""},
		{"v1 non-IPv4 address is empty", gosnmp.Version1, gosnmp.Trap, "2001:db8::1", ""},
		{"v1 garbage address is empty", gosnmp.Version1, gosnmp.Trap, "not-an-ip", ""},
		{"v2c ignores the v1 header field", gosnmp.Version2c, gosnmp.SNMPv2Trap, "192.0.2.20", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			packet := &gosnmp.SnmpPacket{
				Version: tt.version,
				PDUType: tt.pduType,
				SnmpTrap: gosnmp.SnmpTrap{
					Enterprise:   ".1.3.6.1.4.1.9",
					AgentAddress: tt.agent,
					GenericTrap:  2,
				},
			}

			trap := trapToProto(packet, relay)

			if trap.AgentAddress != tt.want {
				t.Errorf("AgentAddress = %q, want %q", trap.AgentAddress, tt.want)
			}
			if trap.SourceIp != "198.51.100.7" {
				t.Errorf("SourceIp = %q, want the relay address", trap.SourceIp)
			}
		})
	}
}

func TestTrapListenerReceivesV1AgentAddress(t *testing.T) {
	port := freeUDPPort(t)

	l, err := startTrapListener("127.0.0.1", port, "public")
	if err != nil {
		t.Skipf("cannot bind trap port %d: %v", port, err)
	}
	defer l.Close()

	sender := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      port,
		Transport: "udp",
		Community: "public",
		Version:   gosnmp.Version1,
		Timeout:   2 * time.Second,
		MaxOids:   gosnmp.MaxOids,
	}
	if err := sender.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = sender.Conn.Close() }()

	if _, err := sender.SendTrap(gosnmp.SnmpTrap{
		Enterprise:   ".1.3.6.1.4.1.9",
		AgentAddress: "192.0.2.44",
		GenericTrap:  2,
		Timestamp:    100,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.2.2.1.1.3", Type: gosnmp.Integer, Value: 3},
		},
	}); err != nil {
		t.Fatalf("send trap: %v", err)
	}

	select {
	case trap := <-l.Traps():
		if trap.AgentAddress != "192.0.2.44" {
			t.Errorf("AgentAddress = %q, want 192.0.2.44", trap.AgentAddress)
		}
		if trap.SourceIp != "127.0.0.1" {
			t.Errorf("SourceIp = %q, want 127.0.0.1", trap.SourceIp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the v1 trap")
	}
}

func TestV1TrapOID(t *testing.T) {
	tests := []struct {
		name       string
		enterprise string
		generic    int
		specific   int
		want       string
	}{
		{name: "cold start", generic: 0, want: "1.3.6.1.6.3.1.1.5.1"},
		{name: "warm start", generic: 1, want: "1.3.6.1.6.3.1.1.5.2"},
		{name: "link down", generic: 2, want: "1.3.6.1.6.3.1.1.5.3"},
		{name: "link up", generic: 3, want: "1.3.6.1.6.3.1.1.5.4"},
		{name: "auth failure", generic: 4, want: "1.3.6.1.6.3.1.1.5.5"},
		{name: "egp neighbor loss", generic: 5, want: "1.3.6.1.6.3.1.1.5.6"},
		{
			name:       "enterprise specific",
			enterprise: "1.3.6.1.4.1.9",
			generic:    genericEnterpriseSpecific,
			specific:   7,
			want:       "1.3.6.1.4.1.9.0.7",
		},
		{
			name:     "enterprise specific without enterprise",
			generic:  genericEnterpriseSpecific,
			specific: 7,
			want:     "",
		},
		{name: "out of range generic", generic: 9, want: ""},
		{name: "negative generic", generic: -1, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := v1TrapOID(tt.enterprise, tt.generic, tt.specific)
			if got != tt.want {
				t.Errorf("v1TrapOID(%q, %d, %d) = %q, want %q", tt.enterprise, tt.generic, tt.specific, got, tt.want)
			}
		})
	}
}

func TestTrapVersion(t *testing.T) {
	tests := []struct {
		input gosnmp.SnmpVersion
		want  uint32
	}{
		{gosnmp.Version1, 1},
		{gosnmp.Version2c, 2},
		{gosnmp.Version3, 3},
		{gosnmp.SnmpVersion(0x7f), 0},
	}
	for _, tt := range tests {
		got := trapVersion(tt.input)
		if got != tt.want {
			t.Errorf("trapVersion(%v) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestUptimeTicks(t *testing.T) {
	tests := []struct {
		name string
		pdu  gosnmp.SnmpPDU
		want uint64
	}{
		{
			name: "uint32 timeticks",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(123456)},
			want: 123456,
		},
		{
			name: "uint",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Gauge32, Value: uint(654321)},
			want: 654321,
		},
		{
			name: "uint64",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Counter64, Value: uint64(9876543210)},
			want: math.MaxUint32,
		},
		{
			name: "positive int",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Integer, Value: 42},
			want: 42,
		},
		{
			name: "negative int",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Integer, Value: -5},
			want: 0,
		},
		{
			name: "parseable string",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.OctetString, Value: []byte("4242")},
			want: 4242,
		},
		{
			name: "unparseable value",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.OctetString, Value: []byte("12 days, 3:04")},
			want: 0,
		},
		{
			name: "null value",
			pdu:  gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Null, Value: nil},
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := uptimeTicks(tt.pdu)
			if got != tt.want {
				t.Errorf("uptimeTicks(%v) = %d, want %d", tt.pdu.Value, got, tt.want)
			}
		})
	}
}

func TestTrapToProtoTruncatesVarbinds(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.30"), Port: 1024}
	vars := make([]gosnmp.SnmpPDU, 0, maxTrapVarbinds+10)
	for i := range maxTrapVarbinds + 10 {
		vars = append(vars, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf(".1.3.6.1.4.1.99.1.%d", i),
			Type:  gosnmp.Integer,
			Value: i,
		})
	}
	packet := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		PDUType:   gosnmp.SNMPv2Trap,
		Variables: vars,
	}

	trap := trapToProto(packet, addr)

	if len(trap.Varbinds) != maxTrapVarbinds {
		t.Errorf("len(Varbinds) = %d, want %d", len(trap.Varbinds), maxTrapVarbinds)
	}
}

func TestTrapToProtoPreservesMetadataAfterTruncation(t *testing.T) {
	vars := make([]gosnmp.SnmpPDU, 0, maxTrapVarbinds+4)
	for i := range maxTrapVarbinds + 2 {
		vars = append(vars, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf(".1.3.6.1.4.1.99.1.%d", i),
			Type:  gosnmp.Integer,
			Value: i,
		})
	}
	vars = append(vars,
		gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(987654)},
		gosnmp.SnmpPDU{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.4"},
	)
	trap := trapToProto(&gosnmp.SnmpPacket{
		Version: gosnmp.Version2c, PDUType: gosnmp.SNMPv2Trap, Variables: vars,
	}, &net.UDPAddr{IP: net.ParseIP("192.0.2.30")})
	if trap.UptimeTicks != 987654 || trap.TrapOid != "1.3.6.1.6.3.1.1.5.4" {
		t.Errorf("trap metadata = %d/%q, want 987654/linkDown", trap.UptimeTicks, trap.TrapOid)
	}
	if len(trap.Varbinds) != maxTrapVarbinds {
		t.Errorf("len(Varbinds) = %d, want %d", len(trap.Varbinds), maxTrapVarbinds)
	}
}

func TestTrapToProtoPreservesZeroV1HeaderUptime(t *testing.T) {
	trap := trapToProto(&gosnmp.SnmpPacket{
		Version: gosnmp.Version1, PDUType: gosnmp.Trap,
		SnmpTrap: gosnmp.SnmpTrap{Timestamp: 0, GenericTrap: 0},
		Variables: []gosnmp.SnmpPDU{
			{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(999)},
		},
	}, &net.UDPAddr{IP: net.ParseIP("192.0.2.30")})
	if trap.UptimeTicks != 0 {
		t.Errorf("UptimeTicks = %d, want 0 from the SNMPv1 header", trap.UptimeTicks)
	}
}

func TestTrapToProtoTrimsOIDs(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", ""},
		{".1.3.6.1", "1.3.6.1"},
		{"1.3.6.1", "1.3.6.1"},
		{".", ""},
	}
	for _, tt := range tests {
		got := trimOID(tt.input)
		if got != tt.want {
			t.Errorf("trimOID(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestTrapListenerHandle(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.40"), Port: 5000}
	packet := func(community string) *gosnmp.SnmpPacket {
		return &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			PDUType:   gosnmp.SNMPv2Trap,
			Community: community,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.1"},
			},
		}
	}

	t.Run("community mismatch is dropped", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1), community: "secret"}
		l.handle(packet("public"), addr)
		if len(l.traps) != 0 {
			t.Errorf("queued %d traps, want 0", len(l.traps))
		}
		if got := l.dropped.Load(); got != 0 {
			t.Errorf("dropped = %d, want 0 (filtered, not dropped)", got)
		}
	})

	t.Run("community match is accepted", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1), community: "secret"}
		l.handle(packet("secret"), addr)
		select {
		case trap := <-l.Traps():
			if trap.TrapOid != "1.3.6.1.6.3.1.1.5.1" {
				t.Errorf("TrapOid = %q, want %q", trap.TrapOid, "1.3.6.1.6.3.1.1.5.1")
			}
			if trap.SourceIp != "192.0.2.40" {
				t.Errorf("SourceIp = %q, want %q", trap.SourceIp, "192.0.2.40")
			}
		default:
			t.Fatal("no trap queued")
		}
	})

	t.Run("empty community filter accepts anything", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(packet("whatever"), addr)
		if len(l.traps) != 1 {
			t.Errorf("queued %d traps, want 1", len(l.traps))
		}
	})

	t.Run("full queue drops without blocking", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(packet("public"), addr)
		l.handle(packet("public"), addr)
		l.handle(packet("public"), addr)
		if len(l.traps) != 1 {
			t.Errorf("queued %d traps, want 1", len(l.traps))
		}
		if got := l.dropped.Load(); got != 2 {
			t.Errorf("dropped = %d, want 2", got)
		}
	})

	t.Run("nil packet and nil addr are ignored", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(nil, addr)
		l.handle(packet("public"), nil)
		l.handle(nil, nil)
		if len(l.traps) != 0 {
			t.Errorf("queued %d traps, want 0", len(l.traps))
		}
		if got := l.dropped.Load(); got != 0 {
			t.Errorf("dropped = %d, want 0", got)
		}
	})

	// RFC 1157 bounds generic-trap to 0..6. An out-of-range value would ship
	// as a wrapped uint32 with no trap OID, which the server rejects.
	for _, generic := range []int{-1, 7} {
		t.Run(fmt.Sprintf("v1 generic trap %d is dropped", generic), func(t *testing.T) {
			l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
			l.handle(&gosnmp.SnmpPacket{
				Version: gosnmp.Version1,
				PDUType: gosnmp.Trap,
				SnmpTrap: gosnmp.SnmpTrap{
					Enterprise:  ".1.3.6.1.4.1.9",
					GenericTrap: generic,
				},
			}, addr)
			if len(l.traps) != 0 {
				t.Errorf("queued %d traps, want 0", len(l.traps))
			}
			if got := l.dropped.Load(); got != 0 {
				t.Errorf("dropped = %d, want 0 (malformed, not queue-full)", got)
			}
		})
	}
}

// The server validates every trap before storing it: specific_trap must fit
// a signed 32-bit integer and trap_oid, enterprise and source_ip must each
// be at most 255 bytes. A trap that fails is never stored, so forwarding it
// only consumes queue, rate budget and spool for nothing (issue 231).
func TestTrapListenerDropsServerRejects(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.60"), Port: 5000}
	v1 := func(specific int, enterprise string) *gosnmp.SnmpPacket {
		return &gosnmp.SnmpPacket{
			Version: gosnmp.Version1,
			PDUType: gosnmp.Trap,
			SnmpTrap: gosnmp.SnmpTrap{
				Enterprise:   enterprise,
				GenericTrap:  genericEnterpriseSpecific,
				SpecificTrap: specific,
			},
		}
	}

	t.Run("negative specific trap is dropped", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(v1(-5, ".1.3.6.1.4.1.9"), addr)
		if len(l.traps) != 0 {
			t.Errorf("queued %d traps, want 0", len(l.traps))
		}
	})

	t.Run("specific trap above int32 is dropped", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(v1(math.MaxInt32+1, ".1.3.6.1.4.1.9"), addr)
		if len(l.traps) != 0 {
			t.Errorf("queued %d traps, want 0", len(l.traps))
		}
	})

	t.Run("max int32 specific trap is forwarded", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(v1(math.MaxInt32, ".1.3.6.1.4.1.9"), addr)
		if len(l.traps) != 1 {
			t.Fatalf("queued %d traps, want 1", len(l.traps))
		}
		trap := <-l.traps
		if trap.SpecificTrap != math.MaxInt32 {
			t.Errorf("SpecificTrap = %d, want %d", trap.SpecificTrap, math.MaxInt32)
		}
	})

	oidOfLen := func(n int) string {
		base := "1.3.6.1.4.1."
		return base + strings.Repeat("9", n-len(base))
	}

	t.Run("over-long v2c trap oid is dropped", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(&gosnmp.SnmpPacket{
			Version: gosnmp.Version2c,
			PDUType: gosnmp.SNMPv2Trap,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: "." + oidOfLen(300)},
			},
		}, addr)
		if len(l.traps) != 0 {
			t.Errorf("queued %d traps, want 0", len(l.traps))
		}
	})

	t.Run("255 byte v2c trap oid is forwarded", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(&gosnmp.SnmpPacket{
			Version: gosnmp.Version2c,
			PDUType: gosnmp.SNMPv2Trap,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: "." + oidOfLen(255)},
			},
		}, addr)
		if len(l.traps) != 1 {
			t.Fatalf("queued %d traps, want 1", len(l.traps))
		}
	})

	t.Run("over-long v1 enterprise is dropped", func(t *testing.T) {
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		l.handle(v1(5, "."+oidOfLen(300)), addr)
		if len(l.traps) != 0 {
			t.Errorf("queued %d traps, want 0", len(l.traps))
		}
	})
}

// freeUDPPort reserves and immediately releases an ephemeral UDP port so the
// trap listener has a port to bind that no other test is using.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind a udp port in this environment: %v", err)
	}
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = conn.Close()
		t.Fatalf("unexpected local address type %T", conn.LocalAddr())
	}
	port := uint16(udpAddr.Port) //nolint:gosec // kernel-assigned ephemeral port
	_ = conn.Close()
	return port
}

func TestTrapListenerReceivesRealTrap(t *testing.T) {
	port := freeUDPPort(t)

	l, err := startTrapListener("127.0.0.1", port, "public")
	if err != nil {
		t.Skipf("cannot bind trap port %d: %v", port, err)
	}
	defer l.Close()
	if l.bindAddr != "127.0.0.1" {
		t.Fatalf("listener bind address = %q, want 127.0.0.1", l.bindAddr)
	}

	sender := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      port,
		Transport: "udp",
		Community: "public",
		Version:   gosnmp.Version2c,
		Timeout:   2 * time.Second,
		Retries:   0,
		MaxOids:   gosnmp.MaxOids,
	}
	if err := sender.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() {
		if sender.Conn != nil {
			_ = sender.Conn.Close()
		}
	}()

	if _, err := sender.SendTrap(gosnmp.SnmpTrap{
		Variables: []gosnmp.SnmpPDU{
			{Name: "1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(123456)},
			{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: "1.3.6.1.6.3.1.1.5.3"},
			{Name: "1.3.6.1.2.1.2.2.1.1.5", Type: gosnmp.OctetString, Value: "ether5"},
		},
	}); err != nil {
		t.Fatalf("send trap: %v", err)
	}

	select {
	case trap := <-l.Traps():
		if trap == nil {
			t.Fatal("trap channel closed before a trap arrived")
		}
		if trap.Version != 2 {
			t.Errorf("Version = %d, want 2", trap.Version)
		}
		if trap.SourceIp != "127.0.0.1" {
			t.Errorf("SourceIp = %q, want %q", trap.SourceIp, "127.0.0.1")
		}
		if trap.TrapOid != "1.3.6.1.6.3.1.1.5.3" {
			t.Errorf("TrapOid = %q, want %q", trap.TrapOid, "1.3.6.1.6.3.1.1.5.3")
		}
		if trap.UptimeTicks != 123456 {
			t.Errorf("UptimeTicks = %d, want 123456", trap.UptimeTicks)
		}
		if got := trap.Varbinds["1.3.6.1.2.1.2.2.1.1.5"]; got != "ether5" {
			t.Errorf("Varbinds = %v, want ether5 binding", trap.Varbinds)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the trap")
	}
}

func TestTrapListenerRebindsAfterUnexpectedStop(t *testing.T) {
	// The rebind announcement comes from a goroutine that selects on the new
	// listener's readiness and on the shutdown signal, so returning as soon as
	// `ready` closes leaves the deferred Close racing that select - a coin flip
	// over whether the rebind is ever announced. Synchronise on the record.
	rebound := tpTWatchLog(t, "rebound", 1)

	port := freeUDPPort(t)
	l, err := startTrapListener("127.0.0.1", port, "public")
	if err != nil {
		t.Skipf("cannot bind trap port %d: %v", port, err)
	}
	defer l.Close()

	l.mu.Lock()
	original := l.listener
	l.mu.Unlock()
	original.Close()

	deadline := time.After(3 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.mu.Lock()
			current := l.listener
			ready := l.ready
			l.mu.Unlock()
			if current != original {
				select {
				case <-ready:
				case <-deadline:
					t.Fatal("replacement trap listener did not start")
				}
				select {
				case <-rebound:
					return
				case <-deadline:
					t.Fatal("replacement trap listener never announced the rebind")
				}
			}
		case <-deadline:
			t.Fatal("trap listener was not replaced")
		}
	}
}

func TestTrapListenerRejectsWrongCommunityOnTheWire(t *testing.T) {
	port := freeUDPPort(t)

	l, err := startTrapListener("127.0.0.1", port, "secret")
	if err != nil {
		t.Skipf("cannot bind trap port %d: %v", port, err)
	}
	defer l.Close()

	sender := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      port,
		Transport: "udp",
		Community: "public",
		Version:   gosnmp.Version2c,
		Timeout:   2 * time.Second,
		Retries:   0,
		MaxOids:   gosnmp.MaxOids,
	}
	if err := sender.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() {
		if sender.Conn != nil {
			_ = sender.Conn.Close()
		}
	}()

	if _, err := sender.SendTrap(gosnmp.SnmpTrap{
		Variables: []gosnmp.SnmpPDU{
			{Name: "1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1)},
			{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: "1.3.6.1.6.3.1.1.5.1"},
		},
	}); err != nil {
		t.Fatalf("send trap: %v", err)
	}

	select {
	case trap := <-l.Traps():
		t.Fatalf("trap with wrong community was delivered: %v", trap)
	case <-time.After(500 * time.Millisecond):
		// Expected: the community filter dropped it.
	}
}

func TestTrapListenerTelemetry(t *testing.T) {
	// The heartbeat reads package-level state because the session never
	// touches the listener (issue 2754). These transitions are what the
	// server pages on, so the reporting path itself is the contract.

	t.Run("reports listening after a successful bind", func(t *testing.T) {
		port := freeUDPPort(t)
		l, err := startTrapListener("127.0.0.1", port, "public")
		if err != nil {
			t.Skipf("cannot bind trap port %d: %v", port, err)
		}
		defer l.Close()

		if got := trapListenerStateString(); got != "listening" {
			t.Errorf("trapListenerState = %q, want listening", got)
		}
	})

	t.Run("reports rebinding while the serve loop retries", func(t *testing.T) {
		port := freeUDPPort(t)
		l, err := startTrapListener("127.0.0.1", port, "public")
		if err != nil {
			t.Skipf("cannot bind trap port %d: %v", port, err)
		}
		defer l.Close()

		l.mu.Lock()
		original := l.listener
		l.mu.Unlock()
		original.Close()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && trapListenerStateString() != "rebinding" {
			time.Sleep(10 * time.Millisecond)
		}
		if got := trapListenerStateString(); got != "rebinding" {
			t.Fatalf("trapListenerState = %q, want rebinding after an unexpected stop", got)
		}

		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && trapListenerStateString() != "listening" {
			time.Sleep(10 * time.Millisecond)
		}
		if got := trapListenerStateString(); got != "listening" {
			t.Fatalf("trapListenerState = %q, want listening after the rebind lands", got)
		}
	})

	t.Run("a failed initial bind reports failed", func(t *testing.T) {
		// Squatting the port first is the only deterministic way to make
		// the bind itself fail.
		squatter, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Skipf("cannot bind a squat port: %v", err)
		}
		defer func() { _ = squatter.Close() }()

		port := uint16(squatter.LocalAddr().(*net.UDPAddr).Port)
		if _, err := startTrapListener("127.0.0.1", port, "public"); err == nil {
			t.Fatal("startTrapListener on an occupied port succeeded")
		}
		if got := trapListenerStateString(); got != "failed" {
			t.Errorf("trapListenerState = %q, want failed", got)
		}
	})

	t.Run("drops accumulate into the process total", func(t *testing.T) {
		before := trapDroppedTotal.Load()
		l := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
		packet := &gosnmp.SnmpPacket{
			Version: gosnmp.Version2c,
			PDUType: gosnmp.SNMPv2Trap,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.1"},
			},
		}
		addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.40"), Port: 5000}
		l.handle(packet, addr)
		l.handle(packet, addr)
		l.handle(packet, addr)
		if got := trapDroppedTotal.Load(); got != before+2 {
			t.Errorf("trapDroppedTotal = %d, want %d", got, before+2)
		}
	})
}

// --- tpT: listener lifecycle and property coverage -------------------------

// tpTLogWatcher signals a channel once a given number of records whose message
// contains substr have been emitted. It gives tests a synchronisation point
// inside code paths that only announce themselves by logging, such as the trap
// listener's rebind backoff. Records are forwarded to a plain stderr handler
// rather than to the previous default: slog.SetDefault also points the standard
// log package at the new default, so chaining onto slog's built-in handler
// (which writes through that same log package) would recurse forever.
type tpTLogWatcher struct {
	next   slog.Handler
	substr string
	state  *tpTLogWatcherState
}

type tpTLogWatcherState struct {
	mu    sync.Mutex
	seen  int
	want  int
	fired chan struct{}
}

func (w *tpTLogWatcher) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (w *tpTLogWatcher) Handle(ctx context.Context, r slog.Record) error {
	if strings.Contains(r.Message, w.substr) {
		w.state.mu.Lock()
		w.state.seen++
		if w.state.seen == w.state.want {
			close(w.state.fired)
		}
		w.state.mu.Unlock()
	}
	if w.next.Enabled(ctx, r.Level) {
		return w.next.Handle(ctx, r)
	}
	return nil
}

func (w *tpTLogWatcher) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &tpTLogWatcher{next: w.next.WithAttrs(attrs), substr: w.substr, state: w.state}
}

func (w *tpTLogWatcher) WithGroup(name string) slog.Handler {
	return &tpTLogWatcher{next: w.next.WithGroup(name), substr: w.substr, state: w.state}
}

// tpTWatchLog installs the watcher as the default logger for the duration of
// the test and returns the channel closed on the nth matching record.
func tpTWatchLog(t *testing.T, substr string, n int) <-chan struct{} {
	t.Helper()
	prevLogger := slog.Default()
	prevWriter := log.Writer()
	prevFlags := log.Flags()

	state := &tpTLogWatcherState{want: n, fired: make(chan struct{})}
	sink := newColorHandler(os.Stderr, slog.LevelError)
	slog.SetDefault(slog.New(&tpTLogWatcher{next: sink, substr: substr, state: state}))

	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
		// slog.SetDefault rewired the log package; put it back by hand because
		// restoring the previous slog default does not undo that.
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
	})
	return state.fired
}

// tpTFreePort returns a UDP port that stays occupied by conn until the test
// closes it, so a bind attempt on the same port is guaranteed to fail.
func tpTOccupiedUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Skipf("cannot bind a udp port in this environment: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected local address type %T", conn.LocalAddr())
	}
	return uint16(udpAddr.Port) //nolint:gosec // kernel-assigned ephemeral port
}

// tpTV2cTrap builds a minimal v2c trap packet for handle/queue tests.
func tpTV2cTrap(community string) *gosnmp.SnmpPacket {
	return &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		PDUType:   gosnmp.SNMPv2Trap,
		Community: community,
		Variables: []gosnmp.SnmpPDU{
			{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.2"},
		},
	}
}

func TestTpTStartTrapListenerBindFailure(t *testing.T) {
	port := tpTOccupiedUDPPort(t)

	l, err := startTrapListener("0.0.0.0", port, "public")
	if err == nil {
		l.Close()
		t.Fatalf("startTrapListener succeeded on occupied port %d", port)
	}
	if l != nil {
		t.Errorf("listener = %v, want nil on bind failure", l)
	}
	if !strings.Contains(err.Error(), "bind trap port") {
		t.Errorf("error = %q, want it to mention %q", err.Error(), "bind trap port")
	}
	if !strings.Contains(err.Error(), strconv.Itoa(int(port))) {
		t.Errorf("error = %q, want it to name port %d", err.Error(), port)
	}
}

func TestTpTCloseWithoutReadyListener(t *testing.T) {
	tl := &trapListener{
		traps:  make(chan *pb.SnmpTrap, 1),
		closed: make(chan struct{}),
		done:   make(chan struct{}),
		ready:  make(chan struct{}),
	}
	// done closed, ready never closed: Close must give up on the listener
	// instead of blocking on a socket that never came up.
	close(tl.done)

	tl.Close()

	select {
	case <-tl.closed:
	default:
		t.Fatal("Close did not close the stop channel")
	}

	// closeOnce makes repeated Close calls harmless.
	tl.Close()
}

func TestTpTCloseWarnsAboutDroppedTraps(t *testing.T) {
	warned := tpTWatchLog(t, "snmp traps dropped", 1)

	// This test floods handle faster than the admission ceilings allow.
	oldRate, oldBurst := trapPerSourceRate, trapPerSourceBurst
	oldGlobalRate, oldGlobalBurst := trapGlobalRate, trapGlobalBurst
	trapPerSourceRate, trapPerSourceBurst = 1e9, 1e9
	trapGlobalRate, trapGlobalBurst = 1e9, 1e9
	defer func() {
		trapPerSourceRate, trapPerSourceBurst = oldRate, oldBurst
		trapGlobalRate, trapGlobalBurst = oldGlobalRate, oldGlobalBurst
	}()

	tl := &trapListener{
		traps:  make(chan *pb.SnmpTrap, trapQueueSize),
		closed: make(chan struct{}),
		done:   make(chan struct{}),
		ready:  make(chan struct{}),
	}
	close(tl.done)

	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.77"), Port: 5001}
	for i := 0; i < trapQueueSize; i++ {
		tl.handle(tpTV2cTrap("public"), addr)
	}
	if got := len(tl.traps); got != trapQueueSize {
		t.Fatalf("queued %d traps, want %d", got, trapQueueSize)
	}
	if got := tl.dropped.Load(); got != 0 {
		t.Fatalf("dropped = %d before overflow, want 0", got)
	}

	tl.handle(tpTV2cTrap("public"), addr)
	if got := tl.dropped.Load(); got != 1 {
		t.Fatalf("dropped = %d after overflow, want 1", got)
	}

	tl.Close()

	select {
	case <-warned:
	default:
		t.Fatal("Close did not warn about dropped traps")
	}
}

func TestTpTQueueFullWarnsAtMostOncePerInterval(t *testing.T) {
	warnedTwice := tpTWatchLog(t, "snmp trap queue full", 2)
	prev := trapDropLogInterval
	t.Cleanup(func() { trapDropLogInterval = prev })
	trapDropLogInterval = time.Hour

	tl := &trapListener{
		traps:  make(chan *pb.SnmpTrap, 1),
		closed: make(chan struct{}),
		done:   make(chan struct{}),
		ready:  make(chan struct{}),
	}
	close(tl.done)
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.78"), Port: 5002}

	tl.handle(tpTV2cTrap("public"), addr)
	tl.handle(tpTV2cTrap("public"), addr)
	tl.handle(tpTV2cTrap("public"), addr)
	if got := tl.dropped.Load(); got != 2 {
		t.Fatalf("dropped = %d, want 2", got)
	}
	select {
	case <-warnedTwice:
		t.Fatal("queue-full warning repeated within one interval")
	default:
	}

	// Once the interval has elapsed the next drop warns again.
	trapDropLogInterval = 0
	tl.handle(tpTV2cTrap("public"), addr)
	select {
	case <-warnedTwice:
	default:
		t.Fatal("no queue-full warning after the interval elapsed")
	}
}

func TestTpTServeStopsDuringRebindBackoff(t *testing.T) {
	stopped := tpTWatchLog(t, "stopped unexpectedly", 1)

	tl := &trapListener{
		traps:    make(chan *pb.SnmpTrap, 1),
		closed:   make(chan struct{}),
		bindAddr: "nope://127.0.0.1",
		port:     1,
	}
	listener := tl.newListener()
	done := make(chan struct{})
	tl.listener = listener
	tl.done = done
	tl.ready = trapReady(listener, done)

	returned := make(chan struct{})
	// The invalid bind address is rejected before gosnmp touches a socket, so
	// Listen fails immediately and serve drops straight into its rebind backoff.
	go func() {
		tl.serve(listener, done, nil)
		close(returned)
	}()

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("serve never reported an unexpected stop")
	}

	close(tl.closed)

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not return while waiting out the rebind backoff")
	}
}

func TestTpTServeStopsWhileInstallingRebind(t *testing.T) {
	stopped := tpTWatchLog(t, "stopped unexpectedly", 1)

	tl := &trapListener{
		traps:    make(chan *pb.SnmpTrap, 1),
		closed:   make(chan struct{}),
		bindAddr: "nope://127.0.0.1",
		port:     1,
	}
	listener := tl.newListener()
	done := make(chan struct{})
	tl.listener = listener
	tl.done = done
	tl.ready = trapReady(listener, done)

	// Holding the listener mutex parks serve at the point where it swaps in the
	// replacement listener, which is exactly the window this test targets.
	tl.mu.Lock()

	returned := make(chan struct{})
	go func() {
		tl.serve(listener, done, nil)
		close(returned)
	}()

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		tl.mu.Unlock()
		t.Fatal("serve never reported an unexpected stop")
	}

	// The backoff is one second; after that serve blocks on the mutex we hold.
	select {
	case <-returned:
		tl.mu.Unlock()
		t.Fatal("serve returned from the backoff instead of reaching the rebind")
	case <-time.After(1500 * time.Millisecond):
	}

	close(tl.closed)
	tl.mu.Unlock()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not abandon the rebind after Close")
	}

	// The replacement listener must not have been published.
	tl.mu.Lock()
	current := tl.listener
	tl.mu.Unlock()
	if current != listener {
		t.Error("serve published a replacement listener after being closed")
	}
}

func TestTpTServeRebindMonitorStopsOnClose(t *testing.T) {
	// Two "stopped unexpectedly" records prove serve completed a rebind (and so
	// spawned the readiness monitor) before failing to bind again.
	stoppedTwice := tpTWatchLog(t, "stopped unexpectedly", 2)

	tl := &trapListener{
		traps:    make(chan *pb.SnmpTrap, 1),
		closed:   make(chan struct{}),
		bindAddr: "nope://127.0.0.1",
		port:     1,
	}
	listener := tl.newListener()
	done := make(chan struct{})
	tl.listener = listener
	tl.done = done
	tl.ready = trapReady(listener, done)

	returned := make(chan struct{})
	go func() {
		tl.serve(listener, done, nil)
		close(returned)
	}()

	select {
	case <-stoppedTwice:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not attempt a second bind")
	}

	tl.mu.Lock()
	rebound := tl.listener
	tl.mu.Unlock()
	if rebound == listener {
		t.Error("serve did not swap in a replacement listener")
	}

	close(tl.closed)

	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not return after Close")
	}
}

// tpTIsDottedNumeric reports whether s is a non-empty dotted-decimal OID.
func tpTIsDottedNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func TestPropTpV1TrapOID(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		generic := rapid.IntRange(-5, 12).Draw(t, "generic")
		specific := rapid.IntRange(0, 1_000_000).Draw(t, "specific")
		segs := rapid.SliceOfN(rapid.IntRange(0, 99999), 1, 6).Draw(t, "enterpriseSegments")

		enterprise := ""
		if !rapid.Bool().Draw(t, "emptyEnterprise") {
			parts := make([]string, len(segs))
			for i, s := range segs {
				parts[i] = strconv.Itoa(s)
			}
			enterprise = strings.Join(parts, ".")
		}

		got := v1TrapOID(enterprise, generic, specific)
		if got != "" && !tpTIsDottedNumeric(got) {
			t.Fatalf("v1TrapOID(%q, %d, %d) = %q, want empty or a dotted-numeric OID", enterprise, generic, specific, got)
		}

		var want string
		switch {
		case generic == genericEnterpriseSpecific:
			if enterprise != "" {
				want = enterprise + ".0." + strconv.Itoa(specific)
			}
		case generic >= 0 && generic <= 5:
			want = oidSnmpTrapsRoot + "." + strconv.Itoa(generic+1)
		}
		if got != want {
			t.Fatalf("v1TrapOID(%q, %d, %d) = %q, want %q", enterprise, generic, specific, got, want)
		}
	})
}

func TestPropTpUptimeTicks(t *testing.T) {
	t.Parallel()

	kinds := []string{"uint32", "uint", "uint64", "int", "negative-int", "letters", "digit-string"}
	rapid.Check(t, func(t *rapid.T) {
		var pdu gosnmp.SnmpPDU
		var want uint64

		switch rapid.SampledFrom(kinds).Draw(t, "kind") {
		case "uint32":
			v := rapid.Uint32().Draw(t, "uint32")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: v}
			want = uint64(v)
		case "uint":
			v := rapid.Uint64().Draw(t, "uint")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint(v)}
			want = min(v, maxTrapUptimeTicks)
		case "uint64":
			v := rapid.Uint64().Draw(t, "uint64")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Counter64, Value: v}
			want = min(v, maxTrapUptimeTicks)
		case "int":
			v := rapid.IntRange(0, math.MaxInt32).Draw(t, "int")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Integer, Value: v}
			want = uint64(v)
		case "negative-int":
			v := rapid.IntRange(math.MinInt32, -1).Draw(t, "negativeInt")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.Integer, Value: v}
			want = 0
		case "letters":
			// Unsupported dynamic type whose string form is not a number.
			s := rapid.StringOfN(rapid.RuneFrom([]rune("abcdefXYZ")), 0, 12, -1).Draw(t, "letters")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.OctetString, Value: []byte(s)}
			want = 0
		case "digit-string":
			v := rapid.Uint64().Draw(t, "digits")
			pdu = gosnmp.SnmpPDU{Name: oidSysUpTime, Type: gosnmp.OctetString, Value: []byte(strconv.FormatUint(v, 10))}
			want = min(v, maxTrapUptimeTicks)
		}

		if got := uptimeTicks(pdu); got != want {
			t.Fatalf("uptimeTicks(%#v) = %d, want %d", pdu.Value, got, want)
		}
	})
}

func TestPropTpTrapVersion(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		v := gosnmp.SnmpVersion(rapid.Byte().Draw(t, "wireVersion"))

		got := trapVersion(v)
		switch got {
		case 0, 1, 2, 3:
		default:
			t.Fatalf("trapVersion(%#x) = %d, want one of 0,1,2,3", uint8(v), got)
		}

		var want uint32
		switch v {
		case gosnmp.Version1:
			want = 1
		case gosnmp.Version2c:
			want = 2
		case gosnmp.Version3:
			want = 3
		}
		if got != want {
			t.Fatalf("trapVersion(%#x) = %d, want %d", uint8(v), got, want)
		}
	})
}

// TestTpTStartTrapListenerDefaultsBindAddress pins the normalization of an
// empty bind address: the bare ":port" form binds dual-stack, so which family
// the trap port ends up on would depend on the host's IPv6 configuration. The
// bind error names the address that was attempted, which makes the substituted
// 0.0.0.0 visible to the caller without needing a socket of our own.
func TestTpTStartTrapListenerDefaultsBindAddress(t *testing.T) {
	port := tpTOccupiedUDPPort(t)

	l, err := startTrapListener("", port, "public")
	if err == nil {
		l.Close()
		t.Fatalf("startTrapListener succeeded on occupied port %d", port)
	}
	if l != nil {
		t.Errorf("listener = %v, want nil on bind failure", l)
	}
	want := net.JoinHostPort("0.0.0.0", strconv.Itoa(int(port)))
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want it to name address %q", err.Error(), want)
	}
}

// TestTpTQueueFullDropsCoalesceUnderContention covers the losing side of the
// rate limit's compare-and-swap: when several drops decide to warn at the same
// instant, only one record is emitted and the rest stay silent, because one
// line is the whole point of the rate limit.
func TestTpTQueueFullDropsCoalesceUnderContention(t *testing.T) {
	prevInterval := trapDropLogInterval
	t.Cleanup(func() { trapDropLogInterval = prevInterval })
	// A negative interval disables the rate limit outright, so every drop gets
	// as far as the compare-and-swap. A drop that emits no record can then only
	// be one that lost that swap to a concurrent drop.
	trapDropLogInterval = -time.Hour

	// The losing branch needs two drops in the swap window at once, which needs
	// more than one runnable thread.
	if prev := runtime.GOMAXPROCS(0); prev < 4 {
		runtime.GOMAXPROCS(4)
		t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	}

	const (
		rounds    = 32
		perWorker = 500
	)
	workers := 4 * runtime.GOMAXPROCS(0)
	drops := workers * perWorker

	for range rounds {
		// Fires only if every single drop warned, i.e. no drop lost the swap.
		everyDropWarned := tpTWatchLog(t, "snmp trap queue full", drops)

		tl := &trapListener{
			traps:  make(chan *pb.SnmpTrap, 1),
			closed: make(chan struct{}),
			done:   make(chan struct{}),
			ready:  make(chan struct{}),
		}
		close(tl.done)

		var wg sync.WaitGroup
		start := make(chan struct{})
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range perWorker {
					tl.reportDrop(tl.dropped.Add(1))
				}
			}()
		}
		close(start)
		wg.Wait()

		// Every reportDrop has returned and slog handlers run inline on the
		// calling goroutine, so this round's records are all accounted for: the
		// check is a plain read, never a timeout.
		select {
		case <-everyDropWarned:
			// Nothing raced this round; hammer again.
		default:
			return
		}
	}
	t.Fatalf("every one of %d concurrent drops warned in all %d rounds, want at least one drop coalesced", drops, rounds)
}

// tpTFastProbes shortens the probe cadence for one test.
func tpTFastProbes(t *testing.T, interval time.Duration, misses int) {
	t.Helper()
	prevInterval, prevMisses := trapProbeInterval.Load(), trapProbeMisses.Load()
	t.Cleanup(func() { trapProbeInterval.Store(prevInterval); trapProbeMisses.Store(prevMisses) })
	trapProbeInterval.Store(int64(interval))
	trapProbeMisses.Store(int64(misses))
}

func TestTrapListenerHandleConsumesProbe(t *testing.T) {
	for _, community := range []string{"", "secret"} {
		t.Run("community filter "+strconv.Quote(community), func(t *testing.T) {
			tl := &trapListener{traps: make(chan *pb.SnmpTrap, 1), community: community}
			addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5003}

			tl.handle(tpTV2cTrap(trapProbeNonce), addr)

			if got := len(tl.traps); got != 0 {
				t.Fatalf("queued %d traps, want the probe consumed", got)
			}
			if !tl.probeSeen.Load() {
				t.Fatal("probe was not recorded")
			}
		})
	}
}

func TestTrapListenerHandleForwardsForgedProbe(t *testing.T) {
	tl := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5004}

	tl.handle(tpTV2cTrap(trapProbeNonce+"x"), addr)

	if got := len(tl.traps); got != 1 {
		t.Fatalf("queued %d traps, want the forged probe forwarded as a trap", got)
	}
	if tl.probeSeen.Load() {
		t.Fatal("forged probe was recorded as a probe")
	}
}

func TestTrapProbeHost(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0":    "127.0.0.1",
		"::":         "::1",
		"127.0.0.1":  "127.0.0.1",
		"192.0.2.9":  "192.0.2.9",
		"2001:db8::": "2001:db8::",
	} {
		if got := trapProbeHost(net.ParseIP(in)); got != want {
			t.Errorf("trapProbeHost(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestSendTrapProbeRejectsUnresolvableBindAddress(t *testing.T) {
	if err := sendTrapProbe("bad host", 162); err == nil {
		t.Fatal("sendTrapProbe succeeded for an unresolvable bind address")
	}
}

func TestTrapListenerProbesKeepHealthyListener(t *testing.T) {
	tpTFastProbes(t, 20*time.Millisecond, 3)
	for _, bind := range []string{"127.0.0.1", "0.0.0.0"} {
		t.Run(bind, func(t *testing.T) {
			port := freeUDPPort(t)
			l, err := startTrapListener(bind, port, "public")
			if err != nil {
				t.Skipf("cannot bind trap port %d: %v", port, err)
			}
			defer l.Close()
			l.mu.Lock()
			original := l.listener
			l.mu.Unlock()

			deadline := time.Now().Add(3 * time.Second)
			for !l.probeWorks.Load() {
				if time.Now().After(deadline) {
					t.Fatal("no probe reached the listener")
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Ten intervals is more than three misses' worth: a listener that
			// kept receiving its probes must not have been restarted.
			time.Sleep(10 * time.Duration(trapProbeInterval.Load()))

			l.mu.Lock()
			current := l.listener
			l.mu.Unlock()
			if current != original {
				t.Fatal("healthy listener was restarted")
			}
			select {
			case trap := <-l.Traps():
				t.Fatalf("probe was forwarded as a trap: %v", trap)
			default:
			}
		})
	}
}

func TestTrapProbeClosesListenerThatStopsReceiving(t *testing.T) {
	tpTFastProbes(t, 10*time.Millisecond, 3)
	silenced := tpTWatchLog(t, "stopped receiving its own probes", 1)

	// The listener's socket is on one port and the probes go to another, which
	// is what a socket that has stopped delivering datagrams looks like.
	listenPort := freeUDPPort(t)
	tl := &trapListener{
		traps:    make(chan *pb.SnmpTrap, 1),
		closed:   make(chan struct{}),
		bindAddr: "127.0.0.1",
		port:     freeUDPPort(t),
	}
	tl.probeWorks.Store(true)
	listener := tl.newListener()
	done := make(chan struct{})
	go func() {
		_ = listener.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(listenPort))))
		close(done)
	}()
	select {
	case <-listener.Listening():
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not start")
	}

	probed := make(chan struct{})
	go func() {
		tl.probe(listener, done)
		close(probed)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		listener.Close()
		t.Fatal("probe never closed the silent listener")
	}
	select {
	case <-probed:
	case <-time.After(3 * time.Second):
		t.Fatal("probe goroutine did not stop")
	}
	select {
	case <-silenced:
	default:
		t.Fatal("closing the silent listener was not logged")
	}
}

func TestTrapProbeDisablesItselfWhenNoProbeEverArrives(t *testing.T) {
	tpTFastProbes(t, time.Millisecond, 3)
	disabled := tpTWatchLog(t, "health check disabled", 1)

	// An unresolvable bind address makes every send fail, standing in for a
	// firewall that drops loopback traffic to the trap port. No probe ever
	// arrives, so the listener (nil here) must never be closed.
	tl := &trapListener{bindAddr: "bad host", port: 162}
	tl.probe(nil, make(chan struct{}))

	select {
	case <-disabled:
	default:
		t.Fatal("disabling the health check was not logged")
	}
}

func TestTpTAdmitPerSourceCeiling(t *testing.T) {
	tl := &trapListener{
		traps:  make(chan *pb.SnmpTrap, trapQueueSize),
		closed: make(chan struct{}),
	}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 5001}
	before := trapRateLimitedTotal.Load()
	for i := 0; i < 1000; i++ {
		tl.handle(tpTV2cTrap("public"), addr)
	}
	if got := len(tl.traps); got > int(trapPerSourceBurst)+10 {
		t.Fatalf("admitted %d traps from one source, want about burst %d", got, int(trapPerSourceBurst))
	}
	if trapRateLimitedTotal.Load() == before {
		t.Error("rate-limited traps were not counted")
	}
}

func TestTpTAdmitGlobalCeiling(t *testing.T) {
	tl := &trapListener{
		traps:  make(chan *pb.SnmpTrap, trapQueueSize),
		closed: make(chan struct{}),
	}
	// Spoofed sources each get a fresh bucket; the global ceiling still caps.
	for i := 0; i < 2000; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("192.0.%d.%d", i/256, i%256)), Port: 5001}
		tl.handle(tpTV2cTrap("public"), addr)
	}
	if got := len(tl.traps); got > int(trapGlobalBurst)+20 {
		t.Fatalf("admitted %d traps across sources, want about global burst %d", got, int(trapGlobalBurst))
	}
}

func TestTpTAdmitBoundsSourceMap(t *testing.T) {
	oldMax, oldIdle := trapSourceMaxTracked, trapSourceMaxIdle
	trapSourceMaxTracked, trapSourceMaxIdle = 4, time.Hour
	defer func() { trapSourceMaxTracked, trapSourceMaxIdle = oldMax, oldIdle }()

	tl := &trapListener{rateSources: map[string]*trapTokenBucket{}}
	now := time.Now()
	for i := 0; i < trapSourceMaxTracked; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("192.0.2.%d", i+1)), Port: 1}
		if !tl.admit(addr, now) {
			t.Fatalf("source %d refused while the map had room", i)
		}
	}
	flood := &net.UDPAddr{IP: net.ParseIP("192.0.2.200"), Port: 1}
	if tl.admit(flood, now) {
		t.Error("a new source was admitted into a full map of live sources")
	}
}

func TestTpTAdmitSweepsIdleSources(t *testing.T) {
	oldMax, oldIdle := trapSourceMaxTracked, trapSourceMaxIdle
	trapSourceMaxTracked, trapSourceMaxIdle = 2, time.Minute
	defer func() { trapSourceMaxTracked, trapSourceMaxIdle = oldMax, oldIdle }()

	tl := &trapListener{rateSources: map[string]*trapTokenBucket{}}
	now := time.Now()
	for i := 0; i < 2; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("192.0.2.%d", i+1)), Port: 1}
		if !tl.admit(addr, now) {
			t.Fatalf("source %d refused while the map had room", i)
		}
	}
	later := now.Add(2 * time.Minute)
	fresh := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 1}
	if !tl.admit(fresh, later) {
		t.Error("idle sources were not swept to admit a new source")
	}
}

func TestTpTVarbindNameNotOIDStillEncodable(t *testing.T) {
	packet := tpTV2cTrap("public")
	packet.Variables = append(packet.Variables, gosnmp.SnmpPDU{
		Name:  "000000\xad000",
		Type:  gosnmp.OctetString,
		Value: "junk",
	})
	trap := trapToProto(packet, &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 5001})
	if _, ok := encodeOutbound("trap", trap, ""); !ok {
		t.Fatal("trap with a non-OID varbind name must still marshal")
	}
	found := false
	for key := range trap.Varbinds {
		if strings.HasPrefix(key, "0x") {
			found = true
		}
	}
	if !found {
		t.Errorf("non-OID varbind name was not hex-encoded: %v", trap.Varbinds)
	}
}

func TestTpTListenTrapRecoversPanic(t *testing.T) {
	old := listenCall
	defer func() { listenCall = old }()
	listenCall = func(*gosnmp.TrapListener, string) error { panic("decoder boom") }
	if err := listenTrap(nil, "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("listenTrap = %v, want a converted panic error", err)
	}
	listenCall = func(*gosnmp.TrapListener, string) error { return nil }
	if err := listenTrap(nil, ""); err != nil {
		t.Fatalf("listenTrap = %v, want nil", err)
	}
}

func TestTpTCountTrapEncodeDrop(t *testing.T) {
	before := trapEncodeDroppedTotal.Load()
	countTrapEncodeDrop()
	if got := trapEncodeDroppedTotal.Load(); got != before+1 {
		t.Errorf("trapEncodeDroppedTotal = %d, want %d", got, before+1)
	}
}

func TestTpTCountTrapEncodeDropRaces(t *testing.T) {
	// Hammer the counter so CompareAndSwap loses somewhere; mirrors the
	// reportDrop race test so the CAS-fail branch is exercised.
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 200 {
				countTrapEncodeDrop()
			}
		}()
	}
	close(start)
	wg.Wait()
}

func TestValidOIDName(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"1.3.6.1.4.1", true},
		{".1.3.6", true},
		{"", false},
		{"abc", false},
		{"1.3.x", false},
		{"000000\xad000", false},
	} {
		if got := validOIDName(tc.name); got != tc.ok {
			t.Errorf("validOIDName(%q) = %v, want %v", tc.name, got, tc.ok)
		}
	}
}

// TimeTicks is a 32 bit SNMP type and the server rejects a trap whose
// uptime_ticks exceeds 4,294,967,295, so a device that sends sysUpTime as
// Counter64 or a large decimal string must have the value clamped instead
// of losing every trap to a server-side rejection.
func TestTrapUptimeTicksClamped(t *testing.T) {
	t.Run("uint64 above max uint32 clamps", func(t *testing.T) {
		got := uptimeTicks(gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: uint64(1) << 40})
		if got != math.MaxUint32 {
			t.Errorf("uptimeTicks = %d, want %d", got, uint64(math.MaxUint32))
		}
	})

	t.Run("large decimal string clamps", func(t *testing.T) {
		got := uptimeTicks(gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte("99999999999")})
		if got != math.MaxUint32 {
			t.Errorf("uptimeTicks = %d, want %d", got, uint64(math.MaxUint32))
		}
	})

	t.Run("in-range values pass through", func(t *testing.T) {
		got := uptimeTicks(gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: uint32(123456)})
		if got != 123456 {
			t.Errorf("uptimeTicks = %d, want 123456", got)
		}
	})

	t.Run("v1 header timestamp above max uint32 clamps", func(t *testing.T) {
		trap := trapToProto(&gosnmp.SnmpPacket{
			Version: gosnmp.Version1, PDUType: gosnmp.Trap,
			SnmpTrap: gosnmp.SnmpTrap{Timestamp: uint(math.MaxUint32) + 100, GenericTrap: 0},
		}, &net.UDPAddr{IP: net.ParseIP("192.0.2.30")})
		if trap.UptimeTicks != math.MaxUint32 {
			t.Errorf("UptimeTicks = %d, want %d", trap.UptimeTicks, uint64(math.MaxUint32))
		}
	})
}

// A failed rebind must not leak its watcher goroutine: ready only closes
// after a successful bind, so a watcher that selects on ready and closed
// alone blocks until process exit when the bind keeps failing, leaking one
// goroutine per retry (issue 228).
func TestTrapRebindFailureDoesNotLeakGoroutines(t *testing.T) {
	oldListen := listenCall
	t.Cleanup(func() { listenCall = oldListen })
	var calls atomic.Int64
	listenCall = func(*gosnmp.TrapListener, string) error {
		calls.Add(1)
		return errors.New("bind denied")
	}
	oldDelay := trapRebindDelay.Load()
	trapRebindDelay.Store(int64(time.Millisecond))
	t.Cleanup(func() { trapRebindDelay.Store(oldDelay) })

	tl := &trapListener{
		traps:       make(chan *pb.SnmpTrap, 1),
		bindAddr:    "127.0.0.1",
		closed:      make(chan struct{}),
		port:        1,
		rateSources: make(map[string]*trapTokenBucket),
	}
	baseline := runtime.NumGoroutine()
	serveDone := make(chan struct{})
	go func() {
		tl.serve(tl.newListener(), make(chan struct{}), nil)
		close(serveDone)
	}()

	deadline := time.Now().Add(10 * time.Second)
	for calls.Load() < 200 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() < 200 {
		t.Fatalf("listenCall invoked %d times, want at least 200", calls.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if got := runtime.NumGoroutine(); got > baseline+10 {
		t.Errorf("goroutines: baseline %d, now %d; each failed rebind leaked its watcher", baseline, got)
	}
	tl.Close()
	select {
	case <-serveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after Close")
	}
}

// A rebind iteration that already ended before its watcher runs exits
// through the pre-check and never announces itself. Returning at all is
// the assertion: a watcher that missed the check would block in probe.
func TestWatchRebindDeadOnArrivalReturns(t *testing.T) {
	ready := make(chan struct{})
	done := make(chan struct{})
	close(ready)
	close(done)
	l := &trapListener{traps: make(chan *pb.SnmpTrap, 1), closed: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		l.watchRebind(ready, &gosnmp.TrapListener{}, done)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher for a dead iteration never returned")
	}
}

// An iteration that dies in the narrow window after reporting ready is
// caught by the second check rather than announcing a dead listener.
func TestWatchRebindDiesAfterReady(t *testing.T) {
	ready := make(chan struct{})
	done := make(chan struct{})
	close(ready)
	defer func() { trapWatcherReadyHook = func() {} }()
	trapWatcherReadyHook = func() { close(done) }
	l := &trapListener{traps: make(chan *pb.SnmpTrap, 1), closed: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		l.watchRebind(ready, &gosnmp.TrapListener{}, done)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher for an iteration that died after ready never returned")
	}
}

func TestTrapTokenBucketRefillsAtConfiguredRate(t *testing.T) {
	now := time.Unix(100, 0)
	bucket := trapTokenBucket{last: now}

	if bucket.allow(now.Add(50*time.Millisecond), 10, 10) {
		t.Fatal("half a token admitted a trap")
	}
	if !bucket.allow(now.Add(100*time.Millisecond), 10, 10) {
		t.Fatal("one full token after 100ms at 10 tokens/s was not admitted")
	}
}

type trapLogObservation struct {
	message string
	attrs   map[string]slog.Value
}

type trapLogObserver struct {
	records chan<- trapLogObservation
	attrs   []slog.Attr
}

func (h *trapLogObserver) Enabled(context.Context, slog.Level) bool { return true }

func (h *trapLogObserver) Handle(_ context.Context, record slog.Record) error {
	observation := trapLogObservation{message: record.Message, attrs: make(map[string]slog.Value)}
	for _, attr := range h.attrs {
		observation.attrs[attr.Key] = attr.Value
	}
	record.Attrs(func(attr slog.Attr) bool {
		observation.attrs[attr.Key] = attr.Value
		return true
	})
	h.records <- observation
	return nil
}

func (h *trapLogObserver) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	combined = append(combined, h.attrs...)
	combined = append(combined, attrs...)
	return &trapLogObserver{records: h.records, attrs: combined}
}

func (h *trapLogObserver) WithGroup(string) slog.Handler { return h }

func TestTrapListenerStartedLogReportsCommunityFilterWithoutCommunity(t *testing.T) {
	records := make(chan trapLogObservation, 8)
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(&trapLogObserver{records: records}))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	const community = "test-only-community"
	listener, err := startTrapListener("127.0.0.1", freeUDPPort(t), community)
	if err != nil {
		t.Skipf("cannot bind trap listener: %v", err)
	}
	t.Cleanup(func() {
		listener.Close()
		<-listener.probeDone
	})

	for {
		select {
		case record := <-records:
			if record.message != "snmp trap listener started" {
				continue
			}
			filter, ok := record.attrs["community_filter"]
			if !ok || filter.Kind() != slog.KindBool || !filter.Bool() {
				t.Fatalf("community_filter attribute = %v, want true", filter)
			}
			for key, value := range record.attrs {
				if value.Kind() == slog.KindString && value.String() == community {
					t.Fatalf("startup log disclosed the community in attribute %q", key)
				}
			}
			return
		default:
			t.Fatal("synchronous startup log did not report community filtering")
		}
	}
}

func TestTrapProbeLogsSendFailuresAndHonorsMissLimit(t *testing.T) {
	tpTFastProbes(t, time.Millisecond, 3)
	sendFailureLogged := tpTWatchLog(t, "snmp trap probe send failed", 1)

	previousSend := sendTrapProbe
	t.Cleanup(func() { sendTrapProbe = previousSend })
	calls := 0
	sendTrapProbe = func(string, uint16) error {
		calls++
		return errors.New("test probe send failure")
	}

	listener := &trapListener{bindAddr: "127.0.0.1", port: 162}
	listener.probe(nil, make(chan struct{}))

	if calls != 3 {
		t.Fatalf("probe sends = %d, want exactly the configured 3 misses", calls)
	}
	select {
	case <-sendFailureLogged:
	default:
		t.Fatal("probe send failure was not logged")
	}
}

func TestTrapCloseWithoutDropsDoesNotWarn(t *testing.T) {
	warned := tpTWatchLog(t, "snmp traps dropped while queue was full", 1)
	listener := &trapListener{
		closed: make(chan struct{}),
		done:   make(chan struct{}),
		ready:  make(chan struct{}),
	}
	close(listener.done)

	listener.Close()

	select {
	case <-warned:
		t.Fatal("Close warned about dropped traps when the drop count was zero")
	default:
	}
}

func TestTrapListenerAcceptsServerValidationBoundaries(t *testing.T) {
	base := "1.3.6.1.4.1."
	enterprise := base + strings.Repeat("9", maxTrapOIDBytes-len(base))
	listener := &trapListener{traps: make(chan *pb.SnmpTrap, 1)}

	listener.handle(&gosnmp.SnmpPacket{
		Version:   gosnmp.Version1,
		PDUType:   gosnmp.Trap,
		Community: "public",
		SnmpTrap: gosnmp.SnmpTrap{
			Enterprise:  "." + enterprise,
			GenericTrap: 0,
		},
	}, &net.UDPAddr{IP: net.ParseIP("192.0.2.90"), Port: 5000})

	select {
	case trap := <-listener.traps:
		if trap.GenericTrap != 0 {
			t.Errorf("generic_trap = %d, want the valid coldStart value 0", trap.GenericTrap)
		}
		if trap.Enterprise != enterprise {
			t.Errorf("enterprise length = %d, want the accepted 255-byte value", len(trap.Enterprise))
		}
	default:
		t.Fatal("valid generic trap 0 with a 255-byte enterprise was dropped")
	}
}

func TestTrapAdmitFullMapSweepsIdleSourcesBeforePeriodicDeadline(t *testing.T) {
	oldMax, oldIdle := trapSourceMaxTracked, trapSourceMaxIdle
	trapSourceMaxTracked, trapSourceMaxIdle = 1, time.Minute
	t.Cleanup(func() { trapSourceMaxTracked, trapSourceMaxIdle = oldMax, oldIdle })

	now := time.Unix(200, 0)
	listener := &trapListener{
		rateSources: map[string]*trapTokenBucket{
			"192.0.2.1": {last: now.Add(-2 * time.Minute)},
		},
		rateLastSweep: now,
	}
	fresh := &net.UDPAddr{IP: net.ParseIP("192.0.2.2")}

	if !listener.admit(fresh, now) {
		t.Fatal("a full map did not evict its idle source to admit a fresh source")
	}
	if _, ok := listener.rateSources["192.0.2.1"]; ok {
		t.Fatal("idle source survived a capacity-forced sweep")
	}
}

func TestTrapAdmitPeriodicSweepRunsAtIdleInterval(t *testing.T) {
	oldMax, oldIdle := trapSourceMaxTracked, trapSourceMaxIdle
	trapSourceMaxTracked, trapSourceMaxIdle = 4, time.Minute
	t.Cleanup(func() { trapSourceMaxTracked, trapSourceMaxIdle = oldMax, oldIdle })

	now := time.Unix(300, 0)
	listener := &trapListener{
		rateSources: map[string]*trapTokenBucket{
			"192.0.2.1": {last: now.Add(-time.Second)},
		},
		rateLastSweep: now,
	}
	atDeadline := now.Add(time.Minute)
	fresh := &net.UDPAddr{IP: net.ParseIP("192.0.2.2")}

	if !listener.admit(fresh, atDeadline) {
		t.Fatal("fresh source was refused during the periodic sweep")
	}
	if _, ok := listener.rateSources["192.0.2.1"]; ok {
		t.Fatal("periodic sweep did not run at the exact idle interval")
	}
}

func TestTrapAdmitRetainsSourceUntilItIsOlderThanIdleInterval(t *testing.T) {
	oldMax, oldIdle := trapSourceMaxTracked, trapSourceMaxIdle
	trapSourceMaxTracked, trapSourceMaxIdle = 1, time.Minute
	t.Cleanup(func() { trapSourceMaxTracked, trapSourceMaxIdle = oldMax, oldIdle })

	now := time.Unix(400, 0)
	listener := &trapListener{
		rateSources: map[string]*trapTokenBucket{
			"192.0.2.1": {last: now},
		},
		rateLastSweep: now,
	}
	fresh := &net.UDPAddr{IP: net.ParseIP("192.0.2.2")}

	if listener.admit(fresh, now.Add(time.Minute)) {
		t.Fatal("source exactly at the idle interval was evicted too early")
	}
	if _, ok := listener.rateSources["192.0.2.1"]; !ok {
		t.Fatal("source exactly at the idle interval was removed")
	}
}

func TestTrapEncodeDropWarningRateLimit(t *testing.T) {
	previousInterval := trapDropLogInterval
	previousLast := trapEncodeDropLog.Load()
	trapDropLogInterval = time.Hour
	t.Cleanup(func() {
		trapDropLogInterval = previousInterval
		trapEncodeDropLog.Store(previousLast)
	})

	t.Run("first failure warns", func(t *testing.T) {
		warned := tpTWatchLog(t, "snmp traps failed protobuf encoding", 1)
		trapEncodeDropLog.Store(0)

		countTrapEncodeDrop()

		select {
		case <-warned:
		default:
			t.Fatal("first encode failure did not warn")
		}
	})

	t.Run("failure within interval stays silent", func(t *testing.T) {
		warned := tpTWatchLog(t, "snmp traps failed protobuf encoding", 1)
		trapEncodeDropLog.Store(time.Now().UnixNano())

		countTrapEncodeDrop()

		select {
		case <-warned:
			t.Fatal("encode failure warned again within the rate-limit interval")
		default:
		}
	})
}
