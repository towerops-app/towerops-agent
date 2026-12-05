// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package loadtest

import "testing"

// integerVarbindRequest builds a v2c GET whose single varbind carries the
// given INTEGER content octets instead of NULL.
func integerVarbindRequest(content []byte) []byte {
	entry := append(encodeOID("1.3.6.1.2.1.1.1.0"), encodeTLVBytes(berInteger, content)...)
	list := encodeTLVBytes(0x30, encodeTLVBytes(0x30, entry))
	body := append(append(append(encodeInt(1), encodeInt(0)...), encodeInt(0)...), list...)
	outer := append(append(encodeInt(1), encodeTLVBytes(berOctetString, []byte("c"))...),
		encodeTLVBytes(pduGet, body)...)
	return encodeTLVBytes(0x30, outer)
}

// TestDecodePacketIntegerVarbind covers issue #157: an INTEGER request
// varbind is decoded from its content octets, not re-parsed as a TLV.
func TestDecodePacketIntegerVarbind(t *testing.T) {
	cases := []struct {
		name    string
		content []byte
		want    int32
	}{
		{"minus five", []byte{0xfb}, -5},
		{"zero", []byte{0x00}, 0},
		{"looks like a TLV", []byte{0x02, 0x01, 0x07}, 0x020107},
		{"max int32", []byte{0x7f, 0xff, 0xff, 0xff}, 2147483647},
		{"min int32", []byte{0x80, 0x00, 0x00, 0x00}, -2147483648},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := decodePacket(integerVarbindRequest(tc.content))
			if err != nil {
				t.Fatalf("decodePacket: %v", err)
			}
			if len(req.varbinds) != 1 {
				t.Fatalf("varbinds = %d, want 1", len(req.varbinds))
			}
			if got := req.varbinds[0].value; got != tc.want {
				t.Fatalf("value = %v, want %d", got, tc.want)
			}
		})
	}
}

func TestDecodePacketRejectsBadIntegerVarbind(t *testing.T) {
	for name, content := range map[string][]byte{
		"empty":       {},
		"above int32": {0x00, 0x80, 0x00, 0x00, 0x00},
		"nine octets": {0, 0, 0, 0, 0, 0, 0, 0, 1},
		"below int32": {0xff, 0x7f, 0xff, 0xff, 0xff},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodePacket(integerVarbindRequest(content)); err == nil {
				t.Fatal("decodePacket succeeded, want error")
			}
		})
	}
}
