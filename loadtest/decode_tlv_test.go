// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package loadtest

import "testing"

// TestDecodeTLVRejectsOverlongLength covers issue #156: a long-form length
// whose octets overflow an int must be rejected, not panic while slicing.
func TestDecodeTLVRejectsOverlongLength(t *testing.T) {
	cases := map[string][]byte{
		"eight ff octets":   {0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"five octets":       {0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00},
		"four ff octets":    {0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00},
		"length past input": {0x30, 0x82, 0x01, 0x00, 0x00},
		"missing octets":    {0x30, 0x84, 0x00},
		"indefinite form":   {0x30, 0x80, 0x00, 0x00},
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := decodeTLV(data); err == nil {
				t.Fatalf("decodeTLV(% x) succeeded, want error", data)
			}
			if _, err := decodePacket(data); err == nil {
				t.Fatalf("decodePacket(% x) succeeded, want error", data)
			}
		})
	}
}

func TestDecodeTLVLongFormLength(t *testing.T) {
	data := []byte{0x04, 0x82, 0x00, 0x03, 'a', 'b', 'c', 0xee}
	got, rest, err := decodeTLV(data)
	if err != nil {
		t.Fatalf("decodeTLV: %v", err)
	}
	if got.tag != 0x04 || string(got.value) != "abc" {
		t.Fatalf("decodeTLV = {%#x %q}, want {0x04 \"abc\"}", got.tag, got.value)
	}
	if len(rest) != 1 || rest[0] != 0xee {
		t.Fatalf("rest = % x, want ee", rest)
	}
}
