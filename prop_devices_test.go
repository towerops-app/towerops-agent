// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Property-based tests for the device-facing helpers in mikrotik.go, ubnt.go,
// ssh.go, hostkeys.go, checks.go, ping.go, ping_engine.go and throughput.go.
// Statement coverage of those files is already complete; these tests pin
// invariants instead: roundtrips, never-panics on adversarial input, bounds,
// agreement with small reference models, and credential confidentiality.

import (
	"bytes"
	"cmp"
	"container/heap"
	"context"
	"crypto/md5" // #nosec G501 -- reference model for the RouterOS legacy login digest.
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"google.golang.org/protobuf/proto"
	"pgregory.net/rapid"

	"github.com/towerops-app/towerops-agent/pb"
)

// ---------------------------------------------------------------------------
// Shared generators
// ---------------------------------------------------------------------------

// propDevBytes draws an arbitrary byte slice of at most max bytes.
func propDevBytes(t *rapid.T, label string, max int) []byte {
	return rapid.SliceOfN(rapid.Byte(), 0, max).Draw(t, label)
}

// propDevPassword draws a password that cannot occur by accident in fixed
// error text and contains neither the "***" scrub marker nor U+FFFD, so a
// substring check is a sound leak detector.
func propDevPassword(t *rapid.T) string {
	return rapid.StringMatching(`Pw[A-Za-z0-9!@#%^&]{6,14}`).Draw(t, "password")
}

// propDevTextWithSecret draws device text that embeds secret zero or more
// times between arbitrary fragments, including newlines and invalid UTF-8.
func propDevTextWithSecret(t *rapid.T, label, secret string) string {
	parts := rapid.SliceOfN(rapid.OneOf(
		rapid.Just(secret),
		rapid.Just("\n"),
		rapid.Just("\xff\xfe"),
		rapid.StringN(0, 20, 40),
	), 0, 8).Draw(t, label)
	return strings.Join(parts, "")
}

// ---------------------------------------------------------------------------
// mikrotik.go
// ---------------------------------------------------------------------------

// propDevDecodeLength is a reference decoder for the RouterOS length prefix.
// It returns the decoded length, the bytes consumed, and whether the prefix
// is well formed.
func propDevDecodeLength(data []byte) (int, int, bool) {
	if len(data) == 0 {
		return 0, 0, false
	}
	b := data[0]
	var extra int
	switch {
	case b >= 0xF8:
		return 0, 1, false
	case b < 0x80:
		extra = 0
	case b < 0xC0:
		extra = 1
	case b < 0xE0:
		extra = 2
	case b < 0xF0:
		extra = 3
	default:
		extra = 4
	}
	if len(data) < 1+extra {
		return 0, 0, false
	}
	var v uint64
	if extra < 4 {
		v = uint64(b & (0xFF >> (extra + 1)))
	}
	for i := 1; i <= extra; i++ {
		v = v<<8 | uint64(data[i])
	}
	return int(v), 1 + extra, true
}

func TestPropDevMikrotikReadLengthMatchesReference(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		first := rapid.OneOf(
			rapid.Byte(),
			rapid.SampledFrom([]byte{0x00, 0x7F, 0x80, 0xBF, 0xC0, 0xDF, 0xE0, 0xEF, 0xF0, 0xF7, 0xF8, 0xFF}),
		).Draw(t, "first")
		rest := propDevBytes(t, "rest", 6)
		data := append([]byte{first}, rest...)

		buf := bytes.NewBuffer(slices.Clone(data))
		c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
		got, err := c.readLength()
		want, consumed, ok := propDevDecodeLength(data)
		if ok != (err == nil) {
			t.Fatalf("readLength(%x): err=%v, reference ok=%v", data, err, ok)
		}
		if !ok {
			return
		}
		if got != want {
			t.Fatalf("readLength(%x) = %d, reference %d", data, got, want)
		}
		if got < 0 {
			t.Fatalf("readLength(%x) returned negative length %d", data, got)
		}
		if left := buf.Len(); left != len(data)-consumed {
			t.Fatalf("readLength(%x) consumed %d bytes, want %d", data, len(data)-left, consumed)
		}
	})
}

func TestPropDevMikrotikReadWordRejectsOversize(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(maxMikrotikWordSize+1, 0x7FFFFFFF).Draw(t, "n")
		tail := propDevBytes(t, "tail", 32)
		buf := bytes.NewBuffer(append(encodeLength(n), tail...))
		c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
		word, err := c.readWord()
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("readWord with declared length %d: word len %d, err %v; want size error", n, len(word), err)
		}
		// The body is never touched: the oversize word is refused from its
		// prefix alone.
		if buf.Len() != len(tail) {
			t.Fatalf("readWord consumed %d body bytes after refusing length %d", len(tail)-buf.Len(), n)
		}
	})
}

func TestPropDevMikrotikReadWordBody(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 2048).Draw(t, "n")
		body := propDevBytes(t, "body", 2100)
		c := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(append(encodeLength(n), body...))}}
		word, err := c.readWord()
		if len(body) < n {
			if err == nil {
				t.Fatalf("readWord returned %d bytes for a %d byte word with only %d present", len(word), n, len(body))
			}
			if word != "" {
				t.Fatalf("readWord returned partial word %q on error", word)
			}
			return
		}
		if err != nil {
			t.Fatalf("readWord: %v", err)
		}
		if word != string(body[:n]) {
			t.Fatalf("readWord returned %q, want first %d body bytes", word, n)
		}
	})
}

func TestPropDevMikrotikReadResponseArbitraryBytes(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		data := propDevBytes(t, "data", 512)
		if rapid.Bool().Draw(t, "endWithDone") {
			data = append(data, encodeSentence([]string{"!done"})...)
		}
		c := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(data)}}
		resp, err := c.readResponse()
		if (resp == nil) == (err == nil) {
			t.Fatalf("readResponse(%x) = (%v, %v): want exactly one of response or error", data, resp, err)
		}
		if resp != nil {
			for _, s := range resp.sentences {
				for k, v := range s.attributes {
					if !utf8.ValidString(k) || !utf8.ValidString(v) {
						t.Fatalf("attribute %q=%q is not valid UTF-8", k, v)
					}
				}
			}
			if !utf8.ValidString(resp.err) || strings.Contains(resp.err, "\n") {
				t.Fatalf("device error %q must be one valid UTF-8 line", resp.err)
			}
		}
	})
}

// propDevMikrotikSentence draws one reply sentence: a reply type followed by
// attribute and bare words. Message attributes may carry the password.
func propDevMikrotikSentence(t *rapid.T, label, password string) []string {
	kind := rapid.SampledFrom([]string{"!re", "!re", "!trap", "!done", "!fatal", "!empty", "!other"}).Draw(t, label+".kind")
	if kind == "!empty" {
		return nil
	}
	words := []string{kind}
	n := rapid.IntRange(0, 4).Draw(t, label+".n")
	for i := range n {
		key := rapid.SampledFrom([]string{"message", "name", "ret", "x"}).Draw(t, fmt.Sprintf("%s.k%d", label, i))
		var value string
		if key == "message" {
			value = propDevTextWithSecret(t, fmt.Sprintf("%s.v%d", label, i), password)
		} else {
			value = rapid.StringMatching(`[a-z0-9 =]{0,8}`).Draw(t, fmt.Sprintf("%s.v%d", label, i))
		}
		words = append(words, "="+key+"="+value)
	}
	if rapid.Bool().Draw(t, label+".bare") {
		words = append(words, ".tag=7")
	}
	return words
}

func TestPropDevMikrotikReadResponseModel(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		password := propDevPassword(t)
		count := rapid.IntRange(0, 8).Draw(t, "count")
		var stream []byte
		sentences := make([][]string, 0, count)
		for i := range count {
			s := propDevMikrotikSentence(t, fmt.Sprintf("s%d", i), password)
			sentences = append(sentences, s)
			stream = append(stream, encodeSentence(s)...)
		}

		c := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(stream)}, password: password}
		resp, err := c.readResponse()

		// Reference model of readResponse over well-formed sentences.
		want := &mikrotikResponse{}
		var wantErr string
		finished := false
		for _, s := range sentences {
			if len(s) == 0 {
				continue
			}
			attrs := parseMikrotikAttrs(s[1:])
			if s[0] == "!done" {
				if len(attrs) > 0 {
					want.sentences = append(want.sentences, mikrotikSentence{attributes: attrs})
				}
				finished = true
				break
			}
			if s[0] == "!re" {
				want.sentences = append(want.sentences, mikrotikSentence{attributes: attrs})
			}
			msg := sanitizeMikrotikFailure(attrs["message"], password)
			if s[0] == "!trap" {
				want.err = cmp.Or(msg, "unknown error")
			}
			if s[0] == "!fatal" {
				wantErr = "fatal: " + cmp.Or(msg, "fatal error")
				finished = true
				break
			}
		}

		switch {
		case !finished:
			if err == nil {
				t.Fatalf("stream without !done or !fatal returned %+v", resp)
			}
		case wantErr != "":
			if err == nil || err.Error() != wantErr {
				t.Fatalf("readResponse error = %v, want %q", err, wantErr)
			}
		default:
			if err != nil {
				t.Fatalf("readResponse: %v", err)
			}
			if resp.err != want.err {
				t.Fatalf("device error = %q, want %q", resp.err, want.err)
			}
			if !slices.EqualFunc(resp.sentences, want.sentences, func(a, b mikrotikSentence) bool {
				return maps.Equal(a.attributes, b.attributes)
			}) {
				t.Fatalf("sentences = %v, want %v", resp.sentences, want.sentences)
			}
		}

		// Confidentiality: the password never survives into anything the
		// response reader returns.
		if err != nil && strings.Contains(err.Error(), password) {
			t.Fatalf("error leaks password: %v", err)
		}
		if resp != nil && strings.Contains(resp.err, password) {
			t.Fatalf("device error leaks password: %q", resp.err)
		}
	})
}

func TestPropDevMikrotikOpenNeverLeaksPassword(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		password := propDevPassword(t)
		var stream []byte
		for i := range rapid.IntRange(1, 3).Draw(t, "replies") {
			switch rapid.IntRange(0, 4).Draw(t, fmt.Sprintf("reply%d", i)) {
			case 0:
				stream = append(stream, encodeSentence([]string{"!trap", "=message=" + propDevTextWithSecret(t, fmt.Sprintf("trap%d", i), password)})...)
				stream = append(stream, encodeSentence([]string{"!done"})...)
			case 1:
				stream = append(stream, encodeSentence([]string{"!fatal", "=message=" + propDevTextWithSecret(t, fmt.Sprintf("fatal%d", i), password)})...)
			case 2:
				// A challenge that is not hex, possibly echoing the password.
				stream = append(stream, encodeSentence([]string{"!done", "=ret=" + password + "zz"})...)
			case 3:
				challenge := hex.EncodeToString(propDevBytes(t, fmt.Sprintf("challenge%d", i), 16))
				if challenge == "" {
					challenge = "00"
				}
				stream = append(stream, encodeSentence([]string{"!done", "=ret=" + challenge})...)
			default:
				stream = append(stream, propDevBytes(t, fmt.Sprintf("garbage%d", i), 16)...)
			}
		}
		c := &mikrotikClient{
			conn:     &readWriteCloser{r: bytes.NewReader(stream), w: io.Discard},
			password: password,
		}
		err := c.open(context.Background(), "192.0.2.1:8728", "admin")
		if err != nil && strings.Contains(err.Error(), password) {
			t.Fatalf("login error leaks password: %v", err)
		}
	})
}

func TestPropDevMikrotikLegacyLoginResponse(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		password := propDevPassword(t)
		challenge := propDevBytes(t, "challenge", 32)
		got, err := legacyMikrotikLoginResponse(password, hex.EncodeToString(challenge))
		if err != nil {
			t.Fatalf("valid hex challenge rejected: %v", err)
		}
		payload := append(append([]byte{0}, password...), challenge...)
		sum := md5.Sum(payload) // #nosec G401 -- reference model only.
		if want := "00" + hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("response = %q, want %q", got, want)
		}
		if len(got) != 34 || strings.Contains(got, password) {
			t.Fatalf("response %q has the wrong shape or carries the password", got)
		}

		// Any challenge hex.DecodeString refuses is refused, and the error
		// never echoes the password.
		bad := rapid.String().Draw(t, "bad") + password
		if _, decodeErr := hex.DecodeString(bad); decodeErr != nil {
			if _, err := legacyMikrotikLoginResponse(password, bad); err == nil || strings.Contains(err.Error(), password) {
				t.Fatalf("invalid challenge %q: err %v", bad, err)
			}
		}
	})
}

func TestPropDevMikrotikArgKeyOrder(t *testing.T) {
	t.Parallel()
	keyGen := rapid.OneOf(
		rapid.StringMatching(`\?#[|!&.]{1,2}`),
		rapid.StringMatching(`\?[a-z#]{1,6}`),
		rapid.StringMatching(`[a-z.?#]{1,6}`),
		rapid.Just(".tag"),
	)
	rapid.Check(t, func(t *rapid.T) {
		args := rapid.MapOf(keyGen, rapid.StringN(0, 4, 8)).Draw(t, "args")
		got := sortedMikrotikArgKeys(args)

		if len(got) != len(args) {
			t.Fatalf("sorted keys %q lost or duplicated keys of %v", got, args)
		}
		for _, k := range got {
			if _, ok := args[k]; !ok {
				t.Fatalf("sorted keys contain %q not in args", k)
			}
		}
		seenOp := false
		for i, k := range got {
			isOp := strings.HasPrefix(k, "?#")
			if seenOp && !isOp {
				t.Fatalf("operand %q follows an operator in %q", k, got)
			}
			seenOp = seenOp || isOp
			if i > 0 && strings.HasPrefix(got[i-1], "?#") == isOp && got[i-1] >= k {
				t.Fatalf("keys %q and %q out of order in %q", got[i-1], k, got)
			}
		}

		// compareMikrotikArgKeys is a strict total order.
		a, b, c := keyGen.Draw(t, "a"), keyGen.Draw(t, "b"), keyGen.Draw(t, "c")
		if compareMikrotikArgKeys(a, b) != -compareMikrotikArgKeys(b, a) {
			t.Fatalf("compare(%q,%q) not antisymmetric", a, b)
		}
		if (compareMikrotikArgKeys(a, b) == 0) != (a == b) {
			t.Fatalf("compare(%q,%q) == 0 disagrees with equality", a, b)
		}
		if compareMikrotikArgKeys(a, b) <= 0 && compareMikrotikArgKeys(b, c) <= 0 && compareMikrotikArgKeys(a, c) > 0 {
			t.Fatalf("compare not transitive on %q <= %q <= %q", a, b, c)
		}
	})
}

func TestPropDevMikrotikExecuteWireWords(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		command := rapid.StringMatching(`/[a-z]{1,6}(/[a-z]{1,6}){0,2}`).Draw(t, "command")
		args := rapid.MapOf(
			rapid.OneOf(rapid.StringMatching(`[a-z]{1,5}`), rapid.StringMatching(`\?[a-z]{1,5}`),
				rapid.StringMatching(`\?#[|!&]`), rapid.Just(".tag"), rapid.Just(".proplist")),
			rapid.StringMatching(`[a-z0-9,]{0,6}`),
		).Draw(t, "args")

		var written bytes.Buffer
		c := &mikrotikClient{conn: &readWriteCloser{
			r: bytes.NewReader(encodeSentence([]string{"!done"})),
			w: &written,
		}}
		if _, err := c.execute(command, args); err != nil {
			t.Fatalf("execute: %v", err)
		}

		want := []string{command}
		for _, k := range sortedMikrotikArgKeys(args) {
			switch v := args[k]; {
			case strings.HasPrefix(k, "?#"):
				want = append(want, k+v)
			case strings.HasPrefix(k, "?") || k == ".tag":
				want = append(want, k+"="+v)
			default:
				want = append(want, "="+k+"="+v)
			}
		}
		decoder := &mikrotikClient{conn: &nopCloser{readWriter: &written}}
		got, err := decoder.readSentence()
		if err != nil {
			t.Fatalf("decode written sentence: %v", err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("wire words = %q, want %q", got, want)
		}
		if written.Len() != 0 {
			t.Fatalf("execute wrote %d bytes past one sentence", written.Len())
		}
	})
}

func TestPropDevMikrotikExecuteWordsRejectsEmptyWords(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		words := rapid.SliceOfN(rapid.StringMatching(`[a-z=/]{0,4}`), 0, 6).Draw(t, "words")
		hasEmpty := len(words) == 0 || slices.Contains(words, "")
		var written bytes.Buffer
		c := &mikrotikClient{conn: &readWriteCloser{r: bytes.NewReader(encodeSentence([]string{"!done"})), w: &written}}
		_, err := c.executeWords(words)
		if hasEmpty {
			if err == nil {
				t.Fatalf("executeWords(%q) accepted an empty word", words)
			}
			if written.Len() != 0 {
				t.Fatalf("executeWords(%q) wrote %d bytes before refusing", words, written.Len())
			}
		} else if err != nil {
			t.Fatalf("executeWords(%q): %v", words, err)
		}
	})
}

func TestPropDevMikrotikSanitizeFailure(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		password := propDevPassword(t)
		message := propDevTextWithSecret(t, "message", password)
		got := sanitizeMikrotikFailure(message, password)
		if strings.Contains(got, password) {
			t.Fatalf("sanitizeMikrotikFailure(%q) leaks password: %q", message, got)
		}
		if strings.Contains(got, "\n") || !utf8.ValidString(got) || len(got) > maxMikrotikFailureLen {
			t.Fatalf("sanitizeMikrotikFailure(%q) = %q: want one valid line of at most %d bytes", message, got, maxMikrotikFailureLen)
		}
		// Without a password the message is only bounded, never rewritten.
		if plain := sanitizeMikrotikFailure(message, ""); plain != firstLine(message, maxMikrotikFailureLen) {
			t.Fatalf("empty password changed message: %q", plain)
		}
	})
}

func TestPropDevFirstLine(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		s := string(propDevBytes(t, "s", 600))
		max := rapid.IntRange(0, 700).Draw(t, "max")
		got := firstLine(s, max)
		line, _, _ := strings.Cut(s, "\n")
		full := strings.ToValidUTF8(line, "�")
		if !utf8.ValidString(got) || strings.Contains(got, "\n") || len(got) > max {
			t.Fatalf("firstLine(%q, %d) = %q: want one valid line within the bound", s, max, got)
		}
		if !strings.HasPrefix(full, got) {
			t.Fatalf("firstLine(%q, %d) = %q is not a prefix of %q", s, max, got, full)
		}
		// Truncation stops at most one rune short of the bound.
		if got != full && len(got) < max-(utf8.UTFMax-1) {
			t.Fatalf("firstLine(%q, %d) = %q truncated more than one rune short", s, max, got)
		}
	})
}

func TestPropDevMikrotikLoginChallenge(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		rets := rapid.SliceOfN(rapid.OneOf(rapid.Just(""), rapid.StringMatching(`[0-9a-f]{2,8}`)), 0, 5).Draw(t, "rets")
		resp := &mikrotikResponse{}
		want := ""
		for i, r := range rets {
			attrs := map[string]string{"x": strconv.Itoa(i)}
			if r != "" || rapid.Bool().Draw(t, fmt.Sprintf("explicitEmpty%d", i)) {
				attrs["ret"] = r
			}
			resp.sentences = append(resp.sentences, mikrotikSentence{attributes: attrs})
			if want == "" {
				want = r
			}
		}
		if got := mikrotikLoginChallenge(resp); got != want {
			t.Fatalf("mikrotikLoginChallenge = %q, want first non-empty ret %q", got, want)
		}
	})
}

// ---------------------------------------------------------------------------
// ubnt.go
// ---------------------------------------------------------------------------

type propDevUbntTLV struct {
	typ   byte
	value []byte
}

func propDevUbntPayload(tlvs []propDevUbntTLV) []byte {
	var payload []byte
	for _, tlv := range tlvs {
		payload = append(payload, tlv.typ)
		payload = binary.BigEndian.AppendUint16(payload, uint16(len(tlv.value)))
		payload = append(payload, tlv.value...)
	}
	return payload
}

func propDevUbntPacket(payload []byte, declared int) []byte {
	packet := []byte{0x01, 0x00}
	packet = binary.BigEndian.AppendUint16(packet, uint16(declared))
	return append(packet, payload...)
}

func propDevUbntTLVGen() *rapid.Generator[propDevUbntTLV] {
	return rapid.Custom(func(t *rapid.T) propDevUbntTLV {
		typ := rapid.SampledFrom([]byte{
			ubntTLVMAC, ubntTLVMACIP, ubntTLVFirmware, ubntTLVUptime, ubntTLVHostname, ubntTLVModel,
			0x00, 0x07, 0x0d, 0xff,
		}).Draw(t, "type")
		var value []byte
		switch {
		case typ == ubntTLVMAC && rapid.Bool().Draw(t, "exactMAC"):
			value = rapid.SliceOfN(rapid.Byte(), 6, 6).Draw(t, "mac")
		case typ == ubntTLVMACIP && rapid.Bool().Draw(t, "exactMACIP"):
			value = rapid.SliceOfN(rapid.Byte(), 10, 10).Draw(t, "macip")
		case typ == ubntTLVUptime && rapid.Bool().Draw(t, "exactUptime"):
			value = rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "uptime")
		default:
			value = rapid.SliceOfN(rapid.Byte(), 0, 300).Draw(t, "value")
		}
		return propDevUbntTLV{typ: typ, value: value}
	})
}

// propDevUbntModel decodes well-formed TLVs the way the discovery contract
// specifies: last value wins per field, unknown types are skipped.
func propDevUbntModel(tlvs []propDevUbntTLV, source string) (*pb.UbntDiscoveryPeer, bool) {
	peer := &pb.UbntDiscoveryPeer{SourceIp: source}
	text := func(v []byte) string {
		s := strings.ToValidUTF8(string(v), "�")
		for len(s) > ubntMaxFieldBytes || !utf8.ValidString(s) {
			s = s[:min(len(s), ubntMaxFieldBytes)]
			for !utf8.ValidString(s) {
				s = s[:len(s)-1]
			}
		}
		return s
	}
	for _, tlv := range tlvs {
		switch tlv.typ {
		case ubntTLVMAC:
			if len(tlv.value) == 6 {
				peer.MacAddress = net.HardwareAddr(tlv.value).String()
			}
		case ubntTLVMACIP:
			if len(tlv.value) >= 6 {
				peer.MacAddress = net.HardwareAddr(tlv.value[:6]).String()
			}
		case ubntTLVFirmware:
			peer.Firmware = text(tlv.value)
		case ubntTLVUptime:
			if len(tlv.value) == 4 {
				peer.UptimeSeconds = binary.BigEndian.Uint32(tlv.value)
			}
		case ubntTLVHostname:
			peer.Hostname = text(tlv.value)
		case ubntTLVModel:
			peer.Model = text(tlv.value)
		}
	}
	return peer, peer.MacAddress != "" || peer.Model != "" || peer.Hostname != ""
}

func TestPropDevUbntParseReplyModel(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		tlvs := rapid.SliceOfN(propDevUbntTLVGen(), 0, 6).Draw(t, "tlvs")
		payload := propDevUbntPayload(tlvs)
		if len(payload) > 0xFFFF {
			t.Skip("payload exceeds the 16-bit length field")
		}
		// Bytes past the declared length are not part of the reply.
		junk := propDevBytes(t, "junk", 8)
		packet := append(propDevUbntPacket(payload, len(payload)), junk...)
		source := rapid.StringMatching(`[0-9.]{0,15}`).Draw(t, "source")

		got, err := parseUbntReply(packet, source)
		want, ok := propDevUbntModel(tlvs, source)
		if ok != (err == nil) {
			t.Fatalf("parseUbntReply ok=%v err=%v, model ok=%v", err == nil, err, ok)
		}
		if !ok {
			return
		}
		if got.SourceIp != want.SourceIp || got.MacAddress != want.MacAddress || got.Firmware != want.Firmware ||
			got.UptimeSeconds != want.UptimeSeconds || got.Hostname != want.Hostname || got.Model != want.Model {
			t.Fatalf("parseUbntReply = %+v, model %+v", got, want)
		}
	})
}

func TestPropDevUbntParseReplyArbitraryBytes(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		body := propDevBytes(t, "body", 400)
		var packet []byte
		if rapid.Bool().Draw(t, "validHeader") {
			declared := rapid.OneOf(rapid.Just(len(body)), rapid.IntRange(0, 0xFFFF)).Draw(t, "declared")
			packet = append(propDevUbntPacket(nil, declared), body...)
		} else {
			packet = body
		}
		peer, err := parseUbntReply(packet, "192.0.2.7")
		if (peer == nil) == (err == nil) {
			t.Fatalf("parseUbntReply(%x) = (%v, %v): want exactly one of peer or error", packet, peer, err)
		}
		if peer == nil {
			return
		}
		if peer.SourceIp != "192.0.2.7" {
			t.Fatalf("source IP rewritten to %q", peer.SourceIp)
		}
		for name, s := range map[string]string{"firmware": peer.Firmware, "hostname": peer.Hostname, "model": peer.Model} {
			if !utf8.ValidString(s) || len(s) > ubntMaxFieldBytes {
				t.Fatalf("%s %q is not bounded valid UTF-8", name, s)
			}
		}
		if peer.MacAddress != "" {
			if _, err := net.ParseMAC(peer.MacAddress); err != nil || len(peer.MacAddress) != 17 {
				t.Fatalf("MAC %q is not a 6-byte colon form", peer.MacAddress)
			}
		}
		if peer.MacAddress == "" && peer.Model == "" && peer.Hostname == "" {
			t.Fatalf("accepted a reply with no usable fields: %+v", peer)
		}
		if _, err := proto.Marshal(peer); err != nil {
			t.Fatalf("parsed peer does not marshal: %v", err)
		}
	})
}

func TestPropDevUbntParseReplyRejectsTruncatedTLV(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		tlvs := rapid.SliceOfN(propDevUbntTLVGen(), 0, 3).Draw(t, "tlvs")
		payload := propDevUbntPayload(tlvs)
		if rapid.Bool().Draw(t, "shortHeader") {
			// One or two bytes cannot hold a TLV header.
			payload = append(payload, propDevBytes(t, "stub", 2)...)
			if len(payload) == len(propDevUbntPayload(tlvs)) {
				payload = append(payload, 0x0b)
			}
		} else {
			// A TLV advertising more bytes than the reply holds.
			value := propDevBytes(t, "value", 16)
			advertised := rapid.IntRange(len(value)+1, 0xFFFF).Draw(t, "advertised")
			payload = append(payload, ubntTLVModel)
			payload = binary.BigEndian.AppendUint16(payload, uint16(advertised))
			payload = append(payload, value...)
		}
		if _, err := parseUbntReply(propDevUbntPacket(payload, len(payload)), "192.0.2.1"); err == nil {
			t.Fatalf("parseUbntReply accepted truncated payload %x", payload)
		}
	})
}

func TestPropDevUbntCollectDuration(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		ms := rapid.Uint32().Draw(t, "ms")
		got := ubntCollectDuration(ms)
		if got <= 0 || got > ubntMaxCollectMS*time.Millisecond {
			t.Fatalf("ubntCollectDuration(%d) = %v outside (0, %dms]", ms, got, ubntMaxCollectMS)
		}
		switch {
		case ms == 0:
			if got != ubntDefaultCollectMS*time.Millisecond {
				t.Fatalf("ubntCollectDuration(0) = %v, want default", got)
			}
		case ms <= ubntMaxCollectMS:
			if got != time.Duration(ms)*time.Millisecond {
				t.Fatalf("ubntCollectDuration(%d) = %v, want unclamped", ms, got)
			}
		default:
			if got != ubntMaxCollectMS*time.Millisecond {
				t.Fatalf("ubntCollectDuration(%d) = %v, want clamp", ms, got)
			}
		}
		// Monotone in the requested window (above the zero default).
		if other := rapid.Uint32Range(1, ^uint32(0)).Draw(t, "other"); ms != 0 && ms <= other && got > ubntCollectDuration(other) {
			t.Fatalf("ubntCollectDuration not monotone: %d -> %v, %d -> %v", ms, got, other, ubntCollectDuration(other))
		}
	})
}

func TestPropDevFormatMACRoundtrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		mac := rapid.SliceOfN(rapid.Byte(), 6, 6).Draw(t, "mac")
		s := formatMAC(mac)
		back, err := net.ParseMAC(s)
		if err != nil || !bytes.Equal(back, mac) || s != strings.ToLower(s) {
			t.Fatalf("formatMAC(%x) = %q does not roundtrip (%v)", mac, s, err)
		}
	})
}

// ---------------------------------------------------------------------------
// ssh.go
// ---------------------------------------------------------------------------

// TestPropDevExecutePingJobModel scripts doPing and checks the monitoring
// result against a model of the three-probe round. It swaps the doPing
// global, so it does not run in parallel.
func TestPropDevExecutePingJobModel(t *testing.T) {
	orig := doPing
	t.Cleanup(func() { doPing = orig })
	rapid.Check(t, func(t *rapid.T) {
		outcomes := rapid.SliceOfN(rapid.Bool(), pingProbeCount, pingProbeCount).Draw(t, "replied")
		rtts := rapid.SliceOfN(rapid.Float64Range(0, 5000), pingProbeCount, pingProbeCount).Draw(t, "rtts")
		timeout := rapid.Uint32().Draw(t, "timeoutMs")

		var calls []int
		call := 0
		doPing = func(_ context.Context, ip string, probeTimeoutMs int) (float64, error) {
			if ip != "192.0.2.9" {
				return 0, fmt.Errorf("unexpected ip %q", ip)
			}
			i := call
			call++
			calls = append(calls, probeTimeoutMs)
			if !outcomes[i] {
				return 0, errors.New("no reply")
			}
			return rtts[i], nil
		}
		out := testQueue()
		executePingJob(context.Background(), &pb.AgentJob{
			JobId: "propdev-ping", DeviceId: "propdev-dev",
			SnmpDevice: &pb.SnmpDevice{Ip: "192.0.2.9"}, PingTimeoutMs: timeout,
		}, out)
		result := propDevReceiveMonitoring(t, out)

		budget := int(timeout)
		if budget <= 0 {
			budget = defaultPingTimeoutMs
		}
		wantProbe := max(budget/pingProbeCount, 1)
		if len(calls) != pingProbeCount {
			t.Fatalf("doPing called %d times, want %d", len(calls), pingProbeCount)
		}
		for _, c := range calls {
			if c != wantProbe || c*pingProbeCount > max(budget, pingProbeCount) {
				t.Fatalf("probe timeout %d, want %d within budget %d", c, wantProbe, budget)
			}
		}

		replies := 0
		first := -1
		for i, ok := range outcomes {
			if ok {
				replies++
				if first < 0 {
					first = i
				}
			}
		}
		wantLoss := float64(pingProbeCount-replies) * 100 / pingProbeCount
		if result.PacketLossPercent != wantLoss || result.PacketLossPercent < 0 || result.PacketLossPercent > 100 {
			t.Fatalf("loss = %v, want %v", result.PacketLossPercent, wantLoss)
		}
		if replies == 0 {
			if result.Status != "failure" || result.ResponseTimeMs != 0 {
				t.Fatalf("all lost: %+v", result)
			}
			return
		}
		if result.Status != "success" || result.ResponseTimeMs != rtts[first] {
			t.Fatalf("result %+v, want success with first RTT %v", result, rtts[first])
		}
	})
}

// ---------------------------------------------------------------------------
// hostkeys.go
// ---------------------------------------------------------------------------

func TestPropDevHostKeyEntryRoundtrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		fp := rapid.StringMatching(`[0-9a-f:]{0,64}`).Draw(t, "fingerprint")
		keyType := rapid.OneOf(rapid.Just(""), rapid.StringMatching(`[a-z0-9-]{1,20}`)).Draw(t, "keyType")
		entry := storedHostKeyEntry(fp, keyType)
		gotType, gotFP := splitHostKeyEntry(entry)
		if gotType != keyType || gotFP != fp {
			t.Fatalf("split(stored(%q, %q)) = (%q, %q)", fp, keyType, gotType, gotFP)
		}
		// Splitting any value and re-joining it is lossless.
		value := rapid.String().Draw(t, "value")
		kt, f := splitHostKeyEntry(value)
		if !strings.Contains(value, " ") {
			if kt != "" || f != value {
				t.Fatalf("untyped split of %q = (%q, %q)", value, kt, f)
			}
		} else if kt+" "+f != value || strings.Contains(kt, " ") {
			t.Fatalf("typed split of %q does not rejoin: (%q, %q)", value, kt, f)
		}
	})
}

func TestPropDevTLSCertFingerprint(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		raw := propDevBytes(t, "raw", 256)
		other := propDevBytes(t, "other", 256)
		got := tlsCertFingerprint(&x509.Certificate{Raw: raw})
		sum := sha256.Sum256(raw)
		if got != hex.EncodeToString(sum[:]) || len(got) != 64 {
			t.Fatalf("fingerprint of %x = %q", raw, got)
		}
		if !bytes.Equal(raw, other) && got == tlsCertFingerprint(&x509.Certificate{Raw: other}) {
			t.Fatalf("distinct certificates share fingerprint %q", got)
		}
	})
}

// propDevHostKeyModel mirrors verifyKey and forget over a plain map.
type propDevHostKeyModel map[string]string

func (m propDevHostKeyModel) verify(host, fp string) error {
	stored, ok := m[host]
	legacy := ""
	if !ok {
		if cand, found := strings.CutPrefix(host, "ssh:"); found {
			if stored, ok = m[cand]; ok {
				legacy = cand
			}
		}
	}
	if !ok {
		m[host] = fp
		return nil
	}
	if _, storedFP := splitHostKeyEntry(stored); storedFP != fp {
		return errHostKeyChanged
	}
	if legacy != "" {
		delete(m, legacy)
	}
	m[host] = fp
	return nil
}

func (m propDevHostKeyModel) forget(host string) bool {
	removed := false
	for _, k := range []string{host, "ssh:" + host, "tls:" + host} {
		if _, ok := m[k]; ok {
			delete(m, k)
			removed = true
		}
	}
	return removed
}

func TestPropDevHostKeyStoreTOFUModel(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	hosts := []string{"a", "b", "ssh:a", "ssh:b", "tls:a"}
	fps := []string{"fp1", "fp2", "fp3"}
	rapid.Check(t, func(t *rapid.T) {
		dir, err := os.MkdirTemp(base, "it")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "known_hosts.json")

		// Seed a file as older releases wrote it: un-namespaced hosts and
		// typed SSH entries.
		model := propDevHostKeyModel{}
		for _, h := range hosts {
			if rapid.Bool().Draw(t, "seed."+h) {
				fp := rapid.SampledFrom(fps).Draw(t, "seedfp."+h)
				model[h] = storedHostKeyEntry(fp, rapid.SampledFrom([]string{"", "ssh-ed25519"}).Draw(t, "seedtype."+h))
			}
		}
		if len(model) > 0 {
			var b strings.Builder
			b.WriteString("{")
			first := true
			for k, v := range model {
				if !first {
					b.WriteString(",")
				}
				first = false
				fmt.Fprintf(&b, "%q:%q", k, v)
			}
			b.WriteString("}")
			if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		s := newHostKeyStore(path)
		if s.loadErr != nil {
			t.Fatalf("load: %v", s.loadErr)
		}
		ops := rapid.IntRange(1, 8).Draw(t, "ops")
		for i := range ops {
			host := rapid.SampledFrom(hosts).Draw(t, fmt.Sprintf("host%d", i))
			if rapid.IntRange(0, 4).Draw(t, fmt.Sprintf("op%d", i)) == 0 {
				got, err := s.forget(host)
				if err != nil {
					t.Fatalf("forget(%q): %v", host, err)
				}
				if want := model.forget(host); got != want {
					t.Fatalf("forget(%q) = %v, model %v", host, got, want)
				}
				continue
			}
			fp := rapid.SampledFrom(fps).Draw(t, fmt.Sprintf("fp%d", i))
			err := s.verify(host, fp)
			want := model.verify(host, fp)
			if (err == nil) != (want == nil) || (err != nil && !errors.Is(err, errHostKeyChanged)) {
				t.Fatalf("verify(%q, %q) = %v, model %v", host, fp, err, want)
			}
		}

		s.mu.Lock()
		inMemory := maps.Clone(s.keys)
		s.mu.Unlock()
		if !maps.Equal(inMemory, map[string]string(model)) {
			t.Fatalf("store keys %v, model %v", inMemory, model)
		}
		// Every accepted trust is durable: a fresh load sees the same map,
		// unless nothing was ever written.
		reloaded := newHostKeyStore(path)
		if reloaded.loadErr != nil {
			t.Fatalf("reload: %v", reloaded.loadErr)
		}
		if !maps.Equal(reloaded.keys, map[string]string(model)) {
			t.Fatalf("reloaded keys %v, model %v", reloaded.keys, model)
		}
	})
}

// ---------------------------------------------------------------------------
// checks.go
// ---------------------------------------------------------------------------

func TestPropDevTLSServerNameForHost(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		// Arbitrary input never yields an IP literal as an SNI name.
		arbitrary := rapid.String().Draw(t, "arbitrary")
		if got := tlsServerNameForHost(arbitrary); net.ParseIP(got) != nil {
			t.Fatalf("tlsServerNameForHost(%q) = %q is an IP", arbitrary, got)
		}

		name := rapid.StringMatching(`[a-z][a-z0-9-]{0,10}(\.[a-z][a-z0-9-]{0,10}){0,3}`).Draw(t, "name")
		port := rapid.IntRange(1, 65535).Draw(t, "port")
		for _, host := range []string{name, net.JoinHostPort(name, strconv.Itoa(port))} {
			if got := tlsServerNameForHost(host); got != name {
				t.Fatalf("tlsServerNameForHost(%q) = %q, want %q", host, got, name)
			}
		}
		if got := tlsServerNameForHost(tlsServerNameForHost(name)); got != name {
			t.Fatalf("tlsServerNameForHost not idempotent on %q: %q", name, got)
		}

		var ip net.IP
		if rapid.Bool().Draw(t, "v4") {
			ip = net.IP(rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "ip4"))
		} else {
			ip = net.IP(rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "ip6"))
		}
		for _, host := range []string{ip.String(), "[" + ip.String() + "]", net.JoinHostPort(ip.String(), strconv.Itoa(port))} {
			if got := tlsServerNameForHost(host); got != "" {
				t.Fatalf("tlsServerNameForHost(%q) = %q, want no SNI for an IP", host, got)
			}
		}
	})
}

func TestPropDevTLSConfigForServerName(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		name := rapid.String().Draw(t, "name")
		if got := tlsConfigForServerName(nil, name); got == nil || got.ServerName != name {
			t.Fatalf("nil base: %+v", got)
		}
		baseName := rapid.String().Draw(t, "baseName")
		insecure := rapid.Bool().Draw(t, "insecure")
		base := &tls.Config{ServerName: baseName, InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12} // #nosec G402 -- copied config under test.
		got := tlsConfigForServerName(base, name)
		if got == base || got.ServerName != name || got.InsecureSkipVerify != insecure || got.MinVersion != tls.VersionTLS12 {
			t.Fatalf("tlsConfigForServerName returned %+v from base %+v", got, base)
		}
		if base.ServerName != baseName {
			t.Fatalf("base config mutated: ServerName %q", base.ServerName)
		}
	})
}

func TestPropDevTCPResponseForOutput(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		resp := propDevBytes(t, "resp", 2*maxTCPOutputBytes)
		got := tcpResponseForOutput(resp)

		var want strings.Builder
		for i, b := range resp {
			if i == maxTCPOutputBytes {
				break
			}
			if b >= 0x20 && b <= 0x7e {
				want.WriteByte(b)
			} else {
				want.WriteByte('.')
			}
		}
		if len(resp) > maxTCPOutputBytes {
			fmt.Fprintf(&want, " [truncated; %d bytes received]", len(resp))
		}
		if got != want.String() {
			t.Fatalf("tcpResponseForOutput(%x) = %q, want %q", resp, got, want.String())
		}
		for i := range len(got) {
			if got[i] < 0x20 || got[i] > 0x7e {
				t.Fatalf("output %q carries non-printable byte %#x", got, got[i])
			}
		}
	})
}

func TestPropDevDrainHTTPBody(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		size := rapid.IntRange(0, 4096).Draw(t, "size")
		contentLength := rapid.Int64Range(-1, 8192).Draw(t, "contentLength")
		err := drainHTTPBody(bytes.NewReader(make([]byte, size)), contentLength)
		if int64(size) < contentLength {
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("body %d < Content-Length %d: err %v, want unexpected EOF", size, contentLength, err)
			}
		} else if err != nil {
			t.Fatalf("body %d >= Content-Length %d: err %v", size, contentLength, err)
		}

		// A read error before the cap is reported as-is.
		boom := errors.New("propdev read failure")
		if err := drainHTTPBody(io.MultiReader(bytes.NewReader(make([]byte, size)), iotestErrReader{boom}), contentLength); !errors.Is(err, boom) {
			t.Fatalf("read error lost: %v", err)
		}
	})
}

// iotestErrReader fails every read with err.
type iotestErrReader struct{ err error }

func (r iotestErrReader) Read([]byte) (int, error) { return 0, r.err }

func TestPropDevDNSAnswerMatches(t *testing.T) {
	t.Parallel()
	ipGen := rapid.Custom(func(t *rapid.T) net.IP {
		if rapid.Bool().Draw(t, "v4") {
			return net.IP(rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "v4bytes"))
		}
		return net.IP(rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "v6bytes"))
	})
	nameGen := rapid.StringMatching(`[a-zA-Z0-9-]{1,8}(\.[a-zA-Z0-9-]{1,8}){0,2}`)
	rapid.Check(t, func(t *rapid.T) {
		// Address records compare parsed IPs, so any spelling matches.
		ips := rapid.SliceOfN(ipGen, 0, 4).Draw(t, "ips")
		results := make([]string, len(ips))
		for i, ip := range ips {
			results[i] = ip.String()
		}
		want := ipGen.Draw(t, "want")
		spellings := []string{want.String()}
		if v4 := want.To4(); v4 != nil {
			spellings = append(spellings, "::ffff:"+v4.String())
		} else {
			spellings = append(spellings, strings.ToUpper(want.String()))
		}
		contains := slices.ContainsFunc(ips, want.Equal)
		for _, rt := range []string{"A", "AAAA"} {
			for _, sp := range spellings {
				if got := dnsAnswerMatches(rt, results, sp); got != contains {
					t.Fatalf("dnsAnswerMatches(%s, %q, %q) = %v, want %v", rt, results, sp, got, contains)
				}
			}
			if dnsAnswerMatches(rt, results, "not-an-ip") {
				t.Fatalf("%s matched a non-IP expectation", rt)
			}
		}

		// CNAME and MX ignore case and a trailing dot; MX also matches the
		// host behind the preference.
		names := rapid.SliceOfN(nameGen, 0, 4).Draw(t, "names")
		target := nameGen.Draw(t, "target")
		fold := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
		cnameWant := slices.ContainsFunc(names, func(n string) bool { return fold(n) == fold(target) })
		dotted := make([]string, len(names))
		mx := make([]string, len(names))
		for i, n := range names {
			dotted[i] = n + "."
			mx[i] = strconv.Itoa(i*10) + " " + n + "."
		}
		for _, exp := range []string{target, target + ".", strings.ToUpper(target)} {
			if got := dnsAnswerMatches("CNAME", dotted, exp); got != cnameWant {
				t.Fatalf("CNAME %q vs %q = %v, want %v", dotted, exp, got, cnameWant)
			}
			if got := dnsAnswerMatches("MX", mx, exp); got != cnameWant {
				t.Fatalf("MX %q vs %q = %v, want %v", mx, exp, got, cnameWant)
			}
		}

		// Every other type is an exact string match.
		exact := slices.Contains(names, target)
		if got := dnsAnswerMatches("TXT", names, target); got != exact {
			t.Fatalf("TXT %q vs %q = %v, want %v", names, target, got, exact)
		}
		if !exact && dnsAnswerMatches("TXT", names, target+".") && !slices.Contains(names, target+".") {
			t.Fatalf("TXT ignored a trailing dot")
		}
	})
}

func TestPropDevCertificateDaysRemaining(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		now := time.Unix(rapid.Int64Range(0, 4e9).Draw(t, "now"), 0).UTC()
		// x509 validity carries whole seconds.
		offset := time.Duration(rapid.Int64Range(-20*365*86400, 20*365*86400).Draw(t, "offsetSeconds")) * time.Second
		days, expired := certificateDaysRemaining(now, now.Add(offset))
		if expired != (offset <= 0) {
			t.Fatalf("offset %v: expired = %v", offset, expired)
		}
		if want := int(offset / (24 * time.Hour)); days != want {
			t.Fatalf("offset %v: days = %d, want %d", offset, days, want)
		}
		if expired && days > 0 || !expired && days < 0 {
			t.Fatalf("offset %v: days %d disagrees with expired %v", offset, days, expired)
		}

		phrase := certificateExpiryPhrase(-days)
		if days == 0 && phrase != "expired today" {
			t.Fatalf("phrase for 0 days = %q", phrase)
		}
		if days != 0 && !strings.Contains(phrase, strconv.Itoa(-days)) {
			t.Fatalf("phrase %q does not carry %d", phrase, -days)
		}
	})
}

func TestPropDevCachedHTTPRegex(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		pattern := rapid.StringMatching(`[a-c.*+?()\[\]|^$\\]{0,8}`).Draw(t, "pattern")
		re, err := cachedHTTPRegex(pattern)
		_, compileErr := regexp.Compile(pattern)
		if (err == nil) != (compileErr == nil) {
			t.Fatalf("cachedHTTPRegex(%q) err %v, regexp.Compile err %v", pattern, err, compileErr)
		}
		if err == nil && re.String() != pattern {
			t.Fatalf("cachedHTTPRegex(%q) returned %q", pattern, re.String())
		}
		httpRegexCacheMu.Lock()
		size, order := len(httpRegexCache), len(httpRegexCacheOrder)
		_, cachedInvalid := httpRegexCache[pattern]
		httpRegexCacheMu.Unlock()
		if size > maxHTTPRegexCacheEntries || size != order {
			t.Fatalf("regex cache size %d, order %d, cap %d", size, order, maxHTTPRegexCacheEntries)
		}
		if err != nil && cachedInvalid {
			t.Fatalf("invalid pattern %q was cached", pattern)
		}
	})
}

func TestPropDevExecuteCheckUnknownType(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		checkType := string(propDevBytes(t, "type", 24))
		id := rapid.String().Draw(t, "id")
		check := &pb.Check{Id: id, CheckType: checkType}
		result := ExecuteCheck(context.Background(), check)
		if result.CheckId != id || !utf8.ValidString(result.Output) || result.ResponseTimeMs < 0 {
			t.Fatalf("ExecuteCheck(%q) = %+v", checkType, result)
		}
		switch checkType {
		case "http", "tcp", "dns", "ssl":
			// No config attached: the check reports it as missing.
			if result.Status != checkUnknown || !strings.HasPrefix(result.Output, "Missing ") {
				t.Fatalf("ExecuteCheck(%q) without config = %+v", checkType, result)
			}
		default:
			if result.Status != checkUnknown || !strings.HasPrefix(result.Output, "Unknown check type: ") {
				t.Fatalf("ExecuteCheck(%q) = %+v", checkType, result)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// ping.go
// ---------------------------------------------------------------------------

// propDevQuotedEcho builds the quote an ICMP error carries: the original IP
// header followed by the echo request it reported on.
func propDevQuotedEcho(t *rapid.T, isIPv4 bool, id, seq int, dst net.IP) []byte {
	var typ icmp.Type = ipv6.ICMPTypeEchoRequest
	if isIPv4 {
		typ = ipv4.ICMPTypeEcho
	}
	echo, err := icmpMarshal(&icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("propdev")}})
	if err != nil {
		t.Fatalf("marshal echo: %v", err)
	}
	var hdr []byte
	if isIPv4 {
		words := rapid.IntRange(5, 15).Draw(t, "ihlWords")
		hdr = rapid.SliceOfN(rapid.Byte(), words*4, words*4).Draw(t, "hdr")
		hdr[0] = 0x40 | byte(words)
		hdr[9] = 1
		copy(hdr[16:20], dst.To4())
	} else {
		hdr = rapid.SliceOfN(rapid.Byte(), 40, 40).Draw(t, "hdr6")
		hdr[0] = 0x60 | hdr[0]&0x0f
		hdr[6] = 58
		copy(hdr[24:40], dst.To16())
	}
	return append(hdr, echo...)
}

func TestPropDevQuotedEchoIDSeqRoundtrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		isIPv4 := rapid.Bool().Draw(t, "v4")
		id := rapid.IntRange(0, 0xFFFF).Draw(t, "id")
		seq := rapid.IntRange(0, 0xFFFF).Draw(t, "seq")
		var dst net.IP
		if isIPv4 {
			dst = net.IP(rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "dst4"))
		} else {
			dst = net.IP(rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "dst6"))
		}
		quote := propDevQuotedEcho(t, isIPv4, id, seq, dst)
		gotID, gotSeq, gotDst, ok := quotedEchoIDSeq(quote, isIPv4)
		if !ok || gotID != id || gotSeq != seq || !gotDst.Equal(dst) {
			t.Fatalf("quotedEchoIDSeq = (%d, %d, %v, %v), want (%d, %d, %v)", gotID, gotSeq, gotDst, ok, id, seq, dst)
		}
		// The quote of the other family never parses.
		if _, _, _, ok := quotedEchoIDSeq(quote, !isIPv4); ok && isIPv4 {
			t.Fatalf("IPv4 quote %x parsed as IPv6", quote)
		}
		// Truncating the echo header refuses the quote instead of reading
		// past it.
		cut := rapid.IntRange(1, 8).Draw(t, "cut")
		if _, _, _, ok := quotedEchoIDSeq(quote[:len(quote)-len("propdev")-cut], isIPv4); ok {
			t.Fatalf("quote missing %d echo header bytes accepted", cut)
		}
	})
}

func TestPropDevQuotedEchoIDSeqArbitraryBytes(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		data := propDevBytes(t, "data", 96)
		isIPv4 := rapid.Bool().Draw(t, "v4")
		if len(data) > 0 && rapid.Bool().Draw(t, "plausible") {
			if isIPv4 {
				data[0] = 0x40 | data[0]&0x0f
				if len(data) > 9 {
					data[9] = 1
				}
			} else {
				data[0] = 0x60 | data[0]&0x0f
				if len(data) > 6 {
					data[6] = 58
				}
			}
		}
		id, seq, dst, ok := quotedEchoIDSeq(data, isIPv4)
		if !ok {
			return
		}
		if id < 0 || id > 0xFFFF || seq < 0 || seq > 0xFFFF {
			t.Fatalf("id/seq out of 16-bit range: %d/%d", id, seq)
		}
		if isIPv4 && len(dst) != net.IPv4len || !isIPv4 && len(dst) != net.IPv6len {
			t.Fatalf("dst %v has wrong length for family", dst)
		}
	})
}

func TestPropDevICMPDispatchModel(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		isIPv4 := rapid.Bool().Draw(t, "v4")
		proto := 58
		if isIPv4 {
			proto = 1
		}
		hostGen := rapid.Custom(func(t *rapid.T) net.IP {
			last := rapid.ByteRange(1, 3).Draw(t, "last")
			if isIPv4 {
				return net.IPv4(192, 0, 2, last).To4()
			}
			ip := net.ParseIP("2001:db8::")
			ip[15] = last
			return ip
		})
		s := &icmpSocket{proto: proto, waiters: map[pingKey]*pingWaiter{}}
		type reg struct {
			key pingKey
			dst net.IP
			w   *pingWaiter
		}
		var regs []reg
		for i := range rapid.IntRange(0, 5).Draw(t, "waiters") {
			key := pingKey{id: rapid.SampledFrom([]int{-1, 7, 8}).Draw(t, fmt.Sprintf("id%d", i)), seq: rapid.IntRange(0, 3).Draw(t, fmt.Sprintf("seq%d", i))}
			dst := hostGen.Draw(t, fmt.Sprintf("dst%d", i))
			if w := s.register(key, dst, nil); w != nil {
				regs = append(regs, reg{key, dst, w})
			} else if s.waiters[key] == nil {
				t.Fatalf("register(%v) refused a free key", key)
			}
		}

		id := rapid.SampledFrom([]int{7, 8, 9}).Draw(t, "replyID")
		seq := rapid.IntRange(0, 3).Draw(t, "replySeq")
		src := hostGen.Draw(t, "src")
		isError := rapid.Bool().Draw(t, "isError")
		var msg *icmp.Message
		if isError {
			typ := icmp.Type(ipv4.ICMPTypeDestinationUnreachable)
			if !isIPv4 {
				typ = ipv6.ICMPTypeDestinationUnreachable
			}
			msg = &icmp.Message{Type: typ, Body: &icmp.DstUnreach{Data: propDevQuotedEcho(t, isIPv4, id, seq, src)}}
		} else {
			typ := icmp.Type(ipv4.ICMPTypeEchoReply)
			if !isIPv4 {
				typ = ipv6.ICMPTypeEchoReply
			}
			msg = &icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq}}
		}

		// Model: the exact (id, seq) waiter wins, else the id-less one; it
		// is satisfied only when the address matches the pinged one.
		var target *reg
		for i := range regs {
			if regs[i].key == (pingKey{id: id, seq: seq}) {
				target = &regs[i]
			}
		}
		if target == nil {
			for i := range regs {
				if regs[i].key == (pingKey{id: -1, seq: seq}) {
					target = &regs[i]
				}
			}
		}
		if target != nil && !target.dst.Equal(src) {
			target = nil
		}

		s.dispatch(msg, src)
		for i := range regs {
			select {
			case reply := <-regs[i].w.ch:
				if &regs[i] != target {
					t.Fatalf("waiter %v for %v got a reply for (%d,%d) from %v", regs[i].key, regs[i].dst, id, seq, src)
				}
				if (reply.err != nil) != isError {
					t.Fatalf("reply err %v, isError %v", reply.err, isError)
				}
			default:
				if &regs[i] == target {
					t.Fatalf("waiter %v for %v missed its reply from %v", regs[i].key, regs[i].dst, src)
				}
			}
		}
	})
}

func TestPropDevICMPDispatchArbitraryMessage(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		proto := rapid.SampledFrom([]int{1, 58}).Draw(t, "proto")
		s := &icmpSocket{proto: proto, waiters: map[pingKey]*pingWaiter{}}
		w := s.register(pingKey{id: -1, seq: rapid.IntRange(0, 3).Draw(t, "seq")}, net.IPv4(192, 0, 2, 1), nil)
		data := propDevBytes(t, "data", 128)
		msg, err := icmp.ParseMessage(proto, data)
		if err != nil {
			return
		}
		var src net.IP
		if rapid.Bool().Draw(t, "hasSrc") {
			src = net.IPv4(192, 0, 2, 1)
		}
		s.dispatch(msg, src)
		select {
		case <-w.ch:
			if src == nil && (msg.Type == ipv4.ICMPTypeEchoReply || msg.Type == ipv6.ICMPTypeEchoReply) {
				t.Fatalf("echo reply without a source satisfied a waiter")
			}
		default:
		}
	})
}

func TestPropDevIsTransientICMPReadError(t *testing.T) {
	t.Parallel()
	transient := []syscall.Errno{
		syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN,
		syscall.ENETDOWN, syscall.EAGAIN, syscall.EINTR, syscall.ENOBUFS, syscall.EMSGSIZE,
	}
	wrap := func(t *rapid.T, err error) error {
		for i := range rapid.IntRange(0, 3).Draw(t, "depth") {
			switch rapid.IntRange(0, 2).Draw(t, fmt.Sprintf("wrap%d", i)) {
			case 0:
				err = fmt.Errorf("layer %d: %w", i, err)
			case 1:
				err = os.NewSyscallError("recvfrom", err)
			default:
				err = &net.OpError{Op: "read", Net: "ip4:icmp", Err: err}
			}
		}
		return err
	}
	rapid.Check(t, func(t *rapid.T) {
		errno := rapid.SampledFrom(transient).Draw(t, "errno")
		if !isTransientICMPReadError(wrap(t, errno)) {
			t.Fatalf("wrapped %v not transient", errno)
		}
		if isTransientICMPReadError(wrap(t, errors.Join(net.ErrClosed, errno))) {
			t.Fatalf("closed socket joined with %v treated as transient", errno)
		}
		if isTransientICMPReadError(wrap(t, syscall.EBADF)) {
			t.Fatalf("EBADF treated as transient")
		}
	})
}

func TestPropDevParsePingSeries(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		lineGen := rapid.OneOf(
			rapid.Custom(func(t *rapid.T) string {
				ms := strconv.FormatFloat(rapid.Float64Range(0, 5000).Draw(t, "ms"), 'f', 3, 64)
				return "64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=" + ms + " ms"
			}),
			rapid.Just("64 bytes from 192.0.2.1: seq=0 ttl=64 time<1 ms"),
			rapid.Just("3 packets transmitted, 2 received, 33% packet loss, time 402ms"),
			rapid.Just("rtt min/avg/max/mdev = 0.1/0.2/0.3/0.0 ms"),
			rapid.StringOfN(rapid.RuneFrom([]rune("abc XYZ0123.:/-")), 0, 30, -1),
		)
		lines := rapid.SliceOfN(lineGen, 0, 8).Draw(t, "lines")
		count := rapid.IntRange(1, 5).Draw(t, "count")
		output := strings.Join(lines, "\n")

		replies, rtt, err := parsePingSeries(output, count)
		marked := 0
		firstTimed := ""
		for _, l := range lines {
			if strings.Contains(l, "time=") || strings.Contains(l, "time<") {
				marked++
				if firstTimed == "" && strings.Contains(l, "time=") {
					firstTimed = l
				}
			}
		}
		if marked == 0 {
			if err == nil {
				t.Fatalf("parsePingSeries(%q) = %d replies, want error", output, replies)
			}
			return
		}
		if err != nil || replies != min(marked, count) || replies < 1 || replies > count {
			t.Fatalf("parsePingSeries(%q, %d) = (%d, %v), want %d replies", output, count, replies, err, min(marked, count))
		}
		// The first RTT comes from the first time= reply, in the order
		// the replies arrived, unless a time< reply came first.
		firstMarked := ""
		for _, l := range lines {
			if strings.Contains(l, "time=") || strings.Contains(l, "time<") {
				firstMarked = l
				break
			}
		}
		if strings.Contains(firstMarked, "time=") {
			want, _ := parsePingTime(firstTimed)
			if rtt != want {
				t.Fatalf("first RTT %v, want %v from %q", rtt, want, firstTimed)
			}
		}
		if rtt < 0 {
			t.Fatalf("negative RTT %v", rtt)
		}
	})
}

func TestPropDevParsePingTimeArbitrary(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		output := string(propDevBytes(t, "output", 200))
		if rapid.Bool().Draw(t, "marker") {
			output += rapid.SampledFrom([]string{"time=", "time<", "time=1", "time<0.5ms", "time= ms"}).Draw(t, "m")
		}
		_, _ = parsePingTime(output)

		// A BusyBox sub-millisecond reply always reads as 0 ms.
		bound := strconv.FormatFloat(rapid.Float64Range(0, 10).Draw(t, "bound"), 'f', -1, 64)
		got, err := parsePingTime("64 bytes from 192.0.2.1: seq=0 ttl=64 time<" + bound + rapid.SampledFrom([]string{" ms", "ms", ""}).Draw(t, "unit"))
		if err != nil || got != 0 {
			t.Fatalf("time<%s parsed as (%v, %v), want 0", bound, got, err)
		}
	})
}

// TestPropDevPingTimeoutArg swaps pingGOOS, so it does not run in parallel.
func TestPropDevPingTimeoutArg(t *testing.T) {
	orig := pingGOOS
	t.Cleanup(func() { pingGOOS = orig })
	rapid.Check(t, func(t *rapid.T) {
		ms := rapid.OneOf(rapid.IntRange(-10000, 120000), rapid.Int()).Draw(t, "ms")
		pingGOOS = "darwin"
		if got := pingTimeoutArg(ms); got != max(1, ms) {
			t.Fatalf("darwin pingTimeoutArg(%d) = %d", ms, got)
		}
		pingGOOS = "linux"
		got := pingTimeoutArg(ms)
		budget := max(1, ms)
		// Whole seconds, never below the budget and never a full second
		// above it.
		ceil := budget / 1000
		if budget%1000 != 0 {
			ceil++
		}
		if got < 1 || got != ceil {
			t.Fatalf("linux pingTimeoutArg(%d) = %d s", ms, got)
		}
	})
}

func TestPropDevPeerIP(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		ip := net.IP(rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "ip"))
		if got := peerIP(&net.IPAddr{IP: ip}); !got.Equal(ip) {
			t.Fatalf("IPAddr peer %v, want %v", got, ip)
		}
		if got := peerIP(&net.UDPAddr{IP: ip, Port: rapid.IntRange(0, 65535).Draw(t, "port")}); !got.Equal(ip) {
			t.Fatalf("UDPAddr peer %v, want %v", got, ip)
		}
		var nilIP *net.IPAddr
		var nilUDP *net.UDPAddr
		for _, addr := range []net.Addr{nilIP, nilUDP, &net.TCPAddr{IP: ip}, nil} {
			if got := peerIP(addr); got != nil {
				t.Fatalf("peerIP(%#v) = %v, want nil", addr, got)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// ping_engine.go
// ---------------------------------------------------------------------------

func TestPropDevPingEventHeapOrder(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		base := time.Unix(1_700_000_000, 0)
		offsets := rapid.SliceOfN(rapid.Int64Range(-1000, 1000), 0, 40).Draw(t, "offsets")
		h := &pingEventHeap{}
		for i, off := range offsets {
			heap.Push(h, pingEvent{at: base.Add(time.Duration(off) * time.Millisecond), seq: uint64(i)})
		}
		want := slices.Clone(offsets)
		sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
		for i, w := range want {
			ev := heap.Pop(h).(pingEvent)
			if got := ev.at.Sub(base).Milliseconds(); got != w {
				t.Fatalf("pop %d = %dms, want %dms", i, got, w)
			}
		}
		if h.Len() != 0 {
			t.Fatalf("heap retained %d events", h.Len())
		}
	})
}

// TestPropDevPingRoundModel feeds a ping round's probe outcomes to the engine
// in a random order, interleaved with stray and duplicate events, and checks
// the single published result against a model. It touches process-wide job
// counters and the reachability map, so it does not run in parallel.
func TestPropDevPingRoundModel(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		e := newPingEngine(context.Background())
		defer e.cancel()
		out := newResultQueue(1)
		jobCtx, cancel := context.WithCancel(context.Background())
		deviceID := "propdev-round-device"
		defer func() {
			reachabilityMu.Lock()
			delete(reachByDevice, deviceID)
			reachabilityMu.Unlock()
		}()
		doneCalls := 0
		start := time.Unix(1_700_000_000, 0)
		pj := &pingJob{
			ctx: jobCtx, cancel: cancel,
			job:  &pb.AgentJob{JobId: "propdev-round", DeviceId: deviceID},
			out:  out,
			done: func() { doneCalls++ },
			// ip stays nil so the round does not publish into reachByIP.
			timeoutMs: 1000,
			probes:    make([]pingProbe, pingProbeCount),
		}
		sock := &icmpSocket{waiters: map[pingKey]*pingWaiter{}}
		e.live[pj] = struct{}{}
		waiters := make([]*pingWaiter, pingProbeCount)
		for i := range pingProbeCount {
			key := pingKey{id: 1, seq: i}
			w := sock.register(key, nil, nil)
			waiters[i] = w
			pj.probes[i] = pingProbe{echo: sentEcho{sock: sock, key: key, w: w}, waiter: w, start: start, sent: true}
			e.waiterIndex[w] = pingProbeRef{job: pj, prob: i}
		}

		ok := rapid.SliceOfN(rapid.Bool(), pingProbeCount, pingProbeCount).Draw(t, "ok")
		rttUs := rapid.SliceOfN(rapid.Int64Range(0, 5_000_000), pingProbeCount, pingProbeCount).Draw(t, "rttUs")
		order := rapid.Permutation([]int{0, 1, 2}).Draw(t, "order")
		var firstOK = -1
		replies := 0
		for _, idx := range order {
			if rapid.Bool().Draw(t, fmt.Sprintf("stray%d", idx)) {
				e.handleReply(pingSocketEvent{w: &pingWaiter{}})
			}
			reply := icmpReply{received: start.Add(time.Duration(rttUs[idx]) * time.Microsecond)}
			if !ok[idx] {
				reply.err = errors.New("propdev unreachable")
			} else {
				replies++
				if firstOK < 0 {
					firstOK = idx
				}
			}
			e.handleReply(pingSocketEvent{w: waiters[idx], reply: reply})
			// A duplicate delivery for the same waiter is ignored.
			e.handleReply(pingSocketEvent{w: waiters[idx], reply: reply})
		}

		if doneCalls != 1 || !pj.finishing || len(e.waiterIndex) != 0 || len(sock.waiters) != 0 || len(e.live) != 0 {
			t.Fatalf("round not finished cleanly: done=%d finishing=%v index=%d waiters=%d live=%d",
				doneCalls, pj.finishing, len(e.waiterIndex), len(sock.waiters), len(e.live))
		}
		if pj.replies != replies || pj.resolved != pingProbeCount {
			t.Fatalf("replies=%d resolved=%d, want %d/%d", pj.replies, pj.resolved, replies, pingProbeCount)
		}
		result := propDevReceiveMonitoring(t, out)
		wantLoss := float64(pingProbeCount-replies) * 100 / pingProbeCount
		if result.PacketLossPercent != wantLoss || result.DeviceId != deviceID {
			t.Fatalf("result %+v, want loss %v", result, wantLoss)
		}
		if replies == 0 {
			if result.Status != "failure" || result.ResponseTimeMs != 0 {
				t.Fatalf("all-loss round = %+v", result)
			}
		} else {
			wantRTT := float64(rttUs[firstOK]) / 1000
			if result.Status != "success" || result.ResponseTimeMs != wantRTT {
				t.Fatalf("result %+v, want success with RTT %v", result, wantRTT)
			}
		}
		entry, found := lastDeviceReachability(deviceID)
		if !found || entry.reachable != (replies > 0) || entry.lossPct != wantLoss {
			t.Fatalf("reachability %+v (found %v), want reachable=%v loss=%v", entry, found, replies > 0, wantLoss)
		}
		select {
		case extra := <-out.items:
			t.Fatalf("round published a second result %q", extra.event)
		default:
		}
	})
}

func TestPropDevPingIsLocalExecError(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		inner := &exec.Error{Name: "ping", Err: exec.ErrNotFound}
		var err error = inner
		for i := range rapid.IntRange(0, 3).Draw(t, "depth") {
			err = fmt.Errorf("layer %d: %w", i, err)
		}
		if !pingIsLocalExecError(err) {
			t.Fatalf("exec start failure %v not classified local", err)
		}
		other := errors.New(rapid.String().Draw(t, "msg"))
		if pingIsLocalExecError(other) || pingIsLocalExecError(context.DeadlineExceeded) {
			t.Fatalf("device-side failure %v classified local", other)
		}
	})
}

func TestPropDevReachabilityLastWriteWins(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		deviceID := "propdev-reach-" + rapid.StringMatching(`[a-z0-9]{8}`).Draw(t, "id")
		ip := net.IPv4(198, 51, 100, rapid.Byte().Draw(t, "last")).To4()
		if rapid.Bool().Draw(t, "v6") {
			ip = net.IP(append(net.ParseIP("2001:db8:ffff::").To16()[:14:14], rapid.Byte().Draw(t, "a"), rapid.Byte().Draw(t, "b")))
		}
		defer func() {
			reachabilityMu.Lock()
			delete(reachByDevice, deviceID)
			delete(reachByIP, ip.String())
			reachabilityMu.Unlock()
		}()
		type write struct {
			reachable bool
			rtt, loss float64
		}
		writes := rapid.SliceOfN(rapid.Custom(func(t *rapid.T) write {
			return write{rapid.Bool().Draw(t, "r"), rapid.Float64Range(0, 1000).Draw(t, "rtt"), rapid.Float64Range(0, 100).Draw(t, "loss")}
		}), 1, 5).Draw(t, "writes")
		for _, w := range writes {
			publishReachability(deviceID, ip, w.reachable, w.rtt, w.loss)
		}
		last := writes[len(writes)-1]
		for _, lookup := range []func() (deviceReachability, bool){
			func() (deviceReachability, bool) { return lastDeviceReachability(deviceID) },
			func() (deviceReachability, bool) { return lastIPReachability(ip.String()) },
		} {
			got, ok := lookup()
			if !ok || got.reachable != last.reachable || got.rttMs != last.rtt || got.lossPct != last.loss {
				t.Fatalf("reachability %+v (ok %v), want last write %+v", got, ok, last)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// throughput.go
// ---------------------------------------------------------------------------

func propDevThroughputJobGen() *rapid.Generator[*pb.ThroughputTestJob] {
	return rapid.Custom(func(t *rapid.T) *pb.ThroughputTestJob {
		small := func(label string) uint32 {
			return rapid.OneOf(rapid.Just(uint32(0)), rapid.Uint32Range(1, 100), rapid.Uint32()).Draw(t, label)
		}
		return &pb.ThroughputTestJob{
			Target:           rapid.StringMatching(`[a-z0-9.:]{0,16}`).Draw(t, "target"),
			Port:             small("port"),
			Protocol:         pb.ThroughputProtocol(rapid.Int32Range(0, 3).Draw(t, "protocol")),
			Direction:        pb.ThroughputDirection(rapid.Int32Range(0, 3).Draw(t, "direction")),
			DurationSeconds:  small("duration"),
			ParallelStreams:  small("streams"),
			ConnectTimeoutMs: small("connect"),
			BandwidthMbps:    small("bandwidth"),
		}
	})
}

func TestPropDevThroughputJobConfigDefaults(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		tj := propDevThroughputJobGen().Draw(t, "job")
		cfg := throughputJobConfig(tj)
		pick := func(v, def uint32) uint32 { return cmp.Or(v, def) }
		if cfg.target != tj.Target ||
			cfg.port != pick(tj.Port, throughputDefaultPort) ||
			cfg.streams != pick(tj.ParallelStreams, throughputDefaultStreams) ||
			cfg.bandwidthMbps != pick(tj.BandwidthMbps, throughputDefaultBandwidthMbps) ||
			cfg.duration != time.Duration(pick(tj.DurationSeconds, throughputDefaultDurationSeconds))*time.Second ||
			cfg.connectTimeout != cmp.Or(time.Duration(tj.ConnectTimeoutMs)*time.Millisecond, throughputDefaultConnectTimeout) {
			t.Fatalf("throughputJobConfig(%v) = %+v", tj, cfg)
		}
		if cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UNSPECIFIED ||
			cfg.direction == pb.ThroughputDirection_THROUGHPUT_DIRECTION_UNSPECIFIED {
			t.Fatalf("unspecified enum survived defaulting: %+v", cfg)
		}
		if tj.Protocol != 0 && cfg.protocol != tj.Protocol || tj.Direction != 0 && cfg.direction != tj.Direction {
			t.Fatalf("explicit enum rewritten: %+v from %v", cfg, tj)
		}
		// Defaulting is idempotent: a config re-expressed as a job maps to
		// itself.
		again := throughputJobConfig(&pb.ThroughputTestJob{
			Target: cfg.target, Port: cfg.port, Protocol: cfg.protocol, Direction: cfg.direction,
			DurationSeconds: uint32(cfg.duration / time.Second), ParallelStreams: cfg.streams,
			ConnectTimeoutMs: uint32(cfg.connectTimeout / time.Millisecond), BandwidthMbps: cfg.bandwidthMbps,
		})
		if again != cfg {
			t.Fatalf("defaulting not idempotent: %+v then %+v", cfg, again)
		}
		if (throughputJobConfig(nil) != throughputConfig{}) {
			t.Fatalf("nil job did not yield the zero config")
		}
	})
}

func TestPropDevThroughputJobTimeout(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		tj := propDevThroughputJobGen().Draw(t, "job")
		got := throughputJobTimeout(&pb.AgentJob{ThroughputTest: tj})
		cfg := throughputJobConfig(tj)
		// uint32 seconds plus uint32 milliseconds cannot overflow a Duration.
		if got <= 0 || got != cfg.connectTimeout+cfg.duration+throughputSlack || got < cfg.duration || got < cfg.connectTimeout {
			t.Fatalf("throughputJobTimeout(%v) = %v", tj, got)
		}
		if valid := throughputDurationValid(cfg.duration); valid != (cfg.duration <= throughputMaxDurationSeconds*time.Second) {
			t.Fatalf("throughputDurationValid(%v) = %v", cfg.duration, valid)
		}
		// Raising the requested duration never shortens the deadline.
		if tj.DurationSeconds < ^uint32(0) && tj.DurationSeconds != 0 {
			longer := proto.Clone(tj).(*pb.ThroughputTestJob)
			longer.DurationSeconds++
			if throughputJobTimeout(&pb.AgentJob{ThroughputTest: longer}) <= got {
				t.Fatalf("timeout not monotone in duration for %v", tj)
			}
		}
	})
}

func TestPropDevIperf3Args(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		cfg := throughputJobConfig(propDevThroughputJobGen().Draw(t, "job"))
		args := iperf3Args(cfg)
		flag := func(name string) (string, bool) {
			i := slices.Index(args, name)
			if i < 0 || i+1 >= len(args) {
				return "", false
			}
			return args[i+1], true
		}
		if v, ok := flag("-c"); !ok || v != cfg.target || args[0] != "-c" {
			t.Fatalf("target misplaced in %q", args)
		}
		if v, _ := flag("-p"); v != strconv.FormatUint(uint64(cfg.port), 10) {
			t.Fatalf("port flag %q in %q", v, args)
		}
		if v, _ := flag("-t"); v != strconv.Itoa(int(cfg.duration.Seconds())) {
			t.Fatalf("duration flag %q in %q", v, args)
		}
		if v, _ := flag("-P"); v != strconv.FormatUint(uint64(cfg.streams), 10) {
			t.Fatalf("streams flag %q in %q", v, args)
		}
		if v, _ := flag("--connect-timeout"); v != strconv.FormatInt(cfg.connectTimeout.Milliseconds(), 10) {
			t.Fatalf("connect timeout flag %q in %q", v, args)
		}
		if !slices.Contains(args, "-J") {
			t.Fatalf("JSON output flag missing from %q", args)
		}
		udp := cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP
		if slices.Contains(args, "-u") != udp {
			t.Fatalf("-u presence wrong for protocol %v: %q", cfg.protocol, args)
		}
		if v, ok := flag("-b"); ok != udp || udp && v != strconv.FormatUint(uint64(cfg.bandwidthMbps), 10)+"M" {
			t.Fatalf("bandwidth flag %q for protocol %v: %q", v, cfg.protocol, args)
		}
		if slices.Contains(args, "-R") != (cfg.direction == pb.ThroughputDirection_THROUGHPUT_DIRECTION_DOWNLOAD) {
			t.Fatalf("-R presence wrong for direction %v: %q", cfg.direction, args)
		}
	})
}

func TestPropDevBoundedBuffer(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		limit := rapid.IntRange(-4, 64).Draw(t, "limit")
		chunks := rapid.SliceOfN(rapid.SliceOfN(rapid.Byte(), 0, 32), 0, 8).Draw(t, "chunks")
		b := &boundedBuffer{limit: limit}
		var all []byte
		for _, c := range chunks {
			n, err := b.Write(c)
			if n != len(c) || err != nil {
				t.Fatalf("Write(%d bytes) = (%d, %v): must report a full write", len(c), n, err)
			}
			all = append(all, c...)
		}
		want := all[:min(len(all), max(limit, 0))]
		if !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("retained %x, want prefix %x", b.Bytes(), want)
		}
	})
}

func TestPropDevThroughputMbps(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		bytesRead := rapid.Int64Range(0, 1<<62).Draw(t, "bytes")
		elapsed := time.Duration(rapid.Int64Range(1, int64(time.Hour)).Draw(t, "elapsedNs"))
		got := throughputMbps(bytesRead, elapsed)
		if got < 0 || got != got || got > 1e300 {
			t.Fatalf("throughputMbps(%d, %v) = %v", bytesRead, elapsed, got)
		}
		if bytesRead == 0 && got != 0 {
			t.Fatalf("zero bytes measured %v Mbps", got)
		}
		// Monotone: more bytes in the same time, or the same bytes in more
		// time, never reads faster.
		more := bytesRead + rapid.Int64Range(0, 1<<20).Draw(t, "more")
		if throughputMbps(more, elapsed) < got {
			t.Fatalf("more bytes measured slower")
		}
		if throughputMbps(bytesRead, elapsed+time.Duration(rapid.Int64Range(0, int64(time.Second)).Draw(t, "slower"))) > got {
			t.Fatalf("longer elapsed measured faster")
		}
		// One second of N bytes is exactly 8N bits per second.
		if n := rapid.Int64Range(0, 1<<40).Draw(t, "n"); throughputMbps(n, time.Second) != float64(n)*8/1e6 {
			t.Fatalf("throughputMbps(%d, 1s) = %v", n, throughputMbps(n, time.Second))
		}
	})
}

func TestPropDevApplyIperf3End(t *testing.T) {
	t.Parallel()
	bps := rapid.OneOf(rapid.Just(0.0), rapid.Float64Range(0, 1e10))
	rapid.Check(t, func(t *rapid.T) {
		cfg := throughputJobConfig(propDevThroughputJobGen().Draw(t, "job"))
		end := &iperf3End{}
		end.Sum.BitsPerSecond = bps.Draw(t, "sum")
		end.Sum.JitterMs = rapid.Float64Range(0, 100).Draw(t, "jitter")
		end.Sum.LostPercent = rapid.Float64Range(0, 100).Draw(t, "lost")
		end.SumReceived.BitsPerSecond = bps.Draw(t, "received")
		end.SumSent.BitsPerSecond = bps.Draw(t, "sent")
		end.SumSent.Retransmits = rapid.Float64Range(0, 1000).Draw(t, "sumRetransmits")
		streams := rapid.SliceOfN(rapid.Float64Range(0, 1000), 0, 4).Draw(t, "streams")
		for _, r := range streams {
			end.Streams = append(end.Streams, struct {
				Sender struct {
					Retransmits float64 `json:"retransmits"`
				} `json:"sender"`
			}{})
			end.Streams[len(end.Streams)-1].Sender.Retransmits = r
		}
		result := &pb.ThroughputTestResult{}
		applyIperf3End(end, cfg, result)

		if cfg.protocol == pb.ThroughputProtocol_THROUGHPUT_PROTOCOL_UDP {
			if result.JitterMs != end.Sum.JitterMs || result.LossPercent != end.Sum.LostPercent || result.Retransmits != 0 {
				t.Fatalf("UDP result %+v from %+v", result, end)
			}
		} else {
			want := end.SumSent.Retransmits
			if len(streams) > 0 {
				want = 0
				for _, r := range streams {
					want += r
				}
			}
			if result.Retransmits != want || result.JitterMs != 0 || result.LossPercent != 0 {
				t.Fatalf("TCP result %+v, want retransmits %v", result, want)
			}
		}
		directional := end.SumReceived.BitsPerSecond
		if cfg.direction == pb.ThroughputDirection_THROUGHPUT_DIRECTION_UPLOAD {
			directional = end.SumSent.BitsPerSecond
		}
		want := cmp.Or(directional, end.Sum.BitsPerSecond) / 1e6
		if result.ThroughputMbps != want || result.ThroughputMbps < 0 {
			t.Fatalf("throughput %v, want %v", result.ThroughputMbps, want)
		}
	})
}

func TestPropDevClassifyThroughputDialError(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		port := rapid.IntRange(1, 65535).Draw(t, "port")
		addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, rapid.Byte().Draw(t, "host")), Port: port}
		var inner error
		kind := rapid.IntRange(0, 2).Draw(t, "kind")
		switch kind {
		case 0:
			inner = os.NewSyscallError("connect", syscall.ECONNREFUSED)
		case 1:
			inner = propDevTimeoutError{}
		default:
			inner = errors.New(rapid.String().Draw(t, "msg"))
		}
		var err error = &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: inner}
		if rapid.Bool().Draw(t, "wrapped") {
			err = fmt.Errorf("dial: %w", err)
		}
		got := classifyThroughputDialError(err)
		if !errors.Is(got, err) {
			t.Fatalf("classified error %v no longer wraps %v", got, err)
		}
		switch kind {
		case 0:
			if !strings.HasPrefix(got.Error(), "connection refused") {
				t.Fatalf("refused dial classified as %q", got)
			}
		case 1:
			if !strings.Contains(got.Error(), addr.String()) || !strings.Contains(got.Error(), "timed out") {
				t.Fatalf("timeout classified as %q, want target %s", got, addr)
			}
		default:
			if got != err {
				t.Fatalf("unrecognized error rewritten: %v", got)
			}
		}
		if dialTarget(errors.New("plain")) != "target" {
			t.Fatalf("dialTarget without an OpError must fall back")
		}
	})
}

// propDevTimeoutError is a net.Error that reports a timeout.
type propDevTimeoutError struct{}

func (propDevTimeoutError) Error() string   { return "i/o timeout" }
func (propDevTimeoutError) Timeout() bool   { return true }
func (propDevTimeoutError) Temporary() bool { return true }

// propDevReceiveMonitoring takes the monitoring_check result an executor
// already enqueued. Enqueue is synchronous, so no wait is needed.
func propDevReceiveMonitoring(t *rapid.T, out *resultQueue) *pb.MonitoringCheck {
	select {
	case queued := <-out.items:
		out.ack(queued)
		if queued.event != "monitoring_check" {
			t.Fatalf("event = %q, want monitoring_check", queued.event)
		}
		msg := &pb.MonitoringCheck{}
		if err := proto.Unmarshal(queued.protoPayload, msg); err != nil {
			t.Fatalf("unmarshal monitoring_check: %v", err)
		}
		return msg
	default:
		t.Fatalf("no monitoring_check result was enqueued")
		return nil
	}
}
