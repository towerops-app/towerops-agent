// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
	"pgregory.net/rapid"
)

// Shorten real deadlines so stalled-peer tests exercise socket timeouts
// without waiting for the production timeout.
type boundedMikrotikConn struct {
	net.Conn
	deadline time.Time
	err      error
}

func (c *boundedMikrotikConn) SetWriteDeadline(deadline time.Time) error {
	c.deadline = deadline
	if c.err != nil {
		return c.err
	}
	return c.Conn.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
}

func TestMikrotikCommandWriteTimeout(t *testing.T) {
	for _, command := range []string{"/login", "/system/resource/print"} {
		t.Run(command, func(t *testing.T) {
			conn, peer := net.Pipe()
			t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
			bounded := &boundedMikrotikConn{Conn: conn}
			client := &mikrotikClient{conn: bounded}
			start := time.Now()
			done := make(chan error, 1)
			go func() { _, err := client.execute(command, nil); done <- err }()
			select {
			case err := <-done:
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Fatalf("execute error = %v, want socket timeout", err)
				}
				if delay := bounded.deadline.Sub(start); delay <= 0 || delay > 31*time.Second {
					t.Fatalf("write deadline = %v after start, want bounded command deadline", delay)
				}
			case <-time.After(time.Second):
				t.Fatal("command write did not time out")
			}
		})
	}
}

func TestMikrotikCommandWriteDeadlineFailure(t *testing.T) {
	conn, peer := net.Pipe()
	defer func() { _ = conn.Close(); _ = peer.Close() }()
	want := errors.New("deadline unsupported")
	client := &mikrotikClient{conn: &boundedMikrotikConn{Conn: conn, err: want}}
	done := make(chan error, 1)
	go func() { _, err := client.execute("/login", nil); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Fatalf("execute error = %v, want deadline failure", err)
		}
	case <-time.After(time.Second):
		t.Fatal("execute wrote after deadline setup failed")
	}
}

func TestMikrotikCloseKeepsShortWriteDeadline(t *testing.T) {
	conn, peer := net.Pipe()
	defer func() { _ = conn.Close(); _ = peer.Close() }()
	bounded := &boundedMikrotikConn{Conn: conn}
	client := &mikrotikClient{conn: bounded}
	start := time.Now()
	if err := client.close(); err != nil {
		t.Fatal(err)
	}
	if delay := bounded.deadline.Sub(start); delay <= 0 || delay > 3*time.Second {
		t.Fatalf("close write deadline = %v after start, want short shutdown deadline", delay)
	}
}

type nopCloser struct {
	readWriter io.ReadWriter
}

func (n *nopCloser) Read(p []byte) (int, error)  { return n.readWriter.Read(p) }
func (n *nopCloser) Write(p []byte) (int, error) { return n.readWriter.Write(p) }
func (n *nopCloser) Close() error                { return nil }

type shortWriter struct {
	bytes.Buffer
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return w.Buffer.Write(p)
}

func (w *shortWriter) Close() error { return nil }

func TestEncodeLength(t *testing.T) {
	tests := []struct {
		n    int
		want []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{127, []byte{0x7F}},
		{128, []byte{0x80, 0x80}},
		{255, []byte{0x80, 0xFF}},
		{256, []byte{0x81, 0x00}},
		{16383, []byte{0xBF, 0xFF}},
		{16384, []byte{0xC0, 0x40, 0x00}},
		{2097151, []byte{0xDF, 0xFF, 0xFF}},
		{2097152, []byte{0xE0, 0x20, 0x00, 0x00}},
		{268435456, []byte{0xF0, 0x10, 0x00, 0x00, 0x00}},
	}
	for _, tt := range tests {
		got := encodeLength(tt.n)
		if len(got) != len(tt.want) {
			t.Errorf("encodeLength(%d) = %v, want %v", tt.n, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("encodeLength(%d) = %v, want %v", tt.n, got, tt.want)
				break
			}
		}
	}
}

// TestExecuteWordsRejectsEmptyCommandAndWords: a zero-length word is the
// end-of-sentence marker on the wire, so an empty command or an empty word
// would end the sentence early and make the next command on the connection
// read the stale reply. Both must be rejected before anything is written.
func TestExecuteWordsRejectsEmptyCommandAndWords(t *testing.T) {
	var buf bytes.Buffer
	client := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	tests := []struct {
		words []string
		want  string
	}{
		{words: []string{""}, want: "empty RouterOS command"},
		{words: []string{"/system/resource/print", ""}, want: "empty RouterOS API word at index 1"},
		{words: []string{"/queue/simple/print", "=stats=", ""}, want: "empty RouterOS API word at index 2"},
	}
	for _, test := range tests {
		_, err := client.executeWords(test.words)
		if err == nil || err.Error() != test.want {
			t.Errorf("executeWords(%q) error = %v, want %q", test.words, err, test.want)
		}
	}
	if _, err := client.execute("", nil); err == nil {
		t.Error("execute with an empty command must be rejected")
	}
	if buf.Len() != 0 {
		t.Errorf("rejected sentences wrote %d bytes", buf.Len())
	}
}

func TestWriteSentenceHandlesShortWrites(t *testing.T) {
	conn := &shortWriter{}
	client := &mikrotikClient{conn: conn}
	if err := client.writeSentence([]string{"/system/resource/print"}); err != nil {
		t.Fatalf("writeSentence: %v", err)
	}
	want := append(encodeLength(len("/system/resource/print")), "/system/resource/print"...)
	want = append(want, 0)
	if !bytes.Equal(conn.Bytes(), want) {
		t.Fatalf("written bytes = %x, want %x", conn.Bytes(), want)
	}
}

func TestReadSentenceRejectsTooManyWords(t *testing.T) {
	var encoded bytes.Buffer
	for range maxMikrotikWords + 1 {
		encoded.WriteByte(1)
		encoded.WriteByte('x')
	}
	encoded.WriteByte(0)

	client := &mikrotikClient{conn: &nopCloser{readWriter: &encoded}}
	_, err := client.readSentence()
	if err == nil || !strings.Contains(err.Error(), "exceeds 10000 words") {
		t.Fatalf("readSentence error = %v, want word limit", err)
	}
}

func TestReadSentenceRejectsExactlyWordLimitWithoutTerminator(t *testing.T) {
	var encoded bytes.Buffer
	for range maxMikrotikWords {
		encoded.WriteByte(1)
		encoded.WriteByte('x')
	}
	// The terminator belongs to an additional sentence once the word budget
	// has been exhausted; it must not make the over-budget sentence valid.
	encoded.WriteByte(0)

	client := &mikrotikClient{conn: &nopCloser{readWriter: &encoded}}
	_, err := client.readSentenceWords()
	want := fmt.Sprintf("sentence exceeds %d words", maxMikrotikWords)
	if err == nil || err.Error() != want {
		t.Fatalf("readSentenceWords error = %v, want %q", err, want)
	}
}

func TestMikrotikMalformedTextRemainsDeliverable(t *testing.T) {
	for _, words := range [][]string{
		{"!re", "=comment=bad\xfftext", "=bad\xffkey=value"},
		{"!trap", "=message=bad\xfferror"},
	} {
		t.Run(words[0], func(t *testing.T) {
			var stream bytes.Buffer
			stream.Write(encodeSentence(words))
			stream.Write(encodeSentence([]string{"!done"}))
			originalDial := mikrotikDial
			mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
				return &mikrotikClient{conn: &nopCloser{readWriter: &stream}}, nil
			}
			t.Cleanup(func() { mikrotikDial = originalDial })
			out := testQueue()
			executeMikrotikJob(context.Background(), &pb.AgentJob{
				JobId: "utf8", MikrotikDevice: &pb.MikrotikDevice{Ip: "192.0.2.1"},
				MikrotikCommands: []*pb.MikrotikCommand{{Command: "/interface/print"}},
			}, out)
			select {
			case queued := <-out.items:
				result := decodeQueuedResult[*pb.MikrotikResult](t, queued)
				if words[0] == "!re" {
					if len(result.Sentences) != 1 || result.Sentences[0].Attributes["comment"] != "bad\uFFFDtext" ||
						result.Sentences[0].Attributes["bad\uFFFDkey"] != "value" {
						t.Fatalf("unexpected sanitized attributes: %v", result.Sentences)
					}
				} else if len(result.CommandFailures) != 1 || result.CommandFailures[0].Message != "bad\uFFFDerror" {
					t.Fatalf("unexpected command failures: %v", result.CommandFailures)
				}
			default:
				t.Fatal("device text made the result undeliverable")
			}
		})
	}
}

func TestMikrotikEmptyTrapMessageIsFailure(t *testing.T) {
	stream := bytes.NewBuffer(append(encodeSentence([]string{"!trap", "=message="}), encodeSentence([]string{"!done"})...))
	client := &mikrotikClient{conn: &nopCloser{readWriter: stream}}
	response, err := client.readResponse()
	if err != nil {
		t.Fatal(err)
	}
	if response.err == "" {
		t.Fatal("RouterOS !trap with an empty message was treated as success")
	}
}

func TestMikrotikMalformedErrorRemainsDeliverable(t *testing.T) {
	if _, err := proto.Marshal(mikrotikError(&pb.AgentJob{}, "bad\xfferror", 1)); err != nil {
		t.Fatalf("device error is not deliverable: %v", err)
	}
}

// advancingMikrotikConn simulates each response sentence arriving 20 seconds
// later. It honors the installed deadline without wall-clock sleeps.
type advancingMikrotikConn struct {
	net.Conn
	sentences [][]byte
	now       time.Time
	deadline  time.Time
	reading   *bytes.Reader
}

func (c *advancingMikrotikConn) SetReadDeadline(deadline time.Time) error {
	c.deadline = c.now.Add(time.Until(deadline))
	return nil
}

func (c *advancingMikrotikConn) Read(p []byte) (int, error) {
	if c.reading == nil || c.reading.Len() == 0 {
		if len(c.sentences) == 0 {
			return 0, io.EOF
		}
		c.now = c.now.Add(20 * time.Second)
		if !c.deadline.IsZero() && c.now.After(c.deadline) {
			return 0, context.DeadlineExceeded
		}
		c.reading = bytes.NewReader(c.sentences[0])
		c.sentences = c.sentences[1:]
	}
	return c.reading.Read(p)
}

func TestMikrotikResponseCannotExtendReadBudget(t *testing.T) {
	conn := &advancingMikrotikConn{
		now: time.Now(),
		sentences: [][]byte{
			encodeSentence([]string{"!re", "=name=one"}),
			encodeSentence([]string{"!re", "=name=two"}),
			encodeSentence([]string{"!done"}),
		},
	}
	client := &mikrotikClient{conn: conn}
	if _, err := client.readResponse(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("readResponse error = %v, want timeout within one response budget", err)
	}
}

func TestParseMikrotikAttrs(t *testing.T) {
	tests := []struct {
		name  string
		words []string
		want  map[string]string
	}{
		{"empty", nil, map[string]string{}},
		{"single", []string{"=name=MyRouter"}, map[string]string{"name": "MyRouter"}},
		{"multiple", []string{"=name=MyRouter", "=model=RB450Gx4"}, map[string]string{"name": "MyRouter", "model": "RB450Gx4"}},
		{"equals in value", []string{"=comment=a=b=c"}, map[string]string{"comment": "a=b=c"}},
		{"ignores non-attr", []string{"!re", "=name=test"}, map[string]string{"name": "test"}},
		{"empty value", []string{"=disabled="}, map[string]string{"disabled": ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseMikrotikAttrs(tt.words)
			if len(got) != len(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
				return
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("key %q: got %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

// encodeSentence encodes a list of words into RouterOS binary format.
// readSentence reads one sentence under a fresh read deadline. Tests use it
// to play the device side and to decode what the agent wrote.
func (c *mikrotikClient) readSentence() ([]string, error) {
	if err := c.setReadDeadline(); err != nil {
		return nil, err
	}
	return c.readSentenceWords()
}

func encodeSentence(words []string) []byte {
	var buf []byte
	for _, w := range words {
		buf = append(buf, encodeLength(len(w))...)
		buf = append(buf, w...)
	}
	buf = append(buf, 0) // empty word terminates sentence
	return buf
}

func TestReadLength(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want int
	}{
		{"1-byte (0)", []byte{0x00}, 0},
		{"1-byte (5)", []byte{0x05}, 5},
		{"1-byte (127)", []byte{0x7F}, 127},
		{"2-byte (128)", []byte{0x80, 0x80}, 128},
		{"2-byte (16383)", []byte{0xBF, 0xFF}, 16383},
		{"3-byte (16384)", []byte{0xC0, 0x40, 0x00}, 16384},
		{"3-byte (2097151)", []byte{0xDF, 0xFF, 0xFF}, 2097151},
		{"4-byte (2097152)", []byte{0xE0, 0x20, 0x00, 0x00}, 2097152},
		{"5-byte", []byte{0xF0, 0x10, 0x00, 0x00, 0x00}, 0x10000000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(tt.data)}}
			got, err := c.readLength()
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestReadLengthRejectsReservedControlBytes(t *testing.T) {
	for control := 0xf8; control <= 0xff; control++ {
		t.Run(fmt.Sprintf("%02x", control), func(t *testing.T) {
			// These trailing bytes would be consumed as a length by the old
			// parser. A control byte must fail before interpreting any of them.
			buf := bytes.NewBuffer([]byte{byte(control), 0, 0, 0, 5})
			client := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
			_, err := client.readLength()
			if err == nil || !strings.Contains(err.Error(), "control byte") {
				t.Fatalf("readLength error = %v, want unsupported control byte", err)
			}
			if buf.Len() != 4 {
				t.Fatalf("remaining bytes = %d, want 4", buf.Len())
			}
		})
	}
}

func TestReadWord(t *testing.T) {
	t.Run("normal word", func(t *testing.T) {
		word := "!done"
		var buf bytes.Buffer
		buf.Write(encodeLength(len(word)))
		buf.WriteString(word)
		c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
		got, err := c.readWord()
		if err != nil {
			t.Fatal(err)
		}
		if got != word {
			t.Errorf("got %q, want %q", got, word)
		}
	})

	t.Run("empty word", func(t *testing.T) {
		buf := bytes.NewBuffer([]byte{0x00})
		c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
		got, err := c.readWord()
		if err != nil {
			t.Fatal(err)
		}
		if got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})
}

func TestReadSentence(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(encodeSentence([]string{"!re", "=name=eth0", "=type=ether"}))
	c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	words, err := c.readSentence()
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 3 {
		t.Fatalf("got %d words, want 3", len(words))
	}
	if words[0] != "!re" || words[1] != "=name=eth0" || words[2] != "=type=ether" {
		t.Errorf("unexpected words: %v", words)
	}
}

func TestReadResponse(t *testing.T) {
	tests := []struct {
		name         string
		sentences    [][]string
		wantCount    int
		wantErr      string
		wantFatalErr bool
	}{
		{
			name:      "done only",
			sentences: [][]string{{"!done"}},
			wantCount: 0,
		},
		{
			name:      "done with attrs",
			sentences: [][]string{{"!done", "=ret=ok"}},
			wantCount: 1,
		},
		{
			name:      "re + done",
			sentences: [][]string{{"!re", "=name=eth0"}, {"!re", "=name=eth1"}, {"!done"}},
			wantCount: 2,
		},
		{
			name:      "trap + done",
			sentences: [][]string{{"!trap", "=message=no such command"}, {"!done"}},
			wantErr:   "no such command",
			wantCount: 0,
		},
		{
			name:      "trap without message + done",
			sentences: [][]string{{"!trap"}, {"!done"}},
			wantErr:   "unknown error",
			wantCount: 0,
		},
		{
			name:         "fatal",
			sentences:    [][]string{{"!fatal", "=message=connection reset"}},
			wantFatalErr: true,
		},
		{
			name:         "fatal without message",
			sentences:    [][]string{{"!fatal"}},
			wantFatalErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			for _, s := range tt.sentences {
				buf.Write(encodeSentence(s))
			}
			c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
			resp, err := c.readResponse()
			if tt.wantFatalErr {
				if err == nil {
					t.Error("expected fatal error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.sentences) != tt.wantCount {
				t.Errorf("got %d sentences, want %d", len(resp.sentences), tt.wantCount)
			}
			if resp.err != tt.wantErr {
				t.Errorf("err: got %q, want %q", resp.err, tt.wantErr)
			}
		})
	}
}

func TestWriteSentence(t *testing.T) {
	var buf bytes.Buffer
	c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	words := []string{"/interface/print", "=detail="}
	if err := c.writeSentence(words); err != nil {
		t.Fatal(err)
	}

	// Read it back
	c2 := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	got, err := c2.readSentence()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(words) {
		t.Fatalf("got %d words, want %d", len(got), len(words))
	}
	for i, w := range words {
		if got[i] != w {
			t.Errorf("word[%d]: got %q, want %q", i, got[i], w)
		}
	}
}

func TestExecute(t *testing.T) {
	// Use io.Pipe to simulate a full-duplex connection
	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	conn := &readWriteCloser{r: clientR, w: clientW}
	c := &mikrotikClient{conn: conn}

	// Server goroutine: read command, write response
	go func() {
		defer func() { _ = serverW.Close() }()
		sc := &mikrotikClient{conn: &readWriteCloser{r: serverR, w: serverW}}
		// Read the command sentence
		_, _ = sc.readSentence()
		// Write !done response
		_ = sc.writeSentence([]string{"!done", "=ret=ok"})
	}()

	resp, err := c.execute("/system/identity/print", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.err != "" {
		t.Errorf("unexpected error: %s", resp.err)
	}
	if len(resp.sentences) != 1 {
		t.Fatalf("got %d sentences, want 1", len(resp.sentences))
	}
	if resp.sentences[0].attributes["ret"] != "ok" {
		t.Errorf("got ret=%q, want %q", resp.sentences[0].attributes["ret"], "ok")
	}
}

func TestExecuteWithArgs(t *testing.T) {
	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	conn := &readWriteCloser{r: clientR, w: clientW}
	c := &mikrotikClient{conn: conn}

	var receivedWords []string
	go func() {
		defer func() { _ = serverW.Close() }()
		sc := &mikrotikClient{conn: &readWriteCloser{r: serverR, w: serverW}}
		receivedWords, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!done"})
	}()

	args := map[string]string{
		"name":      "admin",
		"?type":     "ether",
		".proplist": "name,type",
	}
	_, err := c.execute("/interface/print", args)
	if err != nil {
		t.Fatal(err)
	}

	// Verify command word
	if len(receivedWords) == 0 || receivedWords[0] != "/interface/print" {
		t.Errorf("expected command /interface/print, got: %v", receivedWords)
	}

	// Query words use k=v; command attributes (including .proplist) use =k=v.
	wordSet := make(map[string]bool)
	for _, w := range receivedWords[1:] {
		wordSet[w] = true
	}
	if !wordSet["=name=admin"] {
		t.Error("expected =name=admin in words")
	}
	if !wordSet["?type=ether"] {
		t.Error("expected ?type=ether in words")
	}
	if !wordSet["=.proplist=name,type"] {
		t.Error("expected =.proplist=name,type in words")
	}
}

type quitBlockingConn struct {
	bytes.Buffer
	closed chan struct{}
	once   sync.Once
}

func (c *quitBlockingConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *quitBlockingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestMikrotikCloseDoesNotWaitForResponse(t *testing.T) {
	conn := &quitBlockingConn{closed: make(chan struct{})}
	client := &mikrotikClient{conn: conn}
	done := make(chan error, 1)

	go func() {
		done <- client.close()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(time.Second):
		_ = conn.Close()
		t.Fatalf("close waited for a /quit response (close error: %v)", <-done)
	}

	select {
	case <-conn.closed:
	default:
		t.Fatal("connection was not closed")
	}

	want := encodeSentence([]string{"/quit"})
	if !bytes.Equal(conn.Bytes(), want) {
		t.Fatalf("written bytes = %x, want /quit sentence %x", conn.Bytes(), want)
	}
}

func TestMikrotikConnect(t *testing.T) {
	// Start a test TCP server that speaks mikrotik binary protocol
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		sc := &mikrotikClient{conn: conn}
		// Read the /login command
		_, _ = sc.readSentence()
		// Respond with !done (login success)
		_ = sc.writeSentence([]string{"!done"})
		// Read the /quit command on close
		_, _ = sc.readSentence()
		// Respond with !fatal to close
		_ = sc.writeSentence([]string{"!fatal"})
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var portNum uint32
	_, _ = fmt.Sscanf(port, "%d", &portNum)

	client, err := mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "pass", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = client.close()
}

func TestMikrotikConnectLegacyChallengeResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	const challenge = "0102030405060708090a0b0c0d0e0f10"
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		server := &mikrotikClient{conn: conn}

		first, readErr := server.readSentence()
		if readErr != nil {
			serverErr <- readErr
			return
		}
		if len(first) == 0 || first[0] != "/login" {
			serverErr <- fmt.Errorf("first sentence = %v, want /login", first)
			return
		}
		if writeErr := server.writeSentence([]string{"!done", "=ret=" + challenge}); writeErr != nil {
			serverErr <- writeErr
			return
		}

		second, readErr := server.readSentence()
		if readErr != nil {
			serverErr <- readErr
			return
		}
		if !slices.Contains(second, "=name=admin") ||
			!slices.Contains(second, "=response=0023629d4ccf8e764cfa013f317c0ab95f") {
			serverErr <- fmt.Errorf("challenge response sentence = %v", second)
			return
		}
		if writeErr := server.writeSentence([]string{"!done"}); writeErr != nil {
			serverErr <- writeErr
			return
		}
		_, _ = server.readSentence()
		serverErr <- nil
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var portNum uint32
	_, _ = fmt.Sscanf(port, "%d", &portNum)
	client, err := mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "pass", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = client.close()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestLegacyMikrotikLoginResponseRejectsMalformedChallenge(t *testing.T) {
	if _, err := legacyMikrotikLoginResponse("pass", "not-hex"); err == nil {
		t.Fatal("malformed legacy challenge was accepted")
	}
	if challenge := mikrotikLoginChallenge(&mikrotikResponse{}); challenge != "" {
		t.Fatalf("empty login response returned challenge %q", challenge)
	}
}

func TestMikrotikConnectLegacyChallengeErrors(t *testing.T) {
	for _, test := range []struct {
		name      string
		challenge string
		wantError string
	}{
		{name: "malformed challenge", challenge: "not-hex", wantError: "auth challenge: invalid challenge"},
		{name: "closed challenge response", challenge: "0102030405060708090a0b0c0d0e0f10", wantError: "auth challenge:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()

			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				server := &mikrotikClient{conn: conn}
				_, _ = server.readSentence()
				_ = server.writeSentence([]string{"!done", "=ret=" + test.challenge})
				if test.challenge != "not-hex" {
					_, _ = server.readSentence()
				}
			}()

			_, port, _ := net.SplitHostPort(ln.Addr().String())
			var portNum uint32
			_, _ = fmt.Sscanf(port, "%d", &portNum)
			_, err = mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "pass", false)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("connect error = %v, want containing %q", err, test.wantError)
			}
			<-serverDone
		})
	}
}

func TestMikrotikConnectAuthError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		sc := &mikrotikClient{conn: conn}
		_, _ = sc.readSentence()
		// Respond with trap error + done
		_ = sc.writeSentence([]string{"!trap", "=message=invalid user"})
		_ = sc.writeSentence([]string{"!done"})
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var portNum uint32
	_, _ = fmt.Sscanf(port, "%d", &portNum)

	_, err = mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "wrong", false)
	if err == nil {
		t.Error("expected auth error")
	}
}

func TestMikrotikConnectFatalError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		sc := &mikrotikClient{conn: conn}
		_, _ = sc.readSentence()
		// Respond with fatal error
		_ = sc.writeSentence([]string{"!fatal", "=message=connection reset"})
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var portNum uint32
	_, _ = fmt.Sscanf(port, "%d", &portNum)

	_, err = mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "pass", false)
	if err == nil {
		t.Error("expected fatal error")
	}
}

func TestMikrotikConnectRefused(t *testing.T) {
	// Connect to a port with nothing listening
	_, err := mikrotikConnect(context.Background(), "127.0.0.1", 1, "admin", "pass", false)
	if err == nil {
		t.Error("expected connection refused")
	}
}

func TestMikrotikConnectSSL(t *testing.T) {
	// SSL connect to a port with nothing listening - tests the TLS dialer path
	_, err := mikrotikConnect(context.Background(), "127.0.0.1", 1, "admin", "pass", true)
	if err == nil {
		t.Error("expected connection error with SSL")
	}
}

func TestMikrotikOpenTLSWithoutPeerCertificateFailsWithoutPanic(t *testing.T) {
	rawConn, peer := net.Pipe()
	t.Cleanup(func() { _ = rawConn.Close() })
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{ServerName: "router.test", MinVersion: tls.VersionTLS12})
	client := &mikrotikClient{conn: tlsConn}

	err := client.open(context.Background(), "192.0.2.1:8729", "admin")
	if err == nil || !strings.Contains(err.Error(), "auth:") {
		t.Fatalf("open error = %v, want a login transport failure", err)
	}
}

func TestMikrotikConnectSSLWithServer(t *testing.T) {
	// Generate a self-signed cert at runtime
	cert := generateTestCert(t)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	origStore := globalHostKeys
	t.Cleanup(func() { globalHostKeys = origStore })
	globalHostKeys = newHostKeyStore(filepath.Join(t.TempDir(), "hosts.json"))

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		sc := &mikrotikClient{conn: conn}
		_, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!done"})
		_, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!fatal"})
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var portNum uint32
	_, _ = fmt.Sscanf(port, "%d", &portNum)

	client, err := mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "pass", true)
	if err != nil {
		t.Fatalf("expected TLS connection to succeed: %v", err)
	}
	_ = client.close()
}

func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert
}

func TestReadResponseEmptySentence(t *testing.T) {
	// An empty sentence (just the terminator byte) should be skipped
	var buf bytes.Buffer
	buf.WriteByte(0) // empty sentence
	buf.Write(encodeSentence([]string{"!done"}))
	c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	resp, err := c.readResponse()
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.sentences) != 0 {
		t.Errorf("expected 0 sentences, got %d", len(resp.sentences))
	}
}

func TestReadSentenceWithNetConn(t *testing.T) {
	// Test readSentence with a real net.Conn to trigger SetReadDeadline path
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	go func() {
		_, _ = server.Write(encodeSentence([]string{"!done"}))
	}()

	c := &mikrotikClient{conn: client}
	words, err := c.readSentence()
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 1 || words[0] != "!done" {
		t.Errorf("unexpected words: %v", words)
	}
}

func TestExecuteWriteError(t *testing.T) {
	c := &mikrotikClient{conn: &failWriter{}}
	_, err := c.execute("/test", nil)
	if err == nil {
		t.Error("expected write error")
	}
}

func TestReadWordError(t *testing.T) {
	// Empty buffer causes read error
	buf := bytes.NewBuffer([]byte{0x05}) // length 5, but no data following
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readWord()
	if err == nil {
		t.Error("expected read error for truncated word")
	}
}

func TestReadLengthError(t *testing.T) {
	// Empty buffer causes EOF
	buf := bytes.NewBuffer(nil)
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readLength()
	if err == nil {
		t.Error("expected read error for empty buffer")
	}
}

func TestReadLength2ByteError(t *testing.T) {
	// 2-byte length with truncated second byte
	buf := bytes.NewBuffer([]byte{0x80}) // needs 1 more byte
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readLength()
	if err == nil {
		t.Error("expected error for truncated 2-byte length")
	}
}

func TestReadLength3ByteError(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0xC0}) // needs 2 more bytes
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readLength()
	if err == nil {
		t.Error("expected error for truncated 3-byte length")
	}
}

func TestReadLength4ByteError(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0xE0}) // needs 3 more bytes
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readLength()
	if err == nil {
		t.Error("expected error for truncated 4-byte length")
	}
}

func TestReadLength5ByteError(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0xF0}) // needs 4 more bytes
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readLength()
	if err == nil {
		t.Error("expected error for truncated 5-byte length")
	}
}

func TestReadWordExceedsMaxSize(t *testing.T) {
	oversize := maxMikrotikWordSize + 1
	var buf bytes.Buffer
	buf.Write(encodeLength(oversize))
	// Don't need to write the payload - should reject before reading it
	c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	_, err := c.readWord()
	if err == nil {
		t.Error("expected error for word exceeding max size")
	}
	if !strings.Contains(err.Error(), "exceeds max") {
		t.Errorf("expected 'exceeds max' in error, got: %v", err)
	}
}

func TestReadSentenceError(t *testing.T) {
	// Buffer with valid length byte but truncated word data
	buf := bytes.NewBuffer([]byte{0x03, 'a'}) // length=3 but only 1 byte of data
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readSentence()
	if err == nil {
		t.Error("expected error for truncated sentence")
	}
}

func TestReadResponseReadError(t *testing.T) {
	// Empty buffer causes immediate error
	buf := bytes.NewBuffer(nil)
	c := &mikrotikClient{conn: &nopCloser{readWriter: buf}}
	_, err := c.readResponse()
	if err == nil {
		t.Error("expected error for empty buffer")
	}
}

// failWriter always returns an error on Write.
type failWriter struct{}

func (f *failWriter) Read(p []byte) (int, error)  { return 0, io.EOF }
func (f *failWriter) Write(p []byte) (int, error) { return 0, fmt.Errorf("write failed") }
func (f *failWriter) Close() error                { return nil }

// readWriteCloser combines separate reader and writer into io.ReadWriteCloser.
type readWriteCloser struct {
	r io.Reader
	w io.Writer
}

func (rwc *readWriteCloser) Read(p []byte) (int, error)  { return rwc.r.Read(p) }
func (rwc *readWriteCloser) Write(p []byte) (int, error) { return rwc.w.Write(p) }
func (rwc *readWriteCloser) Close() error {
	if c, ok := rwc.w.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func TestMikrotikConnectSSLTOFUMismatch(t *testing.T) {
	cert := generateTestCert(t)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Pre-populate the host key store with the wrong fingerprint.
	origStore := globalHostKeys
	t.Cleanup(func() { globalHostKeys = origStore })
	globalHostKeys = newHostKeyStore(filepath.Join(t.TempDir(), "hosts.json"))

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var portNum uint32
	_, _ = fmt.Sscanf(port, "%d", &portNum)

	// Pre-register wrong fingerprint so TOFU verification fails
	store := getHostKeyStore()
	store.keys["tls:"+net.JoinHostPort("127.0.0.1", port)] = "wrong_fingerprint"

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Complete TLS handshake so client gets peer certificates
		if tlsConn, ok := conn.(*tls.Conn); ok {
			_ = tlsConn.Handshake()
		}
		time.Sleep(time.Second)
	}()

	_, err = mikrotikConnect(context.Background(), "127.0.0.1", portNum, "admin", "pass", true)
	if err == nil {
		t.Error("expected TOFU verification failure")
	}
	if !strings.Contains(err.Error(), "TOFU verification failed") {
		t.Errorf("expected 'TOFU verification failed' in error, got: %v", err)
	}
}

// hmTReadConn adapts any io.Reader into an io.ReadWriteCloser whose writes are
// discarded, so large synthetic RouterOS streams can be fed lazily.
type hmTReadConn struct {
	r io.Reader
}

func (c *hmTReadConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *hmTReadConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *hmTReadConn) Close() error                { return nil }

// hmTZeroReader is an infinite source of NUL bytes.
type hmTZeroReader struct{}

func (hmTZeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// hmTFillerWord returns readers producing a length prefix followed by n bytes.
func hmTFillerWord(n int) []io.Reader {
	return []io.Reader{
		bytes.NewReader(encodeLength(n)),
		io.LimitReader(hmTZeroReader{}, int64(n)),
	}
}

func TestHmReadResponseTrapWithoutMessage(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(encodeSentence([]string{"!trap", "=category=0"}))
	buf.Write(encodeSentence([]string{"!done"}))
	c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}

	resp, err := c.readResponse()
	if err != nil {
		t.Fatalf("readResponse: %v", err)
	}
	if resp.err != "unknown error" {
		t.Fatalf("expected fallback trap error, got %q", resp.err)
	}
	if len(resp.sentences) != 0 {
		t.Fatalf("expected no data sentences, got %v", resp.sentences)
	}
}

func TestHmReadResponseExceedsMaxBytes(t *testing.T) {
	// Two individually valid words in separate sentences exceed the aggregate
	// response budget.
	const word = 9 << 20
	var readers []io.Reader
	for range 2 {
		readers = append(readers, bytes.NewReader(append(encodeLength(len("!re")), "!re"...)))
		readers = append(readers, hmTFillerWord(word)...)
		readers = append(readers, bytes.NewReader([]byte{0}))
	}
	c := &mikrotikClient{conn: &hmTReadConn{r: io.MultiReader(readers...)}}

	_, err := c.readResponse()
	if err == nil {
		t.Fatal("expected aggregate response size error")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("response exceeds %d bytes", maxMikrotikResponse)) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHmReadResponseExceedsMaxSentences(t *testing.T) {
	// Empty sentences are skipped, so a stream of terminators exhausts the
	// sentence budget without ever producing a !done.
	empties := bytes.Repeat([]byte{0}, maxMikrotikResultSentences+1)
	c := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(empties)}}

	_, err := c.readResponse()
	if err == nil {
		t.Fatal("expected sentence count error")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("response exceeds %d sentences", maxMikrotikResultSentences)) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHmReadResponseDoneAfterExactSentenceBudgetIsOverBudget(t *testing.T) {
	stream := bytes.Repeat([]byte{0}, maxMikrotikResultSentences)
	stream = append(stream, encodeSentence([]string{"!done"})...)
	client := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(stream)}}

	resp, err := client.readResponse()
	if err != nil {
		t.Fatalf("readResponse: %v", err)
	}
	want := fmt.Sprintf("response exceeds %d sentences", maxMikrotikResultSentences)
	if resp.err != want {
		t.Fatalf("response error = %q, want %q", resp.err, want)
	}
}

func TestHmExactWordSentenceAndResponseByteLimitsAreAccepted(t *testing.T) {
	lastWordSize := maxMikrotikResponse - maxMikrotikWordSize - len("!done")
	readers := []io.Reader{bytes.NewReader(append(encodeLength(len("!done")), "!done"...))}
	readers = append(readers, hmTFillerWord(maxMikrotikWordSize)...)
	readers = append(readers, hmTFillerWord(lastWordSize)...)
	readers = append(readers, bytes.NewReader([]byte{0}))
	client := &mikrotikClient{conn: &hmTReadConn{r: io.MultiReader(readers...)}}

	resp, err := client.readResponse()
	if err != nil {
		t.Fatalf("readResponse rejected an exactly in-budget reply: %v", err)
	}
	if resp.err != "" || len(resp.sentences) != 0 {
		t.Fatalf("response = %+v, want a successful empty !done", resp)
	}
}

func TestHmReadResponseAcceptsLargeTableWithinJobBudget(t *testing.T) {
	var stream bytes.Buffer
	for i := range 12000 {
		stream.Write(encodeSentence([]string{"!re", fmt.Sprintf("=index=%d", i)}))
	}
	stream.Write(encodeSentence([]string{"!done"}))
	client := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(stream.Bytes())}}

	resp, err := client.readResponse()
	if err != nil {
		t.Fatalf("readResponse: %v", err)
	}
	if resp.err != "" || len(resp.sentences) != 12000 {
		t.Fatalf("response rows = %d err = %q, want 12000 rows and no error", len(resp.sentences), resp.err)
	}
}

func TestHmReadSentenceExceedsMaxBytes(t *testing.T) {
	const wordSize = 9 << 20
	word := bytes.Repeat([]byte{'x'}, wordSize)
	var buf bytes.Buffer
	buf.Grow(2*(len(encodeLength(wordSize))+wordSize) + 1)
	for range 2 {
		if _, err := buf.Write(encodeLength(wordSize)); err != nil {
			t.Fatal(err)
		}
		if _, err := buf.Write(word); err != nil {
			t.Fatal(err)
		}
	}
	if err := buf.WriteByte(0); err != nil {
		t.Fatal(err)
	}
	client := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
	_, err := client.readSentence()
	if err == nil {
		t.Fatal("sentence accepted individually valid words exceeding the aggregate byte limit")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("%d bytes", maxMikrotikResponse)) {
		t.Fatalf("error = %q, want aggregate byte-limit error", err)
	}
}

func TestHmReadSentenceDeadlineError(t *testing.T) {
	// A closed net.Pipe rejects SetReadDeadline with io.ErrClosedPipe.
	server, client := net.Pipe()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	c := &mikrotikClient{conn: client}
	_, err := c.readSentence()
	if err == nil {
		t.Fatal("expected SetReadDeadline error")
	}
	if !strings.Contains(err.Error(), "set read deadline") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadResponseDeadlineError(t *testing.T) {
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close(); _ = client.Close() })
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	c := &mikrotikClient{conn: client}
	_, err := c.readResponse()
	if !errors.Is(err, io.ErrClosedPipe) || !strings.Contains(err.Error(), "set read deadline") {
		t.Fatalf("readResponse error = %v, want wrapped read-deadline failure", err)
	}
}

func TestHmCheckedMikrotikLength(t *testing.T) {
	got, err := checkedMikrotikLength(0xFFFFFFFF)
	if err != nil {
		t.Fatalf("in-range length rejected: %v", err)
	}
	if got != 0xFFFFFFFF {
		t.Fatalf("got %d, want %d", got, 0xFFFFFFFF)
	}

	maxInt := uint64(^uint(0) >> 1)
	got, err = checkedMikrotikLength(maxInt)
	if err != nil || got != int(maxInt) {
		t.Fatalf("checkedMikrotikLength(maxInt) = %d, %v; want %d, nil", got, err, maxInt)
	}

	if _, err := checkedMikrotikLength(^uint64(0)); err == nil {
		t.Fatal("expected overflow error")
	} else if !strings.Contains(err.Error(), "overflows int") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// hmTBlockingConn blocks reads until Close is called.
type hmTBlockingConn struct {
	closed chan struct{}
	once   sync.Once
}

func (c *hmTBlockingConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *hmTBlockingConn) Write(p []byte) (int, error) { return len(p), nil }

func (c *hmTBlockingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestHmExecuteMikrotikJobClosesConnOnContextCancel(t *testing.T) {
	conn := &hmTBlockingConn{closed: make(chan struct{})}

	origDial := mikrotikDial
	defer func() { mikrotikDial = origDial }()
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		return &mikrotikClient{conn: conn}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Unbuffered and unread: sendResult drops the result once ctx is done.
	out := newResultQueueForAgentBytes(ctx, 1)
	// Reads block forever unless context.AfterFunc closes the connection, so
	// returning at all proves the cancellation hook fired.
	executeMikrotikJob(ctx, &pb.AgentJob{
		JobId:            "m-cancel",
		DeviceId:         "dev-1",
		MikrotikDevice:   &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
		MikrotikCommands: []*pb.MikrotikCommand{{Command: "/interface/print"}},
	}, out)

	select {
	case <-conn.closed:
	default:
		t.Fatal("connection was not closed on context cancellation")
	}
}

func TestHmExecuteMikrotikJobDeliversSentences(t *testing.T) {
	var stream bytes.Buffer
	stream.Write(encodeSentence([]string{"!re", "=name=ether1", "=mtu=1500"}))
	stream.Write(encodeSentence([]string{"!done"}))

	origDial := mikrotikDial
	defer func() { mikrotikDial = origDial }()
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		return &mikrotikClient{conn: &nopCloser{readWriter: &stream}}, nil
	}

	out := newResultQueue(1)
	executeMikrotikJob(context.Background(), &pb.AgentJob{
		JobId:          "m-ok",
		DeviceId:       "dev-1",
		MikrotikDevice: &pb.MikrotikDevice{Ip: "10.0.0.1", Port: 8728},
		MikrotikCommands: []*pb.MikrotikCommand{{
			Command: "/interface/print",
			Args:    map[string]string{"name": "legacy"},
			Words:   []string{"=name=ether1", "?running=true", "?#|", "?disabled=false"},
		}},
	}, out)

	o := <-out.items
	if o.event != "mikrotik_result" {
		t.Fatalf("event = %q, want mikrotik_result", o.event)
	}
	result := decodeQueuedResult[*pb.MikrotikResult](t, o)
	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if len(result.Sentences) != 1 {
		t.Fatalf("expected 1 sentence, got %d", len(result.Sentences))
	}
	if got := result.Sentences[0].Attributes["name"]; got != "ether1" {
		t.Fatalf("expected name=ether1, got %q", got)
	}
	if got := result.Sentences[0].Attributes["mtu"]; got != "1500" {
		t.Fatalf("expected mtu=1500, got %q", got)
	}
	if result.JobId != "m-ok" || result.DeviceId != "dev-1" {
		t.Fatalf("unexpected identity: %+v", result)
	}
	written := &mikrotikClient{conn: &nopCloser{readWriter: &stream}}
	words, err := written.readSentence()
	if err != nil {
		t.Fatal(err)
	}
	wantWords := []string{"/interface/print", "=name=ether1", "?running=true", "?#|", "?disabled=false"}
	if !slices.Equal(words, wantWords) {
		t.Fatalf("command words = %v, want %v", words, wantWords)
	}
}

func TestExecuteMikrotikJobDefaultsAPIPort(t *testing.T) {
	original := mikrotikDial
	defer func() { mikrotikDial = original }()

	for _, test := range []struct {
		name string
		ssl  bool
		port uint32
	}{
		{name: "plaintext", port: 8728},
		{name: "TLS", ssl: true, port: 8729},
	} {
		t.Run(test.name, func(t *testing.T) {
			var gotPort uint32
			mikrotikDial = func(_ context.Context, _ string, port uint32, _, _ string, _ bool) (*mikrotikClient, error) {
				gotPort = port
				return &mikrotikClient{conn: &nopCloser{readWriter: &bytes.Buffer{}}}, nil
			}
			out := newResultQueue(1)
			executeMikrotikJob(context.Background(), &pb.AgentJob{
				JobId:          "default-port",
				MikrotikDevice: &pb.MikrotikDevice{Ip: "192.0.2.1", UseSsl: test.ssl},
			}, out)
			if gotPort != test.port {
				t.Fatalf("dial port = %d, want %d", gotPort, test.port)
			}
			result := decodeQueuedResult[*pb.MikrotikResult](t, <-out.items)
			if result.Error != "" {
				t.Fatalf("unexpected result error: %s", result.Error)
			}
		})
	}
}

func TestMikrotikSentenceWireBytes(t *testing.T) {
	tests := []struct {
		name  string
		attrs map[string]string
		want  int64
	}{
		{name: "empty", want: 2},
		{name: "one attribute", attrs: map[string]string{"key": "value"}, want: 16},
		{name: "multiple attributes", attrs: map[string]string{"a": "bc", "long": "value"}, want: 26},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := mikrotikSentenceWireBytes(test.attrs); got != test.want {
				t.Fatalf("mikrotikSentenceWireBytes(%v) = %d, want %d", test.attrs, got, test.want)
			}
		})
	}
}

func TestExecuteMikrotikJobDeadlineConfiguration(t *testing.T) {
	origDial := mikrotikDial
	t.Cleanup(func() { mikrotikDial = origDial })

	tests := []struct {
		name         string
		deadlineMs   uint32
		wantDeadline bool
	}{
		{name: "zero disables deadline"},
		{name: "positive uses milliseconds", deadlineMs: 10000, wantDeadline: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotDeadline time.Time
			var hasDeadline, called bool
			var dialCtxErr error
			mikrotikDial = func(ctx context.Context, _ string, _ uint32, _, _ string, _ bool) (*mikrotikClient, error) {
				called = true
				gotDeadline, hasDeadline = ctx.Deadline()
				dialCtxErr = ctx.Err()
				return &mikrotikClient{conn: &nopCloser{readWriter: &bytes.Buffer{}}}, nil
			}

			executeMikrotikJob(context.Background(), &pb.AgentJob{
				JobId:          "deadline-configuration",
				DeadlineMs:     test.deadlineMs,
				MikrotikDevice: &pb.MikrotikDevice{Ip: "192.0.2.1", Port: 8728},
			}, newResultQueue(1))

			if !called {
				t.Fatal("MikroTik dial was not called")
			}
			if dialCtxErr != nil {
				t.Fatalf("dial context error = %v, want an active context", dialCtxErr)
			}
			if hasDeadline != test.wantDeadline {
				t.Fatalf("dial context has deadline = %t, want %t", hasDeadline, test.wantDeadline)
			}
			if test.wantDeadline {
				remaining := time.Until(gotDeadline)
				if remaining <= 5*time.Second || remaining > 10*time.Second {
					t.Fatalf("deadline remaining = %v, want approximately 10s", remaining)
				}
			}
		})
	}
}

func TestPropHmEncodeLengthRoundtrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(0, 0x0FFFFFFF).Draw(t, "n")
		enc := encodeLength(n)
		c := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(enc)}}
		got, err := c.readLength()
		if err != nil {
			t.Fatalf("readLength(%#v) for n=%d: %v", enc, n, err)
		}
		if got != n {
			t.Fatalf("roundtrip mismatch: encoded %d as %#v, decoded %d", n, enc, got)
		}
	})
}

func TestPropHmEncodeLengthPrefixFree(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(0, 0x7FFFFFFF).Draw(t, "n")
		enc := encodeLength(n)

		var wantLen int
		var wantMask, wantBits byte
		switch {
		case n < 0x80:
			wantLen, wantMask, wantBits = 1, 0x80, 0x00
		case n < 0x4000:
			wantLen, wantMask, wantBits = 2, 0xC0, 0x80
		case n < 0x200000:
			wantLen, wantMask, wantBits = 3, 0xE0, 0xC0
		case n < 0x10000000:
			wantLen, wantMask, wantBits = 4, 0xF0, 0xE0
		default:
			wantLen, wantMask, wantBits = 5, 0xFF, 0xF0
		}

		if len(enc) != wantLen {
			t.Fatalf("encodeLength(%d) = %#v, want %d bytes", n, enc, wantLen)
		}
		if enc[0]&wantMask != wantBits {
			t.Fatalf("encodeLength(%d) first byte %#x does not match tier bits %#x/%#x", n, enc[0], wantBits, wantMask)
		}
	})
}

func TestPropHmParseMikrotikAttrs(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		attrs := rapid.MapOf(
			rapid.StringMatching(`[a-zA-Z0-9._\-]{1,12}`),
			rapid.StringN(0, 12, 24),
		).Draw(t, "attrs")

		words := make([]string, 0, len(attrs))
		for k, v := range attrs {
			words = append(words, "="+k+"="+v)
		}

		got := parseMikrotikAttrs(words)
		if !maps.Equal(got, attrs) {
			t.Fatalf("parseMikrotikAttrs(%q) = %v, want %v", words, got, attrs)
		}

		// Words without the leading "=" carry no attribute.
		bare := make([]string, 0, len(words))
		for _, w := range words {
			bare = append(bare, strings.TrimPrefix(w, "="))
		}
		if skipped := parseMikrotikAttrs(bare); len(skipped) != 0 {
			t.Fatalf("expected words without '=' prefix to be skipped, got %v", skipped)
		}
	})
}

func TestPropHmWriteSentenceRoundtrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		// An empty word terminates a sentence, so words must be non-empty.
		words := rapid.SliceOfN(rapid.StringN(1, 24, 48), 0, 16).Draw(t, "words")

		var buf bytes.Buffer
		c := &mikrotikClient{conn: &nopCloser{readWriter: &buf}}
		if err := c.writeSentence(words); err != nil {
			t.Fatalf("writeSentence(%q): %v", words, err)
		}

		got, err := c.readSentence()
		if err != nil {
			t.Fatalf("readSentence after writeSentence(%q): %v", words, err)
		}
		if !slices.Equal(got, words) {
			t.Fatalf("roundtrip mismatch: wrote %q, read %q", words, got)
		}
	})
}

func TestExecuteEmitsArgsInSortedOrder(t *testing.T) {
	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	conn := &readWriteCloser{r: clientR, w: clientW}
	c := &mikrotikClient{conn: conn}

	var receivedWords []string
	go func() {
		defer func() { _ = serverW.Close() }()
		sc := &mikrotikClient{conn: &readWriteCloser{r: serverR, w: serverW}}
		receivedWords, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!done"})
	}()

	args := map[string]string{
		"name":      "ether1",
		"?type":     "ether",
		"?disabled": "false",
		".proplist": "name,type",
	}
	if _, err := c.execute("/interface/print", args); err != nil {
		t.Fatal(err)
	}

	// Sorted key order makes emission deterministic.
	want := []string{"/interface/print", "=.proplist=name,type", "?disabled=false", "?type=ether", "=name=ether1"}
	if !slices.Equal(receivedWords, want) {
		t.Fatalf("words = %v, want %v", receivedWords, want)
	}
}

// "?#" operator words must follow the query words they combine. Plain sorting
// put "?#|" before every "?name" word, so an OR query in Args was always
// applied to an empty query stack.
func TestExecuteEmitsQueryOperatorsAfterOperands(t *testing.T) {
	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	conn := &readWriteCloser{r: clientR, w: clientW}
	c := &mikrotikClient{conn: conn}

	var receivedWords []string
	go func() {
		defer func() { _ = serverW.Close() }()
		sc := &mikrotikClient{conn: &readWriteCloser{r: serverR, w: serverW}}
		receivedWords, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!done"})
	}()

	args := map[string]string{
		"?#|":       "",
		"?#!":       "",
		"?type":     "ether",
		"?disabled": "false",
		"name":      "ether1",
	}
	if _, err := c.execute("/interface/print", args); err != nil {
		t.Fatal(err)
	}

	want := []string{"/interface/print", "?disabled=false", "?type=ether", "=name=ether1", "?#!", "?#|"}
	if !slices.Equal(receivedWords, want) {
		t.Fatalf("words = %v, want %v", receivedWords, want)
	}
}

func TestExecuteRouterOSArgumentSyntax(t *testing.T) {
	tests := []struct {
		name string
		args map[string]string
		want []string
	}{
		{
			name: "property selector and tag",
			args: map[string]string{".proplist": "name,type", ".tag": "poll-1"},
			want: []string{"/interface/print", "=.proplist=name,type", ".tag=poll-1"},
		},
		{
			name: "empty property selector",
			args: map[string]string{".proplist": ""},
			want: []string{"/interface/print", "=.proplist="},
		},
		{
			name: "query stack operations in key",
			args: map[string]string{"?disabled": "false", "?type": "ether", "?#|!": ""},
			want: []string{"/interface/print", "?disabled=false", "?type=ether", "?#|!"},
		},
		{
			name: "query stack operations in value",
			args: map[string]string{"?disabled": "false", "?type": "ether", "?#": "|!"},
			want: []string{"/interface/print", "?disabled=false", "?type=ether", "?#|!"},
		},
		{
			name: "query with empty comparison value",
			args: map[string]string{"?>comment": "", "comment": "", ".tag": ""},
			want: []string{"/interface/print", ".tag=", "?>comment=", "=comment="},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reply, request bytes.Buffer
			server := &mikrotikClient{conn: &nopCloser{readWriter: &reply}}
			if err := server.writeSentence([]string{"!done"}); err != nil {
				t.Fatal(err)
			}
			client := &mikrotikClient{conn: &readWriteCloser{r: &reply, w: &request}}
			if _, err := client.execute("/interface/print", tt.args); err != nil {
				t.Fatal(err)
			}
			decoder := &mikrotikClient{conn: &nopCloser{readWriter: &request}}
			got, err := decoder.readSentence()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("RouterOS request = %q, want %q", got, tt.want)
			}
		})
	}
}

// The sort algorithm decides which argument order the comparator sees, and
// map iteration is random, so check both orientations directly.
func TestCompareMikrotikArgKeys(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"?#|", "?type", 1},
		{"?type", "?#|", -1},
		{"?#!", "?#|", -1},
		{"?disabled", "?type", -1},
		{"name", "name", 0},
	}
	for _, tc := range cases {
		if got := compareMikrotikArgKeys(tc.a, tc.b); got != tc.want {
			t.Errorf("compareMikrotikArgKeys(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestMikrotikConnectAbortsLoginOnContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Wait until the login request arrives before cancelling. Cancelling
	// immediately on accept races DialContext and may never exercise a
	// stalled login at all.
	accepted := make(chan net.Conn, 1)
	loginRead := make(chan error, 1)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			accepted <- conn
			server := &mikrotikClient{conn: conn}
			_, readErr := server.readSentence()
			loginRead <- readErr
			cancel()
		}
	}()
	defer func() {
		select {
		case conn := <-accepted:
			_ = conn.Close()
		default:
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, err = mikrotikConnect(ctx, host, uint32(port), "admin", "pw", false)
	if err == nil {
		t.Fatal("expected login error after context cancellation")
	}
	if readErr := <-loginRead; readErr != nil {
		t.Fatalf("login request did not reach the server: %v", readErr)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("login ignored ctx cancellation, blocked %s", elapsed)
	}
}

// mikrotikJobCommands returns n commands; every third is sent with Words so
// both request paths are exercised.
func mikrotikJobCommands(n int) []*pb.MikrotikCommand {
	cmds := make([]*pb.MikrotikCommand, n)
	for i := range cmds {
		cmd := &pb.MikrotikCommand{Command: fmt.Sprintf("/test/cmd%d/print", i)}
		if i%3 == 2 {
			cmd.Words = []string{"?disabled=false"}
		}
		cmds[i] = cmd
	}
	return cmds
}

// mikrotikServerCommands mirrors the command list the server's
// JobBuilder.build_mikrotik_commands sends, including the .proplist word on
// /ppp/active/print.
func mikrotikServerCommands() []*pb.MikrotikCommand {
	return []*pb.MikrotikCommand{
		{Command: "/system/identity/print"},
		{Command: "/system/resource/print"},
		{Command: "/ip/neighbor/print"},
		{Command: "/ip/dhcp-server/lease/print"},
		{Command: "/ip/arp/print"},
		{
			Command: "/ppp/active/print",
			Args:    map[string]string{".proplist": "name,service,caller-id,address,uptime"},
			Words:   []string{"=.proplist=name,service,caller-id,address,uptime"},
		},
		{Command: "/interface/wireless/registration-table/print"},
		{Command: "/interface/wifi/registration-table/print"},
	}
}

// runScriptedMikrotikJob runs commands against a device that replies with
// the given byte stream, returning the result and every command sentence the
// agent wrote (excluding /quit).
func runScriptedMikrotikJob(t *testing.T, reply []byte, password string, cmds []*pb.MikrotikCommand) (*pb.MikrotikResult, [][]string) {
	t.Helper()
	var written bytes.Buffer
	origDial := mikrotikDial
	t.Cleanup(func() { mikrotikDial = origDial })
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		// mikrotikConnect stores the login password so device text is scrubbed.
		return &mikrotikClient{conn: &readWriteCloser{r: bytes.NewReader(reply), w: &written}, password: password}, nil
	}
	out := testQueue()
	executeMikrotikJob(context.Background(), &pb.AgentJob{
		JobId:            "scripted",
		DeviceId:         "dev-1",
		MikrotikDevice:   &pb.MikrotikDevice{Ip: "192.0.2.1", Port: 8728, Username: "admin", Password: password},
		MikrotikCommands: cmds,
	}, out)
	var result *pb.MikrotikResult
	select {
	case queued := <-out.items:
		result = decodeQueuedResult[*pb.MikrotikResult](t, queued)
	default:
		t.Fatal("no mikrotik result queued")
	}
	reader := &mikrotikClient{conn: &nopCloser{readWriter: &written}}
	var sent [][]string
	for written.Len() > 0 {
		words, err := reader.readSentence()
		if err != nil {
			t.Fatalf("decode written sentence: %v", err)
		}
		if len(words) > 0 && words[0] != "/quit" {
			sent = append(sent, words)
		}
	}
	return result, sent
}

// okReply is a successful reply carrying one row naming the command index.
func okReply(i int) []byte {
	return append(
		encodeSentence([]string{"!re", fmt.Sprintf("=index=%d", i)}),
		encodeSentence([]string{"!done"})...,
	)
}

func trapReply(message string) []byte {
	return append(
		encodeSentence([]string{"!trap", "=message=" + message}),
		encodeSentence([]string{"!done"})...,
	)
}

func TestMikrotikJobTagsRowsWithCommand(t *testing.T) {
	cmds := []*pb.MikrotikCommand{
		{Command: "/ppp/active/print"},
		{Command: "/interface/print", Words: []string{"?running=true"}},
		{Command: "/system/script/run"},
	}
	var reply bytes.Buffer
	reply.Write(encodeSentence([]string{"!re", "=name=pppoe-a"}))
	reply.Write(encodeSentence([]string{"!re", "=name=pppoe-b"}))
	reply.Write(encodeSentence([]string{"!done"}))
	reply.Write(encodeSentence([]string{"!re", "=name=ether1"}))
	reply.Write(encodeSentence([]string{"!done"}))
	reply.Write(encodeSentence([]string{"!done", "=ret=ok"}))

	result, _ := runScriptedMikrotikJob(t, reply.Bytes(), "", cmds)
	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	want := []struct{ name, command string }{
		{"pppoe-a", "/ppp/active/print"},
		{"pppoe-b", "/ppp/active/print"},
		{"ether1", "/interface/print"},
		{"", "/system/script/run"},
	}
	if len(result.Sentences) != len(want) {
		t.Fatalf("got %d sentences, want %d: %v", len(result.Sentences), len(want), result.Sentences)
	}
	for i, w := range want {
		attrs := result.Sentences[i].Attributes
		if attrs["__command"] != w.command || attrs["name"] != w.name {
			t.Fatalf("sentence %d = %v, want name %q tagged %q", i, attrs, w.name, w.command)
		}
	}
}

func TestMikrotikJobArgsWithoutWordsUseLegacyEncoding(t *testing.T) {
	cmds := []*pb.MikrotikCommand{{
		Command: "/interface/print",
		Args:    map[string]string{"name": "ether1", "?disabled": "false"},
	}}
	result, sent := runScriptedMikrotikJob(t, encodeSentence([]string{"!done"}), "", cmds)
	if result.Error != "" {
		t.Fatalf("job error = %q, want success", result.Error)
	}
	want := [][]string{{"/interface/print", "?disabled=false", "=name=ether1"}}
	if !slices.EqualFunc(sent, want, slices.Equal) {
		t.Fatalf("command sentences = %v, want %v", sent, want)
	}
}

func TestMikrotikJobContinuesPastTrappedCommand(t *testing.T) {
	cmds := mikrotikServerCommands()
	const trapped = 7 // /interface/wifi/registration-table/print, absent on RouterOS v6
	var reply bytes.Buffer
	for i := range cmds {
		if i == trapped {
			reply.Write(trapReply("no such command prefix"))
			continue
		}
		reply.Write(okReply(i))
	}

	result, sent := runScriptedMikrotikJob(t, reply.Bytes(), "", cmds)
	if result.Error != "" {
		t.Fatalf("job error = %q, want empty", result.Error)
	}
	if len(sent) != len(cmds) {
		t.Fatalf("agent sent %d commands, want %d", len(sent), len(cmds))
	}
	if len(result.Sentences) != 7 {
		t.Fatalf("got %d rows, want 7: %v", len(result.Sentences), result.Sentences)
	}
	for _, s := range result.Sentences {
		i, err := strconv.Atoi(s.Attributes["index"])
		if err != nil || i == trapped || s.Attributes["__command"] != cmds[i].Command {
			t.Fatalf("unexpected row %v", s.Attributes)
		}
	}
	if len(result.CommandFailures) != 1 {
		t.Fatalf("got %d failures, want 1: %v", len(result.CommandFailures), result.CommandFailures)
	}
	failure := result.CommandFailures[0]
	if failure.Command != cmds[trapped].Command || failure.Message != "no such command prefix" {
		t.Fatalf("failure = %v, want %s: no such command prefix", failure, cmds[trapped].Command)
	}
}

func TestMikrotikJobAllCommandsTrapped(t *testing.T) {
	cmds := mikrotikServerCommands()
	var reply bytes.Buffer
	for range cmds {
		reply.Write(trapReply("no such command prefix"))
	}

	result, sent := runScriptedMikrotikJob(t, reply.Bytes(), "", cmds)
	if result.Error != "all 8 commands failed" {
		t.Fatalf("job error = %q, want %q", result.Error, "all 8 commands failed")
	}
	if len(sent) != len(cmds) {
		t.Fatalf("agent sent %d commands, want %d", len(sent), len(cmds))
	}
	if len(result.Sentences) != 0 {
		t.Fatalf("got rows from trapped commands: %v", result.Sentences)
	}
	if len(result.CommandFailures) != len(cmds) {
		t.Fatalf("got %d failures, want %d", len(result.CommandFailures), len(cmds))
	}
	for i, failure := range result.CommandFailures {
		if failure.Command != cmds[i].Command || failure.Message != "no such command prefix" {
			t.Fatalf("failure %d = %v", i, failure)
		}
	}
}

func TestMikrotikJobConnectionDropReturnsRowsReadSoFar(t *testing.T) {
	cmds := mikrotikServerCommands()
	var reply bytes.Buffer
	for i := range 3 {
		reply.Write(okReply(i))
	}
	// The fourth command's reply starts, then the connection closes.
	reply.Write(encodeSentence([]string{"!re", "=index=3"}))

	result, sent := runScriptedMikrotikJob(t, reply.Bytes(), "", cmds)
	if result.Error == "" {
		t.Fatal("broken connection left the job error empty")
	}
	if !strings.Contains(result.Error, cmds[3].Command) {
		t.Fatalf("job error = %q, want it to name %s", result.Error, cmds[3].Command)
	}
	if len(sent) != 4 {
		t.Fatalf("agent sent %d commands after the connection broke, want 4", len(sent))
	}
	if len(result.Sentences) != 3 {
		t.Fatalf("got %d rows, want the first three commands' rows: %v", len(result.Sentences), result.Sentences)
	}
	for i, s := range result.Sentences {
		if s.Attributes["index"] != strconv.Itoa(i) || s.Attributes["__command"] != cmds[i].Command {
			t.Fatalf("row %d = %v", i, s.Attributes)
		}
	}
	if len(result.CommandFailures) != 0 {
		t.Fatalf("transport error recorded as command failure: %v", result.CommandFailures)
	}
}

func TestMikrotikJobTrapMessageIsSanitized(t *testing.T) {
	const password = "hunter2-secret"
	for _, test := range []struct {
		name, message, want string
	}{
		{
			name:    "password",
			message: "login as admin with " + password + " rejected",
			want:    "login as admin with *** rejected",
		},
		{
			name:    "first line",
			message: "bad argument " + password + "\nsecond line " + password,
			want:    "bad argument ***",
		},
		{
			name:    "length",
			message: strings.Repeat("x", 400),
			want:    strings.Repeat("x", 300),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmds := mikrotikJobCommands(2)
			reply := append(trapReply(test.message), okReply(1)...)
			result, _ := runScriptedMikrotikJob(t, reply, password, cmds)
			if result.Error != "" {
				t.Fatalf("job error = %q, want empty", result.Error)
			}
			if len(result.CommandFailures) != 1 {
				t.Fatalf("got %d failures, want 1", len(result.CommandFailures))
			}
			if got := result.CommandFailures[0].Message; got != test.want {
				t.Fatalf("message = %q, want %q", got, test.want)
			}
		})
	}
}

// mikrotikTestListener starts a one-connection RouterOS server that runs
// serve and returns the port to dial.
func mikrotikTestListener(t *testing.T, serve func(sc *mikrotikClient)) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		serve(&mikrotikClient{conn: conn})
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	n, err := strconv.ParseUint(port, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(n)
}

func TestMikrotikLoginTrapIsSanitized(t *testing.T) {
	const password = "hunter2-secret"
	message := "bad login " + password + strings.Repeat("x", 1000)
	port := mikrotikTestListener(t, func(sc *mikrotikClient) {
		_, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!trap", "=message=" + message + "\nline two"})
		_ = sc.writeSentence([]string{"!done"})
	})
	_, err := mikrotikConnect(context.Background(), "127.0.0.1", port, "admin", password, false)
	if err == nil {
		t.Fatal("login trap accepted")
	}
	if want := "auth failed: " + sanitizeMikrotikFailure(message, password); err.Error() != want {
		t.Fatalf("error = %q (%d bytes), want %q", err, len(err.Error()), want)
	}
}

func TestMikrotikLoginFatalIsSanitized(t *testing.T) {
	const password = "hunter2-secret"
	port := mikrotikTestListener(t, func(sc *mikrotikClient) {
		_, _ = sc.readSentence()
		_ = sc.writeSentence([]string{"!fatal", "=message=" + password + strings.Repeat("y", 1000)})
	})
	_, err := mikrotikConnect(context.Background(), "127.0.0.1", port, "admin", password, false)
	if err == nil {
		t.Fatal("login fatal accepted")
	}
	if strings.Contains(err.Error(), password) || len(err.Error()) > len("auth: fatal: ")+maxMikrotikFailureLen {
		t.Fatalf("error = %q (%d bytes), want scrubbed and bounded", err, len(err.Error()))
	}
}

func TestMikrotikJobFatalMessageIsSanitized(t *testing.T) {
	const password = "hunter2-secret"
	cmds := mikrotikJobCommands(2)
	reply := append(okReply(0),
		encodeSentence([]string{"!fatal", "=message=closing " + password + strings.Repeat("z", 5000)})...)
	result, _ := runScriptedMikrotikJob(t, reply, password, cmds)
	if strings.Contains(result.Error, password) || !strings.Contains(result.Error, "closing ***") {
		t.Fatalf("job error = %q, want password scrubbed", result.Error)
	}
	if limit := len("command '' failed: fatal: ") + len(cmds[1].Command) + maxMikrotikFailureLen; len(result.Error) > limit {
		t.Fatalf("job error is %d bytes, want at most %d", len(result.Error), limit)
	}
	if len(result.Sentences) != 1 {
		t.Fatalf("got %d rows, want the first command's row", len(result.Sentences))
	}
}

func TestMikrotikTrapWithEmptyFirstLineIsFailure(t *testing.T) {
	stream := bytes.NewBuffer(append(encodeSentence([]string{"!trap", "=message=\nsecond line"}), encodeSentence([]string{"!done"})...))
	client := &mikrotikClient{conn: &nopCloser{readWriter: stream}}
	response, err := client.readResponse()
	if err != nil {
		t.Fatal(err)
	}
	if response.err != "unknown error" {
		t.Fatalf("trap error = %q, want unknown error", response.err)
	}
}

func TestMikrotikJobDropsOnlyCommandExceedingResultBytes(t *testing.T) {
	origBudget := maxMikrotikResultBytes
	maxMikrotikResultBytes = 90
	t.Cleanup(func() { maxMikrotikResultBytes = origBudget })

	cmds := mikrotikJobCommands(3)
	largeRow := append(
		encodeSentence([]string{"!re", "=index=1", "=pad=" + strings.Repeat("x", 200)}),
		encodeSentence([]string{"!done"})...,
	)
	reply := append(append(okReply(0), largeRow...), okReply(2)...)
	result, sent := runScriptedMikrotikJob(t, reply, "", cmds)

	if result.Error != "" {
		t.Fatalf("job error = %q, want later commands to run", result.Error)
	}
	if len(sent) != 3 {
		t.Fatalf("agent sent %d commands, want 3", len(sent))
	}
	want := fmt.Sprintf("result exceeds %d bytes", 90)
	if len(result.CommandFailures) != 1 || result.CommandFailures[0].Command != cmds[1].Command ||
		result.CommandFailures[0].Message != want {
		t.Fatalf("failures = %v, want %q for %s", result.CommandFailures, want, cmds[1].Command)
	}
	if len(result.Sentences) != 2 || result.Sentences[0].Attributes["index"] != "0" || result.Sentences[1].Attributes["index"] != "2" {
		t.Fatalf("rows = %v, want commands one and three only", result.Sentences)
	}
}

// overCapReply is a complete reply with one more row than readResponse keeps.
func overCapReply() []byte {
	var reply bytes.Buffer
	for i := range maxMikrotikResultSentences + 1 {
		reply.Write(encodeSentence([]string{"!re", fmt.Sprintf("=index=%d", i)}))
	}
	reply.Write(encodeSentence([]string{"!done"}))
	return reply.Bytes()
}

func TestMikrotikOversizedReplyFailsOnlyItsCommand(t *testing.T) {
	cmds := mikrotikJobCommands(2)
	reply := append(overCapReply(), okReply(1)...)
	result, sent := runScriptedMikrotikJob(t, reply, "", cmds)
	if result.Error != "" {
		t.Fatalf("job error = %q, want later commands to run", result.Error)
	}
	if len(sent) != 2 {
		t.Fatalf("agent sent %d commands, want 2", len(sent))
	}
	want := fmt.Sprintf("response exceeds %d sentences", maxMikrotikResultSentences)
	if len(result.CommandFailures) != 1 || result.CommandFailures[0].Command != cmds[0].Command ||
		result.CommandFailures[0].Message != want {
		t.Fatalf("failures = %v, want %q for %s", result.CommandFailures, want, cmds[0].Command)
	}
	if len(result.Sentences) != 1 || result.Sentences[0].Attributes["index"] != "1" {
		t.Fatalf("rows = %v, want only the second command's row", result.Sentences)
	}
}

func TestMikrotikOversizedReplyDrainStopsOnFatal(t *testing.T) {
	stream := overCapReply()
	stream = stream[:len(stream)-len(encodeSentence([]string{"!done"}))]
	stream = append(stream, encodeSentence([]string{"!fatal", "=message=session closed"})...)
	client := &mikrotikClient{conn: &nopCloser{readWriter: bytes.NewBuffer(stream)}}
	_, err := client.readResponse()
	if err == nil || err.Error() != "fatal: session closed" {
		t.Fatalf("readResponse error = %v, want the device's fatal message", err)
	}
}

func TestMikrotikReplyOverByteBudgetLeavesConnectionUsable(t *testing.T) {
	const word = 9 << 20
	var readers []io.Reader
	for range 2 {
		readers = append(readers, bytes.NewReader(append(encodeLength(len("!re")), "!re"...)))
		readers = append(readers, hmTFillerWord(word)...)
		readers = append(readers, bytes.NewReader([]byte{0}))
	}
	readers = append(readers, bytes.NewReader(encodeSentence([]string{"!done"})), bytes.NewReader(okReply(7)))
	c := &mikrotikClient{conn: &hmTReadConn{r: io.MultiReader(readers...)}}

	first, err := c.readResponse()
	if err != nil {
		t.Fatalf("over-budget reply: %v", err)
	}
	if want := fmt.Sprintf("response exceeds %d bytes", maxMikrotikResponse); first.err != want || len(first.sentences) != 0 {
		t.Fatalf("over-budget reply = %q with %d rows, want %q and none", first.err, len(first.sentences), want)
	}
	second, err := c.readResponse()
	if err != nil {
		t.Fatalf("next reply: %v", err)
	}
	if len(second.sentences) != 1 || second.sentences[0].attributes["index"] != "7" {
		t.Fatalf("next reply rows = %v, want index=7", second.sentences)
	}
}

func TestMikrotikReplyEndingOverByteBudget(t *testing.T) {
	// The sentence that crosses the budget ends the reply, so nothing is
	// left to drain.
	const word = 9 << 20
	for _, final := range []string{"!done", "!fatal"} {
		t.Run(final, func(t *testing.T) {
			var readers []io.Reader
			for _, typ := range []string{"!re", final} {
				readers = append(readers, bytes.NewReader(append(encodeLength(len(typ)), typ...)))
				readers = append(readers, hmTFillerWord(word)...)
				readers = append(readers, bytes.NewReader([]byte{0}))
			}
			readers = append(readers, bytes.NewReader(okReply(7)))
			c := &mikrotikClient{conn: &hmTReadConn{r: io.MultiReader(readers...)}}

			resp, err := c.readResponse()
			if final == "!fatal" {
				if err == nil || err.Error() != "fatal: fatal error" {
					t.Fatalf("readResponse error = %v, want fatal", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("over-budget reply: %v", err)
			}
			if want := fmt.Sprintf("response exceeds %d bytes", maxMikrotikResponse); resp.err != want {
				t.Fatalf("over-budget reply = %q, want %q", resp.err, want)
			}
			next, err := c.readResponse()
			if err != nil || len(next.sentences) != 1 {
				t.Fatalf("next reply = %v, %v; want its own row", next, err)
			}
		})
	}
}

// readSizeConn records the largest buffer a caller offers to Read.
type readSizeConn struct {
	r       io.Reader
	maxRead int
}

func (c *readSizeConn) Read(p []byte) (int, error) {
	c.maxRead = max(c.maxRead, len(p))
	return c.r.Read(p)
}
func (c *readSizeConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *readSizeConn) Close() error                { return nil }

func TestReadWordDoesNotPreallocateDeclaredLength(t *testing.T) {
	// A device declares a maximum-size word and sends one byte. readWord
	// must not size its buffer from the untrusted length prefix.
	conn := &readSizeConn{r: bytes.NewReader(append(encodeLength(maxMikrotikWordSize), 'x'))}
	c := &mikrotikClient{conn: conn}
	if _, err := c.readWord(); err == nil {
		t.Fatal("truncated word accepted")
	}
	if conn.maxRead > 64<<10 {
		t.Fatalf("readWord offered a %d-byte buffer for a %d-byte declared word", conn.maxRead, maxMikrotikWordSize)
	}
}

func TestReadWordReadsLargeWordInChunks(t *testing.T) {
	const size = 1 << 20
	payload := bytes.Repeat([]byte("ab"), size/2)
	c := &mikrotikClient{conn: &readSizeConn{r: bytes.NewReader(append(encodeLength(size), payload...))}}
	got, err := c.readWord()
	if err != nil {
		t.Fatal(err)
	}
	if got != string(payload) {
		t.Fatalf("got %d bytes, want the %d-byte payload", len(got), size)
	}
}

func TestMikrotikResultExactSentenceBudgetIsAccepted(t *testing.T) {
	var stream bytes.Buffer
	for range 2 {
		for range maxMikrotikResultSentences / 2 {
			stream.Write(encodeSentence([]string{"!re", "=name=row"}))
		}
		stream.Write(encodeSentence([]string{"!done"}))
	}

	result, _ := runScriptedMikrotikJob(t, stream.Bytes(), "", []*pb.MikrotikCommand{
		{Command: "/dhcp/lease/print"},
		{Command: "/ip/arp/print"},
	})
	if result.Error != "" || len(result.CommandFailures) != 0 {
		t.Fatalf("exactly in-budget result failed: error %q, failures %v", result.Error, result.CommandFailures)
	}
	if len(result.Sentences) != maxMikrotikResultSentences {
		t.Fatalf("sentences = %d, want %d", len(result.Sentences), maxMikrotikResultSentences)
	}
}

// The server accepts up to 50,000 sentences per MikrotikResult (server issue
// 5881). A job whose commands together stay within that must deliver every
// row; a smaller agent budget would drop a table the server would take.
func TestMikrotikResultSentenceBudgetMatchesServerLimit(t *testing.T) {
	var stream bytes.Buffer
	for _, count := range []int{20000, 20000, 9999} {
		for range count {
			stream.Write(encodeSentence([]string{"!re", "=name=row"}))
		}
		stream.Write(encodeSentence([]string{"!done"}))
	}

	result, _ := runScriptedMikrotikJob(t, stream.Bytes(), "", []*pb.MikrotikCommand{
		{Command: "/ip/dhcp-server/lease/print"},
		{Command: "/ip/arp/print"},
		{Command: "/ppp/active/print"},
	})
	if result.Error != "" || len(result.CommandFailures) != 0 {
		t.Fatalf("in-budget result failed: error %q, failures %v", result.Error, result.CommandFailures)
	}
	if len(result.Sentences) != 49999 {
		t.Fatalf("sentences = %d, want 49999", len(result.Sentences))
	}
}

// The server counts sentences per result, not per command: two in-cap
// commands whose rows pass 50,000 combined must not go out as one oversized
// result. The over-budget command is reported as failed so the server does
// not mistake a truncated table for a complete roster (issue 224).
func TestMikrotikResultSentenceBudgetDropsOverBudgetCommand(t *testing.T) {
	var stream bytes.Buffer
	rows := func(count int) {
		for range count {
			stream.Write(encodeSentence([]string{"!re", "=name=row"}))
		}
		stream.Write(encodeSentence([]string{"!done"}))
	}
	rows(30000)
	rows(25000)
	rows(10)

	origDial := mikrotikDial
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		return &mikrotikClient{conn: &nopCloser{readWriter: &stream}}, nil
	}
	t.Cleanup(func() { mikrotikDial = origDial })

	out := testQueue()
	executeMikrotikJob(context.Background(), &pb.AgentJob{
		JobId:          "budget",
		MikrotikDevice: &pb.MikrotikDevice{Ip: "192.0.2.1"},
		MikrotikCommands: []*pb.MikrotikCommand{
			{Command: "/dhcp/lease/print"},
			{Command: "/ip/arp/print"},
			{Command: "/system/identity/print"},
		},
	}, out)

	queued := <-out.items
	result := decodeQueuedResult[*pb.MikrotikResult](t, queued)
	if len(result.Sentences) != 30010 {
		t.Fatalf("sentences = %d, want 30010 (first and third commands only)", len(result.Sentences))
	}
	for _, sentence := range result.Sentences[30000:] {
		if sentence.Attributes[mikrotikCommandAttr] != "/system/identity/print" {
			t.Fatalf("tail row tagged %q, want the small third command", sentence.Attributes[mikrotikCommandAttr])
		}
	}
	if len(result.CommandFailures) != 1 {
		t.Fatalf("command failures = %d, want 1", len(result.CommandFailures))
	}
	failure := result.CommandFailures[0]
	if failure.Command != "/ip/arp/print" {
		t.Errorf("failure names %q, want /ip/arp/print", failure.Command)
	}
	if !strings.Contains(failure.Message, "result exceeds") {
		t.Errorf("failure message = %q, want the sentence budget named", failure.Message)
	}
	if result.Error != "" {
		t.Errorf("result error = %q, want empty: two commands delivered", result.Error)
	}
}

// Issue 182: the most common MikroTik failure, a refused dial, counted as a
// successful run in the job summary because only the run counter moved.
func TestExecuteMikrotikJobCountsDialFailure(t *testing.T) {
	originalDial := mikrotikDial
	mikrotikDial = func(context.Context, string, uint32, string, string, bool) (*mikrotikClient, error) {
		return nil, errors.New("connection refused")
	}
	t.Cleanup(func() { mikrotikDial = originalDial })

	out := testQueue()
	before := jobSummary.failed.Load()
	executeMikrotikJob(context.Background(), &pb.AgentJob{
		JobId: "dialfail", MikrotikDevice: &pb.MikrotikDevice{Ip: "192.0.2.1"},
		MikrotikCommands: []*pb.MikrotikCommand{{Command: "/interface/print"}},
	}, out)
	if got := jobSummary.failed.Load() - before; got != 1 {
		t.Errorf("jobSummary.failed delta = %d, want 1", got)
	}
	res := decodeQueuedResult[*pb.MikrotikResult](t, <-out.items)
	if !strings.HasPrefix(res.Error, "connection failed:") {
		t.Errorf("result error = %q, want the connection failed prefix", res.Error)
	}
}

func TestExecuteMikrotikJobCountsMissingDevice(t *testing.T) {
	out := testQueue()
	before := jobSummary.failed.Load()
	executeMikrotikJob(context.Background(), &pb.AgentJob{
		JobId:            "nodev",
		MikrotikCommands: []*pb.MikrotikCommand{{Command: "/interface/print"}},
	}, out)
	if got := jobSummary.failed.Load() - before; got != 1 {
		t.Errorf("jobSummary.failed delta = %d, want 1", got)
	}
}
