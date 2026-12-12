// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/towerops-app/towerops-agent/pb"
	"pgregory.net/rapid"
)

type observedTCPConn struct {
	net.Conn
	started  chan struct{}
	deadline time.Time
}

func (c *observedTCPConn) Read(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Read(p)
}

func (c *observedTCPConn) Write(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Write(p)
}

func (c *observedTCPConn) SetDeadline(deadline time.Time) error {
	c.deadline = deadline
	return c.Conn.SetDeadline(deadline)
}

func TestTCPCheckCancelsEstablishedIO(t *testing.T) {
	for _, operation := range []string{"read", "write"} {
		t.Run(operation, func(t *testing.T) {
			conn, peer := net.Pipe()
			t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
			observed := &observedTCPConn{Conn: conn, started: make(chan struct{})}
			orig := tcpDialContext
			t.Cleanup(func() { tcpDialContext = orig })
			tcpDialContext = func(context.Context, string, string) (net.Conn, error) { return observed, nil }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			config := &pb.TcpCheckConfig{Host: "example.test", Port: 1234}
			if operation == "read" {
				config.Expect = "ready"
			} else {
				config.Send = "hello"
			}
			done := make(chan uint32, 1)
			go func() { status, _ := executeTCPCheck(ctx, config, 60000); done <- status }()
			select {
			case <-observed.started:
			case <-time.After(time.Second):
				t.Fatal("socket operation did not start")
			}
			cancel()
			select {
			case status := <-done:
				if status != checkCritical {
					t.Fatalf("status = %d, want critical", status)
				}
			case <-time.After(time.Second):
				t.Fatal("canceled TCP check retained its worker")
			}
		})
	}
}

func TestTCPCheckUsesParentDeadline(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
	observed := &observedTCPConn{Conn: conn, started: make(chan struct{})}
	orig := tcpDialContext
	t.Cleanup(func() { tcpDialContext = orig })
	tcpDialContext = func(context.Context, string, string) (net.Conn, error) { return observed, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		executeTCPCheck(ctx, &pb.TcpCheckConfig{Host: "example.test", Port: 1234, Expect: "ready"}, 60000)
		close(done)
	}()
	select {
	case <-observed.started:
	case <-time.After(time.Second):
		t.Fatal("socket read did not start")
	}
	deadline, _ := ctx.Deadline()
	if !observed.deadline.Equal(deadline) {
		t.Errorf("socket deadline = %v, want parent deadline %v", observed.deadline, deadline)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("TCP check ignored parent deadline")
	}
}

// ---------------------------------------------------------------------------
// ExecuteCheck routing tests
// ---------------------------------------------------------------------------

func TestExecuteCheck_UnknownCheckType(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-1",
		CheckType: "foobar",
		TimeoutMs: 5000,
	})
	if result.Status != 3 {
		t.Fatalf("expected status 3, got %d", result.Status)
	}
	if result.CheckId != "chk-1" {
		t.Fatalf("expected CheckId chk-1, got %s", result.CheckId)
	}
	if !strings.Contains(result.Output, "Unknown check type") {
		t.Fatalf("expected unknown check type message, got %s", result.Output)
	}
}

func TestExecuteCheck_MissingHTTPConfig(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-2",
		CheckType: "http",
		TimeoutMs: 5000,
		// No Config set
	})
	if result.Status != 3 {
		t.Fatalf("expected status 3, got %d", result.Status)
	}
	if !strings.Contains(result.Output, "Missing HTTP config") {
		t.Fatalf("expected missing HTTP config message, got %s", result.Output)
	}
}

func TestExecuteCheck_MissingTCPConfig(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-3",
		CheckType: "tcp",
		TimeoutMs: 5000,
	})
	if result.Status != 3 {
		t.Fatalf("expected status 3, got %d", result.Status)
	}
	if !strings.Contains(result.Output, "Missing TCP config") {
		t.Fatalf("expected missing TCP config message, got %s", result.Output)
	}
}

func TestExecuteCheck_MissingDNSConfig(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-4",
		CheckType: "dns",
		TimeoutMs: 5000,
	})
	if result.Status != 3 {
		t.Fatalf("expected status 3, got %d", result.Status)
	}
	if !strings.Contains(result.Output, "Missing DNS config") {
		t.Fatalf("expected missing DNS config message, got %s", result.Output)
	}
}

func TestExecuteCheck_SetsCheckIdAndTimestamp(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-ts",
		CheckType: "unknown",
		TimeoutMs: 5000,
	})
	if result.CheckId != "chk-ts" {
		t.Fatalf("expected CheckId chk-ts, got %s", result.CheckId)
	}
	if result.Timestamp == 0 {
		t.Fatal("expected non-zero timestamp")
	}
	if result.ResponseTimeMs < 0 {
		t.Fatalf("expected non-negative response time, got %f", result.ResponseTimeMs)
	}
}

func TestExecuteCheck_HTTPRouting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-route-http",
		CheckType: "http",
		TimeoutMs: 5000,
		Config: &pb.Check_Http{
			Http: &pb.HttpCheckConfig{
				Url: srv.URL,
			},
		},
	})
	if result.Status != 0 {
		t.Fatalf("expected status 0, got %d: %s", result.Status, result.Output)
	}
}

func TestExecuteCheck_TCPRouting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())

	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-route-tcp",
		CheckType: "tcp",
		TimeoutMs: 5000,
		Config: &pb.Check_Tcp{
			Tcp: &pb.TcpCheckConfig{
				Host: "127.0.0.1",
				Port: parsePort(portStr),
			},
		},
	})
	if result.Status != 0 {
		t.Fatalf("expected status 0, got %d: %s", result.Status, result.Output)
	}
}

func TestExecuteCheck_DNSRouting(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-route-dns",
		CheckType: "dns",
		TimeoutMs: 5000,
		Config: &pb.Check_Dns{
			Dns: &pb.DnsCheckConfig{
				Hostname:   "localhost",
				RecordType: "A",
			},
		},
	})
	// DNS for localhost may or may not resolve depending on system config,
	// but the routing should work regardless.
	if result.Status == 3 {
		t.Fatalf("expected routing to DNS handler, got status 3 (UNKNOWN): %s", result.Output)
	}
}

// ---------------------------------------------------------------------------
// HTTP check tests
// ---------------------------------------------------------------------------

func TestHTTPCheck_SuccessfulGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, "OK")
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
	if !strings.Contains(output, "HTTP 200 OK") {
		t.Fatalf("expected HTTP 200 OK in output, got %s", output)
	}
}

func TestHTTPCheck_CustomMethod_POST(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
			w.WriteHeader(405)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:    srv.URL,
		Method: "post",
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_CustomExpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:            srv.URL,
		ExpectedStatus: 201,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_WrongStatusCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
	if !strings.Contains(output, "500") && !strings.Contains(output, "expected 200") {
		t.Fatalf("expected status code mismatch message, got %s", output)
	}
}

func TestHTTPCheck_DefaultMethodIsGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected default GET, got %s", r.Method)
			w.WriteHeader(405)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:    srv.URL,
		Method: "", // should default to GET
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_DefaultExpectedStatusIs200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:            srv.URL,
		ExpectedStatus: 0, // should default to 200
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_VerifySslFalseWithSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// With VerifySsl=false (InsecureSkipVerify=true), the self-signed cert should be accepted
	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       srv.URL,
		VerifySsl: false,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 with VerifySsl=false, got %d: %s", status, output)
	}
}

func TestHTTPCheck_VerifySslTrueRejectsSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// With VerifySsl=true (InsecureSkipVerify=false), self-signed cert should fail
	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       srv.URL,
		VerifySsl: true,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 with VerifySsl=true on self-signed, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Request failed") {
		t.Fatalf("expected request failed message, got %s", output)
	}
}

func TestHTTPCheck_TransportsDisableProxySupport(t *testing.T) {
	for name, transport := range map[string]*http.Transport{
		"default":  sharedHTTPTransport(false),
		"insecure": sharedHTTPTransport(true),
		"fresh":    newCheckHTTPTransport(false),
	} {
		t.Run(name, func(t *testing.T) {
			if transport.Proxy != nil {
				t.Fatal("check transports must dial the target directly, not the HTTP_PROXY env")
			}
			if transport.MaxIdleConns != 100 || transport.MaxIdleConnsPerHost != 10 {
				t.Fatalf("unexpected idle connection limits: %d/%d",
					transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
			}
			if transport.IdleConnTimeout != 90*time.Second {
				t.Fatalf("unexpected idle connection timeout: %v", transport.IdleConnTimeout)
			}
		})
	}

	if insecure := sharedHTTPTransport(true); insecure.TLSClientConfig == nil ||
		!insecure.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected insecure transport to skip TLS verification")
	}
}

func TestHTTPCheck_FollowRedirectsTrue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
			return
		}
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, "final page")
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             srv.URL + "/redirect",
		FollowRedirects: true,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 after following redirect, got %d: %s", status, output)
	}
	if !strings.Contains(output, "200") {
		t.Fatalf("expected final 200 status in output, got %s", output)
	}
}

func TestHTTPCheck_RedirectLoopStopsAfterTenRequests(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Bound the regression's failure path independently of the check timeout.
		if requests.Add(1) > 10 {
			w.WriteHeader(http.StatusLoopDetected)
			return
		}
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, output := executeHTTPCheck(ctx, &pb.HttpCheckConfig{
		Url:             srv.URL + "/loop",
		FollowRedirects: true,
	}, 5000)

	if count := requests.Load(); count != 10 {
		t.Fatalf("made %d requests, want ten-request redirect limit; status = %d, output = %q", count, status, output)
	}
	if status != checkCritical || !strings.Contains(output, "stopped after 10 redirects") {
		t.Fatalf("status = %d, output = %q; want critical redirect-limit error", status, output)
	}
}

func TestHTTPCheck_HostOverrideRefusesCrossHostRedirect(t *testing.T) {
	targetHit := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirectURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectURL, http.StatusFound)
	}))
	defer source.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             source.URL,
		Headers:         map[string]string{"Host": "virtual.example.test"},
		VerifySsl:       true,
		FollowRedirects: true,
	}, 5000)
	if status != checkCritical || !strings.Contains(output, "refusing cross-host redirect") {
		t.Fatalf("status = %d, output = %q; want cross-host redirect failure", status, output)
	}
	select {
	case <-targetHit:
		t.Fatal("cross-host redirect target received a request")
	default:
	}
}

func TestHTTPCheck_HostOverrideFollowsCrossHostRedirectWithoutTLSVerification(t *testing.T) {
	targetHit := make(chan struct{}, 1)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirectURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectURL, http.StatusFound)
	}))
	defer source.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             source.URL,
		Headers:         map[string]string{"Host": "virtual.example.test"},
		VerifySsl:       false,
		FollowRedirects: true,
	}, 5000)
	if status != checkOK {
		t.Fatalf("status = %d, want OK after cross-host redirect with TLS verification disabled: %s", status, output)
	}
	select {
	case <-targetHit:
	default:
		t.Fatal("cross-host redirect target did not receive a request")
	}
}

func TestHTTPCheck_FollowRedirectsFalse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// When FollowRedirects is false, we should see the 301 directly
	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             srv.URL + "/redirect",
		FollowRedirects: false,
		ExpectedStatus:  301,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 (matching 301), got %d: %s", status, output)
	}
}

func TestHTTPCheck_FollowRedirectsFalse_DefaultExpects200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusMovedPermanently)
	}))
	defer srv.Close()

	// FollowRedirects=false and default expected=200, but we get 301 → CRITICAL
	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             srv.URL + "/redirect",
		FollowRedirects: false,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 (301 != 200), got %d: %s", status, output)
	}
}

func TestHTTPCheck_RegexMatchSucceeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, "Hello World! Version 1.2.3")
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:   srv.URL,
		Regex: `Version \d+\.\d+\.\d+`,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 for regex match, got %d: %s", status, output)
	}
}

func TestHTTPCheck_RegexMatchFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, "Hello World!")
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:   srv.URL,
		Regex: `Version \d+`,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for regex mismatch, got %d: %s", status, output)
	}
	if !strings.Contains(output, "does not match") {
		t.Fatalf("expected 'does not match' in output, got %s", output)
	}
}

func TestHTTPCheck_InvalidRegex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, "some body")
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:   srv.URL,
		Regex: `[invalid`,
	}, 5000)

	if status != 3 {
		t.Fatalf("expected status 3 for invalid regex, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Invalid regex") {
		t.Fatalf("expected 'Invalid regex' in output, got %s", output)
	}

	httpRegexCacheMu.Lock()
	_, cached := httpRegexCache[`[invalid`]
	httpRegexCacheMu.Unlock()
	if cached {
		t.Fatal("expected invalid regex not to be cached")
	}
}

// chkTResetHTTPRegexCache installs an empty HTTP regex cache for one test and
// restores the process-wide cache afterwards.
func chkTResetHTTPRegexCache(t *testing.T) {
	t.Helper()
	httpRegexCacheMu.Lock()
	originalCache := httpRegexCache
	originalOrder := httpRegexCacheOrder
	httpRegexCache = make(map[string]*regexp.Regexp)
	httpRegexCacheOrder = nil
	httpRegexCacheMu.Unlock()
	t.Cleanup(func() {
		httpRegexCacheMu.Lock()
		httpRegexCache = originalCache
		httpRegexCacheOrder = originalOrder
		httpRegexCacheMu.Unlock()
	})
}

func TestHTTPRegexCache_ReusesCompiledPattern(t *testing.T) {
	chkTResetHTTPRegexCache(t)

	first, err := cachedHTTPRegex(`Version \d+`)
	if err != nil {
		t.Fatal(err)
	}
	second, err := cachedHTTPRegex(`Version \d+`)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("expected the compiled regex instance to be reused")
	}

	httpRegexCacheMu.Lock()
	cacheSize := len(httpRegexCache)
	httpRegexCacheMu.Unlock()
	if cacheSize != 1 {
		t.Fatalf("expected one cached regex, got %d", cacheSize)
	}
}

func TestHTTPCheck_CustomHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom") != "test-value" {
			t.Errorf("expected X-Custom header to be test-value, got %s", r.Header.Get("X-Custom"))
			w.WriteHeader(400)
			return
		}
		if r.Header.Get("Authorization") != "Bearer abc123" {
			t.Errorf("expected Authorization header, got %s", r.Header.Get("Authorization"))
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL,
		Headers: map[string]string{
			"X-Custom":      "test-value",
			"Authorization": "Bearer abc123",
		},
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_HostHeaderOverridesRequestAuthority(t *testing.T) {
	const expectedHost = "virtual.example.test"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			t.Errorf("request Host = %q, want %q", r.Host, expectedHost)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       srv.URL,
		Headers:   map[string]string{"Host": expectedHost},
		VerifySsl: true,
	}, 5000)
	if status != checkOK {
		t.Fatalf("status = %d, want OK: %s", status, output)
	}
}

func TestHTTPCheck_HostHeaderSetsTLSServerName(t *testing.T) {
	const expectedHost = "example.com"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			t.Errorf("request Host = %q, want %q", r.Host, expectedHost)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{RootCAs: roots}
	originalDefault := http.DefaultTransport
	http.DefaultTransport = base
	t.Cleanup(func() { http.DefaultTransport = originalDefault })

	for range 2 {
		status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
			Url:       srv.URL,
			Headers:   map[string]string{"Host": expectedHost},
			VerifySsl: true,
		}, 5000)
		if status != checkOK {
			t.Fatalf("status = %d, want OK with Host-based TLS verification: %s", status, output)
		}
	}
}

func TestHTTPCheck_HostHeaderSetsTLSServerNameWithoutVerification(t *testing.T) {
	const expectedHost = "virtual.example.test"
	serverName := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName <- hello.ServerName
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       srv.URL,
		Headers:   map[string]string{"Host": expectedHost},
		VerifySsl: false,
	}, 5000)
	if status != checkOK {
		t.Fatalf("status = %d, want OK: %s", status, output)
	}
	if got := <-serverName; got != expectedHost {
		t.Fatalf("TLS server name = %q, want %q", got, expectedHost)
	}
}

func TestHTTPTransportForServerNameCachesAndEvicts(t *testing.T) {
	httpTransportCacheMu.Lock()
	originalCache := httpTransportCache
	originalOrder := httpTransportCacheOrder
	httpTransportCache = make(map[httpTransportCacheKey]*http.Transport)
	httpTransportCacheOrder = nil
	httpTransportCacheMu.Unlock()
	t.Cleanup(func() {
		httpTransportCacheMu.Lock()
		for _, transport := range httpTransportCache {
			transport.CloseIdleConnections()
		}
		httpTransportCache = originalCache
		httpTransportCacheOrder = originalOrder
		httpTransportCacheMu.Unlock()
	})

	first := httpTransportForServerName("host-0.example", false)
	if first.TLSClientConfig.ServerName != "host-0.example" {
		t.Fatalf("TLS server name = %q", first.TLSClientConfig.ServerName)
	}
	if cached := httpTransportForServerName("host-0.example", false); cached != first {
		t.Fatal("transport cache did not reuse the existing transport")
	}
	for i := 1; i <= maxHTTPTransportCacheEntries; i++ {
		_ = httpTransportForServerName(fmt.Sprintf("host-%d.example", i), false)
	}
	if len(httpTransportCache) != maxHTTPTransportCacheEntries {
		t.Fatalf("transport cache size = %d, want %d", len(httpTransportCache), maxHTTPTransportCacheEntries)
	}
	if _, ok := httpTransportCache[httpTransportCacheKey{serverName: "host-0.example"}]; ok {
		t.Fatal("oldest transport was not evicted")
	}
}

func TestTLSConfigForServerNameClonesExistingConfig(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS13}
	config := tlsConfigForServerName(base, "service.example")

	if config == base {
		t.Fatal("TLS config was not cloned")
	}
	if config.MinVersion != tls.VersionTLS13 {
		t.Fatalf("minimum TLS version = %d, want TLS 1.3", config.MinVersion)
	}
	if config.ServerName != "service.example" {
		t.Fatalf("TLS server name = %q", config.ServerName)
	}
}

func TestTLSConfigForServerNameCreatesConfigForNilBase(t *testing.T) {
	config := tlsConfigForServerName(nil, "service.example")
	if config == nil {
		t.Fatal("TLS config is nil")
	}
	if config.ServerName != "service.example" {
		t.Fatalf("TLS server name = %q", config.ServerName)
	}
}

func TestTLSServerNameForHost(t *testing.T) {
	if got := tlsServerNameForHost("example.com:443"); got != "example.com" {
		t.Fatalf("server name with port = %q", got)
	}
	if got := tlsServerNameForHost("[2001:db8::1]:443"); got != "" {
		t.Fatalf("IP literal produced TLS server name %q", got)
	}
}

func TestHTTPCheck_UnreachableServer(t *testing.T) {
	// Use a non-routable address to guarantee failure
	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: "http://192.0.2.1:1/unreachable",
	}, 1000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Request failed") {
		t.Fatalf("expected 'Request failed' in output, got %s", output)
	}
}

func TestHTTPCheck_InvalidURL(t *testing.T) {
	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: "://not-a-url",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Failed to create request") {
		t.Fatalf("expected 'Failed to create request' in output, got %s", output)
	}
}

func TestHTTPCheck_RequestWithBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		body := string(buf[:n])
		if body != `{"key":"value"}` {
			t.Errorf("expected JSON body, got %s", body)
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:    srv.URL,
		Method: "POST",
		Body:   `{"key":"value"}`,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_ContextCancellation(t *testing.T) {
	// Server that hangs forever
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel after a short delay
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	status, output := executeHTTPCheck(ctx, &pb.HttpCheckConfig{
		Url: srv.URL,
	}, 30000) // long timeout so the context cancel hits first

	if status != 2 {
		t.Fatalf("expected status 2 on context cancel, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Request failed") {
		t.Fatalf("expected 'Request failed' in output, got %s", output)
	}
}

func TestHTTPCheck_LargeResponseBodyWithRegex(t *testing.T) {
	// Generate a large body (500KB) with a marker at the end
	bigBody := strings.Repeat("a", 500*1024) + "MARKER_FOUND_HERE"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, bigBody)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:   srv.URL,
		Regex: `MARKER_FOUND_HERE`,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 for regex match in large body, got %d: %s", status, output)
	}
}

func TestHTTPCheck_RegexBodyOverLimitIsExplicit(t *testing.T) {
	bigBody := strings.Repeat("a", maxHTTPRegexBody) + "MARKER_BEYOND_LIMIT"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, bigBody)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL, Regex: `MARKER_BEYOND_LIMIT`,
	}, 5000)
	if status != 3 || !strings.Contains(output, "exceeds regex limit") {
		t.Fatalf("status/output = %d/%q, want explicit size-limit result", status, output)
	}
}

func TestHTTPCheck_RegexBodyAtLimitIsAccepted(t *testing.T) {
	body := strings.Repeat("a", maxHTTPRegexBody)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL, Regex: `a`,
	}, 5000)
	if status != checkOK {
		t.Fatalf("status/output = %d/%q, want a body at the regex limit to be checked", status, output)
	}
}

func TestHTTPCheck_SlowServerTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL,
	}, 50) // 50ms timeout, server takes 500ms

	if status != 2 {
		t.Fatalf("expected status 2 for timeout, got %d: %s", status, output)
	}
}

func TestHTTPCheck_EmptyBody_NoRegex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url: srv.URL,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_BoundsStreamingBodyDrain(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("response writer does not implement http.Flusher")
			return
		}
		flusher.Flush()

		chunk := bytes.Repeat([]byte("a"), 32<<10)
		for written := 0; written < maxHTTPDrainBytes+len(chunk); written += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			flusher.Flush()
		}
		<-release
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	done := make(chan struct{})
	var status uint32
	var output string
	go func() {
		status, output = executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
			Url: srv.URL,
		}, 5000)
		close(done)
	}()

	select {
	case <-done:
		if status != checkOK {
			t.Fatalf("status = %d, want OK: %s", status, output)
		}
	case <-time.After(time.Second):
		t.Fatal("HTTP check kept draining a response beyond its byte limit")
	}
}

// ---------------------------------------------------------------------------
// TCP check tests
// ---------------------------------------------------------------------------

func TestTCPCheck_PortOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Accept connections in background so dial doesn't hang
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	port := parsePort(portFromListener(ln))

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "127.0.0.1",
		Port: port,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
	if !strings.Contains(output, fmt.Sprintf("TCP port %d open", port)) {
		t.Fatalf("expected port open message, got %s", output)
	}
}

func TestTCPCheck_PortClosed(t *testing.T) {
	// Find a port that's definitely not listening by binding and immediately closing
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := parsePort(portFromListener(ln))
	_ = ln.Close() // close immediately so port is refused

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "127.0.0.1",
		Port: port,
	}, 2000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Connection failed") {
		t.Fatalf("expected 'Connection failed' in output, got %s", output)
	}
}

func TestTCPCheck_SendExpectSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Echo server
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				scanner := bufio.NewScanner(c)
				if scanner.Scan() {
					line := scanner.Text()
					_, _ = fmt.Fprintf(c, "ECHO:%s\n", line)
				}
			}(conn)
		}
	}()

	port := parsePort(portFromListener(ln))

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host:   "127.0.0.1",
		Port:   port,
		Send:   "hello\n",
		Expect: "ECHO:hello",
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestTCPCheck_ExpectBannerWithoutSend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 smtp.example ready\r\n"))
	}()

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "127.0.0.1", Port: parsePort(portFromListener(ln)), Expect: "ready",
	}, 1000)
	if status != 0 {
		t.Fatalf("status = %d, want 0: %s", status, output)
	}
}

func TestTCPCheck_ExpectMaySpanReads(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buffer := make([]byte, 16)
		_, _ = conn.Read(buffer)
		_, _ = conn.Write([]byte("EXPEC"))
		time.Sleep(10 * time.Millisecond)
		_, _ = conn.Write([]byte("TED"))
	}()

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "127.0.0.1", Port: parsePort(portFromListener(ln)), Send: "hello", Expect: "EXPECTED",
	}, 1000)
	if status != 0 {
		t.Fatalf("status = %d, want 0: %s", status, output)
	}
}

func TestTCPCheck_SendExpectMismatch(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				_, _ = fmt.Fprint(c, "WRONG_RESPONSE")
			}(conn)
		}
	}()

	port := parsePort(portFromListener(ln))

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host:   "127.0.0.1",
		Port:   port,
		Send:   "hello",
		Expect: "EXPECTED_VALUE",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Unexpected response") {
		t.Fatalf("expected 'Unexpected response' in output, got %s", output)
	}
}

func TestTCPCheck_StopsReadingAtResponseLimit(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	original := tcpDialContext
	t.Cleanup(func() { tcpDialContext = original })
	tcpDialContext = func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}

	const maxTCPResponse = 64 << 10
	payload := append(bytes.Repeat([]byte{'x'}, maxTCPResponse), []byte("EXPECTED")...)
	go func() { _, _ = server.Write(payload) }()

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "example.test", Port: 1234, Expect: "EXPECTED",
	}, 5000)
	if status != checkCritical || !strings.Contains(output, "Unexpected response") {
		t.Fatalf("status/output = %d/%q, want the banner beyond the response limit to be ignored", status, output)
	}
}

func TestTCPResponseForOutputBoundaries(t *testing.T) {
	t.Run("exact limit is not truncated", func(t *testing.T) {
		response := bytes.Repeat([]byte{'x'}, maxTCPOutputBytes)
		if got := tcpResponseForOutput(response); got != string(response) {
			t.Fatalf("output length = %d, want unchanged %d-byte response", len(got), len(response))
		}
	})
	t.Run("tilde remains printable", func(t *testing.T) {
		if got := tcpResponseForOutput([]byte{' ', '~', 0x7f}); got != " ~." {
			t.Fatalf("output = %q, want printable ASCII preserved", got)
		}
	})
}

func TestTCPCheck_SendWithEmptyExpect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				// Don't send anything back
			}(conn)
		}
	}()

	port := parsePort(portFromListener(ln))

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host:   "127.0.0.1",
		Port:   port,
		Send:   "data\n",
		Expect: "", // no expect check
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 (send only, no expect), got %d: %s", status, output)
	}
}

func TestTCPCheck_IPv6Localhost(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 not available on this system")
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	port := parsePort(portFromListener(ln))

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "::1",
		Port: port,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 for IPv6, got %d: %s", status, output)
	}
}

func TestTCPCheck_ReadTimeoutOnExpect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Server that accepts and reads but never writes back
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				// Intentionally never respond - hold connection open
				time.Sleep(10 * time.Second)
			}(conn)
		}
	}()

	port := parsePort(portFromListener(ln))

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host:   "127.0.0.1",
		Port:   port,
		Send:   "hello",
		Expect: "response",
	}, 200) // short timeout

	if status != 2 {
		t.Fatalf("expected status 2 for read timeout, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Receive failed") {
		t.Fatalf("expected 'Receive failed' in output, got %s", output)
	}
}

func TestTCPCheck_VeryShortTimeout(t *testing.T) {
	// Use TEST-NET address that won't respond
	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "192.0.2.1",
		Port: 80,
	}, 1) // 1ms timeout - should fail

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
}

func TestTCPCheck_BinaryDataSendExpect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Server that echoes binary data back
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				_, _ = c.Write(buf[:n])
			}(conn)
		}
	}()

	port := parsePort(portFromListener(ln))

	// Send some binary-ish data
	sendData := "BIN\x00\x01\x02DATA"
	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host:   "127.0.0.1",
		Port:   port,
		Send:   sendData,
		Expect: sendData,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 for binary echo, got %d: %s", status, output)
	}
}

// ---------------------------------------------------------------------------
// DNS check tests
// ---------------------------------------------------------------------------

func TestDNSCheck_ARecord(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "localhost",
		RecordType: "A",
	}, 5000)

	// localhost should resolve on most systems, but skip if it doesn't
	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available for localhost")
	}
	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Resolved to:") {
		t.Fatalf("expected 'Resolved to:' in output, got %s", output)
	}
}

func TestDNSCheck_AAAARecord(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "localhost",
		RecordType: "AAAA",
	}, 5000)

	// AAAA for localhost may or may not exist - just verify it doesn't crash
	// and returns a valid status
	if status != 0 && status != 2 {
		t.Fatalf("expected status 0 or 2, got %d: %s", status, output)
	}
}

func TestDNSCheck_CNAMERecord(t *testing.T) {
	// Use a well-known domain that has a CNAME
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "www.google.com",
		RecordType: "CNAME",
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available")
	}
	// CNAME lookup may return the hostname itself if no CNAME exists
	if status != 0 && status != 2 {
		t.Fatalf("expected status 0 or 2, got %d: %s", status, output)
	}
}

func TestDNSCheck_CNAMEWithoutAliasIsCritical(t *testing.T) {
	original := dnsLookupCNAME
	t.Cleanup(func() { dnsLookupCNAME = original })
	dnsLookupCNAME = func(_ *net.Resolver, _ context.Context, _ string) (string, error) {
		return "direct.example.test.", nil
	}

	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "Direct.Example.Test",
		RecordType: "CNAME",
	}, 5000)
	if status != checkCritical {
		t.Fatalf("status = %d, want CRITICAL: %s", status, output)
	}
	if !strings.Contains(output, "No CNAME records found") {
		t.Fatalf("output = %q, want missing CNAME result", output)
	}
}

func TestDNSCheck_CNAMEAliasIgnoresCase(t *testing.T) {
	original := dnsLookupCNAME
	t.Cleanup(func() { dnsLookupCNAME = original })
	dnsLookupCNAME = func(_ *net.Resolver, _ context.Context, _ string) (string, error) {
		return "Alias.Example.Test.", nil
	}

	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "direct.example.test",
		RecordType: "CNAME",
		Expected:   "alias.example.test",
	}, 5000)
	if status != checkOK {
		t.Fatalf("status = %d, want OK: %s", status, output)
	}
}

func TestDNSCheck_MXRecord(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "google.com",
		RecordType: "MX",
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available")
	}
	if status != 0 {
		t.Fatalf("expected status 0 for MX lookup, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Resolved to:") {
		t.Fatalf("expected 'Resolved to:' in output, got %s", output)
	}
}

func TestDNSCheck_TXTRecord(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "google.com",
		RecordType: "TXT",
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available")
	}
	if status != 0 {
		t.Fatalf("expected status 0 for TXT lookup, got %d: %s", status, output)
	}
}

func TestDNSCheck_UnsupportedRecordType(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "example.com",
		RecordType: "SRV",
	}, 5000)

	if status != 3 {
		t.Fatalf("expected status 3, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Unsupported record type") {
		t.Fatalf("expected 'Unsupported record type' in output, got %s", output)
	}
}

func TestDNSCheck_ExpectedMatchesResult(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "localhost",
		RecordType: "A",
		Expected:   "127.0.0.1",
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available for localhost")
	}
	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestDNSCheck_ExpectedDoesNotMatch(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "localhost",
		RecordType: "A",
		Expected:   "10.99.99.99",
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available for localhost")
	}
	// If localhost resolved, the expected won't match
	if status != 2 {
		t.Fatalf("expected status 2 for mismatched expected, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Expected '10.99.99.99'") {
		t.Fatalf("expected mismatch message, got %s", output)
	}
}

func TestDNSCheck_NonexistentDomain(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "this-domain-does-not-exist-towerops-test.invalid",
		RecordType: "A",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for NXDOMAIN, got %d: %s", status, output)
	}
}

func TestDNSCheck_DefaultRecordTypeIsA(t *testing.T) {
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "localhost",
		RecordType: "", // should default to A
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available for localhost")
	}
	// Should behave the same as explicitly specifying "A"
	if status != 0 {
		t.Fatalf("expected status 0 with default record type, got %d: %s", status, output)
	}
}

func TestDNSCheck_CustomDNSServer(t *testing.T) {
	// Test with Google's public DNS
	conn, err := net.DialTimeout("udp", "8.8.8.8:53", 2*time.Second)
	if err != nil {
		t.Skip("Cannot reach 8.8.8.8:53, skipping custom DNS server test")
	}
	_ = conn.Close()

	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "example.com",
		RecordType: "A",
		Server:     "8.8.8.8",
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 with custom DNS server, got %d: %s", status, output)
	}
}

func TestResolverForServerUsesRequestedNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	resolver := resolverForServer(ln.Addr().String(), time.Second)
	conn, err := resolver.Dial(context.Background(), "tcp", "unused")
	if err != nil {
		t.Fatalf("dial requested TCP network: %v", err)
	}
	_ = conn.Close()
}

func TestResolverForServerBracketedIPv6UsesDefaultPort(t *testing.T) {
	resolver := resolverForServer("[::1]", time.Second)
	conn, err := resolver.Dial(context.Background(), "udp", "unused")
	if err != nil {
		t.Fatalf("dial bracketed IPv6 DNS server: %v", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close resolver connection: %v", err)
		}
	}()
	if address := conn.RemoteAddr().String(); address != "[::1]:53" {
		t.Fatalf("resolver address = %q, want [::1]:53", address)
	}
}

func TestDNSCheck_RecordTypeCaseInsensitive(t *testing.T) {
	// The code does strings.ToUpper, so lowercase should work
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "localhost",
		RecordType: "a", // lowercase
	}, 5000)

	if status == 2 && strings.Contains(output, "DNS query failed") {
		t.Skip("DNS resolution not available for localhost")
	}
	if status != 0 {
		t.Fatalf("expected status 0 with lowercase record type, got %d: %s", status, output)
	}
}

func TestDNSCheck_NoRecordsFound(t *testing.T) {
	// AAAA for a domain that likely only has A records
	// Use a known domain that almost certainly won't have AAAA
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "this-domain-does-not-exist-towerops-test.invalid",
		RecordType: "AAAA",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
}

func TestDNSCheck_VeryShortTimeout(t *testing.T) {
	// Use a custom DNS server with 1ms timeout - should timeout
	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "example.com",
		RecordType: "A",
		Server:     "8.8.8.8",
	}, 1) // 1ms timeout

	// Should fail due to timeout
	if status != 2 {
		// On very fast networks this could actually succeed, so just verify it doesn't crash
		t.Logf("DNS with 1ms timeout returned status %d: %s (may succeed on fast networks)", status, output)
	}
}

type chkTWriteErrConn struct {
	net.Conn
}

func (c *chkTWriteErrConn) Write([]byte) (int, error) {
	return 0, errors.New("chkT write failed")
}

func TestTCPCheckSendFailure(t *testing.T) {
	origDial := tcpDialContext
	t.Cleanup(func() { tcpDialContext = origDial })
	tcpDialContext = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		return &chkTWriteErrConn{Conn: client}, nil
	}

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "127.0.0.1",
		Port: 1234,
		Send: "PING\r\n",
	}, 5000)
	if status != checkCritical {
		t.Fatalf("TCP send failure status = %d, want %d", status, checkCritical)
	}
	if !strings.Contains(output, "Send failed: chkT write failed") {
		t.Fatalf("TCP send failure output = %q", output)
	}
}

// ---------------------------------------------------------------------------
// Edge case tests
// ---------------------------------------------------------------------------

func TestHTTPCheck_MethodUppercased(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" {
			t.Errorf("expected PUT, got %s", r.Method)
			w.WriteHeader(405)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:    srv.URL,
		Method: "put", // lowercase
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestExecuteCheck_ResponseTimeFallback(t *testing.T) {
	// When status/output are set directly (unknown type), responseTimeMs should be calculated
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-fallback",
		CheckType: "invalid",
		TimeoutMs: 5000,
	})

	if result.ResponseTimeMs < 0 {
		t.Fatalf("expected non-negative response time, got %f", result.ResponseTimeMs)
	}
}

func TestHTTPCheck_TLSServerNoVerify(t *testing.T) {
	// Create a TLS server with custom cert
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, "secure")
	}))
	srv.TLS = &tls.Config{}
	srv.StartTLS()
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       srv.URL,
		VerifySsl: false,
		Regex:     "secure",
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_HeadMethod(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			t.Errorf("expected HEAD, got %s", r.Method)
		}
		w.Header().Set("Content-Length", "1234")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:    srv.URL,
		Method: "HEAD",
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_DeleteMethod(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "DELETE" {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:            srv.URL,
		Method:         "DELETE",
		ExpectedStatus: 204,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
}

func TestHTTPCheck_RegexOnEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		// No body written
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:   srv.URL,
		Regex: "something",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 (regex no match on empty body), got %d: %s", status, output)
	}
}

func TestHTTPCheck_MultipleRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusFound)
		case "/c":
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, "final")
		}
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             srv.URL + "/a",
		FollowRedirects: true,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 after multiple redirects, got %d: %s", status, output)
	}
}

func TestHTTPCheck_EmptyHeadersMap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:     srv.URL,
		Headers: map[string]string{},
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 with empty headers, got %d: %s", status, output)
	}
}

// ---------------------------------------------------------------------------
// SSL check tests
// ---------------------------------------------------------------------------

func TestCertificateDaysRemainingRecentlyExpired(t *testing.T) {
	now := time.Now()
	days, expired := certificateDaysRemaining(now, now.Add(-time.Hour))
	if !expired {
		t.Fatal("certificate expired one hour ago was not classified as expired")
	}
	if days != 0 {
		t.Fatalf("days = %d, want 0 for a certificate expired less than one day", days)
	}
}

func TestCertificateExpiryPhrase(t *testing.T) {
	tests := []struct {
		name    string
		daysAgo int
		want    string
	}{
		{"expired less than a day ago reads today", 0, "expired today"},
		{"expired one day ago", 1, "expired 1 days ago"},
		{"expired several days ago", 2, "expired 2 days ago"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := certificateExpiryPhrase(tt.daysAgo); got != tt.want {
				t.Errorf("certificateExpiryPhrase(%d) = %q, want %q", tt.daysAgo, got, tt.want)
			}
		})
	}
}

func TestExecuteCheck_MissingSSLConfig(t *testing.T) {
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-ssl-missing",
		CheckType: "ssl",
		TimeoutMs: 5000,
	})
	if result.Status != 3 {
		t.Fatalf("expected status 3, got %d", result.Status)
	}
	if !strings.Contains(result.Output, "Missing SSL config") {
		t.Fatalf("expected missing SSL config message, got %s", result.Output)
	}
}

func TestExecuteCheck_SSLRouting(t *testing.T) {
	// Start a local TLS server with a self-signed cert
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	withTestSSLRootCA(t, srv.Certificate())

	// Parse the port from the test server URL
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(srv.URL, "https://"), "http://"))

	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-route-ssl",
		CheckType: "ssl",
		TimeoutMs: 5000,
		Config: &pb.Check_Ssl{
			Ssl: &pb.SslCheckConfig{
				Host:        "127.0.0.1",
				Port:        parsePort(portStr),
				WarningDays: 7,
			},
		},
	})
	// The test server has a valid cert, so should be OK
	if result.Status == 3 {
		t.Fatalf("expected routing to SSL handler, got status 3 (UNKNOWN): %s", result.Output)
	}
}

func TestSSLCheck_ValidCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	withTestSSLRootCA(t, srv.Certificate())

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 1,
	}, 5000)

	// httptest TLS cert is valid, should be OK with warning_days=1
	if status != 0 {
		t.Fatalf("expected status 0, got %d: %s", status, output)
	}
	if !strings.Contains(output, "OK: Certificate") {
		t.Fatalf("expected OK message, got %s", output)
	}
}

func TestSSLCheck_WarningThreshold(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	withTestSSLRootCA(t, srv.Certificate())

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	// httptest certs typically expire within a few years.
	// Set warning_days very high to trigger WARNING.
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 999999,
	}, 5000)

	if status != 1 {
		t.Fatalf("expected status 1 (WARNING), got %d: %s", status, output)
	}
	if !strings.Contains(output, "WARNING: Certificate") {
		t.Fatalf("expected WARNING message, got %s", output)
	}
}

func TestSSLCheck_WarningThresholdIncludesExactDay(t *testing.T) {
	now := time.Now()
	cert := chkTSelfSignedCert(t, now.Add(-time.Hour), now.Add(7*24*time.Hour+time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "127.0.0.1", Port: parsePort(port), WarningDays: 7,
	}, 5000)
	if status != checkWarning {
		t.Fatalf("status/output = %d/%q, want a certificate with exactly seven days remaining to warn", status, output)
	}
}

func TestSSLCheck_ConnectionFailure(t *testing.T) {
	// Use non-routable address
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "192.0.2.1",
		Port: 443,
	}, 1000)

	if status != 2 {
		t.Fatalf("expected status 2 (CRITICAL), got %d: %s", status, output)
	}
	if !strings.Contains(output, "Connection failed") {
		t.Fatalf("expected connection failed message, got %s", output)
	}
}

// TestSSLCheck_PlainTCPPortIsCritical: a service that accepts TCP but never
// speaks TLS fails the handshake, which means the monitored service is down.
// It must page as CRITICAL, matching the cloud executor, not sit at UNKNOWN
// forever (issue 5140).
func TestSSLCheck_PlainTCPPortIsCritical(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			// Answer the ClientHello with plain text so the handshake fails.
			_, _ = conn.Write([]byte("hello\n"))
			_ = conn.Close()
		}
	}()

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "127.0.0.1",
		Port: parsePort(portFromListener(ln)),
	}, 5000)
	if status != 2 {
		t.Fatalf("expected status 2 (CRITICAL), got %d: %s", status, output)
	}
}

func TestSSLCheck_HonorsCancelledContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	status, _ := executeSSLCheck(ctx, &pb.SslCheckConfig{
		Host: "127.0.0.1",
		Port: parsePort(portFromListener(ln)),
	}, 5000)
	if status != 3 {
		t.Fatalf("expected status 3, got %d", status)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancelled check took %v", elapsed)
	}

	select {
	case conn := <-accepted:
		_ = conn.Close()
	default:
	}
}

func TestSSLCheck_ClosedPort(t *testing.T) {
	// Bind and immediately close to get a port that refuses connections
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := parsePort(portFromListener(ln))
	_ = ln.Close()

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "127.0.0.1",
		Port: port,
	}, 2000)

	if status != 2 {
		t.Fatalf("expected status 2, got %d: %s", status, output)
	}
}

func TestSSLCheck_DefaultPort443(t *testing.T) {
	// When port is 0 (unset), should default to 443.
	// We just verify it doesn't crash.
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "192.0.2.1",
		Port: 0,
	}, 500)

	// Should fail to connect (non-routable), but shouldn't crash
	if status != 3 {
		t.Logf("SSL check with default port returned status %d: %s", status, output)
	}
}

func TestSSLCheck_DefaultWarningDays30(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	withTestSSLRootCA(t, srv.Certificate())

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	// warning_days=0 should default to 30
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 0,
	}, 5000)

	// httptest certs are valid for ~1 year, with default 30 days warning should be OK
	if status != 0 {
		t.Fatalf("expected status 0 with default warning_days, got %d: %s", status, output)
	}
}

func TestSSLCheck_SelfSignedCertificateIsCritical(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 7,
		VerifyChain: true,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for untrusted certificate, got %d: %s", status, output)
	}
	if !strings.Contains(output, "CRITICAL: Certificate for") ||
		!strings.Contains(output, "is not trusted:") {
		t.Fatalf("expected certificate trust failure output, got %s", output)
	}
}

// With verify_chain unset the check grades expiry only, matching the cloud
// executor's verify_none handshake: a self-signed but otherwise live
// certificate is OK, not CRITICAL (issue 5141).
func TestSSLCheck_SelfSignedCertificateExpiryOnlyIsOK(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 7,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 grading expiry only, got %d: %s", status, output)
	}
	if !strings.Contains(output, "OK: Certificate") {
		t.Fatalf("expected OK output, got %s", output)
	}
}

// A not-yet-valid certificate still grades on its notAfter under the
// expiry-only policy; the notBefore check belongs to verify_chain.
func TestSSLCheck_NotYetValidCertificateExpiryOnlyIsOK(t *testing.T) {
	cert := chkTSelfSignedCert(t, time.Now().Add(48*time.Hour), time.Now().Add(96*time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 1,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 grading expiry only, got %d: %s", status, output)
	}
	if !strings.Contains(output, "OK: Certificate") {
		t.Fatalf("expected OK output, got %s", output)
	}
}

// The root store is only consulted under verify_chain, so a load failure
// must not break expiry-only grading.
func TestSSLCheck_ExpiryOnlyIgnoresRootCAFailure(t *testing.T) {
	orig := sslRootCAs
	defer func() { sslRootCAs = orig }()
	sslRootCAs = func() (*x509.CertPool, error) {
		return nil, errors.New("root store unavailable")
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 7,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 without consulting the root store, got %d: %s", status, output)
	}
	if !strings.Contains(output, "OK: Certificate") {
		t.Fatalf("expected OK output, got %s", output)
	}
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

// portFromListener extracts the port string from a net.Listener's address.
func portFromListener(ln net.Listener) string {
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// parsePort converts a port string to uint32 for use in proto configs.
func parsePort(s string) uint32 {
	var port uint32
	_, _ = fmt.Sscanf(s, "%d", &port)
	return port
}

func withTestSSLRootCA(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	orig := sslRootCAs
	sslRootCAs = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return pool, nil
	}
	t.Cleanup(func() { sslRootCAs = orig })
}

// ---------------------------------------------------------------------------
// chkT: branch coverage for checks.go error paths
// ---------------------------------------------------------------------------

// chkTOrigSslRootCAs captures the production sslRootCAs implementation before
// any test can replace it.
var chkTOrigSslRootCAs = sslRootCAs

// chkTRawHTTPServer serves a hand-written HTTP response and then closes the
// connection, which lets tests force response-body read failures.
func chkTRawHTTPServer(t *testing.T, header string, body []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				if _, err := conn.Write([]byte(header)); err != nil {
					return
				}
				_, _ = conn.Write(body)
			}()
		}
	}()

	return "http://" + ln.Addr().String()
}

func TestChkTHTTPCheckBodyReadErrorWithRegex(t *testing.T) {
	url := chkTRawHTTPServer(t,
		"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n",
		[]byte("truncated"))

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       url,
		Regex:     "truncated",
		VerifySsl: true,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for truncated body, got %d: %s", status, output)
	}

	if !strings.Contains(output, "Failed to read body") {
		t.Fatalf("expected read-body failure, got %s", output)
	}
}
func TestDrainHTTPBodyDetectsTruncatedContentLength(t *testing.T) {
	err := drainHTTPBody(strings.NewReader("short"), 10)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("drain error = %v, want unexpected EOF", err)
	}
}

func TestChkTHTTPCheckDrainErrorWithoutRegex(t *testing.T) {
	url := chkTRawHTTPServer(t,
		"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n",
		[]byte("truncated"))

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:       url,
		VerifySsl: true,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for truncated body, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Failed to read body") {
		t.Fatalf("expected read-body failure, got %s", output)
	}
}

// chkTDeadlineErrConn is a net.Conn whose SetDeadline always fails.
type chkTDeadlineErrConn struct {
	net.Conn
}

func (c *chkTDeadlineErrConn) SetDeadline(time.Time) error {
	return errors.New("chkT deadline unsupported")
}

func TestChkTTCPCheckSetDeadlineFailure(t *testing.T) {
	orig := tcpDialContext
	defer func() { tcpDialContext = orig }()

	tcpDialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		return &chkTDeadlineErrConn{Conn: client}, nil
	}

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host: "127.0.0.1",
		Port: 1234,
		Send: "PING\r\n",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 when SetDeadline fails, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Set deadline failed") {
		t.Fatalf("expected set-deadline failure, got %s", output)
	}
	if !strings.Contains(output, "chkT deadline unsupported") {
		t.Fatalf("expected wrapped conn error, got %s", output)
	}
}

func TestTCPCheck_LongBinaryMismatchOutputIsBoundedAndPrintable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// 80 KiB of binary filler pushes the read loop past its 64 KiB budget
	// without ever containing the expected banner.
	filler := bytes.Repeat([]byte{0x00, 0x01, 0x02, 'x', 0xff}, 16<<10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = conn.Write(filler)
			}()
		}
	}()

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{
		Host:   "127.0.0.1",
		Port:   parsePort(portFromListener(ln)),
		Expect: "chkT-never-sent",
	}, 10000)

	if status != 2 {
		t.Fatalf("expected status 2 when expect never matches, got %d", status)
	}
	if !strings.HasPrefix(output, "Unexpected response: ") {
		t.Fatalf("expected unexpected-response output, got %.60s", output)
	}
	if len(output) > len("Unexpected response: ")+maxTCPOutputBytes+64 {
		t.Fatalf("expected bounded output, got %d bytes", len(output))
	}
	if !strings.Contains(output, "bytes received") {
		t.Fatalf("expected true response size note, got %q", output)
	}
	for _, b := range []byte(output) {
		if b < 0x20 || b > 0x7e {
			t.Fatalf("expected printable ASCII output, found byte 0x%02x", b)
		}
	}
}

func TestTCPResponseForOutput_TruncatesSanitizesAndReportsByteCount(t *testing.T) {
	response := bytes.Repeat([]byte{0x00, 'A', 0xff}, maxTCPOutputBytes)
	output := tcpResponseForOutput(response)

	if len(output) > maxTCPOutputBytes+64 {
		t.Fatalf("expected bounded output, got %d bytes", len(output))
	}
	if !strings.Contains(output, fmt.Sprintf("%d bytes received", len(response))) {
		t.Fatalf("expected true response size in %q", output)
	}
	for _, b := range []byte(output) {
		if b < 0x20 || b > 0x7e {
			t.Fatalf("expected printable ASCII output, found byte 0x%02x", b)
		}
	}
}

// chkTZeroWriter accepts nothing while reporting success, which is the
// io.ErrShortWrite condition writeAll guards against.
type chkTZeroWriter struct {
	calls int
}

func (w *chkTZeroWriter) Write(p []byte) (int, error) {
	w.calls++
	return 0, nil
}

func TestChkTWriteAllShortWrite(t *testing.T) {
	w := &chkTZeroWriter{}
	err := writeAll(w, []byte("payload"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite, got %v", err)
	}
	if w.calls != 1 {
		t.Fatalf("expected writeAll to bail out after one write, got %d", w.calls)
	}
}

// Go's stub resolver reports "no such host" for an empty answer section, so a
// record-less success can only be produced through the lookup seam.
func TestChkTDNSCheckNoRecordsFound(t *testing.T) {
	orig := dnsLookupTXT
	defer func() { dnsLookupTXT = orig }()

	var gotHost string
	dnsLookupTXT = func(_ *net.Resolver, _ context.Context, host string) ([]string, error) {
		gotHost = host
		return nil, nil
	}

	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		Hostname:   "chkt-empty.example",
		RecordType: "txt",
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for an empty record set, got %d: %s", status, output)
	}
	if output != "No TXT records found" {
		t.Fatalf("expected no-records output, got %s", output)
	}
	if gotHost != "chkt-empty.example" {
		t.Fatalf("expected the configured hostname to be looked up, got %q", gotHost)
	}
}

// Go returns CNAME and MX names as FQDNs with a trailing dot, so an operator
// who enters "example.com" used to get a permanent CRITICAL.
func TestChkTDNSAnswerMatches(t *testing.T) {
	tests := []struct {
		name       string
		recordType string
		results    []string
		expected   string
		want       bool
	}{
		{"cname answer keeps its trailing dot", "CNAME", []string{"example.com."}, "example.com", true},
		{"expected carries the trailing dot", "CNAME", []string{"example.com"}, "example.com.", true},
		{"cname comparison ignores case", "CNAME", []string{"EXAMPLE.COM."}, "example.com", true},
		{"cname mismatch", "CNAME", []string{"other.example.com."}, "example.com", false},
		{"mx preference and host", "MX", []string{"10 mx.example.com."}, "10 mx.example.com", true},
		{"mx host alone", "MX", []string{"10 mx.example.com."}, "mx.example.com", true},
		{"mx host comparison ignores case", "MX", []string{"10 MX.EXAMPLE.COM."}, "mx.example.com", true},
		{"mx wrong preference", "MX", []string{"10 mx.example.com."}, "20 mx.example.com", false},
		{"mx picks the matching record", "MX", []string{"10 a.example.com.", "20 b.example.com."}, "b.example.com", true},
		{"txt is never split on spaces", "TXT", []string{"hello v=spf1"}, "v=spf1", false},
		{"txt trailing dot belongs to the value", "TXT", []string{"mail.example.com."}, "mail.example.com", false},
		{"txt exact value", "TXT", []string{"v=spf1 -all"}, "v=spf1 -all", true},
		{"address record", "A", []string{"10.0.0.2", "10.0.0.1"}, "10.0.0.1", true},
		{"address record with a stray dot", "A", []string{"10.0.0.1"}, "10.0.0.1.", false},
		{"expanded IPv6 address", "AAAA", []string{"2001:db8::a"}, "2001:0db8:0000:0000:0000:0000:0000:000a", true},
		{"IPv6 hexadecimal case", "AAAA", []string{"2001:db8::a"}, "2001:DB8::A", true},
		{"different IPv6 address", "AAAA", []string{"2001:db8::a"}, "2001:db8::b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dnsAnswerMatches(tt.recordType, tt.results, tt.expected); got != tt.want {
				t.Fatalf("dnsAnswerMatches(%q, %v, %q) = %v, want %v",
					tt.recordType, tt.results, tt.expected, got, tt.want)
			}
		})
	}
}

// The lookup seam is the only way to feed executeDNSCheck a fixed answer. TXT
// values are compared exactly, so the trailing-dot handling must not leak out
// of the hostname-valued record types.
func TestChkTDNSCheckTXTExpectedIsExact(t *testing.T) {
	orig := dnsLookupTXT
	defer func() { dnsLookupTXT = orig }()
	dnsLookupTXT = func(_ *net.Resolver, _ context.Context, _ string) ([]string, error) {
		return []string{"v=spf1 include:example.com"}, nil
	}

	config := &pb.DnsCheckConfig{
		Hostname:   "chkt-dot.example",
		RecordType: "TXT",
		Expected:   "v=spf1 include:example.com",
	}
	if status, output := executeDNSCheck(context.Background(), config, 5000); status != checkOK {
		t.Fatalf("status = %d (%s), want OK for the exact TXT value", status, output)
	}

	config.Expected = "v=spf1 include:example.com."
	if status, output := executeDNSCheck(context.Background(), config, 5000); status != checkCritical {
		t.Fatalf("status = %d (%s), want CRITICAL: a trailing dot is part of a TXT value", status, output)
	}
}

func TestDNSCheckMalformedTXTResultRemainsDeliverable(t *testing.T) {
	originalLookup := dnsLookupTXT
	dnsLookupTXT = func(*net.Resolver, context.Context, string) ([]string, error) {
		return []string{"bad\xffvalue"}, nil
	}
	t.Cleanup(func() { dnsLookupTXT = originalLookup })
	result := ExecuteCheck(context.Background(), &pb.Check{
		Id: "txt-utf8", CheckType: "dns", TimeoutMs: 1000,
		Config: &pb.Check_Dns{Dns: &pb.DnsCheckConfig{Hostname: "example.test", RecordType: "TXT"}},
	})
	if result.Status != checkOK {
		t.Fatalf("status = %d, want successful TXT lookup", result.Status)
	}
	if _, ok := encodeOutbound("check_result", result, result.CheckId); !ok {
		t.Fatal("binary TXT content made the check result undeliverable")
	}
	if result.Output != "Resolved to: bad\uFFFDvalue" {
		t.Fatalf("output = %q, want sanitized TXT text", result.Output)
	}
}

func TestChkTSslRootCAsSystemPoolError(t *testing.T) {
	origPool := sslRootCAsPool
	origSystem := systemCertPool
	defer func() {
		sslRootCAsPool = origPool
		systemCertPool = origSystem
	}()

	sslRootCAsPool = nil
	wantErr := errors.New("chkT no system roots")
	systemCertPool = func() (*x509.CertPool, error) { return nil, wantErr }

	pool, err := chkTOrigSslRootCAs()
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected the system pool error, got %v", err)
	}
	if pool != nil {
		t.Fatalf("expected a nil pool on failure, got %v", pool)
	}
	if sslRootCAsPool != nil {
		t.Fatal("expected failures not to populate the cache")
	}
}

func TestChkTSSLCheckRootCALoadFailure(t *testing.T) {
	orig := sslRootCAs
	defer func() { sslRootCAs = orig }()
	sslRootCAs = func() (*x509.CertPool, error) {
		return nil, errors.New("chkT root store unavailable")
	}

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        443,
		VerifyChain: true,
	}, 5000)

	if status != 3 {
		t.Fatalf("expected status 3 when root CAs fail to load, got %d: %s", status, output)
	}
	if !strings.Contains(output, "Failed to load system root CAs") {
		t.Fatalf("expected root CA failure output, got %s", output)
	}
}

func TestChkTSSLCheckNonTLSConnection(t *testing.T) {
	orig := sslDialTLS
	defer func() { sslDialTLS = orig }()
	sslDialTLS = func(_ context.Context, _ *net.Dialer, _ *tls.Config, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		return client, nil
	}

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "127.0.0.1",
		Port: 8443,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for a non-TLS conn, got %d: %s", status, output)
	}
	if output != "Connection did not negotiate TLS" {
		t.Fatalf("expected TLS negotiation output, got %s", output)
	}
}

func TestChkTSSLCheckNoPeerCertificates(t *testing.T) {
	orig := sslDialTLS
	defer func() { sslDialTLS = orig }()
	sslDialTLS = func(_ context.Context, _ *net.Dialer, _ *tls.Config, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		// Never handshaked, so the connection state carries no peer certs.
		return tls.Client(client, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}), nil
	}

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host: "certless.chkt.test",
		Port: 9443,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 without peer certs, got %d: %s", status, output)
	}
	if output != "No certificate presented by certless.chkt.test:9443" {
		t.Fatalf("expected no-certificate output, got %s", output)
	}
}

// chkTSelfSignedCert builds a self-signed leaf valid over the given window.
func chkTSelfSignedCert(t *testing.T, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(20260828),
		Subject:               pkix.Name{CommonName: "expired.chkt.test"},
		DNSNames:              []string{"expired.chkt.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestChkTSSLCheckExpiredCertificate(t *testing.T) {
	cert := chkTSelfSignedCert(t, time.Now().Add(-96*time.Hour), time.Now().Add(-48*time.Hour))

	orig := sslDialTLS
	defer func() { sslDialTLS = orig }()
	sslDialTLS = func(ctx context.Context, _ *net.Dialer, cfg *tls.Config, _, _ string) (net.Conn, error) {
		clientRaw, serverRaw := net.Pipe()
		t.Cleanup(func() { _ = serverRaw.Close() })

		go func() {
			server := tls.Server(serverRaw, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
			})
			_ = server.HandshakeContext(ctx)
		}()

		// Verification is deliberately skipped: the point of the check is what
		// executeSSLCheck concludes about an expired certificate.
		client := tls.Client(clientRaw, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         cfg.ServerName,
			InsecureSkipVerify: true,
		})
		if err := client.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return client, nil
	}

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "expired.chkt.test",
		Port:        443,
		WarningDays: 30,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for an expired certificate, got %d: %s", status, output)
	}
	want := fmt.Sprintf("CRITICAL: Certificate for expired.chkt.test:443 expired 2 days ago (%s)",
		cert.Leaf.NotAfter.Format("2006-01-02"))
	if output != want {
		t.Fatalf("expected %q, got %q", want, output)
	}
}

func TestSSLCheck_ExpiredCertificateHandshakeIsCritical(t *testing.T) {
	cert := chkTSelfSignedCert(t, time.Now().Add(-96*time.Hour), time.Now().Add(-48*time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 30,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 rather than a handshake failure, got %d: %s", status, output)
	}
	if !strings.Contains(output, "expired 2 days ago") {
		t.Fatalf("expected certificate expiry output, got %s", output)
	}
}

func TestSSLCheck_NotYetValidCertificateIsCritical(t *testing.T) {
	cert := chkTSelfSignedCert(t, time.Now().Add(48*time.Hour), time.Now().Add(96*time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
		Host:        "127.0.0.1",
		Port:        parsePort(portStr),
		WarningDays: 30,
		VerifyChain: true,
	}, 5000)

	if status != 2 {
		t.Fatalf("expected status 2 for a not-yet-valid certificate, got %d: %s", status, output)
	}
	if !strings.Contains(output, "is not valid until") {
		t.Fatalf("expected not-yet-valid output, got %s", output)
	}
}

// ---------------------------------------------------------------------------
// chkT: property tests
// ---------------------------------------------------------------------------

// chkTChunkWriter accepts at most chunk bytes per Write and optionally fails
// once failAfter bytes have been accepted.
type chkTChunkWriter struct {
	buf       bytes.Buffer
	chunk     int
	failAfter int // negative disables failures
	err       error
}

func (w *chkTChunkWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n > w.chunk {
		n = w.chunk
	}
	if w.failAfter >= 0 {
		remaining := w.failAfter - w.buf.Len()
		if n >= remaining {
			w.buf.Write(p[:remaining])
			return remaining, w.err
		}
	}
	w.buf.Write(p[:n])
	return n, nil
}

func TestPropChkWriteAll(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		data := rapid.SliceOf(rapid.Byte()).Draw(t, "data")
		chunk := rapid.IntRange(1, 64).Draw(t, "chunk")

		w := &chkTChunkWriter{chunk: chunk, failAfter: -1}
		if err := writeAll(w, data); err != nil {
			t.Fatalf("writeAll returned %v for %d bytes", err, len(data))
		}
		if !bytes.Equal(w.buf.Bytes(), data) {
			t.Fatalf("writer received %d bytes, want %d identical bytes", w.buf.Len(), len(data))
		}

		if len(data) == 0 {
			return
		}

		prefix := rapid.IntRange(0, len(data)-1).Draw(t, "prefix")
		wantErr := errors.New("chkT write failure")
		fw := &chkTChunkWriter{chunk: chunk, failAfter: prefix, err: wantErr}
		if err := writeAll(fw, data); !errors.Is(err, wantErr) {
			t.Fatalf("expected the writer error after %d bytes, got %v", prefix, err)
		}
		if fw.buf.Len() != prefix {
			t.Fatalf("writer accepted %d bytes, want %d", fw.buf.Len(), prefix)
		}
		if !bytes.Equal(fw.buf.Bytes(), data[:prefix]) {
			t.Fatal("writer received bytes out of order")
		}
	})
}

func TestPropChkCheckTimeout(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		ms := rapid.IntRange(1, 4_000_000).Draw(t, "timeoutMs")

		got := checkTimeout(uint32(ms))
		if want := time.Duration(ms) * time.Millisecond; got != want {
			t.Fatalf("checkTimeout(%d) = %v, want %v", ms, got, want)
		}
		if got <= 0 {
			t.Fatalf("checkTimeout(%d) = %v, want a positive duration", ms, got)
		}
	})

	if got := checkTimeout(0); got != 10*time.Second {
		t.Fatalf("checkTimeout(0) = %v, want 10s", got)
	}
}

// ---------------------------------------------------------------------------
// chkT: regex cache eviction and certificate chain building
// ---------------------------------------------------------------------------

func TestChkTHTTPRegexCacheEvictsOldestPattern(t *testing.T) {
	chkTResetHTTPRegexCache(t)

	oldest, err := cachedHTTPRegex(`chkT-pattern-0`)
	if err != nil {
		t.Fatal(err)
	}
	// Fill the rest of the capacity so `oldest` is the head of the FIFO.
	var newest *regexp.Regexp
	for i := 1; i < maxHTTPRegexCacheEntries; i++ {
		newest, err = cachedHTTPRegex(fmt.Sprintf(`chkT-pattern-%d`, i))
		if err != nil {
			t.Fatal(err)
		}
	}

	// At capacity nothing has been dropped yet.
	atCapacity, err := cachedHTTPRegex(`chkT-pattern-0`)
	if err != nil {
		t.Fatal(err)
	}
	if atCapacity != oldest {
		t.Fatalf("got a fresh regex %p at capacity, want the cached instance %p", atCapacity, oldest)
	}

	// One pattern beyond capacity evicts the oldest entry.
	if _, err := cachedHTTPRegex(`chkT-pattern-overflow`); err != nil {
		t.Fatal(err)
	}

	recompiled, err := cachedHTTPRegex(`chkT-pattern-0`)
	if err != nil {
		t.Fatal(err)
	}
	if recompiled == oldest {
		t.Fatalf("got the pre-eviction instance %p, want a recompiled regex", recompiled)
	}
	if !recompiled.MatchString("chkT-pattern-0") {
		t.Fatal("recompiled regex does not match its own pattern")
	}

	// Eviction is FIFO: the newest survivor is still served from the cache.
	survivor, err := cachedHTTPRegex(fmt.Sprintf(`chkT-pattern-%d`, maxHTTPRegexCacheEntries-1))
	if err != nil {
		t.Fatal(err)
	}
	if survivor != newest {
		t.Fatalf("got a fresh regex %p for the newest pattern, want the cached instance %p", survivor, newest)
	}
}

// chkTChainedCert builds a root CA, an intermediate CA signed by that root, and
// a loopback leaf signed by the intermediate. The returned tls.Certificate
// presents leaf+intermediate, so the chain only verifies against the returned
// root when the verifier collects the presented intermediate.
func chkTChainedCert(t *testing.T, notAfter time.Time) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	issue := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return der, cert
	}

	notBefore := time.Now().Add(-time.Hour)
	caTemplate := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             notBefore,
			NotAfter:              notAfter.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}

	rootKey := newKey()
	rootTmpl := caTemplate(20260910, "chkT root CA")
	_, root := issue(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)

	interKey := newKey()
	interDER, inter := issue(caTemplate(20260911, "chkT intermediate CA"), root, &interKey.PublicKey, rootKey)

	leafKey := newKey()
	leafDER, leaf := issue(&x509.Certificate{
		SerialNumber:          big.NewInt(20260912),
		Subject:               pkix.Name{CommonName: "chkT chained leaf"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}, inter, &leafKey.PublicKey, interKey)

	return tls.Certificate{
		Certificate: [][]byte{leafDER, interDER},
		PrivateKey:  leafKey,
		Leaf:        leaf,
	}, root
}

func TestChkTSSLCheckUsesPresentedIntermediates(t *testing.T) {
	notAfter := time.Now().Add(200 * 24 * time.Hour)
	chain, root := chkTChainedCert(t, notAfter)
	withTestSSLRootCA(t, root)

	leafOnly := tls.Certificate{
		Certificate: chain.Certificate[:1],
		PrivateKey:  chain.PrivateKey,
		Leaf:        chain.Leaf,
	}

	tests := []struct {
		name       string
		presented  tls.Certificate
		wantStatus uint32
		wantOutput string // %d is the loopback server port
	}{
		{
			name:       "leaf with intermediate",
			presented:  chain,
			wantStatus: 0,
			wantOutput: "OK: Certificate for 127.0.0.1:%d valid for ",
		},
		{
			name:       "leaf without intermediate",
			presented:  leafOnly,
			wantStatus: 2,
			wantOutput: "CRITICAL: Certificate for 127.0.0.1:%d is not trusted:",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			srv.TLS = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{tc.presented},
			}
			srv.StartTLS()
			defer srv.Close()

			_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
			if err != nil {
				t.Fatal(err)
			}
			port := parsePort(portStr)

			status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{
				Host:        "127.0.0.1",
				Port:        port,
				WarningDays: 30,
				VerifyChain: true,
			}, 5000)

			if status != tc.wantStatus {
				t.Fatalf("got status %d, want %d: %s", status, tc.wantStatus, output)
			}
			want := fmt.Sprintf(tc.wantOutput, port)
			if !strings.Contains(output, want) {
				t.Fatalf("got output %q, want it to contain %q", output, want)
			}
			if tc.wantStatus == 0 && !strings.Contains(output, chain.Leaf.NotAfter.Format("2006-01-02")) {
				t.Fatalf("got output %q, want the leaf expiry date %s", output, chain.Leaf.NotAfter.Format("2006-01-02"))
			}
		})
	}
}

// An empty host makes net.JoinHostPort produce ":port", which Go dials on
// the local system, so the agent would report its own service as the
// target's. Both checks must refuse before dialing.
func TestTCPCheck_EmptyHostIsUnknownWithoutDialing(t *testing.T) {
	orig := tcpDialContext
	t.Cleanup(func() { tcpDialContext = orig })
	tcpDialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Error("TCP check dialed with an empty host")
		return nil, errors.New("unexpected dial")
	}

	status, output := executeTCPCheck(context.Background(), &pb.TcpCheckConfig{Port: 22}, 1000)
	if status != checkUnknown || output != "TCP check has no host configured" {
		t.Fatalf("status = %d, output = %q; want UNKNOWN missing-host result", status, output)
	}
}

func TestSSLCheck_EmptyHostIsUnknownWithoutDialing(t *testing.T) {
	orig := sslDialTLS
	t.Cleanup(func() { sslDialTLS = orig })
	sslDialTLS = func(context.Context, *net.Dialer, *tls.Config, string, string) (net.Conn, error) {
		t.Error("SSL check dialed with an empty host")
		return nil, errors.New("unexpected dial")
	}

	status, output := executeSSLCheck(context.Background(), &pb.SslCheckConfig{Port: 443}, 1000)
	if status != checkUnknown || output != "SSL check has no host configured" {
		t.Fatalf("status = %d, output = %q; want UNKNOWN missing-host result", status, output)
	}
}

// Sub-millisecond checks must keep their fractional time: the proto field is
// a double, and whole-millisecond truncation reported fast checks as 0 ms.
func TestExecuteCheck_ResponseTimeKeepsSubMillisecondPrecision(t *testing.T) {
	orig := tcpDialContext
	t.Cleanup(func() { tcpDialContext = orig })
	tcpDialContext = func(context.Context, string, string) (net.Conn, error) {
		time.Sleep(200 * time.Microsecond)
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		return client, nil
	}

	result := ExecuteCheck(context.Background(), &pb.Check{
		Id:        "chk-precision",
		CheckType: "tcp",
		Config:    &pb.Check_Tcp{Tcp: &pb.TcpCheckConfig{Host: "192.0.2.1", Port: 80}},
	})
	if result.Status != checkOK {
		t.Fatalf("status = %d, output = %q; want OK", result.Status, result.Output)
	}
	ms := result.ResponseTimeMs
	if ms <= 0 || ms == math.Trunc(ms) {
		t.Fatalf("ResponseTimeMs = %v, want a positive value with a fractional part", ms)
	}
}

// Go keeps a caller's Host override only across relative redirects. An
// absolute Location back to the same address must still carry the override,
// or the follow-up request reaches the server's default virtual host.
func TestHTTPCheck_HostOverrideSurvivesAbsoluteSameHostRedirect(t *testing.T) {
	const virtualHost = "virtual.example.test"
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != virtualHost {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path == "/start" {
			http.Redirect(w, r, srvURL+"/next", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	srvURL = srv.URL

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             srv.URL + "/start",
		Headers:         map[string]string{"Host": virtualHost},
		VerifySsl:       true,
		FollowRedirects: true,
	}, 5000)
	if status != checkOK {
		t.Fatalf("status = %d, output = %q; want OK with Host kept across redirect", status, output)
	}
}

// Issue 5142: a check that asserts "this URL redirects" passes on the
// redirect response itself. Following it lands on a different status, so an
// expected 3xx with follow_redirects must stop at the redirect hop the way
// the cloud executor does.
func TestHTTPCheck_ExpectedRedirectStatusStopsFollowing(t *testing.T) {
	var finalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			finalHits.Add(1)
			w.WriteHeader(200)
			return
		}
		http.Redirect(w, r, "/final", http.StatusMovedPermanently)
	}))
	defer srv.Close()

	status, output := executeHTTPCheck(context.Background(), &pb.HttpCheckConfig{
		Url:             srv.URL + "/",
		FollowRedirects: true,
		ExpectedStatus:  301,
	}, 5000)

	if status != 0 {
		t.Fatalf("expected status 0 for expected 301, got %d: %s", status, output)
	}
	if !strings.Contains(output, "HTTP 301") {
		t.Fatalf("expected output reporting the 301 response, got %s", output)
	}
	if finalHits.Load() != 0 {
		t.Fatalf("expected redirect target to never be requested, got %d hits", finalHits.Load())
	}
}

// TestExecuteCheckOutputLengthBound caps the wire output: the server refuses
// a CheckResult whose output exceeds 10,000 bytes and drops the whole
// result_batch frame with it, so no check type may produce an unbounded
// string.
func TestExecuteCheckOutputLengthBound(t *testing.T) {
	t.Run("long non-matching content pattern", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("short body"))
		}))
		defer srv.Close()

		result := ExecuteCheck(context.Background(), &pb.Check{
			Id:        "chk-long-pattern",
			CheckType: "http",
			TimeoutMs: 5000,
			Config: &pb.Check_Http{
				Http: &pb.HttpCheckConfig{
					Url:   srv.URL,
					Regex: strings.Repeat("a", 20000),
				},
			},
		})
		if result.Status != checkCritical {
			t.Fatalf("expected status critical for a non-matching pattern, got %d", result.Status)
		}
		if len(result.Output) > maxCheckOutputBytes {
			t.Fatalf("output length: got %d, want <= %d", len(result.Output), maxCheckOutputBytes)
		}
		if !utf8.ValidString(result.Output) {
			t.Fatal("output must be valid UTF-8")
		}
	})

	t.Run("cap applies after UTF-8 replacement", func(t *testing.T) {
		// 3000 ASCII bytes plus 500 invalid bytes measure 3500 before
		// replacement but 4500 after: a cap applied before ToValidUTF8
		// would let the result out over the bound.
		checkType := strings.Repeat("x", 3000) + string(bytes.Repeat([]byte{0xff, 0xfe}, 250))
		result := ExecuteCheck(context.Background(), &pb.Check{
			Id:        "chk-invalid-utf8",
			CheckType: checkType,
			TimeoutMs: 5000,
		})
		if len(result.Output) > maxCheckOutputBytes {
			t.Fatalf("output length: got %d, want <= %d", len(result.Output), maxCheckOutputBytes)
		}
		if !utf8.ValidString(result.Output) {
			t.Fatal("output must be valid UTF-8 after truncation")
		}
	})
}

// NS resolves the zone's name servers; the server offers the type in its
// check form, so the agent must not answer UNKNOWN forever (issue 200).
func TestDNSCheck_NSRecord(t *testing.T) {
	orig := dnsLookupNS
	t.Cleanup(func() { dnsLookupNS = orig })
	dnsLookupNS = func(_ *net.Resolver, _ context.Context, _ string) ([]*net.NS, error) {
		return []*net.NS{{Host: "ns1.example.com."}, {Host: "ns2.example.com."}}, nil
	}

	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		RecordType: "NS", Hostname: "example.com",
	}, 5000)
	if status != checkOK {
		t.Fatalf("NS lookup status = %d, want OK: %s", status, output)
	}
	if !strings.Contains(output, "ns1.example.com.") || !strings.Contains(output, "ns2.example.com.") {
		t.Errorf("output %q missing the name servers", output)
	}

	// An expected value without the trailing dot, in any case, matches.
	status, _ = executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		RecordType: "NS", Hostname: "example.com", Expected: "NS1.Example.com",
	}, 5000)
	if status != checkOK {
		t.Errorf("expected match status = %d, want OK", status)
	}
	status, _ = executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		RecordType: "NS", Hostname: "example.com", Expected: "ns9.example.com",
	}, 5000)
	if status != checkCritical {
		t.Errorf("mismatched expected status = %d, want CRITICAL", status)
	}
}

// PTR resolves the reverse name of an IP; a non-IP target is CRITICAL with a
// clear message rather than a pointless query (issue 200).
func TestDNSCheck_PTRRecord(t *testing.T) {
	orig := dnsLookupAddr
	t.Cleanup(func() { dnsLookupAddr = orig })
	dnsLookupAddr = func(_ *net.Resolver, _ context.Context, addr string) ([]string, error) {
		if addr != "192.0.2.10" {
			t.Errorf("LookupAddr(%q), want 192.0.2.10", addr)
		}
		return []string{"host.example.com."}, nil
	}

	status, output := executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		RecordType: "PTR", Hostname: "192.0.2.10",
	}, 5000)
	if status != checkOK {
		t.Fatalf("PTR lookup status = %d, want OK: %s", status, output)
	}
	if !strings.Contains(output, "host.example.com.") {
		t.Errorf("output %q missing the reverse name", output)
	}

	status, _ = executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		RecordType: "PTR", Hostname: "192.0.2.10", Expected: "host.example.com",
	}, 5000)
	if status != checkOK {
		t.Errorf("expected match status = %d, want OK", status)
	}

	status, output = executeDNSCheck(context.Background(), &pb.DnsCheckConfig{
		RecordType: "PTR", Hostname: "not-an-ip",
	}, 5000)
	if status != checkCritical {
		t.Errorf("non-IP PTR status = %d, want CRITICAL: %s", status, output)
	}
}
