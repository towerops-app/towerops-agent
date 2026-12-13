// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func TestLogFlushTimeoutBound(t *testing.T) {
	if got := logFlushTimeout(); got != 2*time.Second {
		t.Fatalf("log flush timeout = %v, want 2s", got)
	}
}

func TestEnvironmentFallbackPrecedence(t *testing.T) {
	tests := []struct {
		name, preferred, legacy string
	}{
		{"log level", "TOWEROPS_LOG_LEVEL", "LOG_LEVEL"},
		{"log format", "TOWEROPS_LOG_FORMAT", "LOG_FORMAT"},
		{"trap enabled", "TOWEROPS_TRAP_ENABLED", "TRAP_ENABLED"},
		{"trap port", "TOWEROPS_TRAP_PORT", "TRAP_PORT"},
		{"trap community", "TOWEROPS_TRAP_COMMUNITY", "TRAP_COMMUNITY"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(tt.preferred, "")
			t.Setenv(tt.legacy, "legacy")
			if got := envFirst(tt.preferred, tt.legacy); got != "legacy" {
				t.Fatalf("legacy fallback = %q, want %q", got, "legacy")
			}

			t.Setenv(tt.preferred, "preferred")
			if got := envFirst(tt.preferred, tt.legacy); got != "preferred" {
				t.Fatalf("preferred value = %q, want %q", got, "preferred")
			}
		})
	}

	t.Setenv("TOWEROPS_TEST_UNSET", "")
	if got := envOrDefault("fallback", "TOWEROPS_TEST_UNSET"); got != "fallback" {
		t.Errorf("unset fallback = %q, want %q", got, "fallback")
	}
}

func cliTHostKeysFlag(t *testing.T) string {
	t.Helper()
	return "--host-keys-file=" + filepath.Join(t.TempDir(), "known_hosts.json")
}

func TestSanitizeURL(t *testing.T) {
	tests := []struct {
		input, want string
	}{
		{"wss://towerops.net/socket", "wss://towerops.net/socket"},
		{"wss://towerops.net/socket?token=secret", "wss://towerops.net/socket?***"},
		{"wss://towerops.net/socket?token=secret&key=abc", "wss://towerops.net/socket?***"},
		{"wss://user:password@towerops.net/socket", "wss://%2A%2A%2A@towerops.net/socket"},
		{"://invalid url", "[invalid URL]"},
		{"", ""},
	}
	for _, tt := range tests {
		got := sanitizeURL(tt.input)
		if got != tt.want {
			t.Errorf("sanitizeURL(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestFlagIsSet(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.String("my-flag", "", "test flag")
	fs.String("other", "", "another flag")

	// Not set
	_ = fs.Parse([]string{})
	if flagIsSet(fs, "my-flag") {
		t.Error("expected false for unset flag")
	}

	// Set
	_ = fs.Parse([]string{"--my-flag=hello"})
	if !flagIsSet(fs, "my-flag") {
		t.Error("expected true for set flag")
	}
	if flagIsSet(fs, "other") {
		t.Error("expected false for other unset flag")
	}
}

func TestStopSignalNotifierAfterShutdownStarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})

	go stopSignalNotifier(ctx, func() {
		close(stopped)
	})

	select {
	case <-stopped:
		t.Fatal("signal notifier stopped before shutdown started")
	default:
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("signal notifier was not stopped after shutdown started")
	}
}

func TestToWebSocketURL(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		insecure bool
		want     string
		wantErr  string
	}{
		{"http", "http://localhost:4000", true, "ws://localhost:4000", ""},
		{"uppercase http", "HTTP://LocalHost:4000", true, "ws://LocalHost:4000", ""},
		{"https", "https://towerops.net", false, "wss://towerops.net", ""},
		{"uppercase https", "HTTPS://TowerOps.NET", false, "wss://TowerOps.NET", ""},
		{"ws", "ws://localhost:4000", true, "ws://localhost:4000", ""},
		{"uppercase ws", "WS://LocalHost:4000", true, "ws://LocalHost:4000", ""},
		{"wss", "wss://towerops.net", false, "wss://towerops.net", ""},
		{"uppercase wss", "WsS://TowerOps.NET", false, "wss://TowerOps.NET", ""},
		{"bare host", "towerops.net", false, "wss://towerops.net", ""},
		{"bare host with port", "localhost:4000", false, "wss://localhost:4000", ""},
		{"unsupported scheme", "ftp://example.com", false, "", `unsupported URL scheme "ftp"`},
		{"plaintext rejected", "ws://localhost:4000", false, "", "plaintext"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := toWebSocketURL(tt.input, tt.insecure)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %q, want it to contain %q", err, tt.wantErr)
				}
				if got != "" {
					t.Fatalf("result alongside error = %q, want empty", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("result = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidTrapPortBoundaries(t *testing.T) {
	for _, test := range []struct {
		port uint
		want bool
	}{
		{port: 0, want: false},
		{port: 1, want: true},
		{port: 65535, want: true},
		{port: 65536, want: false},
	} {
		if got := validTrapPort(test.port); got != test.want {
			t.Errorf("validTrapPort(%d) = %t, want %t", test.port, got, test.want)
		}
	}
}

func TestEnvDurationAcceptsZeroAndRejectsNegative(t *testing.T) {
	t.Setenv("TOWEROPS_TEST_ZERO_DURATION", "0s")
	if got := envDuration(time.Minute, "TOWEROPS_TEST_ZERO_DURATION"); got != 0 {
		t.Fatalf("zero duration = %v, want zero", got)
	}
	t.Setenv("TOWEROPS_TEST_NEGATIVE_DURATION", "-1ns")
	if got := envDuration(time.Minute, "TOWEROPS_TEST_NEGATIVE_DURATION"); got != time.Minute {
		t.Fatalf("negative duration = %v, want fallback %v", got, time.Minute)
	}
}

func TestRunMainMissingArgs(t *testing.T) {
	// Unset env vars to ensure flags are required
	t.Setenv("TOWEROPS_API_URL", "")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "")

	code := runMain(context.Background(), []string{})
	if code != 1 {
		t.Errorf("expected exit 1, got %d", code)
	}
}

func TestRunMainInvalidFlag(t *testing.T) {
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	originalStdout, originalStderr := os.Stdout, os.Stderr
	t.Cleanup(func() {
		os.Stdout, os.Stderr = originalStdout, originalStderr
		_ = stdoutWriter.Close()
		_ = stderrWriter.Close()
		_ = stdoutReader.Close()
		_ = stderrReader.Close()
	})
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter

	code := runMain(context.Background(), []string{"--nonexistent-flag"})

	if err := stdoutWriter.Close(); err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}
	if err := stderrWriter.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	os.Stdout, os.Stderr = originalStdout, originalStderr

	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
	stdout, err := io.ReadAll(stdoutReader)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	stderr, err := io.ReadAll(stderrReader)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	// Diagnostics belong on stderr; stdout stays clean so callers capturing it
	// never mistake an error page for help output.
	if !strings.Contains(string(stderr), "nonexistent-flag") {
		t.Errorf("stderr missing flag error:\n%s", stderr)
	}
	if len(stdout) != 0 {
		t.Errorf("flag error wrote to stdout: %q", stdout)
	}
}

func TestRunMainHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		t.Run(arg, func(t *testing.T) {
			// Secrets live in the environment on real deployments; the help
			// page renders flag defaults, so it must never echo them.
			t.Setenv("TOWEROPS_AGENT_TOKEN", "s3cret-token")
			t.Setenv("TOWEROPS_TRAP_COMMUNITY", "s3cret-community")
			t.Setenv("TOWEROPS_API_URL", "wss://agent:s3cret-apiurl@example.com")

			stdoutReader, stdoutWriter, err := os.Pipe()
			if err != nil {
				t.Fatalf("create stdout pipe: %v", err)
			}
			stderrReader, stderrWriter, err := os.Pipe()
			if err != nil {
				t.Fatalf("create stderr pipe: %v", err)
			}
			originalStdout, originalStderr := os.Stdout, os.Stderr
			t.Cleanup(func() {
				os.Stdout, os.Stderr = originalStdout, originalStderr
				_ = stdoutWriter.Close()
				_ = stderrWriter.Close()
				_ = stdoutReader.Close()
				_ = stderrReader.Close()
			})
			os.Stdout, os.Stderr = stdoutWriter, stderrWriter

			code := runMain(context.Background(), []string{arg})

			if err := stdoutWriter.Close(); err != nil {
				t.Fatalf("close stdout writer: %v", err)
			}
			if err := stderrWriter.Close(); err != nil {
				t.Fatalf("close stderr writer: %v", err)
			}
			os.Stdout, os.Stderr = originalStdout, originalStderr

			if code != 0 {
				t.Errorf("exit = %d, want 0", code)
			}
			stdout, err := io.ReadAll(stdoutReader)
			if err != nil {
				t.Fatalf("read stdout: %v", err)
			}
			stderr, err := io.ReadAll(stderrReader)
			if err != nil {
				t.Fatalf("read stderr: %v", err)
			}
			// The help page is the documented stdout contract: piping it into
			// grep or a file has to yield the flag list, not an empty stream.
			for _, want := range []string{"Usage of towerops-agent", "-api-url", "-trap-port", "-help"} {
				if !strings.Contains(string(stdout), want) {
					t.Errorf("help stdout missing %q:\n%s", want, stdout)
				}
			}
			if len(stderr) != 0 {
				t.Errorf("help wrote to stderr: %q", stderr)
			}
			for _, secret := range []string{"s3cret-token", "s3cret-community", "s3cret-apiurl"} {
				if strings.Contains(string(stdout), secret) {
					t.Errorf("help leaked %q to stdout:\n%s", secret, stdout)
				}
			}
		})
	}
}

// An explicitly empty flag overrides the environment, per the README's "Flags
// override their corresponding environment variables": `--token=` must reach
// the required-args check instead of silently picking up TOWEROPS_AGENT_TOKEN.
// `--api-url=` and `--trap-community=` share the same flagIsSet gate.
func TestRunMainExplicitEmptyFlagOverridesEnvironment(t *testing.T) {
	t.Setenv("TOWEROPS_API_URL", "wss://example.com")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "env-token")

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	originalStderr := os.Stderr
	originalLogger := slog.Default()
	t.Cleanup(func() {
		os.Stderr = originalStderr
		slog.SetDefault(originalLogger)
		_ = writer.Close()
		_ = reader.Close()
	})
	os.Stderr = writer

	// A cancelled context and a temp trust store keep an unguarded fallback
	// from reconnecting forever or writing known_hosts.json into the package
	// directory: it would return 0 here instead of hanging the test binary.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code := runMain(ctx, []string{"--token=", cliTHostKeysFlag(t)})

	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	os.Stderr = originalStderr
	stderr, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}

	if code != 1 {
		t.Errorf("exit = %d, want 1: --token= must not fall back to the environment", code)
	}
	// Naming the guarded step is what makes a regression diagnosable: without
	// it, an env-filled token simply starts a normal run.
	if !strings.Contains(string(stderr), "--api-url and --token are required") {
		t.Errorf("stderr missing required-args error:\n%s", stderr)
	}
}

func TestRunMainTokenFile(t *testing.T) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "token")
	_ = os.WriteFile(tokenPath, []byte("  test-token-123  \n"), 0600)

	t.Setenv("TOWEROPS_API_URL", "")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "")

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately so runAgent returns

	code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		"--token-file=" + tokenPath,
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("expected exit 0, got %d", code)
	}
}

func TestRunMainTokenFileMissing(t *testing.T) {
	code := runMain(context.Background(), []string{
		"--api-url=wss://example.com",
		"--token-file=/nonexistent/path",
	})
	if code != 1 {
		t.Errorf("expected exit 1, got %d", code)
	}
}

func TestRunMainPlaintextRejected(t *testing.T) {

	t.Setenv("TOWEROPS_API_URL", "")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "")

	code := runMain(context.Background(), []string{
		"--api-url=http://localhost:4000",
		"--token=test-token",
		"--insecure=false",
		cliTHostKeysFlag(t),
	})
	if code != 1 {
		t.Errorf("expected exit 1 for plaintext rejection, got %d", code)
	}
}

func TestRunMainPlaintextAllowedWithInsecureFlag(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	code := runMain(ctx, []string{
		"--api-url=HTTP://LocalHost:4000",
		"--token=test-token",
		"--insecure",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("expected exit 0 with --insecure, got %d", code)
	}
}

func TestRunMainPlaintextAllowedWithInsecureEnvironment(t *testing.T) {
	t.Setenv("TOWEROPS_INSECURE", "true")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	code := runMain(ctx, []string{
		"--api-url=http://localhost:4000",
		"--token=test-token",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("expected exit 0 with TOWEROPS_INSECURE, got %d", code)
	}
}

func TestRunMainLogLevels(t *testing.T) {
	for _, level := range []string{"debug", "warn", "warning", "error", "info"} {
		t.Run(level, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			code := runMain(ctx, []string{
				"--api-url=wss://example.com",
				"--token=test-token",
				"--log-level=" + level,
				cliTHostKeysFlag(t),
			})
			if code != 0 {
				t.Errorf("log level %q: expected exit 0, got %d", level, code)
			}
		})
	}
}

func TestRunMainInvalidLogLevelWarnsAndUsesInfo(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	originalStderr := os.Stderr
	originalLogger := slog.Default()
	t.Cleanup(func() {
		os.Stderr = originalStderr
		slog.SetDefault(originalLogger)
		_ = writer.Close()
		_ = reader.Close()
	})
	os.Stderr = writer

	// The token comes from the environment so runMain's process-table warning,
	// which is plain text on stderr, does not appear in the JSON log stream.
	t.Setenv("TOWEROPS_AGENT_TOKEN", "test-token")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		"--log-level=verbose",
		"--log-format=json",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if !slog.Default().Enabled(context.Background(), slog.LevelInfo) {
		t.Error("info logging is disabled after invalid log level")
	}
	if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		t.Error("debug logging is enabled after invalid log level")
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	os.Stderr = originalStderr
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}

	var foundWarning bool
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		if record["msg"] == "ignoring unrecognized log level" && record["value"] == "verbose" {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("logs missing invalid-level warning:\n%s", output)
	}
}

func TestRunMainInvalidLogFormatWarnsAndUsesText(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	originalStderr := os.Stderr
	originalLogger := slog.Default()
	t.Cleanup(func() {
		os.Stderr = originalStderr
		slog.SetDefault(originalLogger)
		_ = writer.Close()
		_ = reader.Close()
	})
	os.Stderr = writer
	t.Setenv("TOWEROPS_AGENT_TOKEN", "test-token")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		"--log-format=xml",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if _, ok := slog.Default().Handler().(*colorHandler); !ok {
		t.Errorf("handler = %T, want *colorHandler text fallback", slog.Default().Handler())
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	os.Stderr = originalStderr
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	if !strings.Contains(string(output), "WARN ignoring unrecognized log format value=xml") {
		t.Fatalf("logs missing invalid-format warning:\n%s", output)
	}
}

func TestRunMainJSONLogFormat(t *testing.T) {
	t.Setenv("LOG_FORMAT", "json")
	t.Setenv("TOWEROPS_LOG_FORMAT", "")
	t.Setenv("TOWEROPS_API_URL", "wss://example.com")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "test-token")

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	originalStderr := os.Stderr
	originalLogger := slog.Default()
	t.Cleanup(func() {
		os.Stderr = originalStderr
		slog.SetDefault(originalLogger)
		_ = writer.Close()
		_ = reader.Close()
	})
	os.Stderr = writer

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code := runMain(ctx, []string{cliTHostKeysFlag(t)})

	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	os.Stderr = originalStderr
	slog.SetDefault(originalLogger)
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr:\n%s", code, output)
	}

	var foundStart bool
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		if record["msg"] == "towerops agent starting" {
			foundStart = true
		}
	}
	if !foundStart {
		t.Fatalf("JSON logs missing startup record:\n%s", output)
	}
}

func TestRunMainNormalRun(t *testing.T) {
	originalSettings := agentRuntimeSettings()
	t.Cleanup(func() { configureAgentRuntime(originalSettings) })
	t.Setenv("TOWEROPS_RESULT_SPOOL_BYTES", "")
	t.Setenv("TOWEROPS_DISCONNECT_GRACE", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		"--token=test-token",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("expected exit 0, got %d", code)
	}
	settings := agentRuntimeSettings()
	if settings.ResultSpoolBytes != defaultResultSpoolBytes {
		t.Errorf("default result spool bytes = %d, want %d", settings.ResultSpoolBytes, defaultResultSpoolBytes)
	}
	if settings.DisconnectGrace != 15*time.Minute {
		t.Errorf("default disconnect grace = %v, want 15m", settings.DisconnectGrace)
	}
}

func TestRunMainTokenFlagWarning(t *testing.T) {
	// This tests the warning path when --token is passed via CLI.
	originalStderr := os.Stderr
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = writer
	defer func() { os.Stderr = originalStderr }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Setenv("TOWEROPS_API_URL", "")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "")

	code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		"--token=my-secret-token",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("expected exit 0, got %d", code)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stderr = originalStderr
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	if !strings.Contains(string(output), "WARNING: --token flag exposes the token in the process table") {
		t.Fatalf("CLI token warning is missing from stderr: %q", output)
	}
}

func TestRunMainWithRunAgent(t *testing.T) {
	// Test the full path through runAgent with a real (but immediately cancelled) context
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	code := runMain(ctx, []string{
		"--api-url=wss://127.0.0.1:1",
		"--token=test-token",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Errorf("expected exit 0, got %d", code)
	}
}

// cliTCoverDir returns the coverage output directory `go test -coverprofile`
// hands to the test binary, so a re-exec'd child can contribute counters.
func cliTCoverDir() string {
	if f := flag.Lookup("test.gocoverdir"); f != nil {
		return f.Value.String()
	}
	return ""
}

// TestCliTMainSubprocess re-execs the test binary so main() - which ends in
// os.Exit - can be exercised without terminating the test process.
func TestCliTMainSubprocess(t *testing.T) {
	if os.Getenv("CLIT_RUN_MAIN") == "1" {
		os.Args = []string{"towerops-agent"}
		main()
		return
	}

	args := []string{"-test.run=^TestCliTMainSubprocess$"}
	if dir := cliTCoverDir(); dir != "" {
		args = append(args, "-test.gocoverdir="+dir)
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(),
		"CLIT_RUN_MAIN=1",
		"TOWEROPS_API_URL=",
		"TOWEROPS_AGENT_TOKEN=",
	)
	out, err := cmd.CombinedOutput()

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected child to exit non-zero, got err=%v output:\n%s", err, out)
	}
	if got := exitErr.ExitCode(); got != 1 {
		t.Fatalf("child exit code = %d, want 1; output:\n%s", got, out)
	}
	if !strings.Contains(string(out), "--api-url and --token are required") {
		t.Fatalf("child output missing usage error:\n%s", out)
	}
}

func TestRunMainUnwritableHostKeysPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "readonly")
	if err := os.Mkdir(dir, 0500); err != nil {
		t.Fatalf("create read-only directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("restore directory permissions: %v", err)
		}
	})

	code := runMain(context.Background(), []string{
		"--api-url=wss://example.com",
		"--token=test-token",
		"--host-keys-file=" + filepath.Join(dir, "known_hosts.json"),
	})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 for unwritable host key store", code)
	}
}

// cliTFreeUDPPort returns a UDP port that was bindable a moment ago.
func cliTFreeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("reserve udp port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	if err := conn.Close(); err != nil {
		t.Fatalf("close reserved port: %v", err)
	}
	return port
}

func TestCliTRunMainTrapPortOutOfRange(t *testing.T) {

	for _, port := range []string{"0", "65536"} {
		t.Run("port"+port, func(t *testing.T) {
			code := runMain(context.Background(), []string{
				"--api-url=wss://example.com",
				"--token=test-token",
				"--trap-enabled",
				"--trap-port=" + port,
				cliTHostKeysFlag(t),
			})
			if code != 1 {
				t.Fatalf("trap-port %s: exit = %d, want 1", port, code)
			}
		})
	}
}

func TestCliTRunMainTrapListenerBindFailure(t *testing.T) {

	// Hold the port so the agent's trap listener cannot bind it.
	conn, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("bind blocking socket: %v", err)
	}
	defer func() { _ = conn.Close() }()
	port := conn.LocalAddr().(*net.UDPAddr).Port

	// Issue 2754: a failed trap bind no longer kills the agent - the outage
	// is reported to the server over the polling channel, which is the only
	// route that can surface it. The agent keeps running, marks the
	// listener "failed" for the next heartbeat, and would rebind on a
	// later drop.
	trapListenerState.Store(trapStateUnset)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- runMain(ctx, []string{
			"--api-url=wss://127.0.0.1:1",
			"--token=test-token",
			"--trap-enabled",
			"--trap-port=" + strconv.Itoa(port),
			cliTHostKeysFlag(t),
		})
	}()

	deadline := time.Now().Add(10 * time.Second)
	for trapListenerStateString() != "failed" {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("trap listener state = %q, want %q after bind failure", trapListenerStateString(), "failed")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit = %d, want 0: agent must survive a trap bind failure", code)
	}
}

func TestCliTRunMainTrapListenerStarts(t *testing.T) {

	port := cliTFreeUDPPort(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // runAgent returns immediately; the listener is closed on the way out

	code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		"--token=test-token",
		"--trap-enabled",
		"--trap-port=" + strconv.Itoa(port),
		"--trap-community=public",
		cliTHostKeysFlag(t),
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	// The deferred listener.Close() must have released the port.
	conn, err := net.ListenPacket("udp", "0.0.0.0:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("trap port still bound after runMain returned: %v", err)
	}
	_ = conn.Close()
}

func TestCliTEnvBoolUnparseable(t *testing.T) {
	key := "CLIT_ENV_BOOL"
	t.Setenv(key, "not-a-bool")
	if got := envBool(true, key); got != true {
		t.Errorf("envBool = %v, want fallback true", got)
	}
	if got := envBool(false, key); got != false {
		t.Errorf("envBool = %v, want fallback false", got)
	}

	t.Setenv(key, "true")
	if got := envBool(false, key); got != true {
		t.Errorf("envBool = %v, want parsed true", got)
	}
}

func TestCliTEnvUintUnparseable(t *testing.T) {
	key := "CLIT_ENV_UINT"
	for _, v := range []string{"not-a-number", "-1", "99999999999999999999"} {
		t.Setenv(key, v)
		if got := envUint(162, key); got != 162 {
			t.Errorf("envUint(%q) = %d, want fallback 162", v, got)
		}
	}

	t.Setenv(key, "1162")
	if got := envUint(162, key); got != 1162 {
		t.Errorf("envUint = %d, want 1162", got)
	}
}

func TestPropCliSanitizeURL(t *testing.T) {
	t.Parallel()

	if got := sanitizeURL(""); got != "" {
		t.Fatalf("sanitizeURL(%q) = %q, want empty string", "", got)
	}

	rapid.Check(t, func(t *rapid.T) {
		scheme := rapid.SampledFrom([]string{"http", "https", "ws", "wss"}).Draw(t, "scheme")
		host := rapid.StringMatching(`[a-z]{1,10}(\.[a-z]{2,4})?`).Draw(t, "host")
		path := rapid.SampledFrom([]string{"", "/", "/socket", "/a/b"}).Draw(t, "path")
		// Digit-bearing markers keep the secrets from colliding with host/path.
		user := rapid.SampledFrom([]string{"", "u5er", "u5er:p4ssword"}).Draw(t, "user")
		query := rapid.SampledFrom([]string{"", "t0ken=s3cret", "a=1&b=2"}).Draw(t, "query")

		raw := scheme + "://"
		if user != "" {
			raw += user + "@"
		}
		raw += host + path
		if query != "" {
			raw += "?" + query
		}

		got := sanitizeURL(raw)

		if _, err := url.Parse(raw); err != nil {
			if got != "[invalid URL]" {
				t.Fatalf("sanitizeURL(%q) = %q, want %q", raw, got, "[invalid URL]")
			}
			return
		}

		if got == "" {
			t.Fatalf("sanitizeURL(%q) returned empty string", raw)
		}
		if query != "" {
			if strings.Contains(got, query) {
				t.Fatalf("sanitizeURL(%q) = %q leaks raw query", raw, got)
			}
			if !strings.Contains(got, "?***") {
				t.Fatalf("sanitizeURL(%q) = %q, want masked query", raw, got)
			}
		}
		if user != "" {
			if !strings.Contains(got, "%2A%2A%2A@") && !strings.Contains(got, "***@") {
				t.Fatalf("sanitizeURL(%q) = %q, want masked userinfo", raw, got)
			}
			if strings.Contains(got, user) {
				t.Fatalf("sanitizeURL(%q) = %q leaks userinfo", raw, got)
			}
			if pass, ok := strings.CutPrefix(user, "u5er:"); ok && strings.Contains(got, pass) {
				t.Fatalf("sanitizeURL(%q) = %q leaks password", raw, got)
			}
		}
		if !strings.Contains(got, host) {
			t.Fatalf("sanitizeURL(%q) = %q dropped host %q", raw, got, host)
		}
	})
}

func TestPropCliToWebSocketURL(t *testing.T) {
	t.Parallel()

	// The suffix alphabet excludes '/', so a masked-out "http://" can never
	// reappear from the caller-supplied remainder.
	suffix := rapid.StringMatching(`[a-z0-9.:-]{0,20}`)
	prefixes := []string{
		"",
		"http://", "HTTP://", "HtTp://",
		"https://", "HTTPS://", "HtTpS://",
		"ws://", "WS://", "Ws://",
		"wss://", "WSS://", "WsS://",
	}

	t.Run("insecure", func(t *testing.T) {
		rapid.Check(t, func(t *rapid.T) {
			raw := rapid.SampledFrom(prefixes).Draw(t, "prefix") + suffix.Draw(t, "suffix")
			got, err := toWebSocketURL(raw, true)
			if err != nil {
				t.Fatalf("toWebSocketURL(%q, true) unexpected error: %v", raw, err)
			}
			if !strings.HasPrefix(got, "ws://") && !strings.HasPrefix(got, "wss://") {
				t.Fatalf("toWebSocketURL(%q, true) = %q, want ws:// or wss:// prefix", raw, got)
			}
			if strings.Contains(got, "http://") || strings.Contains(got, "https://") {
				t.Fatalf("toWebSocketURL(%q, true) = %q still carries an http scheme", raw, got)
			}
		})
	})

	t.Run("secure", func(t *testing.T) {
		rapid.Check(t, func(t *rapid.T) {
			prefix := rapid.SampledFrom(prefixes).Draw(t, "prefix")
			raw := prefix + suffix.Draw(t, "suffix")
			got, err := toWebSocketURL(raw, false)
			lowerPrefix := strings.ToLower(prefix)
			plaintext := lowerPrefix == "http://" || lowerPrefix == "ws://"
			if plaintext {
				if err == nil {
					t.Fatalf("toWebSocketURL(%q, false) = %q, want plaintext rejection", raw, got)
				}
				if got != "" {
					t.Fatalf("toWebSocketURL(%q, false) returned %q alongside error", raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("toWebSocketURL(%q, false) unexpected error: %v", raw, err)
			}
			if !strings.HasPrefix(got, "wss://") {
				t.Fatalf("toWebSocketURL(%q, false) = %q, want wss:// prefix", raw, got)
			}
		})
	})
}

// TestRunMainEnvTokenTrimmed: mounted secrets commonly carry a trailing
// newline; the env token must be trimmed like --token-file output, so a
// whitespace-only value fails the required-args check instead of joining.
func TestRunMainEnvTokenTrimmed(t *testing.T) {
	t.Setenv("TOWEROPS_API_URL", "")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "  \n\t")
	if code := runMain(context.Background(), nil); code != 1 {
		t.Fatalf("whitespace env token exit = %d, want 1", code)
	}

	t.Setenv("TOWEROPS_AGENT_TOKEN", "  real-token\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := runMain(ctx, []string{
		"--api-url=wss://example.com",
		cliTHostKeysFlag(t),
	}); code != 0 {
		t.Fatalf("padded env token exit = %d, want 0", code)
	}
}

// TestRunMainForgetHostKey exercises the recovery flag: it drops ssh:, tls:
// and legacy entries for the address, runs without credentials, and exits 0
// even for addresses that were never pinned.
func TestRunMainForgetHostKey(t *testing.T) {
	t.Setenv("TOWEROPS_API_URL", "")
	t.Setenv("TOWEROPS_AGENT_TOKEN", "")

	path := filepath.Join(t.TempDir(), "known_hosts.json")
	if err := os.WriteFile(path, []byte(`{
  "ssh:192.0.2.9:22": "ssh-ed25519 aabb",
  "tls:192.0.2.9:8729": "ccdd",
  "192.0.2.9:22": "eeff"
}`), 0600); err != nil {
		t.Fatal(err)
	}

	code := runMain(context.Background(), []string{
		"--host-keys-file=" + path,
		"--forget-host-key=192.0.2.9:22",
		"--forget-host-key", "tls:192.0.2.9:8729",
		"--forget-host-key=203.0.113.1:22",
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]string
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted) != 0 {
		t.Fatalf("entries remained after forget: %v", persisted)
	}
}

// TestRunMainForgetHostKeyBadStore exits 1 when the store cannot be opened.
func TestRunMainForgetHostKeyBadStore(t *testing.T) {
	code := runMain(context.Background(), []string{
		"--host-keys-file=" + filepath.Join(t.TempDir(), "missing", "known_hosts.json"),
		"--forget-host-key=192.0.2.9:22",
	})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

func TestRunForgetHostKeysEdgeCases(t *testing.T) {
	t.Run("blank entries are skipped", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "known_hosts.json")
		if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := runForgetHostKeys(path, []string{"  ", ""}); code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
	})

	t.Run("unparseable store exits 1", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "known_hosts.json")
		if err := os.WriteFile(path, []byte(`{not json`), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := runForgetHostKeys(path, []string{"192.0.2.9:22"}); code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
	})

	t.Run("forget failure exits 1", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "known_hosts.json")
		if err := os.WriteFile(path, []byte(`{"192.0.2.9:22":"fp"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := hostKeyCreateTemp
		t.Cleanup(func() { hostKeyCreateTemp = orig })
		hostKeyCreateTemp = func(string, string) (hostKeyTempFile, error) {
			return nil, errors.New("create temp failed")
		}
		if code := runForgetHostKeys(path, []string{"192.0.2.9:22"}); code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
	})
}

// TestRunForgetHostKeysNoopLeavesFileUntouched: forgetting an address with no
// entry must not rewrite the store, and a missing store is an error rather
// than a silent no-op against the wrong path.
func TestRunForgetHostKeysNoopLeavesFileUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts.json")
	original := []byte(`{"ssh:192.0.2.9:22":"ssh-ed25519 aabb"}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	orig := hostKeyCreateTemp
	t.Cleanup(func() { hostKeyCreateTemp = orig })
	hostKeyCreateTemp = func(string, string) (hostKeyTempFile, error) {
		t.Fatal("forget of an unknown host wrote the store")
		return nil, nil
	}
	if code := runForgetHostKeys(path, []string{"203.0.113.1:22"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("store file was replaced")
	}

	if code := runForgetHostKeys(filepath.Join(t.TempDir(), "absent.json"), []string{"192.0.2.9:22"}); code != 1 {
		t.Fatalf("missing store exit = %d, want 1", code)
	}
}

// The deprecated --legacy-scheduling flag still parses so existing unit
// files do not fail, but scheduling is always local: the heartbeat always
// advertises schedules_jobs (issue 229).
func TestLegacySchedulingFlagAcceptedWithoutEffect(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	legacy := fs.Bool("legacy-scheduling", false, "Deprecated: no effect, the agent always schedules locally")
	if err := fs.Parse([]string{"--legacy-scheduling"}); err != nil {
		t.Fatalf("--legacy-scheduling rejected: %v", err)
	}
	if !*legacy {
		t.Fatal("flag parse did not record --legacy-scheduling")
	}

	s := &session{ws: &wsConn{}, hostname: "test-agent"}
	if hb := s.heartbeat(); !hb.SchedulesJobs {
		t.Fatal("heartbeat schedules_jobs = false; the agent always schedules locally")
	}
}

func TestWarnLegacySchedulingDeprecated(t *testing.T) {
	logs := agtCaptureLogs(t)
	warnLegacySchedulingDeprecated(true)
	if !logs.has("legacy-scheduling is deprecated") {
		t.Errorf("deprecation warning missing:\n%s", logs.dump())
	}
}
