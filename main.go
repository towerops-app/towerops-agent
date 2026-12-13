// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

var version = "dev"
var buildDate = "unknown"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	// NotifyContext keeps intercepting signals after it cancels the context.
	// Stop it when shutdown begins so a second signal uses the default handler.
	go stopSignalNotifier(ctx, stop)
	os.Exit(runMain(ctx, os.Args[1:]))
}

func stopSignalNotifier(ctx context.Context, stop context.CancelFunc) {
	<-ctx.Done()
	stop()
}

func validTrapPort(port uint) bool {
	return port != 0 && port <= 65535
}

// runMain is the testable entry point. Returns an exit code.
// warnLegacySchedulingDeprecated keeps the flag parsing while making the
// no-effect explicit; the agent always schedules locally now.
func warnLegacySchedulingDeprecated(enabled bool) {
	if enabled {
		slog.Warn("--legacy-scheduling is deprecated and has no effect: the agent always schedules locally")
	}
}

func logFlushTimeout() time.Duration {
	return 2 * time.Second
}

func runMain(ctx context.Context, args []string) int {
	// An unproven self-update must count every boot attempt, including the
	// ones that die in flag parsing or setup below: reaching this line at
	// all means the new binary ran (issue 5153).
	_ = checkPendingUpdate()
	configureMemoryLimit()
	fs := flag.NewFlagSet("towerops-agent", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "API URL (e.g., wss://towerops.net; or set TOWEROPS_API_URL)")
	token := fs.String("token", "", "Agent authentication token (or set TOWEROPS_AGENT_TOKEN)")
	tokenFile := fs.String("token-file", "", "Path to file containing agent token (preferred over --token)")
	logLevel := fs.String("log-level", envOrDefault("info", "TOWEROPS_LOG_LEVEL", "LOG_LEVEL"), "Log level (debug, info, warn, error)")
	logFormat := fs.String("log-format", envOrDefault("text", "TOWEROPS_LOG_FORMAT", "LOG_FORMAT"), "Log output format (text, json)")
	insecure := fs.Bool("insecure", envBool(false, "TOWEROPS_INSECURE"), "Allow plaintext ws:// connections (insecure)")
	trapEnabled := fs.Bool("trap-enabled", envBool(false, "TOWEROPS_TRAP_ENABLED", "TRAP_ENABLED"), "Listen for SNMP traps")
	trapBind := fs.String("trap-bind", envOrDefault("0.0.0.0", "TOWEROPS_TRAP_BIND"), "Address for the SNMP trap listener")
	trapPort := fs.Uint("trap-port", envUint(162, "TOWEROPS_TRAP_PORT", "TRAP_PORT"), "UDP port for the SNMP trap listener")
	trapCommunity := fs.String("trap-community", "", "Only accept traps carrying this community string (or set TOWEROPS_TRAP_COMMUNITY; default: any)")
	hostKeysFile := fs.String("host-keys-file", envOrDefault(defaultHostKeysPath, "TOWEROPS_HOST_KEYS_FILE"), "Path to the MikroTik TLS trust-on-first-use store")
	var forgetHostKeys stringListFlag
	fs.Var(&forgetHostKeys, "forget-host-key", "Remove the stored trust-on-first-use entries for ip:port and exit (repeatable; a running agent picks up the removal without a restart)")
	legacyScheduling := fs.Bool("legacy-scheduling", envBool(false, "TOWEROPS_LEGACY_SCHEDULING"), "Deprecated: no effect, the agent always schedules locally")
	snmpRate := fs.Uint("snmp-rate", envUint(0, "TOWEROPS_SNMP_RATE"), "Maximum SNMP request packets per second process-wide (0 disables)")
	snmpDeviceRate := fs.Uint("snmp-device-rate", envUint(50, "TOWEROPS_SNMP_DEVICE_RATE"), "Maximum SNMP request packets per second per device (0 disables)")
	snmpConcurrency := fs.Uint("snmp-concurrency", envUint(0, "TOWEROPS_SNMP_CONCURRENCY"), "Concurrent SNMP devices (0 scales with inventory)")
	pingConcurrency := fs.Uint("ping-concurrency", envUint(0, "TOWEROPS_PING_CONCURRENCY"), "Concurrent ping admissions (0 selects the default of 50)")
	checkConcurrency := fs.Uint("check-concurrency", envUint(0, "TOWEROPS_CHECK_CONCURRENCY"), "Concurrent service checks (0 selects automatic default)")
	mikrotikConcurrency := fs.Uint("mikrotik-concurrency", envUint(0, "TOWEROPS_MIKROTIK_CONCURRENCY"), "Concurrent MikroTik jobs (0 selects automatic default)")
	resultSpoolBytes := fs.Uint("result-spool-bytes", envUint(64<<20, "TOWEROPS_RESULT_SPOOL_BYTES"), "Maximum result spool size in bytes")
	disconnectGrace := fs.Duration("disconnect-grace", envDuration(15*time.Minute, "TOWEROPS_DISCONNECT_GRACE"), "Keep polling through a disconnected transport for this duration")
	debugListen := fs.String("debug-listen", envOrDefault("", "TOWEROPS_DEBUG_LISTEN"), "Loopback address for pprof and text metrics (empty disables)")
	denyPrivateTargets := fs.Bool("deny-private-targets", envBool(false, "TOWEROPS_DENY_PRIVATE_TARGETS"), "Refuse check targets on loopback, private, link-local and other non-routable addresses (cloud pollers)")
	showHelp := fs.Bool("help", false, "Show this help message and exit")
	fs.BoolVar(showHelp, "h", false, "Show this help message and exit (shorthand)")

	// Parse errors stay on fs's default stderr; only the help page is rerouted
	// to stdout below so `towerops-agent --help | grep ...` sees the content.
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *showHelp {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return 0
	}

	// Env values are resolved only after the help short-circuit, because
	// flag.PrintDefaults renders every non-empty default and these three can
	// carry credentials (token, community string, URL userinfo) that `--help`
	// would then write to stdout. Gate on flagIsSet, not on emptiness, so an
	// explicit `--token=` or `--trap-community=` still overrides the
	// environment as documented in the README.
	if !flagIsSet(fs, "api-url") {
		*apiURL = os.Getenv("TOWEROPS_API_URL")
	}
	if !flagIsSet(fs, "token") {
		// Mounted secrets often carry a trailing newline; --token-file trims
		// for the same reason.
		*token = strings.TrimSpace(os.Getenv("TOWEROPS_AGENT_TOKEN"))
	}
	if !flagIsSet(fs, "trap-community") {
		*trapCommunity = envFirst("TOWEROPS_TRAP_COMMUNITY", "TRAP_COMMUNITY")
	}

	configureAgentRuntime(agentRuntimeConfig{
		SNMPConcurrency:     *snmpConcurrency,
		PingConcurrency:     *pingConcurrency,
		CheckConcurrency:    *checkConcurrency,
		MikrotikConcurrency: *mikrotikConcurrency,
		SNMPDeviceRate:      *snmpDeviceRate,
		ResultSpoolBytes:    *resultSpoolBytes,
		DisconnectGrace:     *disconnectGrace,
		DebugListen:         *debugListen,
		DenyPrivateTargets:  *denyPrivateTargets,
	})

	// Read token from file if --token-file is provided
	if *tokenFile != "" {
		data, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: cannot read token file: %v\n", err)
			return 1
		}
		t := strings.TrimSpace(string(data))
		token = &t
	}

	// Warn if --token was used via CLI (visible in /proc/cmdline)
	if *tokenFile == "" && flagIsSet(fs, "token") {
		fmt.Fprintln(os.Stderr, "WARNING: --token flag exposes the token in the process table. Use TOWEROPS_AGENT_TOKEN env var or --token-file instead.")
	}

	level, validLogLevel := resolveLogLevel(*logLevel)
	format, validLogFormat := resolveLogFormat(*logFormat)
	// The stderr sink goes through the bounded async writer so a slow log
	// driver can never block a poll worker holding a result (A6).
	logSink := newAsyncLineWriter(os.Stderr)
	defer logSink.Close()
	// The hook flushes instead of closing: a failed exec returns and the
	// process keeps logging, which Close would silence for good (issue 209).
	flush := func() { logSink.Flush(logFlushTimeout()) }
	logFlushHook.Store(&flush)
	slog.SetDefault(slog.New(newLogHandler(logSink, level, format)))
	if !validLogLevel {
		slog.Warn("ignoring unrecognized log level", "value", *logLevel)
	}
	if !validLogFormat {
		slog.Warn("ignoring unrecognized log format", "value", *logFormat)
	}

	// Forget-and-exit runs without credentials: its only prerequisite is the
	// store itself, which --host-keys-file selects.
	if len(forgetHostKeys) > 0 {
		return runForgetHostKeys(*hostKeysFile, forgetHostKeys)
	}

	if *apiURL == "" || *token == "" {
		fmt.Fprintln(os.Stderr, "error: --api-url and --token are required (or set TOWEROPS_API_URL and TOWEROPS_AGENT_TOKEN)")
		fs.Usage()
		return 1
	}
	if err := initHostKeyStore(*hostKeysFile); err != nil {
		slog.Error("host key store", "error", err)
		return 1
	}

	slog.Info("towerops agent starting", "version", version, "built", buildDate)
	warnInvalidReleaseKey()

	var stopDebug func()
	if settings := agentRuntimeSettings(); settings.DebugListen != "" {
		closer, err := startDebugServer(settings.DebugListen, poolLoadSnapshots)
		if err != nil {
			slog.Error("debug listener", "error", err)
			return 1
		}
		stopDebug = closer
		defer stopDebug()
	}

	// Convert HTTP(S) to WebSocket URL
	wsURL, err := toWebSocketURL(*apiURL, *insecure)
	if err != nil {
		slog.Error(err.Error())
		return 1
	}
	slog.Info("websocket url", "url", sanitizeURL(wsURL))

	// The trap listener outlives individual sessions: devices send traps
	// whenever they like, including while the agent is reconnecting.
	var traps <-chan *pb.SnmpTrap
	if *trapEnabled {
		trapsReportingEnabled.Store(true)
		if !validTrapPort(*trapPort) {
			fmt.Fprintf(os.Stderr, "error: --trap-port must be 1-65535, got %d\n", *trapPort)
			return 1
		}
		listener, err := startTrapListener(*trapBind, uint16(*trapPort), *trapCommunity)
		if err != nil {
			// Report "failed" on the heartbeat instead of dying: a trap
			// enabled agent that refuses to start is the same invisible
			// outage the listener telemetry exists to surface (issue 2754).
			slog.Error("trap listener failed to bind; running without trap forwarding", "error", err)
		} else {
			defer listener.Close()
			traps = listener.Traps()
		}
	}
	// Apply the configured process-wide SNMP packet ceiling before any
	// session can dial a device.
	setSNMPPDURate(*snmpRate)
	setSNMPDevicePDURate(*snmpDeviceRate)

	warnLegacySchedulingDeprecated(*legacyScheduling)

	// Run agent with reconnect loop
	runAgentWithScheduling(ctx, wsURL, *token, traps)

	slog.Info("towerops agent stopped")
	return 0
}

// stringListFlag is a repeatable string flag; each --flag=value occurrence
// appends to the slice.
type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }

func (f *stringListFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

// runForgetHostKeys removes each entry from the trust-on-first-use store and
// reports per host. It returns the exit code for runMain. The file is only
// rewritten when an entry is actually removed. A running agent sharing the
// file re-reads it before its next write and before rejecting a changed key,
// so it neither resurrects the entry nor needs a restart.
func runForgetHostKeys(path string, hosts []string) int {
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(os.Stderr, "error: host key store: %v\n", err)
		return 1
	}
	store := newHostKeyStore(path)
	if store.loadErr != nil {
		fmt.Fprintf(os.Stderr, "error: host key store: %v\n", store.loadErr)
		return 1
	}
	exit := 0
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		removed, err := store.forget(host)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "error: forget %s: %v\n", host, err)
			exit = 1
		case removed:
			fmt.Fprintf(os.Stderr, "forgot host key entry for %s\n", host)
		default:
			fmt.Fprintf(os.Stderr, "no stored host key entry for %s\n", host)
		}
	}
	return exit
}

// toWebSocketURL converts an HTTP(S) URL to a WebSocket URL.
// Returns an error for plaintext ws:// unless insecure is set.
func toWebSocketURL(rawURL string, insecure bool) (string, error) {
	scheme, remainder, found := strings.Cut(rawURL, "://")

	var result string
	if !found {
		result = "wss://" + rawURL
	} else {
		switch strings.ToLower(scheme) {
		case "http", "ws":
			result = "ws://" + remainder
		case "https", "wss":
			result = "wss://" + remainder
		default:
			return "", fmt.Errorf("unsupported URL scheme %q", scheme)
		}
	}

	if strings.HasPrefix(result, "ws://") && !insecure {
		return "", fmt.Errorf("plaintext ws:// connection rejected - use wss:// or pass --insecure to allow")
	}
	return result, nil
}

// flagIsSet returns true if a flag was explicitly set on the command line.
func flagIsSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// sanitizeURL masks query parameters and userinfo to prevent credential leakage in logs.
func sanitizeURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "[invalid URL]"
	}
	if u.RawQuery != "" {
		u.RawQuery = "***"
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	return u.String()
}

// resolveLogLevel maps a level name to its slog level, reporting whether the
// name was recognised so the caller can warn instead of silently using info.
func resolveLogLevel(value string) (slog.Level, bool) {
	switch strings.ToLower(value) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

// envFirst returns the first non-empty environment value in priority order.
func envFirst(keys ...string) string {
	for _, key := range keys {
		if value := os.Getenv(key); value != "" {
			return value
		}
	}
	return ""
}

func envOrDefault(fallback string, keys ...string) string {
	if value := envFirst(keys...); value != "" {
		return value
	}
	return fallback
}

// envBool reads the first set boolean environment variable, ignoring
// unparseable values.
func envBool(fallback bool, keys ...string) bool {
	value := envFirst(keys...)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		slog.Warn("ignoring unparseable environment variable", "keys", strings.Join(keys, ","))
		return fallback
	}
	return parsed
}

// envDuration reads a Go duration such as "15m", ignoring invalid values.
func envDuration(fallback time.Duration, keys ...string) time.Duration {
	value := envFirst(keys...)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < 0 {
		slog.Warn("ignoring unparseable environment variable", "keys", strings.Join(keys, ","))
		return fallback
	}
	return parsed
}

// envUint reads the first set unsigned environment variable, ignoring
// unparseable values.
func envUint(fallback uint, keys ...string) uint {
	value := envFirst(keys...)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		slog.Warn("ignoring unparseable environment variable", "keys", strings.Join(keys, ","))
		return fallback
	}
	return uint(parsed)
}
