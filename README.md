# Towerops Agent

A remote polling agent for Towerops network monitoring.

## Overview

The agent runs inside your network and does the polling that Towerops cannot
do from the outside. It holds no configuration of its own: it opens a single
outbound WebSocket to the Towerops server, and the server dispatches every
job over that connection. Nothing needs to be reachable from the internet
except the optional SNMP trap listener.

## What it does

Jobs the server can dispatch:

- **SNMP polling** - GET and WALK against SNMPv1, v2c and v3 devices
- **SNMP discovery** - walks a device to enumerate sensors, interfaces and neighbours
- **SNMP credential testing** - validates a credential set against a device before you save it
- **ICMP monitoring** - reachability and round-trip time
- **MikroTik RouterOS** - polling over the binary API.
  Every returned row is tagged with the command that produced it in the `__command` attribute.
  A command the device rejects is reported as a per-command failure (command and message, password
  redacted) and the job keeps the other commands' rows; the job-level error is set only when login or
  the connection fails, or when every command fails
- **LLDP topology** - LLDP-MIB walks that feed link discovery
- **Service checks** - HTTP(S), TCP, DNS and TLS-certificate-expiry checks

It also accepts unsolicited input, when enabled:

- **SNMP trap receiver** - SNMPv1 and v2c traps and informs on UDP 162,
  forwarded to Towerops and attached to the device that sent them

Operational properties:

- **Outbound only** - one WebSocket over TLS, authenticated with an agent token; no inbound connections unless the trap listener is enabled
- **Server driven** - assignment, schedule and credential changes take effect without restarting the agent
- **Automatic reconnection** - jittered backoff: 0.5 to 5 s after a healthy session, up to 1 minute after repeated failures, 1 to 5 minutes after a rejected token
- **Server-triggered update and restart** - see [Updating](#updating)
- **Trust on first use** - MikroTik TLS certificates are pinned on first contact
- **Trap forwarding survives reconnects** - the trap listener runs independently
  of the WebSocket session and queues up to 1000 traps while the agent is
  reconnecting
- **Reconnect result buffering** - a byte-bounded result spool retains completed
  work across temporary WebSocket disconnects until the server acknowledges
  persistent storage
- **Graceful shutdown flush** - on SIGTERM or SIGINT the agent stops accepting
  work and drains the buffered results over the live socket within a
  five-second budget; anything it could not deliver is logged

## Quick start

Create an agent token in Towerops under **Organization → Agents → Create New
Agent**, then run:

```bash
docker run -d --name towerops-agent --restart unless-stopped \
  -v towerops-agent-data:/data \
  --cap-add NET_RAW \
  -e TOWEROPS_API_URL=https://towerops.net \
  -e TOWEROPS_AGENT_TOKEN=your-agent-token \
  ghcr.io/towerops-app/towerops-agent:latest
```

Docker includes `NET_RAW` by default, and the image binary carries
`cap_net_raw+ep`. The explicit `--cap-add NET_RAW` only matters under runtimes
that drop it, such as Kubernetes restricted PSS or some hardened Docker
daemons. Without raw sockets the agent falls back to unprivileged UDP ping and
then to the system `ping` binary.

The published image stores its trust-on-first-use data at
`/data/known_hosts.json` and declares `/data` as a volume. Keep `/data` on a
named volume or bind mount, as in the example, so MikroTik TLS fingerprints
remain pinned when the container is recreated.

For Compose, see [docker-compose.example.yml](docker-compose.example.yml).
The Agents page in Towerops also generates a ready-to-paste Compose file with
your API URL and token filled in.

## Configuration

Flags override their corresponding environment variables.

| Variable | Flag | Description | Default |
|----------|------|-------------|---------|
| `TOWEROPS_API_URL` | `--api-url` | Towerops base URL, e.g. `https://towerops.net`. `http`/`https` is rewritten to `ws`/`wss`; a bare host is assumed `wss`. | Required |
| `TOWEROPS_AGENT_TOKEN` | `--token` | Agent authentication token | Required |
| `TOWEROPS_LOG_LEVEL` | `--log-level` | `error`, `warn`, `info` or `debug` | `info` |
| `TOWEROPS_LOG_FORMAT` | `--log-format` | `text` for human-readable lines, coloured only on a terminal, or `json` for structured records | `text` |
| `TOWEROPS_INSECURE` | `--insecure` | Permit a plaintext `ws://` connection. Refused otherwise. | `false` |
| `TOWEROPS_HOST_KEYS_FILE` | `--host-keys-file` | Path to the trust-on-first-use store for MikroTik TLS fingerprints. The path is checked for writability at startup. | `./known_hosts.json` for a local binary; `/data/known_hosts.json` in the published image |
| `TOWEROPS_TRAP_ENABLED` | `--trap-enabled` | Listen for SNMP traps | `false` |
| `TOWEROPS_TRAP_BIND` | `--trap-bind` | Local address for the trap listener. Use `::` to receive traps from IPv6-only devices. | `0.0.0.0` |
| `TOWEROPS_TRAP_PORT` | `--trap-port` | UDP port for the trap listener | `162` |
| `TOWEROPS_TRAP_COMMUNITY` | `--trap-community` | Only accept traps carrying this community string. Unset accepts any community. | unset |
| `TOWEROPS_LEGACY_SCHEDULING` | `--legacy-scheduling` | Deprecated: no effect, the agent always schedules locally. Accepted so existing unit files do not fail; will be removed. | `false` |
| `TOWEROPS_SNMP_RATE` | `--snmp-rate` | Process-wide SNMP request ceiling in packets/s. Set to at least `devices × packets-per-poll ÷ interval-seconds`, with headroom for retries; `0` is unlimited. | `0` |
| `TOWEROPS_SNMP_DEVICE_RATE` | `--snmp-device-rate` | Per-device SNMP request limit in packets/s; `0` disables the per-device limit. | `50` |
| `TOWEROPS_SNMP_CONCURRENCY` | `--snmp-concurrency` | Maximum concurrent SNMP devices. `0` selects `max(100, devices/3)` from the current inventory. | `0` (automatic) |
| `TOWEROPS_PING_CONCURRENCY` | `--ping-concurrency` | Ping admission limit. The shared ICMP engine does not hold a worker while awaiting replies. | `0` (50) |
| `TOWEROPS_CHECK_CONCURRENCY` | `--check-concurrency` | Concurrent service checks. | `0` (automatic) |
| `TOWEROPS_MIKROTIK_CONCURRENCY` | `--mikrotik-concurrency` | Concurrent MikroTik jobs. | `0` (automatic) |
| `TOWEROPS_RESULT_SPOOL_BYTES` | `--result-spool-bytes` | Maximum memory retained by acknowledged-result spooling. | `67108864` (64 MiB) |
| `TOWEROPS_DISCONNECT_GRACE` | `--disconnect-grace` | How long polling and credentials survive a WebSocket disconnect. | `15m` |
| `TOWEROPS_DEBUG_LISTEN` | `--debug-listen` | Loopback address for `/debug/pprof/` and `/metrics`, for example `127.0.0.1:6060`. Empty disables the listener; non-loopback addresses are refused. | empty |
| `TOWEROPS_DENY_PRIVATE_TARGETS` | `--deny-private-targets` | Refuse check and poll targets on loopback, private, link-local and other non-routable addresses. Intended for shared cloud pollers that must not reach inside their own network. | `false` |

The legacy unprefixed variables `LOG_LEVEL`, `LOG_FORMAT`, `TRAP_ENABLED`,
`TRAP_PORT` and `TRAP_COMMUNITY` remain accepted when the corresponding
`TOWEROPS_` variable is unset.

`--token-file <path>` has no environment variable. It reads the token from a
file instead of the environment and is preferred over `--token`, which is
visible in the process table and warns on startup.

`--forget-host-key <ip:port>` has no environment variable and may be repeated.
It removes the `tls:` trust-on-first-use entry (and any `ssh:` or legacy
un-namespaced entry an older build stored) for that address from the
`--host-keys-file` store and exits; no `--api-url` or `--token` is required.
Use it after a RouterOS reinstall, certificate regeneration, or hardware swap
instead of editing `known_hosts.json` by hand. The next job re-pins whatever
the device presents, so run it only when the change is expected. In the published image:

```console
docker run --rm -v towerops-agent-data:/data --entrypoint /usr/local/bin/towerops-agent \
  ghcr.io/towerops-app/towerops-agent:latest --forget-host-key 192.0.2.10:8729
```

## Architecture

```
Towerops server ──WebSocket/TLS──▶ agent ──▶ SNMP / ICMP / RouterOS API / HTTP
```

1. The agent connects to `{TOWEROPS_API_URL}/socket/agent/websocket` and joins
   the `agent:<id>` channel with its token. A rejected token (or an HTTP
   401/403 on the upgrade) ends the session and the agent retries after 1 to
   5 minutes. Each agent needs its own token: a second agent started with the same token
   makes both log an error and retry every 1 to 5 minutes instead of evicting
   each other in a tight loop.
2. Current agents advertise inventory and result capabilities in their
   heartbeat. The server then sends revisioned per-device updates, with an
   atomic chunked full sync on join or after a rejected revision. Legacy
   servers can still push complete recurring `jobs` and `check_jobs`
   inventories. Ad-hoc work uses the backwards-compatible `discovery_job`
   one-shot lane.
3. Recurring work uses a stable wall-clock phase derived from its assignment
   ID, spreading starts over the entire interval and preserving the phase
   across reconnects and fleet-wide inventory changes. One stable assignment
   ID never overlaps itself; skipped ticks and scheduling lag are reported.
4. Jobs execute with bounded per-protocol concurrency and reserved interactive
   capacity. A silent SNMP device moves to a short health-probe state instead
   of occupying a worker through every remaining request. Interactive overload
   remains visible to the server as an `AgentError`.
5. Results enter a process-wide spool bounded by bytes and ordered into
   priority lanes: pings, checks, polls and other measurements, one-shot bulk
   data (discovery), then traps. Traps are last so a trap flood cannot
   starve polls.
   Small results are batched for 250ms or up to 256 KiB. The agent retains each
   sequence until the server acknowledges persistent storage; a disconnect or
   socket-buffer loss therefore causes a replay rather than silent loss.
6. The agent sends a heartbeat every 60s carrying version, process uptime,
   architecture, pool load, spool depth/bytes/drops, schedule lag and SNMP
   limiter/timeout metrics, plus a channel keepalive every 25s. Version 1.5.0
   and later advertise `schedules_jobs`.
   The server drops an agent that goes 5 minutes without a heartbeat.
7. On a disconnect the process-level scheduler and credential-bearing
   inventory continue for the configured 15-minute grace period. Reconnecting
   resumes result delivery without restarting every schedule. When grace
   expires, credentials are dropped and polling stops until a complete
   authenticated inventory arrives.
8. Reconnection backs off with jitter: 0.5 to 5 s once a session has stayed
   up for 30s, doubling to at most 1 minute after repeated early failures,
   and 1 to 5 minutes after the server refuses the token.

### Scheduler rollout compatibility

Deploy the server codec and split-result reassembly changes before this agent.
The current server sends inventories on join and changes, not on a legacy
60-second refresh. Compatibility depends on the wire behavior below, not the
Towerops application version alone.

| Component | Required behavior |
|-----------|-------------------|
| Towerops server | Populates recurring `AgentJob.interval_seconds`, pushes complete job/check inventories including empty lists, and clears completion claims when split-result frames are missing. |
| Towerops agent | Schedules recurring work locally (`schedules_jobs`, available since 1.5.0) and respects server result limits. |

`--legacy-scheduling` is accepted for one release and ignored; it will be removed.

Messages are Protocol Buffers ([`proto/agent.proto`](proto/agent.proto))
carried inside the Phoenix channel envelope.

SNMP frames carry at most 50,000 OID entries and normally at most 8 MiB of
base64 payload. Entry-count splits preserve every value, including when one
walk root spans multiple frames. Only a complete numbered frame set can
claim authoritative roots; incomplete sets retain measurements as partial
without reconciling away stored rows. A bucket exceeding the byte budget
remains explicitly marked in `truncated_roots`.

SNMP results also report `duration_ms` and `result_bytes` per frame. Duration
measures GET batches (including recovery requests) and walk production, not
scheduler wait, result-queue wait or encoding. A walk spanning entry-count
frames has its time apportioned by entry count, not repeated on every frame;
truncated buckets retain the cost of all their SNMP work. Positive times below
one millisecond report 1 ms. The server sums the received frame costs, so
per-frame millisecond rounding can affect very short split jobs.
`result_bytes` is the exact encoded protobuf frame length, including its own
size field, before base64 or JSON wrapping. Older messages leave both fields
at zero, meaning unmeasured rather than free work.

### Resilience details

SNMP deadline/cancellation errors stop further requests and preserve collected
data as a partial result, even when a socket deadline reports the interruption
before the job context's timer publishes its cancellation.

- SNMPv1 `noSuchName` with a valid one-based error index records only that
  instance as absent, then retries the remaining instances without changing
  the job's OID list. Each recovery removes an instance, so work is bounded.
  `tooBig` and missing/out-of-range indexes retain recursive bisection.
  A singleton `tooBig` is an error, not an absent reading; timeouts remain
  missing measurements rather than absent-value markers.
- ICMP tries a raw socket, then an unprivileged UDP socket, then `ping(8)`.
- Standalone self-updates compare SHA-256 digests in constant time, check
  that the staged file is an executable for the running architecture,
  atomically replace the binary, and re-exec the process. A startup guard
  restores the previous build when the new one does not join its channel in
  time. Container deployments refuse self-update because their binary comes
  from the image.

### Diagnosing SNMP poll failures

GET failure notices identify the actual failed recovery sub-batch, not just
the original larger batch: elapsed request time, count, first/last canonical
instance, then the full instance list. The concise summary precedes the full
list because server history can truncate long messages. WALK failures identify
the canonical root and elapsed walk time. Structured failure logs include the
job id, device and operation. Communities, SNMPv3 secrets and complete job
payloads are not logged by this attribution path.

Correlate those diagnostics with the deployed agent version and UTC time.
Successful sibling requests still produce results; failed walks never claim
completed roots. A later successful poll does not erase server-side history.
An absent OID can also be outside a credential's view; absence alone is not
proof of an unsupported MIB. Reducing unsupported-OID recovery work does not
establish that unrelated packet loss, slow device responses or credential
failures are fixed. Request timeouts, retries and packet pacing are configured
as described under [Configuration](#configuration).

## Host sizing

For each 1,000 actively polled devices, reserve roughly 64 MiB for concurrent
gosnmp receive buffers and 64 MiB for the default result spool, in addition to
the agent baseline and result payloads. A 512 MiB container limit is a
conservative starting point; measure the heartbeat's pool and spool metrics
before increasing inventory. At startup the agent sets Go's memory limit to
90% of the cgroup memory limit unless `GOMEMLIMIT` is explicitly set.

Allow at least 2,048 file descriptors per 1,000 SNMP devices (`LimitNOFILE`
under systemd, or the container runtime's nofile ulimit). Cached SNMP sessions
use one socket per active device. The ICMP and trap listeners request a 4 MiB
receive buffer; permit that with `net.core.rmem_max=4194304` and size the UDP
receive queues for expected bursts. Keep Docker json-file log rotation enabled
as in `docker-compose.example.yml`.

## SNMP trap listener

Set `TOWEROPS_TRAP_ENABLED=true` to listen for traps, and point your devices at
the agent's address on UDP 162. The listener binds `0.0.0.0` by default; set
`TOWEROPS_TRAP_BIND=::` to receive traps from IPv6-only devices. The agent parses
SNMPv1 and SNMPv2c traps and informs, normalises them, and forwards each one to
Towerops, which attaches it to the device whose management IP matches the
trap's source address. SNMPv3 traps are not supported because the listener has
no configured USM user or authentication material.

SNMPv3 traps and informs are not supported. The listener has no USM user,
authentication, or privacy configuration, so it cannot decode SNMPv3 messages.
Configure devices to send SNMPv1 or SNMPv2c notifications to this listener, or
use a separate receiver that supports SNMPv3.

SNMPv1 header fields are mapped to a v2c-style trap OID following RFC 3584
§3.1, so a trap has one identifier regardless of the version that delivered it.

Traps are unauthenticated by design: anything that can reach the port can send
one. Set `TOWEROPS_TRAP_COMMUNITY` to reject traps that do not carry the
expected community string, and firewall the port to your device network. Each
trap is capped at 128 variable bindings, and the agent queues at most 1000
traps while it has no server connection - beyond that further traps are
dropped and the count is logged.

In Docker, publish the port. The image already grants the binary
`cap_net_bind_service`, so binding the privileged port 162 as a non-root user
needs no extra Docker capability:

```yaml
    ports:
      - "162:162/udp"
    environment:
      - TOWEROPS_TRAP_ENABLED=true
```

## Updating

Container deployments update by pulling a new image. Watchtower is the
supported way to automate that, and the Compose file Towerops generates
includes it. The image tags are:

- `latest`: the newest tagged release;
- `X.Y.Z`: one pinned release;
- `edge`: the newest build of `main`, unsupported and not a release.

A containerised agent reports `container: true` in its heartbeat so the
server can avoid sending binary updates. If one is sent, the agent refuses it
with a clear `self-update unsupported in this deployment` error.

The server can push an update to a standalone binary: it sends a download URL
and a SHA-256 digest, and the agent downloads the binary over HTTPS, computes
the SHA-256 while downloading and compares it with the digest the server sent,
checks that the staged file is an executable for the running architecture, keeps
the previous build next to the binary, swaps the new one in atomically, and
re-executes. If the new build does not join its channel within 120 seconds, or
does not reach that point within 3 boots, the previous build is restored.
A read-only binary directory makes the agent refuse the update before
downloading anything and report that reason on its heartbeat.

Release builds can pin an Ed25519 release public key with the
`RELEASE_PUBLIC_KEY` build setting. Such a build refuses an update push that
is unsigned or whose signature does not cover the exact version, URL and
SHA-256 digest. This keeps an attacker controlling the update channel, or a
server without the release signing key, from choosing a binary and its
matching digest. A build without a pinned key keeps the digest-only behavior.
Replacing a binary that was granted file capabilities with `setcap` removes
those capabilities; the agent logs a warning when it replaces itself so the
loss is visible.

The server can also ask an agent to restart, which drops the session and
reconnects immediately.

## Building from source

Requires Go 1.27.2 or later. The locked Nix dev shell includes the compiler,
linter and protobuf tools — see [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
make build          # or: go build -o towerops-agent .
docker build -t towerops-agent .
```

## Troubleshooting

**Agent not connecting.** Check `TOWEROPS_API_URL` is reachable from the
container and that the token has not been revoked or disabled:
`docker logs towerops-agent`. A join failure is logged as `join rejected`.

**No metrics appearing.** Confirm equipment is assigned to this agent in
Towerops, that its SNMP credentials are correct, and that the agent shows as
connected on the Agents page. Run with `TOWEROPS_LOG_LEVEL=debug` to see
per-job detail.

**Throughput tests fail or need iperf3.** Measuring against an iperf3
server requires `iperf3` on the agent's PATH: the published container image
includes it, but a standalone binary install must add it from the
distribution's package manager. Without it the agent falls back to a plain
TCP measurement that only works against endpoints streaming data on connect
and reports a clear failure otherwise.

**Host key store error at startup.** Check that the
`TOWEROPS_HOST_KEYS_FILE` path is readable and its directory is writable. In
the published image, `/data` must be mounted persistently and the path should
be `/data/known_hosts.json`.

**MikroTik TLS connections refused.** The certificate changed since it was
pinned. A RouterOS reinstall, regenerated API-SSL certificate, or hardware
swap all look like a MITM to the TOFU store. When the change is expected,
remove the stale pin with `--forget-host-key <ip:port>`
(repeatable; see [Configuration](#configuration)) so the next job can re-pin.

**ICMP checks or container startup failing.** Standard Docker already grants
`NET_RAW`; rootless Podman needs `--cap-add NET_RAW`. The published binary
carries `NET_RAW` and `NET_BIND_SERVICE` file capabilities, which its runtime
bounding set must permit. Otherwise execution can fail with `Operation not
permitted` before the agent reaches its fallback paths. Once running, ICMP
tries a raw socket, then unprivileged UDP, then `ping(8)`.

**Traps not arriving.** Confirm `TOWEROPS_TRAP_ENABLED=true` and that UDP 162 is
published and not blocked. Run with `TOWEROPS_LOG_LEVEL=debug`: every accepted
trap is logged with its source and trap OID. A community mismatch is logged as
`dropping trap with unexpected community`. Towerops can only attach a trap to a
device whose management IP equals the trap's source address; traps from unknown
addresses are still recorded against the organization.

## Security

- The agent token is a credential; treat it like a password and prefer
  `--token-file` or the environment over `--token`.
- The control channel uses TLS with certificate verification. `ws://` requires
  `--insecure`.
- The only listening socket is the optional trap listener. Traps are
  unauthenticated: restrict UDP 162 to your device network and set
  `TOWEROPS_TRAP_COMMUNITY` to filter on the community string.
- SNMP community strings and MikroTik credentials are never logged.
- **MikroTik TLS trust on first use.** RouterOS API-TLS connections
  authenticate the device by pinning its certificate fingerprint on first
  contact (`known_hosts.json`, see `TOWEROPS_HOST_KEYS_FILE`). RouterOS serves a self-signed certificate, so
  the TLS handshake itself is not CA-verified: the first connection trusts
  whatever the device presents, and every later connection to the same
  address is rejected if the fingerprint changes. This protects against
  interception after first contact but not against an attacker present on
  the very first connection. Perform the first poll on a trusted network, or
  pre-seed `known_hosts.json` with the device's fingerprint. A
  rejected connection logs `TOFU`; run the agent with
  `--forget-host-key <ip:port>` to drop the stored entry and re-pin a
  legitimately reinstalled or replaced device.
- Reporting a vulnerability: [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 Graham McIntire

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. See [LICENSE](LICENSE).

It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See the GNU General Public License for more details.

Contributions are accepted under the Developer Certificate of Origin; see
[CONTRIBUTING.md](CONTRIBUTING.md).
