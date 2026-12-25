# RconGuard

**Firewall and audit logger for RCON and webhooks on Minecraft servers** (Paper / Purpur / Spigot, Java 21+).

RconGuard guards the **control plane** of your server: it warns you when the native RCON is exposed, offers an optional **HMAC-signed HTTP endpoint** for remote commands, enforces an **application-level command firewall**, and writes every remote command (allowed *and* blocked) to a **tamper-evident audit log**.

> Pair it with [PermsGuard](https://github.com/permsguard/permsguard) — PermsGuard audits *what permissions exist* (static), RconGuard guards *who can send commands right now* (runtime).

```text
[18:42:11 WARN]: [RconGuard] native RCON is ENABLED and bound to 0.0.0.0 (all interfaces)
                  — set server-ip=127.0.0.1 or isolate port 25575 with an OS firewall

POST /v1/command {"command": "op Hacker"}            -> 403 DENIED_POLICY (always-deny: op *)
POST /v1/command {"command": "save-all"}             -> 200 {"decision": "ALLOWED", "dispatched": true}

audit-2026-12-25.jsonl:
{"timestamp_utc":"2026-12-25T17:42:12.310Z","event_id":"0f6c...","source_ip":"192.168.8.42",
 "endpoint":"/v1/command","auth_actor":"default","command_redacted":"op Hacker",
 "decision":"DENIED_POLICY","reason":"matches critical always-deny pattern: op *",
 "prev_hash":"9c41...","entry_hash":"1b7e..."}
```

## Why

Native Minecraft RCON has **no TLS** (password in cleartext), no per-client identity, no rate limiting and no command policy. If the port leaks, that's the whole server. RconGuard is the defense-in-depth layer: network isolation stays on the OS (see [docs/HARDENING.md](docs/HARDENING.md)), and the application layer gets authentication, authorization, rate limits and forensic-quality logging.

## Features

| Control | Detail |
|---|---|
| **RCON hardening check** | At startup reads `server.properties` and warns if native RCON is enabled without isolation (visible in `/rconguard status`) |
| **Optional HTTP endpoint** | `com.sun.net.httpserver`, **off by default**, bound to `127.0.0.1`, only configured paths exist (everything else → 404/405), size-capped bodies, bounded executor with request timeout |
| **HMAC-SHA256 auth** | `X-Signature-256` over `v1:<ts>:<nonce>:<sha256hex(body)>`, ±30 s timestamp window, **nonce replay cache**, secrets in files (never in config), constant-time comparison |
| **IP/CIDR allowlist** | IPv4 + IPv6, evaluated **before** payload parsing; v4-mapped addresses normalized |
| **Rate limiting** | Sliding window per source IP **and** per key id |
| **Command firewall** | `ALLOWLIST` (recommended) or `DENYLIST` mode; critical commands (`op`, `stop`, `reload`, `lp`, …) **always denied**; chaining (`;`, `&&`, `$(…)`) blocked by default; length/control-char sanitization |
| **Safe dispatch** | Policy-checked commands run on the **main thread** with a bounded pending-dispatch queue; `dry-run` mode evaluates without executing |
| **Audit log** | Async JSONL, daily rotation, `timestamp_utc`, `event_id`, `source_ip`, `auth_actor`, `command_redacted`, `decision`, `reason`, optional **SHA-256 hash chain** (`prev_hash`/`entry_hash`) that survives restarts |
| **Redaction** | Automatic masking of `password=`/`token=`/`Authorization`/emails (+ optional IPs and custom regexes) before logging |
| **Outbound notifications** | Discord/Slack/generic webhook for critical events, with cooldown, per-minute cap, brute-force detection threshold and exponential backoff |

## Commands

| Command | Description |
|---|---|
| `/rconguard status` | Endpoint state, policy mode, allowed/denied counters, RCON warnings |
| `/rconguard reload` | Reload and validate `config.yml` + `policies.yml` (invalid config keeps the previous one) |
| `/rconguard test <command...>` | Evaluate a command against the firewall **without executing it** |
| `/rconguard tail [n]` | Last `n` audit entries of today, color-coded by decision |

Permission: `rconguard.admin` (default: op). Alias: `/rguard`.

## Installation

1. Requires **Java 21** (Paper 1.20.5+ / 1.21.x).
2. Drop `RconGuard-1.0.0.jar` into `plugins/`.
3. Restart. `config.yml` and `policies.yml` are generated.
4. Review `/rconguard status`.

The HTTP endpoint is **disabled by default**. To enable it:

```bash
# generate a strong secret (>= 32 chars)
openssl rand -base64 48 | tr -d '\n' > plugins/RconGuard/secret.key
chmod 600 plugins/RconGuard/secret.key
```

```yaml
# config.yml
webhook-server:
  enabled: true
  bind-address: "127.0.0.1"   # or the reverse-proxy interface
  port: 8765
```

## Sending a signed command

Canonical string: `v1:<timestamp>:<nonce>:<sha256hex(body)>`, signature = `HMAC-SHA256(secret, canonical)`.

**curl + openssl** (full script in [`examples/curl_example.sh`](examples/curl_example.sh)):

```bash
BODY='{"command":"save-all","dry-run":false}'
TS=$(date +%s); NONCE=$(uuidgen)
BH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | sed 's/^.*= //')
SIG=$(printf 'v1:%s:%s:%s' "$TS" "$NONCE" "$BH" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/^.*= //')
curl -sS -X POST http://127.0.0.1:8765/v1/command \
  -H "Content-Type: application/json" -H "X-Key-Id: default" \
  -H "X-Timestamp: $TS" -H "X-Nonce: $NONCE" -H "X-Signature-256: sha256=$SIG" \
  -d "$BODY"
# {"decision": "ALLOWED", "dispatched": true}
```

**Python** (full client in [`examples/signed_request.py`](examples/signed_request.py)):

```python
body = json.dumps({"command": "save-all", "dry-run": False})
ts, nonce = str(int(time.time())), str(uuid.uuid4())
canonical = f"v1:{ts}:{nonce}:{hashlib.sha256(body.encode()).hexdigest()}"
sig = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
```

**Webhook actions** (`POST /v1/webhook/dispatch`, same signing, body `{"action": "backup"}`) run predefined command lists from `policies.yml` — every command still passes the firewall.

## Configuration

- [`config.yml`](src/main/resources/config.yml) — endpoint (off by default, bind address, exposed paths, body limits, timeouts), HMAC keys and tolerance, IP allowlist, rate limits, outbound notifications, audit + redaction settings
- [`policies.yml`](src/main/resources/policies.yml) — firewall mode, `always-deny` critical patterns, allow/deny lists, chaining policy, webhook action aliases

## Audit log format

`plugins/RconGuard/logs/audit-YYYY-MM-DD.jsonl`, one JSON object per line:

```json
{"timestamp_utc":"2026-12-25T17:42:12.310Z","event_id":"0f6c2f3e-...","source_ip":"192.168.8.42","endpoint":"/v1/command","auth_actor":"default","command_redacted":"op Hacker","decision":"DENIED_POLICY","reason":"matches critical always-deny pattern: op *","prev_hash":"9c41...","entry_hash":"1b7e..."}
```

The hash chain links every entry to the previous one (including across days and restarts): modifying any logged line breaks all subsequent hashes.

## Building from source

```bash
git clone https://github.com/rconguard/rconguard.git
cd rconguard
mvn package        # -> target/RconGuard-1.0.0.jar  (Java 21)
mvn test           # unit tests: CIDR, HMAC, policy, redaction, rate limiter
```

## Compatibility & scope

| | |
|---|---|
| Server | Paper / Purpur / Spigot 1.20.5+ (api-version 1.21), **Java 21** |
| HTTP stack | JDK built-in `com.sun.net.httpserver` — zero extra dependencies |
| TLS | terminate on a reverse proxy (Nginx/Caddy) or an SSH tunnel — see [docs/HARDENING.md](docs/HARDENING.md) |
| Out of scope | OS-level network filtering (a plugin runs inside the server process) |

## Roadmap

- [ ] Per-key rate metrics in `/rconguard status`
- [ ] `GET /v1/status` signed read-only endpoint
- [ ] HTTPS via keystore (without reverse proxy)
- [ ] mTLS client certificates

## License

[MIT](LICENSE)
