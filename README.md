<div align="center">

# 🔒 RconGuard

**Firewall and audit logger for RCON & webhooks on Minecraft servers**

Who can reach your console? RconGuard answers, enforces and records it —
with signed remote commands, an application-level command firewall and a
tamper-evident audit log.

[![Build](https://github.com/Thegamer4078/rconguard/actions/workflows/build.yml/badge.svg)](https://github.com/Thegamer4078/rconguard/actions/workflows/build.yml)
![License](https://img.shields.io/badge/license-MIT-blue)
![Java](https://img.shields.io/badge/Java-21-orange)
![Minecraft](https://img.shields.io/badge/Paper%2FPurpur%2FSpigot-1.20.5%2B-green)
![Tests](https://img.shields.io/badge/tests-40%20passing-brightgreen)

</div>

---

## 🤔 What is this?

Native Minecraft RCON has **no TLS** (password travels in cleartext), no
per-client identity, no rate limiting and no command policy. If port 25575
leaks, that's the whole server.

**RconGuard is the defense-in-depth layer:**

```text
                              ┌──────────────────────────────┐
signed HTTP request ────────► │  RconGuard                   │
(HMAC-SHA256 + nonce)         │  1. IP allowlist             │
                              │  2. rate limit               │
                              │  3. HMAC verification        │
                              │  4. command firewall         │
                              │  5. audit + dispatch ──────► │ ──► main thread
                              └──────────────────────────────┘
                                        │ every decision
                                        ▼
                        audit-2026-12-25.jsonl (hash-chained)
```

> ⚠️ A plugin runs **inside** the server process — it cannot replace
> `iptables`/`ufw`/Docker. Network isolation stays your job:
> [docs/HARDENING.md](docs/HARDENING.md) has copy-paste rules for both layers.

## ✨ Features

| Control | Detail |
|---|---|
| 🩺 **RCON hardening check** | reads `server.properties` at startup, warns if native RCON is exposed (`/rconguard status`) |
| 🌐 **Optional HTTP endpoint** | **off by default**, binds `127.0.0.1`, only configured paths exist (rest → 404/405), body size caps, bounded executor |
| 🔐 **HMAC-SHA256 auth** | `v1:<ts>:<nonce>:<sha256hex(body)>`, ±30 s window, **nonce replay cache**, secrets in files, constant-time compare |
| 🌍 **IP/CIDR allowlist** | IPv4 + IPv6, evaluated **before** payload parsing |
| 🚦 **Rate limiting** | sliding window per source IP **and** per key id |
| 🧱 **Command firewall** | `ALLOWLIST` (recommended) / `DENYLIST`; critical commands **always denied**; chaining (`;`, `&&`, `$(…)`) blocked; length/control-char sanitization |
| 🧵 **Safe dispatch** | policy-approved commands run on the **main thread**, bounded pending queue, `dry-run` mode |
| 📜 **Audit log** | async JSONL, daily rotation, UUID per event, **SHA-256 hash chain** surviving restarts, automatic **redaction** of passwords/tokens/emails |
| 📣 **Outbound notifications** | Discord/Slack/generic webhooks for critical events — cooldown, per-minute cap, brute-force detection, exponential backoff |

## 📦 Installation tutorial

### Requirements

| | |
|---|---|
| Server | Paper / Purpur / Spigot **1.20.5+** (api-version 1.21) |
| Java | **21+** |
| Dependencies | none (JDK HTTP stack + Gson, both provided by the server) |

### Step-by-step

**1 — Get the jar**

- ⬇️ [Actions tab](https://github.com/Thegamer4078/rconguard/actions) → latest
  **Build** run → `RconGuard-jar` artifact, or `mvn package` from source.

**2 — Drop it in `plugins/` and restart**

```text
[02:10:13] [RconGuard] Enabling RconGuard v1.0.0
[02:10:13] [WARN] [RconGuard] native RCON is ENABLED and bound to 0.0.0.0
           — set server-ip=127.0.0.1 or isolate port 25585 with an OS firewall
[02:10:13] [RconGuard] RconGuard enabled — /rconguard status for details
```

👆 The warning above is **expected**: RconGuard immediately audits your
`server.properties` and tells you what to isolate. It never touches native
RCON itself.

**3 — (optional) Enable the signed HTTP endpoint**

Generate a secret (≥ 32 chars) — the secret lives in a **file**, never in the
config:

```bash
openssl rand -base64 48 | tr -d '\n' > plugins/RconGuard/secret.key
chmod 600 plugins/RconGuard/secret.key      # Linux; on Windows restrict ACLs
```

Then in `plugins/RconGuard/config.yml`:

```yaml
webhook-server:
  enabled: true          # default: false
  bind-address: "127.0.0.1"
  port: 8765
```

And `/rconguard reload`.

**4 — Check the state**

```text
/rconguard status
[PermsGuard-style output]
[RconGuard] === status ===
[RconGuard] policy mode: ALLOWLIST | chaining: blocked | require-online: false
[RconGuard] webhook endpoint: ON 127.0.0.1:8765
[RconGuard] endpoints: [/v1/command, /v1/webhook/dispatch]
[RconGuard]   - denied_policy: 2
[RconGuard]   - allowed: 1
```

## ⌨️ Commands

All commands require `rconguard.admin` (default: **op**).

| Command | What it does |
|---|---|
| `/rconguard status` | endpoint state, active policy, ALLOWED/DENIED counters, RCON hardening warnings |
| `/rconguard reload` | reload + **validate** `config.yml` and `policies.yml`; invalid config keeps the previous one |
| `/rconguard test <command>` | evaluate a command against the firewall **without executing it** |
| `/rconguard alerts` *(legacy alias)* | see `/rconguard status` — realtime alerts are always on when enabled |

### `/rconguard test` — the policy playground

```text
/rconguard test op Steve
[§c DENIED_POLICY] matches critical always-deny pattern: op *

/rconguard test save-all
[§a ALLOWED] allowlist match §7(nothing executed)
```

## 🌐 The signed HTTP API

### Endpoints (only these exist)

| Endpoint | Body | Behaviour |
|---|---|---|
| `POST /v1/command` | `{"command": "save-all", "dry-run": false}` | policy → dispatch on main thread |
| `POST /v1/webhook/dispatch` | `{"action": "backup"}` | runs the named alias from `policies.yml` (still policy-checked) |
| anything else | — | **404** / wrong method → **405** |

### Request authentication

Headers:

| Header | Value |
|---|---|
| `X-Key-Id` | key id from `auth.keys` (default `default`) |
| `X-Timestamp` | unix epoch seconds (±30 s tolerance) |
| `X-Nonce` | random UUID — **replay protection** |
| `X-Signature-256` | `sha256=` + hex of `HMAC-SHA256(secret, "v1:<ts>:<nonce>:<sha256hex(body)>")` |

### Sign a request — bash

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

Full scripts: [`examples/curl_example.sh`](examples/curl_example.sh) and
[`examples/signed_request.py`](examples/signed_request.py) (Python stdlib only).

### Error codes

| Status | Meaning |
|---|---|
| `200` | allowed / dispatched |
| `400` | malformed JSON |
| `401` | bad signature, stale timestamp, **replay**, unknown key |
| `403` | IP not in allowlist / policy denied |
| `404` | unknown endpoint or webhook action |
| `405` | method not allowed |
| `413` | body too large |
| `429` | rate limit exceeded |
| `503` | dispatch queue full |

### Live test results (real server)

```text
op Hacker          -> 403 DENIED_POLICY (matches critical always-deny pattern: op *)
save-all           -> 200 ALLOWED, dispatched  -> "Saving the game" in console
replayed request   -> 401 replay detected (nonce already used)
tampered body      -> 401 signature mismatch
GET /v1/command    -> 405 method not allowed
/v1/nope           -> 404 not found
```

## 🧱 Command firewall

`policies.yml` — the default posture:

```yaml
firewall:
  mode: ALLOWLIST              # recommended; DENYLIST also supported
  allow-chaining: false        # ';' '&&' '$(...)' '|' are rejected
  always-deny:                 # denied in BOTH modes, even if allowlisted
    - "op *"
    - "deop *"
    - "stop"
    - "reload"
    - "lp *"
    - "luckperms *"
    # ...
  allow:
    - "list"
    - "save-all"
    - "time set *"
    - "say *"
    # ...
```

> 💡 Use `/rconguard test <command>` to try rules without executing anything.

## 📜 Audit log

`plugins/RconGuard/logs/audit-YYYY-MM-DD.jsonl` — one JSON object per line:

```json
{"timestamp_utc":"2026-12-25T17:42:12.310Z",
 "event_id":"0f6c2f3e-...","source_ip":"192.168.8.42","endpoint":"/v1/command",
 "auth_actor":"default","command_redacted":"op Hacker","decision":"DENIED_POLICY",
 "reason":"matches critical always-deny pattern: op *","prev_hash":"9c41...","entry_hash":"1b7e..."}
```

- **Redaction** runs before writing: `password=`, `token=`, `Authorization:`,
  emails (plus optional IPs and custom regexes) become `***REDACTED***`.
- **Hash chain**: every `entry_hash` covers the previous one, including across
  days and restarts — editing any logged line visibly breaks the chain.

## 📣 Outbound notifications

```yaml
outbound-webhook:
  enabled: false
  url: "https://discord.com/api/webhooks/..."
  format: discord            # discord | slack | generic
  denied-auth-threshold: 5   # only alert after N auth failures (brute-force signal)
  cooldown-seconds: 60
  max-per-minute: 10
```

## 🛡 Hardening — the complete picture

| Layer | Tool | Guide |
|---|---|---|
| Network | `ufw` / `iptables` / Windows Firewall / Docker | [docs/HARDENING.md](docs/HARDENING.md) |
| TLS | Nginx / Caddy reverse proxy (mTLS or IP restrict) | [docs/HARDENING.md](docs/HARDENING.md) |
| Application | **RconGuard** (this plugin) | this page |

## ❓ FAQ

<details>
<summary><b>Why not just use native RCON with a good password?</b></summary>

No TLS, single shared password, no identity per caller, no policy, no log.
RconGuard's endpoint gives you per-key identity, replay protection, command
policy and a forensic-grade audit trail.
</details>

<details>
<summary><b>Does it filter console or in-game commands?</b></summary>

Never. Only <b>remote ingress</b> through the signed HTTP endpoints is
filtered — admins at the console keep full power.
</details>

<details>
<summary><b>Can I run it without enabling the HTTP endpoint?</b></summary>

Yes — the hardening check and audit log work standalone; the endpoint is off
by default.
</details>

## 🛠 Building from source

```bash
git clone https://github.com/Thegamer4078/rconguard.git
cd rconguard
mvn package     # -> target/RconGuard-1.0.0.jar (Java 21)
mvn test        # 40 unit tests
```

## 🗺 Roadmap

- [ ] Per-key rate metrics in `/rconguard status`
- [ ] `GET /v1/status` signed read-only endpoint
- [ ] HTTPS via keystore (no reverse proxy)
- [ ] mTLS client certificates

## 🤝 Family

| Plugin | Role |
|---|---|
| 🛡️ [PermsGuard](https://github.com/Thegamer4078/permsguard) | audits *what permissions exist* — reads RconGuard's audit log |
| 🔒 **RconGuard** (this repo) | guards *who can send commands* |
| 🧭 [CmdConflictDetector](https://github.com/Thegamer4078/cmdconflictdetector) | detects *command/alias conflicts* between plugins |

## 📄 License

[MIT](LICENSE)
