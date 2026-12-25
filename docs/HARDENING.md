# RconGuard — Operational Hardening Guide

RconGuard protects the **application layer** (who may send what, and what was
executed). The **network layer** stays your responsibility: a plugin cannot
replace iptables/ufw/Docker. Use both. This page gives copy-paste rules for
each layer.

## Threat model

| Vector | Without RconGuard | With RconGuard |
|---|---|---|
| Native RCON reachable from internet (25575) | Full console, password in cleartext, brute-forceable | Startup warning + docs to isolate; optionally disable native RCON entirely |
| Leaked RCON password | Instant server takeover | n/a — use the HMAC endpoint instead: secret never crosses the network |
| Stolen signed request | — | Replay blocked by nonce cache; stale requests rejected (±30s window) |
| Compromised webhook token | — | IP allowlist, rate limits, command ALLOWLIST policy, everything audited |
| Rogue admin host | — | Every remote command in a tamper-evident (hash-chained) audit log |

## 1. server.properties

```properties
# Preferred: turn native RCON off if you use RconGuard's endpoint
enable-rcon=false

# If you must keep it: bind to loopback only
enable-rcon=true
rcon.port=25575
server-ip=127.0.0.1
rcon.password=<long random password>
```

Note: `server-ip` also binds the *game* port. If the server must be reachable
on a public interface for players, keep `server-ip` empty and rely on the OS
firewall for 25575 instead.

## 2. Linux — ufw

```bash
# Deny native RCON from everywhere except loopback
sudo ufw deny in 25575/tcp

# Allow RconGuard's endpoint from the admin LAN only (or from the reverse proxy)
sudo ufw allow from 192.168.8.0/24 to any port 8765 proto tcp

# Players
sudo ufw allow in 25565/tcp
```

## 2b. Linux — iptables

```bash
iptables -A INPUT -p tcp --dport 25575 -j DROP
iptables -A INPUT -p tcp --dport 25575 -s 127.0.0.1 -j ACCEPT
iptables -A INPUT -p tcp --dport 8765 -s 192.168.8.0/24 -j ACCEPT
```

## 3. Windows — Windows Firewall

Run `rcon-firewall`-style rules as Administrator (see also `harden-rcon.cmd`):

```bat
netsh advfirewall firewall add rule name="Block-RCON-25575" dir=in action=block protocol=TCP localport=25575
netsh advfirewall firewall add rule name="Allow-RconGuard-8765-LAN" dir=in action=allow protocol=TCP localport=8765 remoteip=192.168.8.0/24
```

(Loopback is never filtered, so the local reverse proxy keeps working.)

## 4. Docker

```yaml
services:
  minecraft:
    # never publish the RCON port:
    ports:
      - "25565:25565"
    # do NOT add "25575:25575"
    # keep RCON inside the container network only
    command: --enable-rcon --rcon.port=25575
  rconguard-proxy:            # TLS termination in front of the HTTP endpoint
    image: caddy:2
    ports:
      - "8443:8443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile
```

RconGuard binds its endpoint to `127.0.0.1` by default; inside Docker bind it
to the compose-internal network and expose only the proxy.

## 5. Reverse proxy with TLS (recommended for remote admins)

### Nginx

```nginx
server {
    listen 8443 ssl;
    server_name rcon.example.com;

    ssl_certificate     /etc/ssl/rcon.example.com.crt;
    ssl_certificate_key /etc/ssl/rcon.example.com.key;

    # extra layer: client certificate or IP restriction
    allow 192.168.8.0/24;
    deny all;

    location /v1/ {
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header X-Real-IP $remote_addr;
        client_max_body_size 8k;
    }
    location / { return 404; }
}
```

### Caddy

```caddy
rcon.example.com:8443 {
    @lan remote_ip 192.168.8.0/24
    handle @lan {
        reverse_proxy 127.0.0.1:8765
    }
    handle { respond 403 }
}
```

> The HMAC signature covers the exact body bytes, so the proxy must NOT
> rewrite the request body. Header-only proxying (as above) is safe.

## 6. Secret handling

- Secrets live in `plugins/RconGuard/secret.key` (one line, ≥ 32 chars).
- Generate: `openssl rand -base64 48 | tr -d '\n' > plugins/RconGuard/secret.key`
- Restrict permissions: `chmod 600 plugins/RconGuard/secret.key`
- Never commit secrets; never put them in `config.yml`.
- Rotate by regenerating the file and running `/rconguard reload`.

## 7. Operational checks

- `/rconguard status` — endpoint state, policy mode, counters, RCON warnings
- `grep DENIED plugins/RconGuard/logs/audit-*.jsonl` — intrusion attempts
- Verify the hash chain periodically (compare `prev_hash` of the first entry
  of each day with the last `entry_hash` of the previous day)
