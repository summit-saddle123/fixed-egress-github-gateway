# Security

This gateway is a credential holder: it keeps GitHub Personal Access Tokens on the server and injects them into requests. Treat it as a secret store with a proxy attached.

## Threat model

| Actor | Capability |
|---|---|
| Anyone on the network | Can reach `8787` if bound to `0.0.0.0`. Can attempt CONNECT/HTTP without a key → `407`. Can hold sockets open (slowloris). |
| Holder of the gateway key | Full use of every token in `accounts.json`. This is the entire authorization model. |
| Holder of a PAT but not the key | Cannot use the gateway's API path, but could use GitHub directly. |
| Local unprivileged user on the server | Cannot read `config.json` / `accounts.json` (`0600`, root). |

The gateway has **no multi-user concept and no per-token scoping**. One key = everything that token can do.

## Attacker-relevant surface

- `CONNECT <host>:<port>` — allowlisted hosts, allowlisted ports only
- `GET/POST/... <absolute-uri>` — same allowlist, HTTP forwarding
- `/__gh/<account>/<api-path>` — requires the gateway key; proxies to `api.github.com`
- `/__gh/_status`, `/__gh/_ping` — require the gateway key

## Audit summary (2026-12, v1.1)

Reviewed: 414-line single-file implementation, plus ~60 read-only probes against a live instance.

### Fixed in v1.1

| ID | Issue | Before | After |
|---|---|---|---|
| C1 | No read timeout, unbounded threads | Slowloris: 10 half-open connections stayed pinned indefinitely | `request_timeout=30`, `max_connections=200` — all 10 closed within 35s |
| C2 | Non-ASCII password → uncaught `TypeError` | Connection dropped, traceback in stderr | `401`, compared as bytes |
| C3 | Non-numeric CONNECT port → uncaught `ValueError` | Connection dropped | `400 bad port` |
| C4 | Request body unbounded | `Content-Length: 400000000` pins a thread | `413` above `max_body_bytes` |
| C5 | Response read fully into memory | Large upstream response can exhaust RAM | capped at `max_response_bytes` |
| C6 | Any account name fell back to `main` | `/__gh/typo/user` used main's token and logged the typo | `404 unknown account` |
| C7 | Ports not validated | `CONNECT github.com:22` returned `200` | `403 port not allowed` |
| C8 | Allowlist matched leading dot | `.github.com` passed `endswith(".github.com")` | rejected (label-boundary check) |
| C9 | `access.log` / `stderr` world-readable | `0644` | `0600` |

### Verified absent

- Arbitrary file read/write: `_dispatch` only accepts `http`/`https`; `file://` → `400`. Path traversal (`../`, `%2e%2e`) only affects the upstream URL and reaches GitHub, not the local filesystem.
- Unauthenticated access to gateway endpoints: all `401`.
- Allowlist bypass via suffix/case/trailing dot: all rejected.
- Header/path CRLF injection: no effect.

### Not fixed

1. **Plaintext transport.** The key travels in cleartext from client to gateway unless you wrap the hop (Cloudflare Tunnel, WireGuard, SSH `-L`, or `socat OPENSSL-LISTEN`).
2. **Single shared secret.** Gateway key, proxy password and any panel credential are the same string.
3. **No source-IP allowlist.** Binding `0.0.0.0` exposes the port to the internet.
4. **No token scope validation.** Privilege equals whatever the PAT grants.
5. **No audit of token usage per client.** All requests are indistinguishable at the app level.

## Hardening checklist

- [ ] `key` from `secrets.token_urlsafe(32)` or longer
- [ ] `chmod 600 config.json accounts.json out/*.log`
- [ ] bind `127.0.0.1` and expose via tunnel, or restrict `8787` at the firewall
- [ ] keep `allow_ports` minimal (`[443]` is enough for git over HTTPS)
- [ ] use fine-grained PATs scoped to specific repositories, with expiry
- [ ] rotate the gateway key and PATs on any suspicion of exposure
- [ ] do not put the gateway key or PAT in shell history, `.git/config`, or remote URLs

## Reporting

Open an issue with the affected version, a minimal reproduction, and the observed vs expected response. Do not paste real keys, tokens, hostnames or IPs.
