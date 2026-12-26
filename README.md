# Traefik Config Security Auditor

Offline Traefik reverse-proxy config auditor: dashboard/API insecure mode, HTTP-to-HTTPS redirect, TLS versions/ciphers, ACME, forwarded-header trust, access logs, metrics, providers and security middleware.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "api_insecure = true" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (40)

- [critical] Traefik API/dashboard insecure mode is on (dashboard)
- [high] Traefik dashboard is publicly exposed (dashboard)
- [high] Dashboard/API has no authentication (dashboard)
- [low] Ping/health endpoint is publicly exposed (dashboard)
- [high] Plain HTTP entrypoint does not redirect to HTTPS (entrypoints)
- [high] No HTTPS (websecure) entrypoint configured (entrypoints)
- [low] Entrypoint binds to 0.0.0.0 without a firewall note (entrypoints)
- [high] Old TLS minimum version allowed (tls)
- [high] Weak TLS cipher suites allowed (RC4/3DES/DES) (tls)
- [medium] SNI strict mode is off (unknown hosts get a default cert) (tls)
- [medium] Default certificate is self-signed in production (tls)
- [medium] ACME has no contact email configured (tls)
- [low] ACME still points at the staging CA (tls)
- [low] No mTLS client authentication for internal services (tls)
- [high] Docker provider uses an exposed TCP socket (providers)
- [high] Docker containers are exposed by default (providers)
- [medium] Kubernetes provider allows cross-namespace references (providers)
- [high] File provider config directory is world-writable (777) (providers)
- [medium] Security headers middleware is not applied (middleware)
- [medium] HSTS is off (middleware)
- [low] Content-Type nosniff header is off (middleware)
- [medium] No rate-limit middleware on public routers (middleware)
- [low] No IP allow-list on admin/internal routers (middleware)
- [high] Admin routes have no basic/forward auth (middleware)
- [low] No forward-auth (SSO) middleware in use (middleware)
- [high] Forwarded-header trusted IPs is a wildcard (*) (forwarded)
- [high] Insecure forwarded headers mode is on (forwarded)
- [medium] PROXY protocol accepted from anyone (forwarded)
- [medium] Access logging is off (logging)
- [medium] Access logs record Authorization/Cookie headers (logging)
- [low] Log level is debug/trace (logging)
- [low] Metrics (Prometheus) are off (logging)
- [medium] Metrics endpoint is publicly exposed (logging)
- [low] Distributed tracing is off (logging)
- [high] Config directory is world-writable (777) (operations)
- [high] Traefik runs as root (operations)
- [high] Traefik container runs privileged (operations)
- [low] No healthcheck configured for Traefik/backends (operations)
- [high] Backend TLS verification is skipped (insecureSkipVerify) (tls)
- [low] Read timeout over 60 seconds (slow-loris risk) (entrypoints)

## License

MIT — see [LICENSE](LICENSE).
