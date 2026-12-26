"""Traefik Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [
    {'id': 'api-insecure', 'title': 'Traefik API/dashboard insecure mode is on', 'severity': 'critical', 'category': 'dashboard', 'kind': 'eq', 'key': 'api_insecure', 'values': ['true'], 'good': 'false', 'fix': 'Never use api.insecure; serve the dashboard via an authenticated HTTPS router.'},
    {'id': 'dashboard-public', 'title': 'Traefik dashboard is publicly exposed', 'severity': 'high', 'category': 'dashboard', 'kind': 'eq', 'key': 'dashboard_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Keep the dashboard private (VPN/IP allow-list + auth) or disabled.'},
    {'id': 'dashboard-no-auth', 'title': 'Dashboard/API has no authentication', 'severity': 'high', 'category': 'dashboard', 'kind': 'eq', 'key': 'dashboard_auth_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Protect dashboard/API routers with auth middleware.'},
    {'id': 'ping-public', 'title': 'Ping/health endpoint is publicly exposed', 'severity': 'low', 'category': 'dashboard', 'kind': 'eq', 'key': 'ping_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Expose ping only to your load balancer/monitoring.'},
    {'id': 'http-no-redirect', 'title': 'Plain HTTP entrypoint does not redirect to HTTPS', 'severity': 'high', 'category': 'entrypoints', 'kind': 'eq', 'key': 'http_redirect_to_https', 'values': ['false'], 'good': 'true', 'fix': 'Redirect the web entrypoint to websecure (HTTPS) for every host.'},
    {'id': 'https-entrypoint-missing', 'title': 'No HTTPS (websecure) entrypoint configured', 'severity': 'high', 'category': 'entrypoints', 'kind': 'missing', 'key': 'https_entrypoint_address', 'values': [], 'good': ':443', 'fix': 'Configure the websecure entrypoint on :443 with TLS.'},
    {'id': 'entrypoint-bind-all', 'title': 'Entrypoint binds to 0.0.0.0 without a firewall note', 'severity': 'low', 'category': 'entrypoints', 'kind': 'contains', 'key': 'entrypoint_bind_address', 'values': ['0.0.0.0'], 'good': '10.0.0.10', 'fix': 'Bind entrypoints deliberately and firewall everything except 80/443.'},
    {'id': 'tls-min-old', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls10', 'tls11', 'sslv3'], 'good': 'tls12', 'fix': 'Set the TLS options minVersion to VersionTLS12 or newer.'},
    {'id': 'weak-ciphers', 'title': 'Weak TLS cipher suites allowed (RC4/3DES/DES)', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_cipher_suites', 'values': ['rc4', '3des', 'des-cbc'], 'good': 'ecdhe-rsa-aes128-gcm-sha256', 'fix': 'Allow only modern AEAD cipher suites.'},
    {'id': 'sni-strict-off', 'title': 'SNI strict mode is off (unknown hosts get a default cert)', 'severity': 'medium', 'category': 'tls', 'kind': 'eq', 'key': 'sni_strict', 'values': ['false'], 'good': 'true', 'fix': 'Enable sniStrict so unknown SNI hosts are rejected.'},
    {'id': 'default-cert-self-signed', 'title': 'Default certificate is self-signed in production', 'severity': 'medium', 'category': 'tls', 'kind': 'eq', 'key': 'default_certificate_self_signed', 'values': ['true'], 'good': 'false', 'fix': 'Use a real CA/ACME certificate as the default.'},
    {'id': 'acme-email-missing', 'title': 'ACME has no contact email configured', 'severity': 'medium', 'category': 'tls', 'kind': 'missing', 'key': 'acme_email', 'values': [], 'good': 'ops@internal.example', 'fix': 'Set the ACME email so expiry/issuance problems reach you.'},
    {'id': 'acme-staging', 'title': 'ACME still points at the staging CA', 'severity': 'low', 'category': 'tls', 'kind': 'contains', 'key': 'acme_ca_server', 'values': ['staging'], 'good': 'production', 'fix': 'Point ACME at the production CA for trusted certificates.'},
    {'id': 'mtls-off', 'title': 'No mTLS client authentication for internal services', 'severity': 'low', 'category': 'tls', 'kind': 'eq', 'key': 'mtls_client_auth_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Require client certificates (mTLS) on internal/admin routers.'},
    {'id': 'docker-socket-tcp', 'title': 'Docker provider uses an exposed TCP socket', 'severity': 'high', 'category': 'providers', 'kind': 'contains', 'key': 'docker_endpoint', 'values': ['tcp://'], 'good': 'unix:///var/run/docker.sock', 'fix': 'Use the local unix socket (or a locked-down proxy), never plain TCP.'},
    {'id': 'docker-exposed-by-default', 'title': 'Docker containers are exposed by default', 'severity': 'high', 'category': 'providers', 'kind': 'eq', 'key': 'docker_exposed_by_default', 'values': ['true'], 'good': 'false', 'fix': 'Set exposedByDefault = false; opt containers in with labels.'},
    {'id': 'k8s-cross-namespace', 'title': 'Kubernetes provider allows cross-namespace references', 'severity': 'medium', 'category': 'providers', 'kind': 'eq', 'key': 'kubernetes_cross_namespace_allowed', 'values': ['true'], 'good': 'false', 'fix': 'Disable cross-namespace references unless a route truly needs them.'},
    {'id': 'file-provider-perms', 'title': 'File provider config directory is world-writable (777)', 'severity': 'high', 'category': 'providers', 'kind': 'contains', 'key': 'file_provider_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set dynamic-config permissions to 0750; routes/auth live there.'},
    {'id': 'security-headers-off', 'title': 'Security headers middleware is not applied', 'severity': 'medium', 'category': 'middleware', 'kind': 'eq', 'key': 'security_headers_middleware_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Apply a headers middleware (HSTS, nosniff, frame deny) to all routers.'},
    {'id': 'hsts-off', 'title': 'HSTS is off', 'severity': 'medium', 'category': 'middleware', 'kind': 'eq', 'key': 'hsts_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable Strict-Transport-Security with a long max-age.'},
    {'id': 'nosniff-off', 'title': 'Content-Type nosniff header is off', 'severity': 'low', 'category': 'middleware', 'kind': 'eq', 'key': 'content_type_nosniff_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable X-Content-Type-Options: nosniff via headers middleware.'},
    {'id': 'rate-limit-off', 'title': 'No rate-limit middleware on public routers', 'severity': 'medium', 'category': 'middleware', 'kind': 'eq', 'key': 'rate_limit_middleware_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Add rate limiting to blunt brute force and scraping.'},
    {'id': 'ip-allowlist-off', 'title': 'No IP allow-list on admin/internal routers', 'severity': 'low', 'category': 'middleware', 'kind': 'eq', 'key': 'ip_allowlist_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Restrict admin routers with an IP allow-list middleware.'},
    {'id': 'basic-auth-admin-off', 'title': 'Admin routes have no basic/forward auth', 'severity': 'high', 'category': 'middleware', 'kind': 'eq', 'key': 'basic_auth_on_admin_routes', 'values': ['false'], 'good': 'true', 'fix': 'Put auth middleware on every admin/internal router.'},
    {'id': 'forward-auth-off', 'title': 'No forward-auth (SSO) middleware in use', 'severity': 'low', 'category': 'middleware', 'kind': 'eq', 'key': 'forward_auth_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Prefer SSO forward-auth over shared basic-auth passwords.'},
    {'id': 'trusted-ips-wildcard', 'title': 'Forwarded-header trusted IPs is a wildcard (*)', 'severity': 'high', 'category': 'forwarded', 'kind': 'contains', 'key': 'trusted_forwarded_ips', 'values': ['*'], 'good': '10.0.0.0/8', 'fix': 'Trust X-Forwarded-* only from your real proxy/LB addresses.'},
    {'id': 'insecure-forwarded-headers', 'title': 'Insecure forwarded headers mode is on', 'severity': 'high', 'category': 'forwarded', 'kind': 'eq', 'key': 'insecure_forwarded_headers', 'values': ['true'], 'good': 'false', 'fix': 'Disable forwardedHeaders.insecure; list trusted IPs instead.'},
    {'id': 'proxy-protocol-insecure', 'title': 'PROXY protocol accepted from anyone', 'severity': 'medium', 'category': 'forwarded', 'kind': 'eq', 'key': 'proxy_protocol_insecure', 'values': ['true'], 'good': 'false', 'fix': 'Accept PROXY protocol only from your load balancer addresses.'},
    {'id': 'access-log-off', 'title': 'Access logging is off', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'access_log_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable access logs and ship them centrally.'},
    {'id': 'access-log-secrets', 'title': 'Access logs record Authorization/Cookie headers', 'severity': 'medium', 'category': 'logging', 'kind': 'contains', 'key': 'access_log_fields', 'values': ['authorization', 'cookie'], 'good': 'status,method,path', 'fix': 'Never log Authorization or Cookie header values.'},
    {'id': 'log-level-debug', 'title': 'Log level is debug/trace', 'severity': 'low', 'category': 'logging', 'kind': 'contains', 'key': 'log_level', 'values': ['debug', 'trace'], 'good': 'info', 'fix': 'Use info in production; debug logs can leak routing/auth detail.'},
    {'id': 'metrics-off', 'title': 'Metrics (Prometheus) are off', 'severity': 'low', 'category': 'logging', 'kind': 'eq', 'key': 'metrics_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable Prometheus metrics for visibility into abuse and errors.'},
    {'id': 'metrics-public', 'title': 'Metrics endpoint is publicly exposed', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'metrics_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Serve metrics on a private entrypoint only.'},
    {'id': 'tracing-off', 'title': 'Distributed tracing is off', 'severity': 'low', 'category': 'logging', 'kind': 'eq', 'key': 'tracing_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable tracing so slow/abused routes can be investigated.'},
    {'id': 'config-dir-perms', 'title': 'Config directory is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'config_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set config permissions to 0750; it holds ACME keys and auth hashes.'},
    {'id': 'run-as-root', 'title': 'Traefik runs as root', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'run_as_root', 'values': ['true'], 'good': 'false', 'fix': 'Run Traefik as an unprivileged user (bind low ports via capabilities).'},
    {'id': 'container-privileged', 'title': 'Traefik container runs privileged', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'container_privileged', 'values': ['true'], 'good': 'false', 'fix': 'Never run the proxy privileged; drop all unneeded capabilities.'},
    {'id': 'healthcheck-off', 'title': 'No healthcheck configured for Traefik/backends', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'healthcheck_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Configure healthchecks so dead backends stop receiving traffic.'},
    {'id': 'backend-tls-skip-verify', 'title': 'Backend TLS verification is skipped (insecureSkipVerify)', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'servers_transport_insecure_skip_verify', 'values': ['true'], 'good': 'false', 'fix': 'Verify backend certificates with a proper CA bundle.'},
    {'id': 'read-timeout-long', 'title': 'Read timeout over 60 seconds (slow-loris risk)', 'severity': 'low', 'category': 'entrypoints', 'kind': 'gt', 'key': 'read_timeout_seconds', 'values': ['60'], 'good': '30', 'fix': 'Set responding timeouts to blunt slow-connection attacks.'},
]


def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
