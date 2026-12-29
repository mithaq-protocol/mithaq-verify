#!/usr/bin/env python3
"""Non-destructive security probe for a running Mithaq Verify server.

    python3 tools/security_probe.py --url http://127.0.0.1:8787 [--key mv_live_...]

Only reads and deliberately-rejected requests: it creates nothing, deletes
nothing, and never sends a valid credential except the optional --key
(used for one read-only trust-score lookup; the key is never printed).
Prints one JSON object: {"url", "checks": [{name, ok, status, detail}],
"passed", "failed"}. Exit code is 0 when every check passes, 1 otherwise,
so it can gate a deploy. A check whose endpoint does not exist yet (404)
is reported as failed with that status, not silently skipped.
"""
import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

SECURITY_HEADERS = (
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
    "referrer-policy",
)


def request(base, method, path, body=None, headers=None, raw=None, timeout=10):
    data = raw
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), e.headers
    except Exception as e:  # connection refused, timeout, ...
        return 0, f"{type(e).__name__}: {e}", {}


def header(headers, name):
    try:
        return headers.get(name) or headers.get(name.title())
    except Exception:
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True, help="Base URL, e.g. http://127.0.0.1:8787")
    parser.add_argument("--key", default="",
                        help="Optional API key for one read-only authenticated check")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    base = args.url.rstrip("/")
    t = args.timeout
    checks = []

    def check(name, ok, status, detail):
        checks.append({"name": name, "ok": bool(ok),
                       "status": status, "detail": str(detail)[:300]})

    # Liveness / public surface -------------------------------------------
    status, body, _ = request(base, "GET", "/health", timeout=t)
    check("health_endpoint", status == 200, status, body[:120])

    status, body, _ = request(base, "GET", "/api/status", timeout=t)
    check("api_status_endpoint", status == 200, status, body[:120])

    status, body, headers = request(base, "GET", "/", timeout=t)
    present = [h for h in SECURITY_HEADERS if header(headers, h)]
    check("landing_page", status == 200, status, f"{len(body)} bytes")
    check("security_headers_on_landing", "x-content-type-options" in present,
          status, f"present: {present or 'none'}")

    # Authentication must be required and must reject bad credentials ----
    risk = {"agent_id": "probe-agent", "counterparty_id": "probe-cp", "amount": 1}
    status, body, _ = request(base, "POST", "/v1/risk-check", risk, timeout=t)
    check("risk_check_requires_auth", status == 401, status, body[:120])

    status, body, _ = request(base, "POST", "/v1/risk-check", risk,
                              {"Authorization": "Bearer mv_live_definitely_not_a_real_key"},
                              timeout=t)
    check("bad_api_key_rejected", status == 401, status, body[:120])

    status, body, _ = request(base, "GET", "/v1/agents/probe/trust-score", timeout=t)
    check("trust_score_requires_auth", status == 401, status, body[:120])

    status, body, _ = request(base, "GET", "/v1/cases", timeout=t)
    check("cases_require_auth", status in (401, 403), status, body[:120])

    status, body, _ = request(base, "GET", "/v1/rules", timeout=t)
    check("rules_require_auth", status in (401, 403), status, body[:120])

    status, body, _ = request(base, "GET", "/dashboard/keys", timeout=t)
    check("key_list_requires_auth", status in (401, 403), status, body[:120])

    status, body, _ = request(
        base, "POST", "/auth/login",
        {"email": "probe-nonexistent@example.invalid", "password": "wrong-password-123"},
        timeout=t)
    check("login_wrong_credentials_401", status == 401, status, body[:120])

    # Admin surface --------------------------------------------------------
    status, body, _ = request(base, "GET", "/admin/stats", timeout=t)
    check("admin_stats_requires_token", status in (401, 403), status, body[:120])

    status, body, _ = request(base, "GET", "/admin/stats",
                              headers={"X-Admin-Token": "definitely-wrong"},
                              timeout=t)
    check("admin_stats_wrong_token_rejected", status in (401, 403), status, body[:120])

    # Injection / traversal must not leak data or source -------------------
    sqli = urllib.parse.quote("' OR '1'='1")
    status, body, _ = request(
        base, "GET", f"/v1/agents/{sqli}/trust-score",
        headers={"Authorization": "Bearer mv_live_definitely_not_a_real_key"},
        timeout=t)
    check("sql_injection_not_authenticated", status == 401, status, body[:120])

    for path in ("/../server.py", "/static/../server.py", "/%2e%2e/server.py"):
        status, body, _ = request(base, "GET", path, timeout=t)
        leaked = "pass_hash" in body or "def hash_password" in body or "ADMIN_TOKEN" in body
        check(f"path_traversal_blocked:{path}", not leaked and status != 200,
              status, "source leaked" if leaked else body[:80])

    # Malformed input must be a clean 4xx, never a 500 ---------------------
    status, body, _ = request(base, "POST", "/v1/risk-check", raw=b"{not json",
                              headers={"Content-Type": "application/json"}, timeout=t)
    check("invalid_json_4xx", 400 <= status < 500, status, body[:120])

    status, body, _ = request(base, "GET", "/definitely-not-a-route", timeout=t)
    check("unknown_route_404", status == 404, status, body[:120])

    # Optional authenticated read: response must be JSON, no secret fields -
    if args.key:
        status, body, headers = request(
            base, "GET", "/v1/agents/probe/trust-score",
            headers={"Authorization": f"Bearer {args.key}"}, timeout=t)
        ctype = header(headers, "Content-Type") or ""
        leaked = any(f'"{s}"' in body
                     for s in ("pass_hash", "password_hash", "key_hash"))
        check("authenticated_trust_score_json",
              status == 200 and "application/json" in ctype and not leaked,
              status, f"content-type={ctype} secret_fields_leaked={leaked}")

    passed = sum(1 for c in checks if c["ok"])
    print(json.dumps({
        "url": base,
        "checks": checks,
        "passed": passed,
        "failed": len(checks) - passed,
    }, indent=2))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
