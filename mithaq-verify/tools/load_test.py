#!/usr/bin/env python3
"""Load test for Mithaq Verify's POST /v1/risk-check endpoint.

Stdlib only. Prints exactly one JSON object to stdout, e.g.:

    python3 tools/load_test.py --url http://127.0.0.1:8787 --key mv_live_... \
        --concurrency 10 --requests 200 --amount 100

Note: risk-checks are metered and rate-limited by plan (free = 30/min),
so sustained load against a free-plan key will legitimately produce 429s;
they are reported in status_counts / errors rather than hidden.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor


def percentile(sorted_values, pct):
    """Nearest-rank percentile; None for an empty sample."""
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = max(1, int(round(pct / 100.0 * len(sorted_values))))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def one_request(url, key, amount, agent_id, counterparty_id, org_id, timeout):
    body = json.dumps({
        "agent_id": agent_id,
        "counterparty_id": counterparty_id,
        "amount": amount,
        "currency": "USD",
    }).encode()
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if org_id:
        headers["X-Org-Id"] = str(org_id)
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as e:
        try:
            e.read()
        except Exception:
            pass
        status = e.code
    except Exception:
        # Connection refused / timeout / DNS: no HTTP status was received.
        return (time.perf_counter() - started) * 1000.0, 0
    return (time.perf_counter() - started) * 1000.0, status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True,
                        help="Base URL (http://host:port) or full /v1/risk-check URL")
    parser.add_argument("--key", default="",
                        help="API key sent as Authorization: Bearer <key>")
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--amount", type=float, default=100.0)
    parser.add_argument("--agent-id", default="load-test-agent")
    parser.add_argument("--counterparty-id", default="load-test-counterparty")
    parser.add_argument("--org-id", default="", help="Optional X-Org-Id header value")
    parser.add_argument("--timeout", type=float, default=15.0,
                        help="Per-request timeout in seconds")
    parser.add_argument("--fail-on-error", action="store_true",
                        help="Exit 1 if any request was not a 2xx response")
    args = parser.parse_args(argv)

    if args.concurrency < 1 or args.requests < 1:
        parser.error("--concurrency and --requests must be >= 1")
    if args.amount < 0:
        parser.error("--amount must be non-negative")

    base = args.url.rstrip("/")
    url = base if base.endswith("/v1/risk-check") else base + "/v1/risk-check"
    amount = int(args.amount) if float(args.amount).is_integer() else args.amount

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        results = list(pool.map(
            lambda _i: one_request(url, args.key, amount, args.agent_id,
                                   args.counterparty_id, args.org_id, args.timeout),
            range(args.requests)))
    elapsed = time.perf_counter() - started

    latencies = sorted(lat for lat, _ in results)
    statuses = Counter(status for _, status in results)
    errors = sum(n for status, n in statuses.items() if not 200 <= status < 300)
    report = {
        "url": url,
        "requests": args.requests,
        "concurrency": args.concurrency,
        "amount": amount,
        "duration_s": round(elapsed, 3),
        "throughput_rps": round(args.requests / elapsed, 2) if elapsed else None,
        "latency_ms": {
            "min": round(latencies[0], 2) if latencies else None,
            "mean": round(sum(latencies) / len(latencies), 2) if latencies else None,
            "p50": round(percentile(latencies, 50), 2) if latencies else None,
            "p95": round(percentile(latencies, 95), 2) if latencies else None,
            "p99": round(percentile(latencies, 99), 2) if latencies else None,
            "max": round(latencies[-1], 2) if latencies else None,
        },
        # Status 0 means no HTTP response (connection error / timeout).
        "status_counts": {str(s): statuses[s] for s in sorted(statuses)},
        "errors": errors,
        "error_rate": round(errors / args.requests, 4) if args.requests else None,
    }
    print(json.dumps(report, indent=2))
    if args.fail_on_error and errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
