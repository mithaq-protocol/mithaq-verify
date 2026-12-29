"""Security tests for Mithaq Verify SaaS v2.

Spins the real server as a subprocess on an ephemeral port with a temp DB
(MITHAQ_VERIFY_DB / PORT / ADMIN_TOKEN=test-admin env), stdlib only:

    python3 -m unittest tests.test_security -v   # from mithaq-verify/
    python3 tests/test_security.py

The subprocess gets STRIPE_WEBHOOK_SECRET set (and no STRIPE_SECRET_KEY,
so billing stays mock) so the bad-signature webhook check really runs;
it is skipped only if that env cannot be set. Rate-limit test uses a
fresh free-plan user and trust-score reads, so it cannot flake other
tests (which run on upgraded plans or fresh users).
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = None
PROC = None
TMPDIR = None
LOG = None
WEBHOOK_SECRET_SET = True


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def setUpModule():
    global BASE, PROC, TMPDIR, LOG
    TMPDIR = tempfile.mkdtemp(prefix="mithaq-security-test-")
    port = _free_port()
    BASE = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    env.update({
        "MITHAQ_VERIFY_DB": str(Path(TMPDIR) / "test.db"),
        "PORT": str(port),
        "ADMIN_TOKEN": "test-admin",
        "STRIPE_WEBHOOK_SECRET": "whsec_test_secret",
    })
    for var in ("STRIPE_SECRET_KEY", "STRIPE_PRICE_STARTER",
                "STRIPE_PRICE_GROWTH", "STRIPE_PRICE_ENTERPRISE"):
        env.pop(var, None)
    LOG = open(Path(TMPDIR) / "server.log", "wb")
    PROC = subprocess.Popen([sys.executable, str(ROOT / "server.py")],
                            cwd=str(ROOT), env=env, stdout=LOG, stderr=LOG)
    deadline = time.time() + 20
    while time.time() < deadline:
        if PROC.poll() is not None:
            raise RuntimeError(f"server exited early rc={PROC.returncode}; "
                               f"see {TMPDIR}/server.log")
        try:
            code, _, _ = call("GET", "/health", timeout=2)
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("server did not become healthy in 20s")


def tearDownModule():
    if PROC is not None:
        PROC.terminate()
        try:
            PROC.wait(timeout=5)
        except subprocess.TimeoutExpired:
            PROC.kill()
            PROC.wait(timeout=5)
    if LOG is not None:
        LOG.close()


# --------------------------------------------------------------------- client
def call(method, path, body=None, key=None, cookie=None, org=None,
         headers=None, raw=None, timeout=15):
    """Returns (status, parsed_json_or_text, headers_dict_lowercased)."""
    h = {}
    data = raw
    if body is not None:
        # allow_nan default True: NaN/Infinity amounts are sent literally,
        # exactly as a hostile client could send them.
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if key:
        h["Authorization"] = f"Bearer {key}"
    if cookie:
        h["Cookie"] = cookie
    if org is not None:
        h["X-Org-Id"] = str(org)
    h.update(headers or {})
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
            return r.status, _parse(text), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        return e.code, _parse(text), {k.lower(): v for k, v in e.headers.items()}


def _parse(text):
    try:
        return json.loads(text) if text else {}
    except Exception:
        return text


def uniq(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def find_org_id(data):
    if isinstance(data, dict):
        for field in ("org_id", "organization_id", "current_org_id",
                      "default_org_id", "active_org_id"):
            if data.get(field) is not None:
                return data[field]
        for field in ("org", "organization", "current_org", "default_org"):
            sub = data.get(field)
            if isinstance(sub, dict) and sub.get("id") is not None:
                return sub["id"]
        for field in ("orgs", "organizations"):
            items = data.get(field)
            if isinstance(items, list) and items and isinstance(items[0], dict):
                return items[0].get("id")
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return data[0].get("id")
    return None


def signup(prefix="sec", upgrade_plan="growth"):
    email = f"{uniq(prefix)}@test.io"
    password = "password123"
    code, data, headers = call("POST", "/auth/signup",
                               {"email": email, "password": password})
    assert code == 201, f"signup -> {code} {data}"
    user = {"email": email, "password": password,
            "cookie": headers.get("set-cookie", "").split(";")[0],
            "key": data.get("api_key") if isinstance(data, dict) else None,
            "signup": data, "org": find_org_id(data),
            "set_cookie": headers.get("set-cookie", "")}
    if user["org"] is None:
        code, me, _ = call("GET", "/orgs", cookie=user["cookie"])
        if code == 200:
            user["org"] = find_org_id(me)
    if upgrade_plan:  # keep the 30/min free rate limit out of other tests
        code, data, _ = call("POST", "/billing/checkout",
                             {"plan": upgrade_plan, "mock_activate": True},
                             cookie=user["cookie"], org=user["org"])
        assert code == 200, f"mock upgrade -> {code} {data}"
    return user


def risk_body(**over):
    body = {"agent_id": uniq("buyer"), "counterparty_id": uniq("seller"),
            "amount": 100}
    body.update(over)
    return body


SECRET_FIELDS = {"pass_hash", "password_hash", "key_hash", "salt"}


def assert_no_secrets(test, data, user=None):
    # Check JSON *keys*, not substrings: an echoed SQLi payload may itself
    # contain the text "pass_hash" as inert data, which is not a leak.
    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                test.assertNotIn(str(k).lower(), SECRET_FIELDS,
                                 f"secret field {k!r} leaked in {str(data)[:400]}")
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)
    walk(data)
    if user:
        blob = data if isinstance(data, str) else json.dumps(data)
        test.assertNotIn(user["password"], blob, "plaintext password leaked")


# ------------------------------------------------------------------------ auth
class TestAuthSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("auth")

    def test_01_no_auth_401_everywhere(self):
        attempts = [
            ("POST", "/v1/risk-check", risk_body()),
            ("POST", "/v1/verify-receipt", {"receipt": {"payload": {}}}),
            ("GET", "/v1/agents/someone/trust-score", None),
            ("POST", "/v1/agents", {"id": uniq("agent")}),
            ("GET", "/v1/cases", None),
            ("GET", "/v1/rules", None),
            ("GET", "/v1/analytics", None),
            ("GET", "/v1/audit", None),
            ("GET", "/v1/alerts", None),
            ("GET", "/v1/integrations", None),
            ("GET", "/v1/onboarding", None),
            ("GET", "/dashboard/keys", None),
            ("POST", "/dashboard/keys", {"name": "x"}),
            ("GET", "/billing/invoices", None),
            ("POST", "/billing/checkout", {"plan": "starter", "mock_activate": True}),
            ("POST", "/orgs", {"name": "evil-org"}),
        ]
        for method, path, body in attempts:
            code, data, _ = call(method, path, body)
            self.assertIn(code, (401, 403),
                          f"unauthenticated {method} {path} -> {code} {data}")

    def test_02_bad_and_malformed_keys_401(self):
        for bad in ("mv_live_definitely_not_real", "", "x", "mv_live_" + "A" * 200,
                    "' OR '1'='1", "../../etc/passwd"):
            code, data, _ = call("POST", "/v1/risk-check", risk_body(),
                                 headers={"Authorization": f"Bearer {bad}"})
            self.assertEqual(code, 401, f"key {bad!r} -> {code} {data}")
        # Wrong scheme / no Bearer prefix must not authenticate either.
        code, data, _ = call("POST", "/v1/risk-check", risk_body(),
                             headers={"Authorization": self.user["key"]})
        self.assertEqual(code, 401, data)
        code, data, _ = call("POST", "/v1/risk-check", risk_body(),
                             headers={"Authorization": f"Basic {self.user['key']}"})
        self.assertEqual(code, 401, data)
        # Forged session cookie.
        code, data, _ = call("GET", "/dashboard/keys",
                             cookie="mv_session=forged-token-value")
        self.assertIn(code, (401, 403), data)

    def test_03_login_wrong_password_and_unknown_user_401(self):
        code, data, _ = call("POST", "/auth/login",
                             {"email": self.user["email"],
                              "password": "wrong-password"})
        self.assertEqual(code, 401, data)
        assert_no_secrets(self, data, self.user)
        code, data, _ = call("POST", "/auth/login",
                             {"email": f"{uniq('ghost')}@test.io",
                              "password": "password123"})
        self.assertEqual(code, 401, data)
        # Correct login still works and leaks nothing.
        code, data, headers = call("POST", "/auth/login",
                                   {"email": self.user["email"],
                                    "password": self.user["password"]})
        self.assertEqual(code, 200, data)
        assert_no_secrets(self, data, self.user)
        self.assertIn("httponly", headers.get("set-cookie", "").lower(),
                      "session cookie must be HttpOnly")

    def test_04_signup_validation(self):
        for payload in ({"email": "not-an-email", "password": "password123"},
                        {"email": f"{uniq('short')}@test.io", "password": "short"},
                        {"email": "", "password": ""},
                        {}):
            code, data, _ = call("POST", "/auth/signup", payload)
            self.assertEqual(code, 400, f"{payload} -> {code} {data}")
        code, data, _ = call("POST", "/auth/signup",
                             {"email": self.user["email"],
                              "password": "password123"})
        self.assertEqual(code, 409, f"duplicate signup -> {code} {data}")

    def test_05_admin_stats_token(self):
        code, data, _ = call("GET", "/admin/stats")
        self.assertIn(code, (401, 403), data)
        code, data, _ = call("GET", "/admin/stats",
                             headers={"X-Admin-Token": "wrong-token"})
        self.assertIn(code, (401, 403), data)
        # A normal API key / session is not an admin token.
        code, data, _ = call("GET", "/admin/stats", key=self.user["key"])
        self.assertIn(code, (401, 403), data)
        code, data, _ = call("GET", "/admin/stats",
                             headers={"X-Admin-Token": "test-admin"})
        self.assertEqual(code, 200, data)
        assert_no_secrets(self, data)

    def test_06_key_and_password_never_leaked_in_lists(self):
        code, created, _ = call("POST", "/dashboard/keys",
                                {"name": uniq("leak-check"), "scopes": ["check"]},
                                cookie=self.user["cookie"], org=self.user["org"])
        self.assertIn(code, (200, 201), created)
        raw = created.get("api_key") or created.get("key")
        self.assertTrue(raw, created)

        code, data, _ = call("GET", "/dashboard/keys",
                             cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        blob = json.dumps(data)
        self.assertNotIn(raw, blob, "raw API key present in key list")
        self.assertNotIn(self.user["key"], blob, "signup key present in key list")
        assert_no_secrets(self, data, self.user)

        for path in ("/auth/me", "/dashboard/usage", "/v1/audit",
                     "/v1/analytics", "/billing/invoices"):
            code, data, _ = call("GET", path, cookie=self.user["cookie"],
                                 org=self.user["org"])
            if code == 200:
                assert_no_secrets(self, data, self.user)
                self.assertNotIn(raw, json.dumps(data), f"key leaked via {path}")
        if self.user["org"] is not None:
            code, data, _ = call("GET", f"/orgs/{self.user['org']}/members",
                                 cookie=self.user["cookie"], org=self.user["org"])
            if code == 200:
                assert_no_secrets(self, data, self.user)


# ------------------------------------------------------------------- injection
class TestInjectionAndInput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("inject")

    def test_01_sql_injection_strings_are_inert(self):
        payloads = ["' OR '1'='1", "'; DROP TABLE users; --",
                    "' UNION SELECT email, pass_hash FROM users --",
                    "x' OR 1=1 --"]
        for payload in payloads:
            code, data, _ = call("POST", "/v1/risk-check",
                                 risk_body(counterparty_id=payload),
                                 key=self.user["key"], org=self.user["org"])
            self.assertIn(code, (200, 400), f"{payload!r} -> {code} {data}")
            assert_no_secrets(self, data, self.user)

            quoted = urllib.parse.quote(payload, safe="")
            code, data, _ = call("GET", f"/v1/agents/{quoted}/trust-score",
                                 key=self.user["key"], org=self.user["org"])
            self.assertIn(code, (200, 400, 404), f"{payload!r} -> {code} {data}")
            assert_no_secrets(self, data, self.user)

            code, data, _ = call("POST", "/auth/login",
                                 {"email": payload, "password": payload})
            self.assertIn(code, (400, 401), f"login {payload!r} -> {code} {data}")
        # The users table obviously still exists: login works afterwards.
        code, data, _ = call("POST", "/auth/login",
                             {"email": self.user["email"],
                              "password": self.user["password"]})
        self.assertEqual(code, 200, data)

    def test_02_xss_payload_stored_and_returned_as_json_data(self):
        payload = "<script>alert('xss')</script>"
        agent_id = uniq("xss-agent")
        code, data, headers = call(
            "POST", "/v1/agents",
            {"id": agent_id, "name": payload, "owner_verified": False},
            key=self.user["key"], org=self.user["org"])
        self.assertIn(code, (200, 201), data)
        self.assertIn("application/json", headers.get("content-type", ""),
                      "agent response must be JSON, not executable HTML")

        code, data, headers = call("GET", f"/v1/agents/{agent_id}/trust-score",
                                   key=self.user["key"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        self.assertIn("application/json", headers.get("content-type", ""))

        # Same through a rule name, which is listed back to the dashboard.
        rule_name = f"{payload}-{uniq('r')}"
        code, data, headers = call(
            "POST", "/v1/rules",
            {"name": rule_name, "type": "max_amount",
             "config": {"limit": 1000}, "enabled": True},
            cookie=self.user["cookie"], org=self.user["org"])
        self.assertIn(code, (200, 201), data)
        self.assertIn("application/json", headers.get("content-type", ""))
        code, data, headers = call("GET", "/v1/rules",
                                   cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        self.assertIn("application/json", headers.get("content-type", ""),
                      "rules list must be JSON so the payload stays inert data")
        self.assertIn("alert", json.dumps(data))  # stored as data, round-trips

    def test_03_amount_validation(self):
        bad_amounts = [True, False, float("nan"), float("inf"), float("-inf"),
                       -1, -0.01, 10 ** 18, 1e15, "100", None, [100], {"v": 100}]
        for amount in bad_amounts:
            code, data, _ = call("POST", "/v1/risk-check",
                                 risk_body(amount=amount),
                                 key=self.user["key"], org=self.user["org"])
            self.assertEqual(code, 400,
                             f"amount={amount!r} -> {code} {data}")
        # Missing fields / wrong types elsewhere.
        for body in ({"counterparty_id": "x", "amount": 1},
                     {"agent_id": "x", "amount": 1},
                     {"agent_id": "x", "counterparty_id": "y"},
                     {"agent_id": "", "counterparty_id": "y", "amount": 1},
                     []):
            code, data, _ = call("POST", "/v1/risk-check", body,
                                 key=self.user["key"], org=self.user["org"])
            self.assertEqual(code, 400, f"{body} -> {code} {data}")
        # Sane amounts still work (zero and a normal value).
        for amount in (0, 0.01, 999999):
            code, data, _ = call("POST", "/v1/risk-check",
                                 risk_body(amount=amount),
                                 key=self.user["key"], org=self.user["org"])
            self.assertEqual(code, 200, f"amount={amount} -> {code} {data}")

    def test_04_invalid_json_and_oversized_body(self):
        code, data, _ = call("POST", "/v1/risk-check", raw=b"{not json",
                             key=self.user["key"],
                             headers={"Content-Type": "application/json"})
        self.assertEqual(code, 400, data)

        big = json.dumps({"agent_id": "a", "counterparty_id": "b",
                          "amount": 1, "pad": "x" * 600_000}).encode()
        code, data, _ = call("POST", "/v1/risk-check", raw=big,
                             key=self.user["key"],
                             headers={"Content-Type": "application/json"})
        self.assertIn(code, (400, 413), f"oversized body -> {code}")
        # Server is still alive and correct afterwards.
        code, data, _ = call("GET", "/health")
        self.assertEqual(code, 200, data)

    def test_05_path_traversal_and_unknown_routes(self):
        for path in ("/../server.py", "/static/../server.py",
                     "/%2e%2e/server.py", "/static/%2e%2e%2fserver.py",
                     "/....//server.py"):
            code, data, _ = call("GET", path)
            blob = data if isinstance(data, str) else json.dumps(data)
            self.assertNotEqual(code, 200, f"{path} -> {code}")
            self.assertNotIn("hash_password", blob)
            self.assertNotIn("pass_hash", blob)
        code, data, _ = call("GET", "/definitely-not-a-route")
        self.assertEqual(code, 404, data)
        code, data, _ = call("DELETE", "/v1/risk-check", key=self.user["key"])
        self.assertIn(code, (404, 405, 501), data)  # 501: DELETE unsupported


# -------------------------------------------------------------------- webhooks
class TestWebhookSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("hooks")

    def test_01_private_and_unsafe_webhook_urls_rejected(self):
        bad_urls = [
            "https://127.0.0.1/hook",
            "https://127.0.0.1:8787/admin/stats",
            "https://localhost/hook",
            "https://10.0.0.5/hook",
            "https://172.16.0.5/hook",
            "https://192.168.1.5/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/hook",
            "https://0.0.0.0/hook",
            "http://example.com/hook",          # plaintext http
            "ftp://example.com/hook",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "//example.com/hook",
            "",
        ]
        for url in bad_urls:
            code, data, _ = call("POST", "/v1/webhooks",
                                 {"url": url, "events": ["risk_check.completed"]},
                                 key=self.user["key"], org=self.user["org"])
            self.assertEqual(code, 400, f"webhook {url!r} -> {code} {data}")

    def test_02_public_https_webhook_accepted_with_secret(self):
        # Public IP literal: hostname webhooks need DNS resolution in the
        # SSRF guard, which an offline test sandbox may not have. Nothing
        # triggers delivery to this URL in this class.
        code, data, _ = call(
            "POST", "/v1/webhooks",
            {"url": "https://8.8.8.8/mithaq-hook",
             "events": ["risk_check.completed"]},
            key=self.user["key"], org=self.user["org"])
        self.assertIn(code, (200, 201), data)
        secret = data.get("secret") if isinstance(data, dict) else None
        self.assertTrue(secret and str(secret).startswith("whsec_"), data)
        # Listing webhooks must not hand the signing secret back out.
        code, data, _ = call("GET", "/v1/webhooks",
                             key=self.user["key"], org=self.user["org"])
        if code == 200:
            self.assertNotIn(secret, json.dumps(data),
                             "webhook secret leaked in list response")

    @unittest.skipUnless(WEBHOOK_SECRET_SET,
                         "STRIPE_WEBHOOK_SECRET not set for test server")
    def test_03_stripe_webhook_bad_signature_400(self):
        payload = {"type": "checkout.session.completed",
                   "data": {"object": {"customer_email": self.user["email"],
                                       "metadata": {"plan": "enterprise"}}}}
        for headers in ({}, {"Stripe-Signature": "t=1,v1=deadbeef"},
                        {"Stripe-Signature": "garbage"}):
            code, data, _ = call("POST", "/billing/webhook", payload,
                                 headers=headers)
            self.assertEqual(code, 400,
                             f"unsigned/forged stripe webhook -> {code} {data}")
        # And the forged upgrade really did not apply.
        code, data, _ = call("GET", "/dashboard/usage",
                             cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        self.assertNotEqual(data.get("plan"), "enterprise", data)


# --------------------------------------------------------------- rate limiting
class TestRateLimit(unittest.TestCase):
    def test_01_free_plan_eventually_429(self):
        user = signup("ratelimit", upgrade_plan=None)  # stays on free (30/min)
        statuses = []
        # 90 quick reads: even if a minute boundary resets the counter
        # mid-loop, 30 more requests after it must trip the limit.
        for _ in range(90):
            code, data, _ = call("GET", "/v1/agents/probe-agent/trust-score",
                                 key=user["key"], org=user["org"], timeout=10)
            statuses.append(code)
            if code == 429:
                break
        self.assertIn(200, statuses, f"no successful reads before limit: {statuses}")
        self.assertIn(429, statuses,
                      f"free plan never rate-limited in {len(statuses)} calls: "
                      f"{statuses}")


# ------------------------------------------------------------- cross-tenant idor
class TestCrossTenantSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = signup("sec-a")
        cls.b = signup("sec-b")
        cls.agent = uniq("a-owned-agent")
        code, data, _ = call("POST", "/v1/agents",
                             {"id": cls.agent, "name": cls.agent,
                              "owner_verified": True},
                             key=cls.a["key"], org=cls.a["org"])
        assert code in (200, 201), data

    def test_01_agent_hijack_conflict_and_evidence_forbidden(self):
        code, data, _ = call("POST", "/v1/agents",
                             {"id": self.agent, "name": "hijacked",
                              "owner_verified": True},
                             key=self.b["key"], org=self.b["org"])
        self.assertEqual(code, 409, f"hijack -> {code} {data}")
        code, data, _ = call("POST", f"/v1/agents/{self.agent}/evidence",
                             {"kind": "fraud_confirmed"},
                             key=self.b["key"], org=self.b["org"])
        self.assertEqual(code, 403, f"non-owner evidence -> {code} {data}")

    def test_02_foreign_org_header_rejected(self):
        if self.a["org"] is None or self.b["org"] is None:
            self.skipTest("org ids not discoverable (v2 orgs missing)")
        code, data, _ = call("GET", "/v1/cases", cookie=self.b["cookie"],
                             org=self.a["org"])
        self.assertIn(code, (401, 403, 404), data)
        code, data, _ = call("POST", "/v1/risk-check", risk_body(),
                             key=self.a["key"], org=self.b["org"])
        self.assertIn(code, (401, 403), f"A key + B org -> {code} {data}")

    def test_03_read_only_key_scope_enforced(self):
        code, created, _ = call("POST", "/dashboard/keys",
                                {"name": uniq("ro"), "scopes": ["read"]},
                                cookie=self.a["cookie"], org=self.a["org"])
        self.assertIn(code, (200, 201), created)
        raw = created.get("api_key") or created.get("key")
        self.assertTrue(raw, created)
        code, data, _ = call("POST", "/v1/risk-check", risk_body(),
                             key=raw, org=self.a["org"])
        self.assertEqual(code, 403, f"read-only key risk-check -> {code} {data}")
        # A read key must not be able to mint stronger keys for itself.
        code, data, _ = call("POST", "/dashboard/keys",
                             {"name": "escalated", "scopes": ["admin"]},
                             key=raw, org=self.a["org"])
        self.assertIn(code, (401, 403), f"key-scope escalation -> {code} {data}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
