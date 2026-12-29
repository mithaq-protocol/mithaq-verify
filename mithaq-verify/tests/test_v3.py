"""Mithaq Verify v3 tests: data layer, scope enforcement audit, usage
analytics, risk rules v2, webhook retries + delivery log, status data.

    python3 -m unittest tests.test_v3 -v     # from mithaq-verify/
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
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# Protect standalone runs: importing server (unit tests) must not touch a
# real DB file in the repo.
os.environ.setdefault("MITHAQ_VERIFY_DB",
                      str(Path(tempfile.mkdtemp()) / "unit.db"))

BASE = PROC = TMPDIR = LOG = None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def setUpModule():
    global BASE, PROC, TMPDIR, LOG
    TMPDIR = tempfile.mkdtemp(prefix="mithaq-v3-test-")
    port = _free_port()
    BASE = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    env.update({"MITHAQ_VERIFY_DB": str(Path(TMPDIR) / "test.db"),
                "PORT": str(port), "ADMIN_TOKEN": "test-admin",
                # long base backoff: background worker must not race tests;
                # manual-retry endpoint drives attempts deterministically
                "WEBHOOK_RETRY_BASE_S": "3600", "WEBHOOK_MAX_ATTEMPTS": "5"})
    env.pop("DATABASE_URL", None)
    for var in ("STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET"):
        env.pop(var, None)
    LOG = open(Path(TMPDIR) / "server.log", "wb")
    PROC = subprocess.Popen([sys.executable, str(ROOT / "server.py")],
                            cwd=str(ROOT), env=env, stdout=LOG, stderr=LOG)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            code, _, _ = call("GET", "/health", timeout=2)
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"server did not become healthy; see {TMPDIR}/server.log")


def tearDownModule():
    if PROC is not None:
        PROC.terminate()
        try:
            PROC.wait(timeout=5)
        except subprocess.TimeoutExpired:
            PROC.kill(); PROC.wait(timeout=5)
    if LOG is not None:
        LOG.close()


def call(method, path, body=None, key=None, cookie=None, org=None, timeout=15):
    h = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    if key:
        h["Authorization"] = f"Bearer {key}"
    if cookie:
        h["Cookie"] = cookie
    if org is not None:
        h["X-Org-Id"] = str(org)
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
            return r.status, _parse(text), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, _parse(e.read().decode("utf-8", "replace")), \
            {k.lower(): v for k, v in e.headers.items()}


def _parse(text):
    try:
        return json.loads(text) if text else {}
    except Exception:
        return text


def uniq(p):
    return f"{p}-{uuid.uuid4().hex[:10]}"


def signup(prefix="v3"):
    email = f"{uniq(prefix)}@test.io"
    code, data, headers = call("POST", "/auth/signup",
                               {"email": email, "password": "password123"})
    assert code == 201, data
    user = {"email": email, "key": data["api_key"], "org": data["org_id"],
            "cookie": headers.get("set-cookie", "").split(";")[0]}
    code, data, _ = call("POST", "/billing/checkout",
                         {"plan": "growth", "mock_activate": True},
                         cookie=user["cookie"], org=user["org"])
    assert code == 200, data  # mock upgrade: rate limits won't flake tests
    return user


def good_cp(user):
    cp = uniq("seller")
    code, data, _ = call("POST", "/v1/agents",
                         {"id": cp, "owner_verified": True},
                         key=user["key"], org=user["org"])
    assert code == 201, data
    for _ in range(10):
        code, data, _ = call("POST", f"/v1/agents/{cp}/evidence",
                             {"kind": "deal_completed"},
                             key=user["key"], org=user["org"])
        assert code == 201, data
    return cp


def risk(user, cp, amount=10, agent=None, category=None, key=None):
    body = {"agent_id": agent or uniq("buyer"), "counterparty_id": cp,
            "amount": amount}
    if category:
        body["category"] = category
    return call("POST", "/v1/risk-check", body,
                key=key or user["key"], org=user["org"])


def add_rule(user, rtype, config, name=None):
    return call("POST", "/v1/rules",
                {"name": name or uniq(rtype), "type": rtype, "config": config},
                cookie=user["cookie"], org=user["org"])


def codes(data):
    return [r.get("code") for r in data.get("reasons", [])]


# ------------------------------------------------------------------ units
class TestDataLayerUnits(unittest.TestCase):
    def test_01_parse_database_urls(self):
        import datalayer
        self.assertEqual(datalayer.parse_database_url(""), ("sqlite", None))
        self.assertEqual(datalayer.parse_database_url("postgres://u:p@h/db"),
                         ("postgres", "postgres://u:p@h/db"))
        self.assertEqual(datalayer.parse_database_url("postgresql://u:p@h/db")[0],
                         "postgres")
        self.assertEqual(datalayer.parse_database_url("sqlite:////data/x.db"),
                         ("sqlite", "/data/x.db"))
        self.assertEqual(datalayer.parse_database_url("sqlite:///rel.db"),
                         ("sqlite", "rel.db"))
        with self.assertRaises(ValueError):
            datalayer.parse_database_url("mysql://h/db")

    def test_02_resolve_config_precedence(self):
        import datalayer
        b, t = datalayer.resolve_config(
            {"DATABASE_URL": "postgres://h/db", "MITHAQ_VERIFY_DB": "/x.db"})
        self.assertEqual(b, "postgres")
        b, t = datalayer.resolve_config({"MITHAQ_VERIFY_DB": "/x.db"})
        self.assertEqual((b, t), ("sqlite", "/x.db"))
        b, t = datalayer.resolve_config({})
        self.assertEqual(b, "sqlite")
        self.assertTrue(t.endswith("mithaq_verify.db"))

    def test_03_postgres_sql_translation(self):
        import datalayer
        t = datalayer.translate_sql
        self.assertEqual(t("SELECT * FROM users WHERE id=?", "postgres"),
                         "SELECT * FROM users WHERE id=%s")
        ddl = t("CREATE TABLE x(id INTEGER PRIMARY KEY,amt REAL)", "postgres")
        self.assertIn("BIGSERIAL PRIMARY KEY", ddl)
        self.assertIn("DOUBLE PRECISION", ddl)
        ins = t("INSERT OR IGNORE INTO onboarding(org_id,step) VALUES(?,?)",
                "postgres")
        self.assertIn("ON CONFLICT DO NOTHING", ins)
        rep = t("INSERT OR REPLACE INTO receipts(id,payload,hash) VALUES(?,?,?)",
                "postgres")
        self.assertIn("ON CONFLICT(id) DO UPDATE SET payload=EXCLUDED.payload",
                      rep)
        self.assertNotIn("PRAGMA", t("PRAGMA journal_mode=WAL", "postgres"))
        # SQLite dialect untouched
        self.assertEqual(t("SELECT ?", "sqlite"), "SELECT ?")

    def test_04_webhook_backoff_schedule(self):
        import server
        base, cap = server.WEBHOOK_RETRY_BASE_S, server.WEBHOOK_RETRY_MAX_S
        try:
            server.WEBHOOK_RETRY_BASE_S, server.WEBHOOK_RETRY_MAX_S = 60, 3600
            self.assertEqual([server.webhook_backoff_s(i) for i in (1, 2, 3, 4)],
                             [60, 120, 240, 480])
            self.assertEqual(server.webhook_backoff_s(20), 3600)  # capped
        finally:
            server.WEBHOOK_RETRY_BASE_S, server.WEBHOOK_RETRY_MAX_S = base, cap

    def test_05_counterparty_list_matching_units(self):
        import server
        m = server.match_counterparty_list
        self.assertTrue(m({"counterparties": ["a", "evil-*"]}, "evil-9"))
        self.assertFalse(m({"counterparties": ["evil-*"]}, "good-9"))
        self.assertTrue(m({"entries": [{"id": "x"}]}, "x"))
        self.assertFalse(m({"entries": [{"id": "x",
                                         "expires_at": "2020-01-01T00:00:00Z"}]},
                           "x"))  # expired never matches


# ------------------------------------------------------------------ scopes
class TestScopeEnforcementAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("scopes3")
        cls.cp = good_cp(cls.user)

    def make_key(self, scopes):
        code, data, _ = call("POST", "/dashboard/keys",
                             {"name": uniq("k"), "scopes": scopes},
                             cookie=self.user["cookie"], org=self.user["org"])
        assert code == 201, data
        return data["api_key"]

    def test_01_check_only_key_is_locked_down(self):
        raw = self.make_key(["check"])
        u, org = self.user, self.user["org"]
        # can still do its one job
        code, data, _ = risk(u, self.cp, key=raw)
        self.assertEqual(code, 200, data)
        # but cannot read, administer, invite, create orgs, or touch billing
        for method, path, body in (
                ("GET", "/v1/analytics", None),
                ("GET", "/v1/analytics/usage", None),
                ("GET", "/v1/rules", None),
                ("GET", "/v1/cases", None),
                ("GET", "/v1/audit", None),
                ("GET", "/v1/export?type=checks", None),
                ("GET", f"/orgs/{org}/members", None),
                ("GET", "/billing/invoices", None),
                ("GET", "/billing/portal", None),
                ("GET", "/v1/webhooks/deliveries", None),
                ("POST", f"/orgs/{org}/invite",
                 {"email": "x@test.io", "role": "admin"}),
                ("POST", "/orgs", {"name": "evil org"}),
                ("POST", "/billing/checkout",
                 {"plan": "enterprise", "mock_activate": True})):
            code, data, _ = call(method, path, body, key=raw, org=org)
            self.assertEqual(code, 403, f"{method} {path} -> {code} {data}")
            self.assertEqual(data.get("error"), "insufficient_scope",
                             f"{method} {path} -> {data}")

    def test_02_read_and_admin_keys(self):
        u, org = self.user, self.user["org"]
        read = self.make_key(["read"])
        code, data, _ = call("GET", "/v1/analytics", key=read, org=org)
        self.assertEqual(code, 200, data)
        code, data, _ = call("POST", "/v1/onboarding", {"step": "set_rule"},
                             key=read, org=org)
        self.assertEqual(code, 403, data)
        admin = self.make_key(["admin"])  # admin implies read+check+write
        code, data, _ = call("GET", "/v1/analytics", key=admin, org=org)
        self.assertEqual(code, 200, data)
        code, data, _ = risk(u, self.cp, key=admin)
        self.assertEqual(code, 200, data)

    def test_03_denials_are_audit_logged_and_matrix_public(self):
        code, data, _ = call("GET", "/api/scopes")
        self.assertEqual(code, 200, data)
        self.assertEqual(set(data["scopes"]), {"read", "check", "write", "admin"})
        code, data, _ = call("GET", "/v1/audit",
                             cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        actions = [a["action"] for a in data["audit"]]
        self.assertIn("scope_denied", actions)


# --------------------------------------------------------------- analytics
class TestUsageAnalytics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("usage3")
        cls.cp = good_cp(cls.user)
        for amt, cat in ((10, "data"), (20, "data"), (30, "compute")):
            code, data, _ = risk(cls.user, cls.cp, amount=amt, category=cat)
            assert code == 200, data

    def test_01_usage_series_zero_filled_and_quota(self):
        code, d, _ = call("GET", "/v1/analytics/usage?days=7",
                          cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, d)
        self.assertEqual(len(d["series"]), 7)  # every day present
        today = d["series"][-1]
        self.assertGreaterEqual(today["checks"], 3)
        self.assertGreaterEqual(today["metered_calls"], 3)
        self.assertTrue(all("day" in r for r in d["series"]))
        q = d["quota"]
        self.assertEqual(q["plan"], "growth")
        self.assertGreaterEqual(q["used_this_month"], 3)
        self.assertEqual(q["remaining"], q["monthly_limit"] - q["used_this_month"])
        self.assertIn("estimate", q["projection_basis"])
        endpoints = {r["endpoint"]: r["calls"] for r in d["by_endpoint"]}
        self.assertGreaterEqual(endpoints.get("/v1/risk-check", 0), 3)
        cats = {r["category"]: r["checks"] for r in d["by_category"]}
        self.assertGreaterEqual(cats.get("data", 0), 2)
        self.assertGreaterEqual(cats.get("compute", 0), 1)

    def test_02_analytics_v3_fields(self):
        code, d, _ = call("GET", "/v1/analytics?days=14",
                          cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, d)
        self.assertEqual(len(d["by_day"]), 14)
        self.assertIn("by_category", d)
        self.assertIn("by_currency", d)
        self.assertAlmostEqual(sum(d["decision_rates"].values()), 100.0,
                               delta=0.2)


# ------------------------------------------------------------------- rules
class TestRiskRulesV2(unittest.TestCase):
    def test_01_category_caps_single_and_daily(self):
        u = signup("catcap"); cp = good_cp(u)
        code, d, _ = add_rule(u, "category_cap",
                              {"category": "data", "max_amount": 100,
                               "max_daily_total": 250})
        self.assertEqual(code, 201, d)
        code, d, _ = risk(u, cp, amount=150, category="data")
        self.assertEqual(d["decision"], "block", d)
        self.assertIn("category_cap", codes(d))
        code, d, _ = risk(u, cp, amount=90, category="data")
        self.assertNotIn("category_cap", codes(d))
        # daily: 150+90 already checked today; +90 = 330 > 250
        code, d, _ = risk(u, cp, amount=90, category="data")
        self.assertEqual(d["decision"], "block", d)
        self.assertIn("category_daily_cap_exceeded", codes(d))
        # other category unaffected
        code, d, _ = risk(u, cp, amount=90, category="compute")
        self.assertNotIn("category_daily_cap_exceeded", codes(d))
        code, d, _ = add_rule(u, "category_cap", {"category": "x"})
        self.assertEqual(code, 400, d)

    def test_02_counterparty_list_wildcard_review_and_expiry(self):
        u = signup("cplist"); cp = good_cp(u)
        # registered+proven "evil-*" counterparty: low base risk, so the
        # soft (review) list action is what decides — not the threshold
        evil = uniq("evil")
        code, d, _ = call("POST", "/v1/agents",
                          {"id": evil, "owner_verified": True},
                          key=u["key"], org=u["org"])
        assert code == 201, d
        for _ in range(10):
            call("POST", f"/v1/agents/{evil}/evidence",
                 {"kind": "deal_completed"}, key=u["key"], org=u["org"])
        code, d, _ = add_rule(u, "counterparty_list",
                              {"mode": "block", "action": "review",
                               "counterparties": ["evil-*"]})
        self.assertEqual(code, 201, d)
        code, d, _ = risk(u, evil, amount=10)
        self.assertEqual(d["decision"], "review", d)  # soft action, not block
        self.assertIn("org_blocklist", codes(d))
        # expired blocklist entry must not match
        code, d, _ = add_rule(u, "blocklist",
                              {"counterparties": [
                                  {"id": cp,
                                   "expires_at": "2020-01-01T00:00:00Z"}]})
        self.assertEqual(code, 201, d)
        code, d, _ = risk(u, cp, amount=10)
        self.assertNotIn("org_blocklist", codes(d))
        self.assertEqual(d["decision"], "allow", d)
        code, d, _ = add_rule(u, "counterparty_list",
                              {"mode": "maybe", "counterparties": ["x"]})
        self.assertEqual(code, 400, d)

    def test_03_velocity_window_and_distinct_counterparties(self):
        u = signup("vel3"); cp = good_cp(u); agent = uniq("agent")
        code, d, _ = add_rule(u, "velocity",
                              {"window_minutes": 60, "max_checks": 2,
                               "scope": "agent"})
        self.assertEqual(code, 201, d)
        for _ in range(2):
            code, d, _ = risk(u, cp, agent=agent)
            self.assertNotIn("velocity_checks", codes(d))
        code, d, _ = risk(u, cp, agent=agent)
        self.assertEqual(d["decision"], "block", d)
        self.assertIn("velocity_checks", codes(d))

        u2 = signup("distinct"); cp1, cp2 = good_cp(u2), good_cp(u2)
        agent2 = uniq("agent")
        code, d, _ = add_rule(u2, "velocity",
                              {"max_distinct_counterparties_per_day": 1})
        self.assertEqual(code, 201, d)
        code, d, _ = risk(u2, cp1, agent=agent2)
        self.assertNotIn("velocity_distinct_counterparties", codes(d))
        code, d, _ = risk(u2, cp1, agent=agent2)  # same cp again: fine
        self.assertNotIn("velocity_distinct_counterparties", codes(d))
        code, d, _ = risk(u2, cp2, agent=agent2)  # new cp: over cap
        self.assertEqual(d["decision"], "block", d)
        self.assertIn("velocity_distinct_counterparties", codes(d))


# ---------------------------------------------------------------- webhooks
class TestWebhookRetries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("hooks3")
        cls.cp = good_cp(cls.user)

    def deliveries(self, user=None, qs=""):
        user = user or self.user
        code, d, _ = call("GET", "/v1/webhooks/deliveries" + qs,
                          cookie=user["cookie"], org=user["org"])
        assert code == 200, d
        return d

    def test_01_retry_backoff_log_and_exhaustion(self):
        u = self.user
        code, hook, _ = call("POST", "/v1/webhooks",
                             {"url": "mock://fail",
                              "events": ["risk_check.completed"]},
                             cookie=u["cookie"], org=u["org"])
        self.assertEqual(code, 201, hook)
        code, d, _ = risk(u, self.cp)
        self.assertEqual(code, 200, d)
        log = self.deliveries(qs=f"?webhook_id={hook['id']}")
        self.assertEqual(len(log["deliveries"]), 1)
        d0 = log["deliveries"][0]
        self.assertEqual(d0["status"], "pending_retry")
        self.assertEqual(d0["attempts"], 1)
        self.assertGreater(d0["next_retry_at"], time.time())  # backoff scheduled
        self.assertIn("simulated", d0["last_error"])
        self.assertEqual(log["retry_policy"]["max_attempts"], 5)
        # manual retries drive attempts 2..5, then terminal failure
        for expected in (2, 3, 4, 5):
            code, d, _ = call(
                "POST", f"/v1/webhooks/deliveries/{d0['id']}/retry", {},
                cookie=u["cookie"], org=u["org"])
            self.assertEqual(code, 200, d)
            self.assertEqual(d["delivery"]["attempts"], expected, d)
        self.assertEqual(d["delivery"]["status"], "failed")
        self.assertIsNone(d["delivery"]["next_retry_at"])

    def test_02_mock_ok_terminal_and_tenant_isolation(self):
        u = self.user
        code, hook, _ = call("POST", "/v1/webhooks",
                             {"url": "mock://ok",
                              "events": ["risk_check.completed"]},
                             cookie=u["cookie"], org=u["org"])
        self.assertEqual(code, 201, hook)
        risk(u, self.cp)
        log = self.deliveries(qs=f"?webhook_id={hook['id']}")
        d0 = log["deliveries"][0]
        self.assertEqual(d0["status"], "skipped_mock")
        code, d, _ = call("POST", f"/v1/webhooks/deliveries/{d0['id']}/retry",
                          {}, cookie=u["cookie"], org=u["org"])
        self.assertEqual(code, 409, d)  # terminal deliveries not retryable
        other = signup("hooks-other")
        self.assertEqual(self.deliveries(other)["deliveries"], [])
        code, d, _ = call("POST", f"/v1/webhooks/deliveries/{d0['id']}/retry",
                          {}, cookie=other["cookie"], org=other["org"])
        self.assertEqual(code, 404, d)


# ------------------------------------------------------------ status/landing
class TestStatusAndLanding(unittest.TestCase):
    def test_01_status_page_data(self):
        code, d, _ = call("GET", "/api/status")
        self.assertEqual(code, 200, d)
        self.assertEqual(d["version"], "3.0.0")
        self.assertEqual(d["db_backend"], "sqlite")
        self.assertEqual(d["components"]["database"]["status"], "operational")
        self.assertEqual(d["components"]["billing"]["status"], "mock_mode")
        self.assertEqual(d["components"]["webhooks"]["max_attempts"], 5)
        self.assertEqual(len(d["history_90d"]), 90)
        self.assertEqual(d["incidents"], [])
        self.assertIn("not invented", d["history_note"])

    def test_02_landing_honest_and_current(self):
        code, html, _ = call("GET", "/")
        self.assertEqual(code, 200)
        self.assertIsInstance(html, str)
        self.assertIn("3,000", html)          # enterprise rate matches PLANS
        self.assertNotIn("1,000 req/min", html)
        for fake in ("trusted by", "testimonial", "10,000 customers"):
            self.assertNotIn(fake, html.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
