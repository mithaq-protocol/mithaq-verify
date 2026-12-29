import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["MITHAQ_VERIFY_DB"] = str(Path(tempfile.mkdtemp()) / "test.db")
os.environ["ADMIN_TOKEN"] = "test-admin"
import server  # noqa: E402

BASE = None
HTTPD = None


def setUpModule():
    global BASE, HTTPD
    server.init_db()
    HTTPD = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    BASE = f"http://127.0.0.1:{HTTPD.server_address[1]}"
    threading.Thread(target=HTTPD.serve_forever, daemon=True).start()


def tearDownModule():
    HTTPD.shutdown()


def call(method, path, body=None, key=None, headers=None, cookie=None):
    h = {"Content-Type": "application/json"}
    if key:
        h["Authorization"] = f"Bearer {key}"
    if cookie:
        h["Cookie"] = cookie
    h.update(headers or {})
    req = urllib.request.Request(
        BASE + path, method=method, headers=h,
        data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode() or "{}"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}"), e.headers


class TestMithaqVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code, data, headers = call("POST", "/auth/signup",
                                   {"email": "founder@test.io", "password": "password123"})
        assert code == 201, data
        cls.key = data["api_key"]
        cls.cookie = headers.get("Set-Cookie", "").split(";")[0]

    def test_01_health_and_landing(self):
        code, data, _ = call("GET", "/health")
        self.assertEqual(code, 200)
        self.assertEqual(data["billing_mode"], "mock")
        with urllib.request.urlopen(BASE + "/", timeout=5) as r:
            html = r.read().decode()
        self.assertIn("Mithaq", html)
        self.assertIn("$49", html)
        self.assertIn("$2,500", html)

    def test_02_auth_required(self):
        code, _, _ = call("POST", "/v1/risk-check",
                          {"agent_id": "a", "counterparty_id": "b", "amount": 1})
        self.assertEqual(code, 401)

    def test_03_insufficient_evidence_is_null_not_invented(self):
        code, data, _ = call("GET", "/v1/agents/unknown-agent/trust-score", key=self.key)
        self.assertEqual(code, 200)
        self.assertIsNone(data["trust_score"])
        self.assertEqual(data["level"], "insufficient_evidence")

    def test_04_evidence_builds_score(self):
        call("POST", "/v1/agents", {"id": "good-seller", "owner_verified": True}, key=self.key)
        for _ in range(10):
            code, data, _ = call("POST", "/v1/agents/good-seller/evidence",
                                 {"kind": "deal_completed"}, key=self.key)
        self.assertEqual(code, 201)
        self.assertGreaterEqual(data["trust_score"], 80)
        self.assertEqual(data["level"], "high")

    def test_05_risk_check_allow_and_block(self):
        code, data, _ = call("POST", "/v1/risk-check",
                             {"agent_id": "buyer", "counterparty_id": "good-seller",
                              "amount": 100, "mandate": {"max_amount": 500}}, key=self.key)
        self.assertEqual((code, data["decision"]), (200, "allow"))
        # mandate cap exceeded -> hard block
        code, data, _ = call("POST", "/v1/risk-check",
                             {"agent_id": "buyer", "counterparty_id": "good-seller",
                              "amount": 9999, "mandate": {"max_amount": 500}}, key=self.key)
        self.assertEqual(data["decision"], "block")
        self.assertIn("mandate_amount_exceeded", [r["code"] for r in data["reasons"]])
        # self-deal -> block; unknown counterparty -> review/block with reasons
        _, data, _ = call("POST", "/v1/risk-check",
                          {"agent_id": "x", "counterparty_id": "x", "amount": 1}, key=self.key)
        self.assertEqual(data["decision"], "block")
        _, data, _ = call("POST", "/v1/risk-check",
                          {"agent_id": "buyer", "counterparty_id": "ghost",
                           "amount": 5000, "mandate": {"min_counterparty_trust": 55}},
                          key=self.key)
        self.assertEqual(data["decision"], "block")

    def test_06_receipt_issue_and_verify_and_tamper(self):
        code, rcpt, _ = call("POST", "/v1/receipts",
                             {"payload": {"agent_id": "good-seller", "amount": 100,
                                          "outcome": "delivered"}}, key=self.key)
        self.assertEqual(code, 201)
        _, data, _ = call("POST", "/v1/verify-receipt", {"receipt": rcpt}, key=self.key)
        self.assertTrue(data["valid"])
        tampered = json.loads(json.dumps(rcpt))
        tampered["payload"]["amount"] = 100000
        _, data, _ = call("POST", "/v1/verify-receipt", {"receipt": tampered}, key=self.key)
        self.assertFalse(data["valid"])

    def test_07_keys_hashed_and_revocable(self):
        code, data, _ = call("POST", "/dashboard/keys", {"name": "temp"}, cookie=self.cookie)
        self.assertEqual(code, 201)
        raw = data["api_key"]
        conn = server.db()
        row = conn.execute("SELECT key_hash FROM api_keys WHERE prefix=?",
                           (raw[:12],)).fetchone()
        self.assertNotEqual(row["key_hash"], raw)  # stored hashed only
        kid = conn.execute("SELECT id FROM api_keys WHERE prefix=?",
                           (raw[:12],)).fetchone()["id"]
        conn.close()
        call("POST", "/dashboard/keys/revoke", {"id": kid}, cookie=self.cookie)
        code, _, _ = call("GET", "/v1/agents/good-seller/trust-score", key=raw)
        self.assertEqual(code, 401)

    def test_08_usage_metering_and_profile(self):
        code, data, _ = call("GET", "/dashboard/usage", cookie=self.cookie)
        self.assertEqual(code, 200)
        self.assertGreaterEqual(data["usage"]["checks_this_month"], 3)
        self.assertEqual(data["usage"]["monthly_limit"], 100)  # free plan

    def test_09_quota_enforced(self):
        # exhaust free quota directly in DB, then API must refuse with 402
        conn = server.db()
        uid = conn.execute("SELECT id FROM users WHERE email='founder@test.io'").fetchone()["id"]
        from datetime import datetime, timezone
        month = datetime.now(timezone.utc).strftime("%Y-%m")
        conn.executemany(
            "INSERT INTO usage(user_id,endpoint,created_at,month) VALUES(?,?,?,?)",
            [(uid, "/v1/risk-check", server.now_iso(), month)] * 200)
        conn.commit(); conn.close()
        code, data, _ = call("POST", "/v1/risk-check",
                             {"agent_id": "a", "counterparty_id": "good-seller",
                              "amount": 1}, key=self.key)
        self.assertEqual(code, 402)
        # mock upgrade lifts quota, clearly labelled mock, no charge
        code, data, _ = call("POST", "/billing/checkout",
                             {"plan": "starter", "mock_activate": True}, cookie=self.cookie)
        self.assertEqual(data["mode"], "mock")
        code, data, _ = call("POST", "/v1/risk-check",
                             {"agent_id": "a", "counterparty_id": "good-seller",
                              "amount": 1}, key=self.key)
        self.assertEqual(code, 200)

    def test_10_webhook_registration_and_delivery_log(self):
        code, data, _ = call("POST", "/v1/webhooks",
                             {"url": "mock://hook", "events": ["risk_check.completed"]},
                             key=self.key)
        self.assertEqual(code, 201)
        self.assertTrue(data["secret"].startswith("whsec_"))
        call("POST", "/v1/risk-check",
             {"agent_id": "a", "counterparty_id": "good-seller", "amount": 5}, key=self.key)
        conn = server.db()
        n = conn.execute("SELECT COUNT(*) c FROM webhook_deliveries").fetchone()["c"]
        conn.close()
        self.assertGreaterEqual(n, 1)

    def test_11_admin_stats_real_counts(self):
        code, _, _ = call("GET", "/admin/stats")
        self.assertEqual(code, 403)
        code, data, _ = call("GET", "/admin/stats", headers={"X-Admin-Token": "test-admin"})
        self.assertEqual(code, 200)
        self.assertGreaterEqual(data["users"], 1)
        self.assertIn("No fake", data["note"])

    def test_12_openapi_and_docs(self):
        with urllib.request.urlopen(BASE + "/openapi.json", timeout=5) as r:
            spec = json.loads(r.read().decode())
        self.assertIn("/v1/risk-check", spec["paths"])
        with urllib.request.urlopen(BASE + "/docs", timeout=5) as r:
            self.assertIn("risk-check", r.read().decode())

    def test_13_stripe_signature_verification(self):
        import hashlib, hmac as hmac_mod, time
        payload = b'{"type":"checkout.session.completed"}'
        t = str(int(time.time()))
        sig = hmac_mod.new(b"whsec_test", f"{t}.".encode() + payload,
                           hashlib.sha256).hexdigest()
        self.assertTrue(server.verify_stripe_signature(
            payload, f"t={t},v1={sig}", "whsec_test"))
        self.assertFalse(server.verify_stripe_signature(
            payload, f"t={t},v1=deadbeef", "whsec_test"))


if __name__ == "__main__":
    unittest.main()
