"""Mithaq Verify v4 tests: data layer, scope enforcement audit, usage
analytics, risk rules v2, webhook retries + delivery log, status data.

    python3 -m unittest tests.test_v4 -v     # from mithaq-verify/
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
    TMPDIR = tempfile.mkdtemp(prefix="mithaq-v4-test-")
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



import trustcore

class TrustCoreUnit(unittest.TestCase):
    def test_mandate_hash_tamper(self):
        m={"mandate_id":"m1","agent_id":"a","max_amount":100,"allowed_categories":["software"]}
        m["hash"]=trustcore.mandate_hash(m)
        ok,v=trustcore.verify_mandate(m,50,"software"); self.assertTrue(ok)
        m2=dict(m,max_amount=9999)
        ok,v=trustcore.verify_mandate(m2,50,"software"); self.assertFalse(ok)
        self.assertEqual(v[0]["code"],"mandate_hash_mismatch")
    def test_mandate_limits(self):
        m={"max_amount":10,"allowed_categories":["software"],"expires_at":"2000-01-01T00:00:00Z","min_counterparty_trust":80}
        ok,v=trustcore.verify_mandate(m,50,"crypto",50)
        codes={x["code"] for x in v}
        self.assertTrue({"amount_exceeds_mandate","category_not_allowed","mandate_expired","below_trust_floor"}<=codes)
    def test_approval_threshold(self):
        ok,v=trustcore.verify_mandate({"max_amount":1000,"approval_threshold":500},600)
        self.assertTrue(ok); self.assertEqual(v[0]["code"],"owner_approval_required")
    def test_chain_valid_and_break(self):
        r1={"payload":{"id":"1","amt":5}}; r1["hash"]=trustcore.sha(r1["payload"]); r1["prev_hash"]=None
        r2={"payload":{"id":"2","amt":6}}; r2["hash"]=trustcore.sha(r2["payload"]); r2["prev_hash"]=r1["hash"]
        self.assertTrue(trustcore.verify_chain([r1,r2])["valid"])
        r2b=dict(r2,prev_hash="f"*64)
        res=trustcore.verify_chain([r1,r2b]); self.assertFalse(res["valid"])
        self.assertEqual(res["errors"][0]["code"],"chain_break")
    def test_chain_tamper_and_empty(self):
        self.assertFalse(trustcore.verify_chain([])["valid"])
        r={"payload":{"id":"1"},"hash":"0"*64,"prev_hash":None}
        self.assertFalse(trustcore.verify_chain([r])["valid"])
    def test_evaluator_consensus(self):
        res,err=trustcore.evaluator_score([{"evaluator_id":str(i),"verdict":"approve"} for i in range(3)])
        self.assertEqual(res["decision"],"approve"); self.assertTrue(res["quorum_met"])
        res,_=trustcore.evaluator_score([{"evaluator_id":"a","verdict":"approve"},{"evaluator_id":"b","verdict":"reject"}])
        self.assertEqual(res["decision"],"contested")
    def test_evaluator_duplicate_and_stake_cap(self):
        _,err=trustcore.evaluator_score([{"evaluator_id":"a","verdict":"approve"}]*2)
        self.assertIn("duplicate",err)
        res,_=trustcore.evaluator_score([{"evaluator_id":"a","verdict":"approve","stake":10**9}])
        self.assertLessEqual(res["votes"][0]["effective_weight"],2.0)
    def test_guarantee_bands(self):
        hi,_=trustcore.guarantee_quote(10000,95,"software",20)
        lo,_=trustcore.guarantee_quote(10000,40,"crypto",20)
        none,_=trustcore.guarantee_quote(10000,None,"other",0)
        crit,_=trustcore.guarantee_quote(10000,10,"other",20)
        self.assertLess(hi["premium"],lo["premium"])
        self.assertEqual(none["eligibility"],"review_required")
        self.assertEqual(crit["eligibility"],"not_eligible")
        self.assertIn("not insurance",hi["disclaimer"])
    def test_guarantee_invalid(self):
        _,err=trustcore.guarantee_quote(-5,90); self.assertTrue(err)

class V4Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.u=signup("v4")
    def call(self,m,p,b=None):
        return call(m,p,b,key=self.u["key"],org=self.u["org"])
    def test_passport_flow(self):
        aid=uniq("agent")
        code,d,_=self.call("POST","/v1/passports",{"agent_id":aid,"owner_id":"owner1","name":"Seller","capabilities":["sell","ship"],"model":"m1"})
        self.assertEqual(code,201,d); self.assertEqual(len(d["hash"]),64)
        self.assertIsNone(d["trust"]["trust_score"])
        code,d,_=self.call("GET",f"/v1/passports/{aid}")
        self.assertEqual(code,200); self.assertTrue(d["hash_valid"])
        code,d,_=self.call("GET","/v1/passports")
        self.assertTrue(any(p["agent_id"]==aid for p in d["passports"]))
    def test_passport_bad_caps(self):
        code,_,_=self.call("POST","/v1/passports",{"agent_id":uniq("a"),"capabilities":"nope"})
        self.assertEqual(code,400)
    def test_mandate_flow(self):
        code,m,_=self.call("POST","/v1/mandates",{"agent_id":"a1","max_amount":500,"allowed_categories":["software"],"min_counterparty_trust":50})
        self.assertEqual(code,201,m)
        code,d,_=self.call("POST","/v1/mandates/verify",{"mandate_id":m["mandate_id"],"amount":100,"category":"software","counterparty_trust":90})
        self.assertTrue(d["valid"],d)
        code,d,_=self.call("POST","/v1/mandates/verify",{"mandate":dict(m,max_amount=99999),"amount":100,"category":"software","counterparty_trust":90})
        self.assertFalse(d["valid"])
        code,d,_=self.call("GET","/v1/mandates"); self.assertTrue(d["mandates"])
    def test_chain_endpoint(self):
        r1={"payload":{"id":"x1"}}; r1["hash"]=trustcore.sha(r1["payload"]); r1["prev_hash"]=None
        code,d,_=self.call("POST","/v1/receipts/chain/verify",{"receipts":[r1]})
        self.assertTrue(d["valid"])
    def test_evaluator_flow(self):
        eid=uniq("eval")
        code,d,_=self.call("POST","/v1/evaluators",{"evaluator_id":eid,"name":"E","stake":100})
        self.assertEqual(code,201); self.assertIn("no real funds",d["note"])
        code,d,_=self.call("GET","/v1/evaluators"); self.assertTrue(d["evaluators"])
        code,d,_=self.call("POST","/v1/evaluators/score",{"votes":[{"evaluator_id":str(i),"verdict":"reject"} for i in range(3)]})
        self.assertEqual(d["decision"],"reject")
    def test_guarantee_endpoint(self):
        code,d,_=self.call("POST","/v1/guarantee/quote",{"amount":5000,"trust_score":92,"category":"software","evidence_events":20})
        self.assertEqual(code,200,d); self.assertEqual(d["eligibility"],"eligible")
        code,d,_=self.call("POST","/v1/guarantee/quote",{"amount":5000,"counterparty_id":uniq("unknown")})
        self.assertEqual(d["eligibility"],"review_required"); self.assertIsNone(d["trust_score"])
    def test_security_headers(self):
        code,d,h=call("GET","/health")
        self.assertIn("permissions-policy",h); self.assertIn("x-request-id",h)
        self.assertEqual(h.get("cache-control"),"no-store")
    def test_version_4(self):
        code,d,_=call("GET","/health"); self.assertEqual(d["version"],"4.0.0")
    def test_tenant_isolation_passport(self):
        other=signup("v4other"); aid=uniq("iso")
        code,_,_=self.call("POST","/v1/passports",{"agent_id":aid})
        self.assertEqual(code,201)
        code,_,_=call("GET",f"/v1/passports/{aid}",key=other["key"],org=other["org"])
        self.assertEqual(code,404)
        code,_,_=call("POST","/v1/passports",{"agent_id":aid},key=other["key"],org=other["org"])
        self.assertEqual(code,409)

if __name__=="__main__":
    unittest.main()
