"""Mithaq Verify SDK (Python, standard library only).

    from mithaq_verify import MithaqVerify
    mv = MithaqVerify(api_key=os.environ["MITHAQ_KEY"],
                      base_url="https://verify.example.com")
    r = mv.risk_check(agent_id="a", counterparty_id="b", amount=250,
                      mandate={"max_amount": 500, "min_counterparty_trust": 55})
    if r["decision"] == "block":
        raise RuntimeError(r["reasons"])
"""
import json
import urllib.parse
import urllib.request


class MithaqVerifyError(RuntimeError):
    pass


class MithaqVerify:
    def __init__(self, api_key, base_url=""):
        if not api_key:
            raise ValueError("api_key is required")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")

    def _call(self, method, path, body=None):
        req = urllib.request.Request(
            self.base_url + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise MithaqVerifyError(f"Mithaq Verify {e.code}: {detail}") from e

    def risk_check(self, agent_id, counterparty_id, amount, currency="USD",
                   mandate=None, category=None):
        return self._call("POST", "/v1/risk-check", {
            "agent_id": agent_id, "counterparty_id": counterparty_id,
            "amount": amount, "currency": currency,
            "mandate": mandate, "category": category})

    def verify_receipt(self, receipt):
        return self._call("POST", "/v1/verify-receipt", {"receipt": receipt})

    def trust_score(self, agent_id):
        return self._call("GET", "/v1/agents/%s/trust-score"
                          % urllib.parse.quote(agent_id, safe=""))

    def register_agent(self, agent_id, **opts):
        return self._call("POST", "/v1/agents", {"id": agent_id, **opts})

    def record_evidence(self, agent_id, kind, details=None):
        return self._call("POST", "/v1/agents/%s/evidence"
                          % urllib.parse.quote(agent_id, safe=""),
                          {"kind": kind, "details": details or {}})

    def issue_receipt(self, payload):
        return self._call("POST", "/v1/receipts", {"payload": payload})

    def create_webhook(self, url, events=("risk_check.completed",)):
        return self._call("POST", "/v1/webhooks",
                          {"url": url, "events": list(events)})

    # --- SaaS v2/v3 helpers (scoped key: read for GETs, write for POSTs) ---
    def analytics(self, days=30):
        return self._call("GET", f"/v1/analytics?days={int(days)}")
    def cases(self, status="open"):
        return self._call("GET", f"/v1/cases?status={status}")
    def resolve_case(self, case_id, action, notes=""):
        return self._call("POST", f"/v1/cases/{int(case_id)}/resolve",
                          {"action": action, "notes": notes})
    def rules(self):
        return self._call("GET", "/v1/rules")
    def create_rule(self, name, type, config):
        return self._call("POST", "/v1/rules",
                          {"name": name, "type": type, "config": config})
    def usage_analytics(self, days=30):
        return self._call("GET", f"/v1/analytics/usage?days={int(days)}")
    def webhook_deliveries(self, status=None, webhook_id=None, limit=100):
        q = f"?limit={int(limit)}"
        if status:
            q += f"&status={urllib.parse.quote(status)}"
        if webhook_id:
            q += f"&webhook_id={int(webhook_id)}"
        return self._call("GET", "/v1/webhooks/deliveries" + q)
    def retry_delivery(self, delivery_id):
        return self._call("POST",
                          f"/v1/webhooks/deliveries/{int(delivery_id)}/retry", {})

    # --- v4 trust core ---
    def create_passport(self, agent_id, **opts):
        return self._call("POST", "/v1/passports", {"agent_id": agent_id, **opts})
    def passport(self, agent_id):
        return self._call("GET", "/v1/passports/%s" % urllib.parse.quote(agent_id, safe=""))
    def passports(self): return self._call("GET", "/v1/passports")
    def create_mandate(self, agent_id, max_amount, **opts):
        return self._call("POST", "/v1/mandates", {"agent_id": agent_id, "max_amount": max_amount, **opts})
    def verify_mandate(self, amount, mandate=None, mandate_id=None, **opts):
        return self._call("POST", "/v1/mandates/verify",
                          {"amount": amount, "mandate": mandate, "mandate_id": mandate_id, **opts})
    def verify_receipt_chain(self, receipts):
        return self._call("POST", "/v1/receipts/chain/verify", {"receipts": receipts})
    def register_evaluator(self, evaluator_id, **opts):
        return self._call("POST", "/v1/evaluators", {"evaluator_id": evaluator_id, **opts})
    def evaluator_score(self, votes):
        return self._call("POST", "/v1/evaluators/score", {"votes": votes})
    def guarantee_quote(self, amount, **opts):
        return self._call("POST", "/v1/guarantee/quote", {"amount": amount, **opts})
