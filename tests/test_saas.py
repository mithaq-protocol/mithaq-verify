"""Strength tests for Mithaq Verify SaaS v2 (orgs/roles/rules/cases/...).

Spins the real server as a subprocess on an ephemeral port with a temp DB
(MITHAQ_VERIFY_DB / PORT / ADMIN_TOKEN env), stdlib only:

    python3 -m unittest tests.test_saas -v      # from mithaq-verify/
    python3 tests/test_saas.py

Response-shape tolerance: where the v2 spec does not pin an exact shape
(list wrappers, id field names, member role/remove paths, toggle/delete
paths), helpers accept the common variants. Behavioural assertions
(status codes, decisions, isolation, role denials) are strict.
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
BASE = None
PROC = None
TMPDIR = None
LOG = None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def setUpModule():
    global BASE, PROC, TMPDIR, LOG
    TMPDIR = tempfile.mkdtemp(prefix="mithaq-saas-test-")
    port = _free_port()
    BASE = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    env.update({
        "MITHAQ_VERIFY_DB": str(Path(TMPDIR) / "test.db"),
        "PORT": str(port),
        "ADMIN_TOKEN": "test-admin",
        "STRIPE_WEBHOOK_SECRET": "whsec_test_secret",
    })
    # Force mock billing: no real Stripe calls from tests.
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
    """Pull an org id out of signup/profile/org-list payloads of any shape."""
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
                if items[0].get("id") is not None:
                    return items[0]["id"]
        # A bare org object {"id": ..., "name": ...}
        if data.get("id") is not None and ("name" in data or "slug" in data):
            return data["id"]
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return data[0].get("id")
    return None


def list_of(data, *keys):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in keys:
            if isinstance(data.get(k), list):
                return data[k]
        for v in data.values():
            if isinstance(v, list):
                return v
    return []


def item_id(item):
    if isinstance(item, dict):
        for f in ("id", "user_id", "member_id", "case_id", "rule_id", "key_id"):
            if item.get(f) is not None:
                return item[f]
    return None


def api_key_of(data):
    if isinstance(data, dict):
        for f in ("api_key", "key", "raw_key", "token", "new_api_key"):
            v = data.get(f)
            if isinstance(v, str) and len(v) > 12:
                return v
    return None


def signup(prefix="user"):
    email = f"{uniq(prefix)}@test.io"
    password = "password123"
    code, data, headers = call("POST", "/auth/signup",
                               {"email": email, "password": password})
    assert code == 201, f"signup {email} -> {code} {data}"
    cookie = headers.get("set-cookie", "").split(";")[0]
    user = {"email": email, "password": password, "cookie": cookie,
            "key": api_key_of(data), "signup": data, "org": find_org_id(data)}
    return user


def discover_org(user):
    """Find the auto-created org without creating one (spec: signup makes it)."""
    if user.get("org") is not None:
        return user["org"]
    for path in ("/orgs", "/auth/me", "/dashboard/usage"):
        code, data, _ = call("GET", path, cookie=user["cookie"])
        if code == 200:
            org = find_org_id(data)
            if org is not None:
                user["org"] = org
                return org
    return None


def ensure_org(user):
    org = discover_org(user)
    if org is None:  # fall back so downstream tests still exercise behaviour
        code, data, _ = call("POST", "/orgs", {"name": uniq("org")},
                             cookie=user["cookie"])
        assert code in (200, 201), f"create org -> {code} {data}"
        org = find_org_id(data)
        assert org is not None, f"no org id in {data}"
        user["org"] = org
    return org


def upgrade(user, plan="growth"):
    """Mock-activate a paid plan so rate limits/quotas don't flake tests."""
    code, data, _ = call("POST", "/billing/checkout",
                         {"plan": plan, "mock_activate": True},
                         cookie=user["cookie"], org=user.get("org"))
    assert code == 200, f"mock checkout {plan} -> {code} {data}"
    return data


def members_of(user, org=None):
    org = org if org is not None else user["org"]
    code, data, _ = call("GET", f"/orgs/{org}/members",
                         cookie=user["cookie"], org=org)
    assert code == 200, f"members -> {code} {data}"
    return list_of(data, "members", "items", "data")


def member_for(members, email):
    for m in members:
        if isinstance(m, dict) and m.get("email") == email:
            return m
    return None


def invite(owner, email, role):
    code, data, _ = call("POST", f"/orgs/{owner['org']}/invite",
                         {"email": email, "role": role},
                         cookie=owner["cookie"], org=owner["org"])
    assert code in (200, 201), f"invite {email} as {role} -> {code} {data}"
    token = None
    if isinstance(data, dict):
        token = data.get("invite_token") or data.get("token")
        if token is None and isinstance(data.get("invitation"), dict):
            token = data["invitation"].get("token") or data["invitation"].get("invite_token")
    assert token, f"invite response has no invite_token: {data}"
    return token


def invite_and_accept(owner, role, prefix=None):
    """Create a fresh user, invite them with `role`, accept, return the user."""
    user = signup(prefix or role)
    token = invite(owner, user["email"], role)
    code, data, headers = call("POST", "/invitations/accept", {"token": token},
                               cookie=user["cookie"])
    if code not in (200, 201):  # some flows accept unauthenticated, then login
        code, data, headers = call("POST", "/invitations/accept", {"token": token})
    assert code in (200, 201), f"accept invite ({role}) -> {code} {data}"
    user["org"] = owner["org"]
    user["role"] = role
    return user


def register_agent(user, agent_id, owner_verified=True, evidence=0):
    code, data, _ = call("POST", "/v1/agents",
                         {"id": agent_id, "name": agent_id,
                          "owner_verified": owner_verified},
                         key=user["key"], org=user.get("org"))
    assert code in (200, 201), f"register {agent_id} -> {code} {data}"
    for _ in range(evidence):
        code, data, _ = call("POST", f"/v1/agents/{agent_id}/evidence",
                             {"kind": "deal_completed"},
                             key=user["key"], org=user.get("org"))
        assert code in (200, 201), f"evidence {agent_id} -> {code} {data}"
    return data


def risk(user, counterparty, amount=100, agent=None, key=None, cookie=None):
    return call("POST", "/v1/risk-check",
                {"agent_id": agent or uniq("buyer"),
                 "counterparty_id": counterparty, "amount": amount},
                key=key if key is not None else (None if cookie else user["key"]),
                cookie=cookie, org=user.get("org"))


def good_counterparty(user, prefix="seller"):
    cp = uniq(prefix)
    register_agent(user, cp, owner_verified=True, evidence=10)
    return cp


def review_counterparty(user, prefix="reviewme"):
    """Registered, unverified, no evidence -> decision 'review' in v1 scoring."""
    cp = uniq(prefix)
    register_agent(user, cp, owner_verified=False, evidence=0)
    return cp


def create_rule(user, rule_type, config, name=None):
    code, data, _ = call("POST", "/v1/rules",
                         {"name": name or uniq(rule_type), "type": rule_type,
                          "config": config, "enabled": True},
                         cookie=user["cookie"], org=user.get("org"))
    if code in (401, 403):  # maybe rules are key-authenticated instead
        code, data, _ = call("POST", "/v1/rules",
                             {"name": name or uniq(rule_type), "type": rule_type,
                              "config": config, "enabled": True},
                             key=user["key"], org=user.get("org"))
    assert code in (200, 201), f"create rule {rule_type} -> {code} {data}"
    return data


def list_rules(user):
    code, data, _ = call("GET", "/v1/rules", cookie=user["cookie"], org=user.get("org"))
    if code in (401, 403):
        code, data, _ = call("GET", "/v1/rules", key=user["key"], org=user.get("org"))
    assert code == 200, f"list rules -> {code} {data}"
    return list_of(data, "rules", "items", "data")


def list_cases(user):
    code, data, _ = call("GET", "/v1/cases", cookie=user["cookie"], org=user.get("org"))
    if code in (401, 403):
        code, data, _ = call("GET", "/v1/cases", key=user["key"], org=user.get("org"))
    assert code == 200, f"list cases -> {code} {data}"
    return list_of(data, "cases", "items", "data")


def make_review_case(user):
    cp = review_counterparty(user)
    code, data, _ = risk(user, cp, amount=100)
    assert code == 200, f"review risk-check -> {code} {data}"
    assert data.get("decision") == "review", f"expected review, got {data}"
    cases = list_cases(user)
    assert cases, "review decision did not create a case"
    # Prefer the case mentioning this counterparty; else the newest/first.
    for case in cases:
        if cp in json.dumps(case):
            return case, cp
    return cases[0], cp


def resolve_case(user, case_id, cookie=None, key=None):
    last = None
    for action in ("approve", "approved", "allow", "dismiss", "reject", "resolved"):
        code, data, _ = call("POST", f"/v1/cases/{case_id}/resolve",
                             {"action": action, "notes": "reviewed in test"},
                             cookie=cookie, key=key, org=user.get("org"))
        last = (code, data)
        if code in (200, 201):
            return code, data
        if code in (401, 403, 404):
            return code, data  # auth/isolation verdict, don't mask it by retrying
    return last


def try_member_role(owner, member, role):
    org, mid = owner["org"], item_id(member)
    email = member.get("email") if isinstance(member, dict) else None
    attempts = [
        ("POST", f"/orgs/{org}/members/{mid}/role", {"role": role}),
        ("PATCH", f"/orgs/{org}/members/{mid}", {"role": role}),
        ("PUT", f"/orgs/{org}/members/{mid}", {"role": role}),
        ("POST", f"/orgs/{org}/members/{mid}", {"role": role}),
        ("POST", f"/orgs/{org}/members/role",
         {"user_id": mid, "member_id": mid, "email": email, "role": role}),
    ]
    last = (None, None)
    for method, path, body in attempts:
        code, data, _ = call(method, path, body, cookie=owner["cookie"], org=org)
        last = (code, data)
        if code in (200, 201):
            return code, data
    return last


def try_member_remove(owner, member):
    org, mid = owner["org"], item_id(member)
    email = member.get("email") if isinstance(member, dict) else None
    attempts = [
        ("DELETE", f"/orgs/{org}/members/{mid}", None),
        ("POST", f"/orgs/{org}/members/{mid}/remove", {}),
        ("POST", f"/orgs/{org}/members/remove",
         {"user_id": mid, "member_id": mid, "email": email}),
    ]
    last = (None, None)
    for method, path, body in attempts:
        code, data, _ = call(method, path, body, cookie=owner["cookie"], org=org)
        last = (code, data)
        if code in (200, 201, 204):
            return code, data
    return last


# ----------------------------------------------------------------------- orgs
class TestOrgsAndRoles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.owner = signup("owner")
        ensure_org(cls.owner)
        upgrade(cls.owner)
        cls.viewer = invite_and_accept(cls.owner, "viewer")
        cls.analyst = invite_and_accept(cls.owner, "analyst")
        cls.admin = invite_and_accept(cls.owner, "admin")

    def test_01_org_auto_created_on_signup(self):
        fresh = signup("autoorg")
        self.assertIsNotNone(
            discover_org(fresh),
            f"no org auto-created/discoverable after signup: {fresh['signup']}")
        members = members_of(fresh)
        me = member_for(members, fresh["email"])
        self.assertIsNotNone(me, f"signup user not in own org members: {members}")
        self.assertEqual(me.get("role"), "owner")

    def test_02_create_org_and_members_roles(self):
        code, data, _ = call("POST", "/orgs", {"name": uniq("second-org")},
                             cookie=self.owner["cookie"])
        self.assertIn(code, (200, 201), data)
        org2 = find_org_id(data)
        self.assertIsNotNone(org2, data)
        self.assertNotEqual(str(org2), str(self.owner["org"]))
        members = members_of(self.owner, org=org2)
        me = member_for(members, self.owner["email"])
        self.assertIsNotNone(me, members)
        self.assertEqual(me.get("role"), "owner")

        members = members_of(self.owner)
        for user, role in ((self.owner, "owner"), (self.viewer, "viewer"),
                           (self.analyst, "analyst"), (self.admin, "admin")):
            m = member_for(members, user["email"])
            self.assertIsNotNone(m, f"{user['email']} missing from members {members}")
            self.assertEqual(m.get("role"), role, m)

    def test_03_invite_validation(self):
        code, data, _ = call("POST", f"/orgs/{self.owner['org']}/invite",
                             {"email": "not-an-email", "role": "viewer"},
                             cookie=self.owner["cookie"], org=self.owner["org"])
        self.assertEqual(code, 400, data)
        code, data, _ = call("POST", f"/orgs/{self.owner['org']}/invite",
                             {"email": f"{uniq('x')}@test.io", "role": "superuser"},
                             cookie=self.owner["cookie"], org=self.owner["org"])
        self.assertEqual(code, 400, data)
        code, data, _ = call("POST", "/invitations/accept",
                             {"token": "definitely-not-a-token"},
                             cookie=self.viewer["cookie"])
        self.assertIn(code, (400, 401, 403, 404, 409), data)

    def test_04_viewer_is_read_only(self):
        v, org = self.viewer, self.owner["org"]
        for path in ("/v1/cases", "/v1/rules", "/v1/analytics"):
            code, data, _ = call("GET", path, cookie=v["cookie"], org=org)
            self.assertEqual(code, 200, f"viewer GET {path} -> {code} {data}")
        # Audit may legitimately be analyst+; viewer must not get more than read.
        code, data, _ = call("GET", "/v1/audit", cookie=v["cookie"], org=org)
        self.assertIn(code, (200, 403), f"viewer GET /v1/audit -> {code} {data}")
        cp = good_counterparty(self.owner)
        code, data, _ = risk(v, cp, cookie=v["cookie"])
        self.assertEqual(code, 403, f"viewer risk-check -> {code} {data}")
        code, data, _ = call("POST", "/v1/rules",
                             {"name": uniq("viewer-rule"), "type": "max_amount",
                              "config": {"limit": 10}, "enabled": True},
                             cookie=v["cookie"], org=org)
        self.assertEqual(code, 403, f"viewer create rule -> {code} {data}")
        code, data, _ = call("POST", "/dashboard/keys", {"name": "viewer-key"},
                             cookie=v["cookie"], org=org)
        self.assertEqual(code, 403, f"viewer create key -> {code} {data}")
        code, data, _ = call("POST", f"/orgs/{org}/invite",
                             {"email": f"{uniq('y')}@test.io", "role": "viewer"},
                             cookie=v["cookie"], org=org)
        self.assertEqual(code, 403, f"viewer invite -> {code} {data}")
        code, data, _ = call("POST", "/billing/checkout",
                             {"plan": "starter", "mock_activate": True},
                             cookie=v["cookie"], org=org)
        self.assertEqual(code, 403, f"viewer billing -> {code} {data}")

    def test_05_analyst_checks_and_cases_but_no_keys_or_team(self):
        a, org = self.analyst, self.owner["org"]
        cp = good_counterparty(self.owner)
        code, data, _ = risk(a, cp, cookie=a["cookie"])
        self.assertEqual(code, 200, f"analyst risk-check -> {code} {data}")

        case, _ = make_review_case(self.owner)
        code, data = resolve_case(a, item_id(case), cookie=a["cookie"])
        self.assertIn(code, (200, 201), f"analyst resolve -> {code} {data}")

        code, data, _ = call("POST", "/dashboard/keys", {"name": "analyst-key"},
                             cookie=a["cookie"], org=org)
        self.assertEqual(code, 403, f"analyst create key -> {code} {data}")
        code, data, _ = call("POST", f"/orgs/{org}/invite",
                             {"email": f"{uniq('z')}@test.io", "role": "viewer"},
                             cookie=a["cookie"], org=org)
        self.assertEqual(code, 403, f"analyst invite -> {code} {data}")
        code, data, _ = call("POST", "/v1/rules",
                             {"name": uniq("analyst-rule"), "type": "max_amount",
                              "config": {"limit": 10}, "enabled": True},
                             cookie=a["cookie"], org=org)
        self.assertEqual(code, 403, f"analyst create rule -> {code} {data}")
        code, data, _ = call("POST", "/billing/checkout",
                             {"plan": "starter", "mock_activate": True},
                             cookie=a["cookie"], org=org)
        self.assertEqual(code, 403, f"analyst billing -> {code} {data}")

    def test_06_admin_most_things_but_not_billing_or_owner_removal(self):
        adm, org = self.admin, self.owner["org"]
        extra = invite_and_accept(adm, "viewer", prefix="admin-invited")
        self.assertIsNotNone(member_for(members_of(self.owner), extra["email"]))

        code, data, _ = call("POST", "/dashboard/keys", {"name": "admin-key"},
                             cookie=adm["cookie"], org=org)
        self.assertIn(code, (200, 201), f"admin create key -> {code} {data}")
        self.assertIsNotNone(api_key_of(data), data)

        code, data, _ = call("POST", "/billing/checkout",
                             {"plan": "enterprise", "mock_activate": True},
                             cookie=adm["cookie"], org=org)
        self.assertEqual(code, 403, f"admin billing/plan change -> {code} {data}")

        owner_member = member_for(members_of(self.owner), self.owner["email"])
        code, data = try_member_remove(adm, owner_member)
        self.assertIn(code, (400, 401, 403, 404, 409),
                      f"admin removing owner -> {code} {data}")
        self.assertIsNotNone(member_for(members_of(self.owner), self.owner["email"]))

        # Admin (or owner) can remove the extra viewer again.
        extra_member = member_for(members_of(self.owner), extra["email"])
        code, data = try_member_remove(self.owner, extra_member)
        self.assertIn(code, (200, 201, 204), f"remove member -> {code} {data}")
        self.assertIsNone(member_for(members_of(self.owner), extra["email"]))

    def test_07_owner_role_change_and_billing(self):
        analyst_member = member_for(members_of(self.owner), self.analyst["email"])
        code, data = try_member_role(self.owner, analyst_member, "viewer")
        self.assertIn(code, (200, 201), f"owner role change -> {code} {data}")
        m = member_for(members_of(self.owner), self.analyst["email"])
        self.assertEqual(m.get("role"), "viewer", m)
        # Restore for any later tests / reruns of this class.
        code, data = try_member_role(self.owner, m, "analyst")
        self.assertIn(code, (200, 201), f"restore role -> {code} {data}")

        code, data, _ = call("POST", "/billing/checkout",
                             {"plan": "growth", "mock_activate": True},
                             cookie=self.owner["cookie"], org=self.owner["org"])
        self.assertEqual(code, 200, f"owner billing -> {code} {data}")
        self.assertEqual(data.get("mode"), "mock", data)


# ---------------------------------------------------------------------- rules
class TestRulesAndCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # One signup, many orgs: signup is rate-limited (20/hour/IP), and a
        # fresh org per test gives the same rule/case isolation as a fresh
        # user without burning that budget.
        cls.base_user = signup("rules")
        ensure_org(cls.base_user)

    def fresh_user(self, prefix="rules"):
        code, data, _ = call("POST", "/orgs", {"name": uniq(prefix + "-org")},
                             cookie=self.base_user["cookie"])
        assert code in (200, 201), f"create org -> {code} {data}"
        org = find_org_id(data)
        assert org is not None, data
        user = dict(self.base_user, org=org)
        code, data, _ = call("POST", "/dashboard/keys",
                             {"name": uniq("org-key"),
                              "scopes": ["read", "check", "write"]},
                             cookie=user["cookie"], org=org)
        assert code in (200, 201), f"org key -> {code} {data}"
        user["key"] = api_key_of(data)
        assert user["key"], data
        upgrade(user)
        return user

    def test_01_rule_crud_toggle_delete(self):
        user = self.fresh_user()
        name = uniq("crud-rule")
        created = create_rule(user, "max_amount", {"limit": 500}, name=name)
        rid = item_id(created) or item_id(created.get("rule", {})) \
            if isinstance(created, dict) else None
        rules = list_rules(user)
        mine = [r for r in rules if isinstance(r, dict) and r.get("name") == name]
        self.assertTrue(mine, f"created rule not listed: {rules}")
        rid = rid or item_id(mine[0])
        self.assertIsNotNone(rid, mine)

        # Toggle off (accept the common endpoint shapes).
        toggled = None
        for method, path, body in (
                ("POST", f"/v1/rules/{rid}/toggle", {"enabled": False}),
                ("PATCH", f"/v1/rules/{rid}", {"enabled": False}),
                ("PUT", f"/v1/rules/{rid}", {"enabled": False}),
                ("POST", f"/v1/rules/{rid}", {"enabled": False})):
            code, data, _ = call(method, path, body,
                                 cookie=user["cookie"], org=user["org"])
            if code in (200, 201):
                toggled = data
                break
        self.assertIsNotNone(toggled, "no rule toggle endpoint worked")
        mine = [r for r in list_rules(user)
                if isinstance(r, dict) and r.get("name") == name]
        if mine and "enabled" in mine[0]:
            self.assertFalse(mine[0]["enabled"], mine[0])

        # Delete.
        deleted = False
        for method, path, body in (
                ("DELETE", f"/v1/rules/{rid}", None),
                ("POST", f"/v1/rules/{rid}/delete", {})):
            code, data, _ = call(method, path, body,
                                 cookie=user["cookie"], org=user["org"])
            if code in (200, 201, 204):
                deleted = True
                break
        self.assertTrue(deleted, "no rule delete endpoint worked")
        self.assertFalse([r for r in list_rules(user)
                          if isinstance(r, dict) and r.get("name") == name],
                         "deleted rule still listed")

    def test_02_invalid_rule_rejected(self):
        user = self.fresh_user()
        for payload in (
                {"name": uniq("bad"), "type": "nonsense", "config": {}, "enabled": True},
                {"name": uniq("bad"), "type": "max_amount", "config": {}, "enabled": True},
                {"type": "max_amount", "config": {"limit": 1}, "enabled": True}):
            code, data, _ = call("POST", "/v1/rules", payload,
                                 cookie=user["cookie"], org=user["org"])
            self.assertEqual(code, 400, f"{payload} -> {code} {data}")

    def test_03_thresholds_rule(self):
        user = self.fresh_user("thresh")
        cp = good_counterparty(user)
        code, data, _ = risk(user, cp, amount=10)
        self.assertEqual(data.get("decision"), "allow", data)
        create_rule(user, "thresholds", {"review_at": 1, "block_at": 99})
        code, data, _ = risk(user, cp, amount=10)
        self.assertEqual(data.get("decision"), "review",
                         f"thresholds review_at=1 -> {data}")

        user2 = self.fresh_user("thresh2")
        cp2 = good_counterparty(user2)
        create_rule(user2, "thresholds", {"review_at": 1, "block_at": 2})
        code, data, _ = risk(user2, cp2, amount=10)
        self.assertEqual(data.get("decision"), "block",
                         f"thresholds block_at=2 -> {data}")

    def test_04_blocklist_and_allowlist_rules(self):
        user = self.fresh_user("lists")
        cp = good_counterparty(user)
        create_rule(user, "blocklist", {"counterparties": [cp]})
        code, data, _ = risk(user, cp, amount=10)
        self.assertEqual(data.get("decision"), "block", f"blocklist -> {data}")

        user2 = self.fresh_user("lists2")
        vip = uniq("vip")  # unregistered: would not be 'allow' without the rule
        create_rule(user2, "allowlist", {"counterparties": [vip]})
        code, data, _ = risk(user2, vip, amount=10)
        self.assertEqual(data.get("decision"), "allow", f"allowlist vip -> {data}")
        code, data, _ = risk(user2, uniq("stranger"), amount=10)
        self.assertNotEqual(data.get("decision"), "allow",
                            f"allowlist non-member must not allow -> {data}")

    def test_05_max_amount_and_min_trust_rules(self):
        user = self.fresh_user("caps")
        cp = good_counterparty(user)
        create_rule(user, "max_amount", {"limit": 50})
        code, data, _ = risk(user, cp, amount=100)
        self.assertIn(data.get("decision"), ("block", "review"),
                      f"max_amount exceeded -> {data}")
        code, data, _ = risk(user, cp, amount=10)
        self.assertEqual(data.get("decision"), "allow", data)

        user2 = self.fresh_user("mintrust")
        cp2 = good_counterparty(user2)  # trust ~83, below a 99 floor
        create_rule(user2, "min_trust", {"score": 99})
        code, data, _ = risk(user2, cp2, amount=10)
        self.assertIn(data.get("decision"), ("block", "review"),
                      f"min_trust 99 -> {data}")

    def test_06_velocity_rule(self):
        user = self.fresh_user("velocity")
        cp = good_counterparty(user)
        create_rule(user, "velocity",
                    {"max_checks_per_hour": 1, "max_amount_per_day": 1000000})
        code, data, _ = risk(user, cp, amount=10)
        self.assertEqual(code, 200, data)
        code, data, _ = risk(user, cp, amount=10)
        self.assertTrue(code == 429 or data.get("decision") in ("block", "review"),
                        f"second check within velocity cap -> {code} {data}")

    def test_07_review_creates_case_and_resolve(self):
        user = self.fresh_user("cases")
        case, cp = make_review_case(user)
        cid = item_id(case)
        self.assertIsNotNone(cid, case)
        code, data = resolve_case(user, cid, cookie=user["cookie"])
        self.assertIn(code, (200, 201), f"resolve -> {code} {data}")
        after = [c for c in list_cases(user) if item_id(c) == cid]
        if after:  # resolved case may stay listed with a terminal status
            status = str(after[0].get("status") or after[0].get("state") or "")
            self.assertNotIn(status.lower(), ("open", "pending", "review", ""),
                             f"case still open after resolve: {after[0]}")

    def test_08_checks_are_stored_and_exportable(self):
        user = self.fresh_user("stored")
        cp = good_counterparty(user)
        marker_agent = uniq("stored-agent")
        code, data, _ = risk(user, cp, amount=42, agent=marker_agent)
        self.assertEqual(code, 200, data)
        code, data, _ = call("GET", "/v1/export?format=json&type=checks",
                             cookie=user["cookie"], org=user["org"])
        self.assertEqual(code, 200, data)
        self.assertIn(marker_agent, json.dumps(data),
                      "stored check not present in JSON export")


# ------------------------------------------------------- analytics & friends
class TestAnalyticsAndPlatform(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("platform")
        ensure_org(cls.user)
        upgrade(cls.user)
        cp = good_counterparty(cls.user)
        risk(cls.user, cp, amount=25)
        risk(cls.user, review_counterparty(cls.user), amount=25)

    def get_either(self, path):
        code, data, headers = call("GET", path, cookie=self.user["cookie"],
                                   org=self.user["org"])
        if code in (401, 403):
            code, data, headers = call("GET", path, key=self.user["key"],
                                       org=self.user["org"])
        return code, data, headers

    def test_01_analytics(self):
        code, data, _ = self.get_either("/v1/analytics")
        self.assertEqual(code, 200, data)
        self.assertIsInstance(data, (dict, list))
        self.assertTrue(any(isinstance(v, (int, float))
                            for v in _walk_values(data)),
                        f"analytics has no numeric metrics: {data}")

    def test_02_audit_log(self):
        code, data, _ = self.get_either("/v1/audit")
        self.assertEqual(code, 200, data)
        entries = list_of(data, "audit", "entries", "events", "items", "data")
        self.assertTrue(entries, f"audit log empty after activity: {data}")
        blob = json.dumps(entries).lower()
        self.assertTrue(any(w in blob for w in ("risk", "check", "signup", "login")),
                        f"audit entries look unrelated: {entries[:3]}")

    def test_03_export_csv_and_json(self):
        code, data, headers = self.get_either("/v1/export?format=json&type=checks")
        self.assertEqual(code, 200, data)
        self.assertTrue(list_of(data, "checks", "items", "data") or isinstance(data, list),
                        f"json export has no check rows: {str(data)[:300]}")

        code, data, headers = call("GET", "/v1/export?format=csv&type=checks",
                                   cookie=self.user["cookie"], org=self.user["org"])
        if code in (401, 403):
            code, data, headers = call("GET", "/v1/export?format=csv&type=checks",
                                       key=self.user["key"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        text = data if isinstance(data, str) else json.dumps(data)
        self.assertIn(",", text)
        self.assertTrue(any(w in text.lower()
                            for w in ("decision", "agent", "counterparty", "amount")),
                        f"csv export missing expected columns: {text[:300]}")

        code, data, _ = call("GET", "/v1/export?format=xml&type=checks",
                             cookie=self.user["cookie"], org=self.user["org"])
        # Unknown format: reject it, or fall back to JSON -- never 5xx/HTML.
        self.assertIn(code, (200, 400, 406), f"bad export format -> {code} {data}")

    def test_04_alerts_crud(self):
        code, data, _ = self.get_either("/v1/alerts")
        self.assertEqual(code, 200, data)
        name = uniq("alert")
        created = None
        for payload in (
                {"name": name, "type": "risk_threshold", "channel": "email",
                 "target": "ops@test.io", "events": ["risk_check.blocked"],
                 "threshold": 80, "enabled": True,
                 "config": {"threshold": 80, "channel": "email"}},
                {"name": name, "channel": "webhook",
                 "target": "https://hooks.slack.com/services/T000/B000/xxxx",
                 "events": ["risk_check.blocked"], "enabled": True},
                {"name": name, "threshold": 80, "enabled": True},
                {"name": name, "type": "high_risk", "enabled": True}):
            code, data, _ = call("POST", "/v1/alerts", payload,
                                 cookie=self.user["cookie"], org=self.user["org"])
            if code in (200, 201):
                created = data
                break
        self.assertIsNotNone(created, f"create alert failed, last -> {code} {data}")
        code, data, _ = self.get_either("/v1/alerts")
        self.assertEqual(code, 200, data)
        alerts = list_of(data, "alerts", "items", "data")
        self.assertTrue(alerts, f"created alert not listed: {data}")
        # Alerts may be stored by channel/target rather than by name.
        blob = json.dumps(alerts)
        self.assertTrue(name in blob or "ops@test.io" in blob
                        or "hooks.slack.com" in blob,
                        f"created alert not identifiable in list: {alerts}")

    def test_05_integrations(self):
        code, data, _ = self.get_either("/v1/integrations")
        self.assertEqual(code, 200, data)
        name = uniq("integration")
        created = None
        for payload in (
                {"name": name, "type": "slack", "provider": "slack", "enabled": True,
                 "config": {"webhook_url": "https://hooks.example.com/services/test"}},
                {"name": name, "type": "webhook", "enabled": True,
                 "config": {"url": "https://hooks.example.com/services/test"}},
                {"name": name, "type": "slack", "enabled": True}):
            code, data, _ = call("POST", "/v1/integrations", payload,
                                 cookie=self.user["cookie"], org=self.user["org"])
            if code in (200, 201):
                created = data
                break
        self.assertIsNotNone(created, f"create integration failed, last -> {code} {data}")
        code, data, _ = self.get_either("/v1/integrations")
        self.assertTrue(name in json.dumps(data) or "slack" in json.dumps(data).lower(),
                        f"created integration not listed: {data}")

    def test_06_onboarding(self):
        code, data, _ = self.get_either("/v1/onboarding")
        self.assertEqual(code, 200, data)
        done = None
        for payload in (
                {"step": "create_key"},
                {"step": "create_api_key", "completed_steps": ["create_api_key"]},
                {"step": "api_key", "completed": True},
                {"completed_steps": ["signup", "create_api_key", "first_check"]},
                {"action": "complete_step", "step": "create_api_key"}):
            code, data, _ = call("POST", "/v1/onboarding", payload,
                                 cookie=self.user["cookie"], org=self.user["org"])
            if code in (200, 201):
                done = data
                break
        self.assertIsNotNone(done, f"onboarding update failed, last -> {code} {data}")
        code, data, _ = self.get_either("/v1/onboarding")
        self.assertEqual(code, 200, data)

    def test_07_status_and_invoices(self):
        code, data, _ = call("GET", "/api/status")
        self.assertEqual(code, 200, data)
        self.assertIsInstance(data, dict)

        code, data, _ = call("GET", "/billing/invoices")
        self.assertIn(code, (401, 403), f"invoices unauthenticated -> {code}")
        code, data, _ = call("GET", "/billing/invoices",
                             cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 200, data)
        self.assertIsInstance(list_of(data, "invoices", "items", "data"), list)


def _walk_values(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _walk_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_values(v)
    else:
        yield obj


# ------------------------------------------------------------------ key scopes
class TestKeyScopes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.user = signup("scopes")
        ensure_org(cls.user)
        upgrade(cls.user)
        cls.cp = good_counterparty(cls.user)

    def create_key(self, scopes, name=None):
        code, data, _ = call("POST", "/dashboard/keys",
                             {"name": name or uniq("key"), "scopes": scopes},
                             cookie=self.user["cookie"], org=self.user["org"])
        assert code in (200, 201), f"create key {scopes} -> {code} {data}"
        raw = api_key_of(data)
        assert raw, f"no api_key in create response {data}"
        return raw, data

    def test_01_read_only_key_cannot_risk_check(self):
        raw, _ = self.create_key(["read"])
        code, data, _ = call("GET", f"/v1/agents/{self.cp}/trust-score",
                             key=raw, org=self.user["org"])
        self.assertEqual(code, 200, f"read key trust-score -> {code} {data}")
        code, data, _ = risk(self.user, self.cp, amount=10, key=raw)
        self.assertEqual(code, 403, f"read key risk-check -> {code} {data}")
        code, data, _ = call("POST", "/v1/agents", {"id": uniq("agent")},
                             key=raw, org=self.user["org"])
        self.assertEqual(code, 403, f"read key register agent -> {code} {data}")
        code, data, _ = call("POST", "/v1/rules",
                             {"name": uniq("r"), "type": "max_amount",
                              "config": {"limit": 1}, "enabled": True},
                             key=raw, org=self.user["org"])
        self.assertEqual(code, 403, f"read key create rule -> {code} {data}")

    def test_02_check_key_can_risk_check(self):
        raw, _ = self.create_key(["check"])
        code, data, _ = risk(self.user, self.cp, amount=10, key=raw)
        self.assertEqual(code, 200, f"check key risk-check -> {code} {data}")
        self.assertIn(data.get("decision"), ("allow", "review", "block"))

    def test_03_invalid_scope_rejected(self):
        code, data, _ = call("POST", "/dashboard/keys",
                             {"name": uniq("bad-scope"), "scopes": ["godmode"]},
                             cookie=self.user["cookie"], org=self.user["org"])
        self.assertEqual(code, 400, data)

    def test_04_rotate_key_invalidates_old(self):
        raw, created = self.create_key(["check"], name=uniq("rotate-me"))
        kid = item_id(created) or item_id(created.get("key", {})) \
            if isinstance(created, dict) else None
        if kid is None:
            code, data, _ = call("GET", "/dashboard/keys",
                                 cookie=self.user["cookie"], org=self.user["org"])
            self.assertEqual(code, 200, data)
            for k in list_of(data, "keys", "items", "data"):
                if isinstance(k, dict) and str(k.get("prefix", "")) \
                        and raw.startswith(str(k["prefix"])):
                    kid = item_id(k)
        self.assertIsNotNone(kid, f"cannot find id for created key: {created}")

        code, data, _ = call("POST", "/dashboard/keys/rotate", {"id": kid},
                             cookie=self.user["cookie"], org=self.user["org"])
        self.assertIn(code, (200, 201), f"rotate -> {code} {data}")
        new_raw = api_key_of(data)
        self.assertIsNotNone(new_raw, f"rotate response has no new key: {data}")
        self.assertNotEqual(new_raw, raw)

        code, data, _ = call("GET", f"/v1/agents/{self.cp}/trust-score",
                             key=raw, org=self.user["org"])
        self.assertEqual(code, 401, f"old key after rotate -> {code} {data}")
        code, data, _ = risk(self.user, self.cp, amount=10, key=new_raw)
        self.assertEqual(code, 200, f"new key after rotate -> {code} {data}")


# ------------------------------------------------------------- tenant isolation
class TestTenantIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = signup("tenant-a")
        ensure_org(cls.a)
        upgrade(cls.a)
        cls.b = signup("tenant-b")
        ensure_org(cls.b)
        upgrade(cls.b)
        assert str(cls.a["org"]) != str(cls.b["org"])
        cls.rule_name = uniq("a-secret-rule")
        create_rule(cls.a, "blocklist", {"counterparties": [uniq("blocked")]},
                    name=cls.rule_name)
        cls.case, cls.case_cp = make_review_case(cls.a)
        cls.agent = uniq("a-agent")
        register_agent(cls.a, cls.agent, owner_verified=True, evidence=3)
        code, data, _ = call("POST", "/dashboard/keys",
                             {"name": uniq("a-key"), "scopes": ["check"]},
                             cookie=cls.a["cookie"], org=cls.a["org"])
        assert code in (200, 201), data
        cls.a_key = api_key_of(data)
        assert cls.a_key

    def test_01_b_lists_do_not_contain_a_data(self):
        self.assertNotIn(self.rule_name, json.dumps(list_rules(self.b)))
        self.assertNotIn(self.case_cp, json.dumps(list_cases(self.b)))
        code, data, _ = call("GET", "/v1/audit", cookie=self.b["cookie"],
                             org=self.b["org"])
        self.assertEqual(code, 200, data)
        self.assertNotIn(self.rule_name, json.dumps(data))
        self.assertNotIn(self.a["email"], json.dumps(members_of(self.b)))
        code, data, _ = call("GET", "/dashboard/keys", cookie=self.b["cookie"],
                             org=self.b["org"])
        self.assertEqual(code, 200, data)
        self.assertNotIn(self.a_key[:16], json.dumps(data))

    def test_02_b_cannot_access_a_org_by_header_or_path(self):
        for path in (f"/orgs/{self.a['org']}/members", "/v1/cases",
                     "/v1/rules", "/v1/audit", "/v1/analytics"):
            code, data, _ = call("GET", path, cookie=self.b["cookie"],
                                 org=self.a["org"])
            self.assertIn(code, (401, 403, 404),
                          f"B with A org header GET {path} -> {code} {data}")
        code, data, _ = call("GET", "/dashboard/keys", cookie=self.b["cookie"],
                             org=self.a["org"])
        self.assertTrue(code in (401, 403, 404)
                        or self.a_key[:16] not in json.dumps(data),
                        f"B saw A keys via org header -> {code} {data}")
        code, data, _ = call("POST", f"/orgs/{self.a['org']}/invite",
                             {"email": f"{uniq('evil')}@test.io", "role": "admin"},
                             cookie=self.b["cookie"], org=self.a["org"])
        self.assertIn(code, (401, 403, 404), f"B invites into A -> {code} {data}")

    def test_03_a_key_with_b_org_header_rejected(self):
        code, data, _ = call("GET", f"/v1/agents/{self.agent}/trust-score",
                             key=self.a_key, org=self.b["org"])
        self.assertIn(code, (401, 403),
                      f"A key + B org header -> {code} {data}")
        code, data, _ = call("POST", "/v1/risk-check",
                             {"agent_id": uniq("buyer"),
                              "counterparty_id": self.agent, "amount": 10},
                             key=self.a_key, org=self.b["org"])
        self.assertIn(code, (401, 403),
                      f"A key + B org header risk-check -> {code} {data}")

    def test_04_agent_hijack_and_evidence_ownership(self):
        code, data, _ = call("POST", "/v1/agents",
                             {"id": self.agent, "name": "hijacked",
                              "owner_verified": True},
                             key=self.b["key"], org=self.b["org"])
        self.assertEqual(code, 409, f"agent hijack registration -> {code} {data}")
        code, data, _ = call("POST", f"/v1/agents/{self.agent}/evidence",
                             {"kind": "fraud_confirmed"},
                             key=self.b["key"], org=self.b["org"])
        self.assertEqual(code, 403, f"evidence by non-owner -> {code} {data}")

    def test_05_b_cannot_resolve_a_case_or_delete_a_rule(self):
        code, data = resolve_case(self.b, item_id(self.case),
                                  cookie=self.b["cookie"])
        self.assertIn(code, (401, 403, 404), f"B resolves A case -> {code} {data}")

        a_rules = [r for r in list_rules(self.a)
                   if isinstance(r, dict) and r.get("name") == self.rule_name]
        self.assertTrue(a_rules)
        rid = item_id(a_rules[0])
        for method, path, body in (
                ("DELETE", f"/v1/rules/{rid}", None),
                ("POST", f"/v1/rules/{rid}/toggle", {"enabled": False}),
                ("POST", f"/v1/rules/{rid}/delete", {})):
            code, data, _ = call(method, path, body,
                                 cookie=self.b["cookie"], org=self.b["org"])
            self.assertIn(code, (401, 403, 404, 405, 501),  # 501: DELETE unsupported
                          f"B {method} {path} -> {code} {data}")
        self.assertIn(self.rule_name, json.dumps(list_rules(self.a)),
                      "A rule vanished after B's attempts")


if __name__ == "__main__":
    unittest.main(verbosity=2)
