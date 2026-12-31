#!/usr/bin/env python3
"""Mithaq Verify SaaS v4 — Trust Check API for AI agents.
Multi-tenant orgs, roles, risk rules v2, cases, usage analytics, alerts,
integrations, scoped keys (enforced on every endpoint), audit, export,
billing, webhook retries with backoff + delivery log, status page data.
Data layer (datalayer.py): SQLite by default, Postgres via DATABASE_URL.
Honest: evidence-only trust scores (null without evidence); mock billing
labelled until Stripe env keys exist. No fake customers/revenue.
"""
import calendar, csv, hashlib, hmac, io, ipaddress, json, math, os, re, secrets
import smtplib, socket, threading, time
import urllib.request, urllib.error, urllib.parse
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
import datalayer, trustcore  # noqa: E402  (DATABASE_URL -> Postgres, else SQLite)
DB_BACKEND, DB_TARGET = datalayer.BACKEND, datalayer.TARGET
DB_PATH = Path(DB_TARGET) if DB_BACKEND == "sqlite" else None
PORT = int(os.environ.get("PORT", "8787"))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
STRIPE_PRICE_IDS = {p: os.environ.get(f"STRIPE_PRICE_{p.upper()}", "")
                    for p in ("starter", "growth", "enterprise")}
PUBLIC_URL = os.environ.get("PUBLIC_URL", f"http://localhost:{PORT}")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER)
VERSION = "4.0.0"
STARTED_AT = time.time()
PLANS = {
 "free": {"price_usd":0,"monthly_checks":100,"rate_per_min":30,"webhooks":1,"seats":2,"rules":3},
 "starter": {"price_usd":49,"monthly_checks":5000,"rate_per_min":60,"webhooks":3,"seats":5,"rules":10},
 "growth": {"price_usd":499,"monthly_checks":75000,"rate_per_min":300,"webhooks":10,"seats":25,"rules":50},
 "enterprise": {"price_usd":2500,"monthly_checks":500000,"rate_per_min":3000,"webhooks":50,"seats":200,"rules":500},
}
METERED = {"/v1/risk-check", "/v1/verify-receipt"}
ROLES = {"viewer":1,"analyst":2,"admin":3,"owner":4}
SCOPES = {"read","check","write","admin"}
ONBOARDING_STEPS = ["create_org","create_key","first_check","invite_team","set_rule","connect_webhook","choose_plan"]
RULE_TYPES = {"thresholds","allowlist","blocklist","velocity","max_amount","min_trust",
              "category_cap","counterparty_list"}
# Webhook retry policy (env-tunable; tests set base=0 for determinism)
WEBHOOK_MAX_ATTEMPTS = max(1, int(os.environ.get("WEBHOOK_MAX_ATTEMPTS", "5")))
WEBHOOK_RETRY_BASE_S = float(os.environ.get("WEBHOOK_RETRY_BASE_S", "60"))
WEBHOOK_RETRY_MAX_S = float(os.environ.get("WEBHOOK_RETRY_MAX_S", "3600"))
# Scope required per endpoint family. `admin` scope implies all others.
# Sessions (dashboard cookie) carry all scopes; API keys only their own.
SCOPE_MATRIX = {
 "read":  "GET lists/details: rules, cases, checks, analytics, audit, export, trust-score, members, invoices, webhook delivery log",
 "check": "POST /v1/risk-check and /v1/verify-receipt (metered)",
 "write": "Create/update: agents, evidence, receipts, rules, cases resolve, alerts, integrations, onboarding, webhooks, manual delivery retry",
 "admin": "Keys, team invite/role/remove, org creation, billing checkout/portal (implies read+check+write)",
}

def now_iso(): return datetime.now(timezone.utc).isoformat()
def sha256_hex(s): return hashlib.sha256(str(s).encode()).hexdigest()
def canonical_json(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False)
def is_number(v): return isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v)

def db():
    return datalayer.connect()
WRITE_LOCK=threading.Lock()  # fair in-process writer queue beats SQLite busy-retry storms

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,pass_hash TEXT NOT NULL,salt TEXT NOT NULL,plan TEXT NOT NULL DEFAULT 'free',stripe_customer_id TEXT,billing_status TEXT NOT NULL DEFAULT 'mock',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY,name TEXT NOT NULL,slug TEXT UNIQUE NOT NULL,plan TEXT NOT NULL DEFAULT 'free',billing_status TEXT NOT NULL DEFAULT 'mock',stripe_customer_id TEXT,settings TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(org_id INTEGER NOT NULL REFERENCES orgs(id),user_id INTEGER NOT NULL REFERENCES users(id),role TEXT NOT NULL DEFAULT 'viewer',created_at TEXT NOT NULL,PRIMARY KEY(org_id,user_id));
CREATE TABLE IF NOT EXISTS invitations(id INTEGER PRIMARY KEY,org_id INTEGER NOT NULL,email TEXT NOT NULL,role TEXT NOT NULL,token_hash TEXT UNIQUE NOT NULL,expires_at REAL NOT NULL,accepted_at TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),org_id INTEGER,name TEXT NOT NULL,key_hash TEXT UNIQUE NOT NULL,prefix TEXT NOT NULL,scopes TEXT NOT NULL DEFAULT '["read","check","write"]',created_at TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,last_used_at TEXT,expires_at REAL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY,owner_user_id INTEGER,org_id INTEGER,name TEXT,owner_verified INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,metadata TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,agent_id TEXT NOT NULL,org_id INTEGER,kind TEXT NOT NULL,amount REAL,details TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY,agent_id TEXT,org_id INTEGER,payload TEXT NOT NULL,hash TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,org_id INTEGER,endpoint TEXT NOT NULL,created_at TEXT NOT NULL,month TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,user_id INTEGER,org_id INTEGER,action TEXT NOT NULL,details TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webhooks(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,org_id INTEGER,url TEXT NOT NULL,secret TEXT NOT NULL,events TEXT NOT NULL DEFAULT '[]',active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webhook_deliveries(id INTEGER PRIMARY KEY,webhook_id INTEGER NOT NULL,event TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checks(id INTEGER PRIMARY KEY,org_id INTEGER,user_id INTEGER,agent_id TEXT NOT NULL,counterparty_id TEXT NOT NULL,amount REAL NOT NULL,currency TEXT NOT NULL DEFAULT 'USD',category TEXT,decision TEXT NOT NULL,risk_score INTEGER NOT NULL,reasons TEXT NOT NULL DEFAULT '[]',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY,org_id INTEGER,check_id INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'open',assignee_user_id INTEGER,resolution TEXT,notes TEXT NOT NULL DEFAULT '',resolved_by INTEGER,created_at TEXT NOT NULL,resolved_at TEXT);
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY,org_id INTEGER NOT NULL,name TEXT NOT NULL,type TEXT NOT NULL,config TEXT NOT NULL DEFAULT '{}',enabled INTEGER NOT NULL DEFAULT 1,priority INTEGER NOT NULL DEFAULT 100,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,org_id INTEGER NOT NULL,channel TEXT NOT NULL,target TEXT NOT NULL,events TEXT NOT NULL DEFAULT '[]',active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alert_events(id INTEGER PRIMARY KEY,org_id INTEGER,alert_id INTEGER,event TEXT NOT NULL,channel TEXT NOT NULL,status TEXT NOT NULL,details TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS integrations(id INTEGER PRIMARY KEY,org_id INTEGER NOT NULL,provider TEXT NOT NULL,config TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL,UNIQUE(org_id,provider));
CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY,org_id INTEGER NOT NULL,plan TEXT NOT NULL,amount_usd REAL NOT NULL,status TEXT NOT NULL,period TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS onboarding(org_id INTEGER NOT NULL,step TEXT NOT NULL,done INTEGER NOT NULL DEFAULT 0,updated_at TEXT NOT NULL,PRIMARY KEY(org_id,step));
CREATE TABLE IF NOT EXISTS status_pings(id INTEGER PRIMARY KEY,ok INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS passports(agent_id TEXT PRIMARY KEY,org_id INTEGER,owner_id TEXT,name TEXT,capabilities TEXT NOT NULL DEFAULT '[]',model TEXT,endpoint TEXT,hash TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mandates(mandate_id TEXT PRIMARY KEY,org_id INTEGER,agent_id TEXT NOT NULL,payload TEXT NOT NULL,hash TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evaluators(evaluator_id TEXT PRIMARY KEY,org_id INTEGER,name TEXT,stake REAL NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_usage_org_month ON usage(org_id,month);
CREATE INDEX IF NOT EXISTS idx_evidence_agent ON evidence(agent_id);
CREATE INDEX IF NOT EXISTS idx_checks_org_created ON checks(org_id,created_at);
CREATE INDEX IF NOT EXISTS idx_checks_cp ON checks(org_id,counterparty_id,created_at);
CREATE INDEX IF NOT EXISTS idx_cases_org_status ON cases(org_id,status);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit(org_id,id);
CREATE INDEX IF NOT EXISTS idx_members_user ON memberships(user_id);
"""
MIGRATIONS = {
 "api_keys":[("org_id","INTEGER"),("scopes","TEXT NOT NULL DEFAULT '[\"read\",\"check\",\"write\"]'"),("expires_at","REAL")],
 "agents":[("org_id","INTEGER")],"evidence":[("org_id","INTEGER")],
 "receipts":[("org_id","INTEGER")],"usage":[("org_id","INTEGER")],
 "audit":[("org_id","INTEGER")],"webhooks":[("org_id","INTEGER")],
 "webhook_deliveries":[("attempts","INTEGER NOT NULL DEFAULT 1"),
   ("next_retry_at","REAL"),("last_error","TEXT"),
   ("payload","TEXT NOT NULL DEFAULT ''"),("updated_at","TEXT")],
}
def slugify(name):
    s=re.sub(r"[^a-z0-9]+","-",str(name).lower()).strip("-") or "org"
    return s[:40]+"-"+secrets.token_hex(3)
def create_org(conn,user_id,name,plan="free"):
    cur=conn.execute("INSERT INTO orgs(name,slug,plan,created_at) VALUES(?,?,?,?)",
        (str(name)[:120] or "My Organization",slugify(name),plan,now_iso()))
    oid=cur.lastrowid
    conn.execute("INSERT INTO memberships(org_id,user_id,role,created_at) VALUES(?,?,?,?)",(oid,user_id,"owner",now_iso()))
    for step in ONBOARDING_STEPS:
        conn.execute("INSERT OR IGNORE INTO onboarding(org_id,step,done,updated_at) VALUES(?,?,?,?)",
                     (oid,step,1 if step=="create_org" else 0,now_iso()))
    return oid
def init_db():
    conn=db()
    try:
        conn.executescript(SCHEMA)
        for table,cols in MIGRATIONS.items():
            existing=conn.table_columns(table)
            for col,ddl in cols:
                if col not in existing: conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        for u in conn.execute("SELECT u.* FROM users u WHERE NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id=u.id)").fetchall():
            oid=create_org(conn,u["id"],u["email"].split("@")[0]+" org",u["plan"])
            for t in ("api_keys","webhooks","usage","audit"):
                conn.execute(f"UPDATE {t} SET org_id=? WHERE user_id=? AND org_id IS NULL",(oid,u["id"]))
            conn.execute("UPDATE agents SET org_id=? WHERE owner_user_id=? AND org_id IS NULL",(oid,u["id"]))
        conn.commit()
    finally: conn.close()
def audit(conn,user_id,action,details=None,org_id=None):
    conn.execute("INSERT INTO audit(user_id,org_id,action,details,created_at) VALUES(?,?,?,?,?)",
                 (user_id,org_id,action,canonical_json(details or {}),now_iso()))
def onboarding_mark(conn,org_id,step,done=1):
    if org_id and step in ONBOARDING_STEPS:
        cur=conn.execute("SELECT done FROM onboarding WHERE org_id=? AND step=?",(org_id,step)).fetchone()
        if cur and cur["done"]==done: return
        conn.execute("INSERT INTO onboarding(org_id,step,done,updated_at) VALUES(?,?,?,?) ON CONFLICT(org_id,step) DO UPDATE SET done=excluded.done,updated_at=excluded.updated_at",(org_id,step,done,now_iso()))
def onboarding_state(conn,org_id):
    rows={r["step"]:bool(r["done"]) for r in conn.execute("SELECT step,done FROM onboarding WHERE org_id=?",(org_id,))}
    steps={s:rows.get(s,False) for s in ONBOARDING_STEPS}
    return {"steps":steps,"completed":sum(steps.values()),"total":len(ONBOARDING_STEPS)}

# ------------------------------------------------------------------- trust
EVIDENCE_WEIGHTS={"deal_completed":(1.0,0.0),"deal_failed":(0.0,1.0),
 "dispute_won":(0.5,0.0),"dispute_lost":(0.0,2.0),
 "receipt_verified":(0.25,0.0),"fraud_confirmed":(0.0,5.0)}
MIN_EVIDENCE=3
def trust_score(conn,agent_id):
    rows=conn.execute("SELECT kind,COUNT(*) c FROM evidence WHERE agent_id=? GROUP BY kind",(agent_id,)).fetchall()
    succ=fail=0.0; counts={}
    for r in rows:
        counts[r["kind"]]=r["c"]; s,f=EVIDENCE_WEIGHTS.get(r["kind"],(0.0,0.0))
        succ+=s*r["c"]; fail+=f*r["c"]
    total=sum(counts.values())
    agent=conn.execute("SELECT * FROM agents WHERE id=?",(agent_id,)).fetchone()
    base={"agent_id":agent_id,"evidence_events":total,"evidence":counts,
          "registered":agent is not None,
          "owner_verified":bool(agent["owner_verified"]) if agent else False}
    if total<MIN_EVIDENCE:
        return {**base,"trust_score":None,"level":"insufficient_evidence",
          "note":"Score is evidence-based only; not enough recorded outcomes yet, so no score is invented."}
    score=round(100*(succ+2)/(succ+fail+4))
    level="high" if score>=80 else "medium" if score>=55 else "low" if score>=35 else "critical"
    return {**base,"trust_score":score,"level":level}


def _entry_expired(entry):
    exp = entry.get("expires_at") if isinstance(entry, dict) else None
    if not exp: return False
    try:
        if is_number(exp): return exp < time.time()
        dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
        if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
        return dt < datetime.now(timezone.utc)
    except ValueError:
        return False
def match_counterparty_list(cfg, counterparty_id):
    """v2 list matching: entries are ids, {"id":…, "expires_at":…} objects,
    or prefix patterns ending in '*'. Expired entries never match."""
    entries = cfg.get("counterparties") or cfg.get("entries") or []
    if not isinstance(entries, list): return False
    for e in entries:
        if _entry_expired(e): continue
        pat = str(e.get("id", "")) if isinstance(e, dict) else str(e)
        if not pat: continue
        if pat.endswith("*") and counterparty_id.startswith(pat[:-1]): return True
        if pat == counterparty_id: return True
    return False

def risk_check(conn,body,org_id=None):
    agent_id=str(body.get("agent_id","")).strip()[:128]
    counterparty_id=str(body.get("counterparty_id","")).strip()[:128]
    amount=body.get("amount"); mandate=body.get("mandate") or {}
    if not isinstance(mandate,dict): return None,(400,"mandate must be an object")
    reasons=[]; hard=False
    if not agent_id or not counterparty_id:
        return None,(400,"agent_id and counterparty_id are required")
    if not is_number(amount) or amount<0 or amount>1e12:
        return None,(400,"amount must be a finite non-negative number")
    if agent_id==counterparty_id:
        reasons.append({"code":"self_deal","detail":"Agent cannot transact with itself"}); hard=True
    max_amount=mandate.get("max_amount")
    if is_number(max_amount) and amount>max_amount:
        reasons.append({"code":"mandate_amount_exceeded","detail":f"Amount {amount} exceeds mandate cap {max_amount}"}); hard=True
    expires_at=mandate.get("expires_at")
    if expires_at:
        try:
            exp=datetime.fromisoformat(str(expires_at).replace("Z","+00:00"))
            if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
            if exp<datetime.now(timezone.utc):
                reasons.append({"code":"mandate_expired","detail":"Mandate has expired"}); hard=True
        except ValueError: return None,(400,"mandate.expires_at must be ISO-8601")
    allowed=mandate.get("allowed_categories")
    category=mandate.get("category") or body.get("category")
    if isinstance(allowed,list) and allowed and category and category not in allowed:
        reasons.append({"code":"category_not_allowed","detail":f"Category '{category}' outside mandate"}); hard=True
    cp=trust_score(conn,counterparty_id)
    risk=50
    if cp["trust_score"] is not None:
        risk=100-cp["trust_score"]
        if cp["trust_score"]<35:
            reasons.append({"code":"counterparty_trust_critical","detail":f"Trust score {cp['trust_score']}"})
    else:
        risk+=15; reasons.append({"code":"insufficient_evidence","detail":"Counterparty has too little recorded history"})
    if not cp["registered"]:
        risk+=10; reasons.append({"code":"counterparty_unregistered","detail":"Counterparty not in Mithaq registry"})
    if cp["owner_verified"]: risk-=10
    else: reasons.append({"code":"owner_unverified","detail":"Counterparty owner identity not verified"})
    min_trust=mandate.get("min_counterparty_trust")
    if is_number(min_trust) and (cp["trust_score"] is None or cp["trust_score"]<min_trust):
        reasons.append({"code":"below_trust_floor","detail":f"Mandate requires trust >= {min_trust}"}); hard=True
    if amount>=10000 and (cp["trust_score"] or 0)<80:
        risk+=15; reasons.append({"code":"high_amount_low_trust","detail":"Large amount without high proven trust"})
    elif amount>=1000 and (cp["trust_score"] or 0)<55:
        risk+=8; reasons.append({"code":"medium_amount_unproven","detail":"Medium amount with unproven counterparty"})
    risk=max(0,min(100,risk))
    review_at,block_at=45,75
    review_floor=False  # a soft rule (action="review") forces at least review
    # ---- custom per-org rules engine (v2)
    applied=[]
    def rule_hit(rule,code,detail,cfg):
        nonlocal hard,review_floor
        reasons.append({"code":code,"detail":f"Rule '{rule['name']}': {detail}"})
        if str(cfg.get("action","block")).lower()=="review": review_floor=True
        else: hard=True
        if rule["name"] not in applied: applied.append(rule["name"])
    if org_id:
        for rule in conn.execute("SELECT * FROM rules WHERE org_id=? AND enabled=1 ORDER BY priority,id",(org_id,)):
            try: cfg=json.loads(rule["config"] or "{}")
            except Exception: cfg={}
            if not isinstance(cfg,dict): cfg={}
            t=rule["type"]
            if t=="thresholds":
                if is_number(cfg.get("review_at")): review_at=max(0,min(100,cfg["review_at"]))
                if is_number(cfg.get("block_at")): block_at=max(0,min(100,cfg["block_at"]))
                applied.append(rule["name"])
            elif t in ("blocklist","allowlist","counterparty_list"):
                mode=cfg.get("mode") or ("block" if t=="blocklist" else "allow")
                if match_counterparty_list(cfg,counterparty_id):
                    if mode=="block":
                        rule_hit(rule,"org_blocklist","counterparty blocklisted",cfg)
                    else:
                        # Allowlist only lowers risk; it never overrides a hard
                        # block from mandate/other rules.
                        red=cfg.get("risk_reduction")
                        risk=max(0,risk-(red if is_number(red) else 40))
                        reasons.append({"code":"org_allowlist","detail":f"Rule '{rule['name']}': counterparty allowlisted"})
                        applied.append(rule["name"])
            elif t=="max_amount" and is_number(cfg.get("limit")) and amount>cfg["limit"]:
                rule_hit(rule,"org_max_amount",f"amount over {cfg['limit']}",cfg)
            elif t=="min_trust" and is_number(cfg.get("score")) and (cp["trust_score"] is None or cp["trust_score"]<cfg["score"]):
                rule_hit(rule,"org_min_trust",f"trust below {cfg['score']}",cfg)
            elif t=="category_cap":
                cats=cfg.get("categories") or ([cfg["category"]] if cfg.get("category") else None)
                if cats is None or (category and category in cats):
                    label=category or "uncategorized"
                    if is_number(cfg.get("max_amount")) and amount>cfg["max_amount"]:
                        rule_hit(rule,"category_cap",f"category '{label}' single amount over cap {cfg['max_amount']}",cfg)
                    now=datetime.now(timezone.utc)
                    for key,code,since in (
                        ("max_daily_total","category_daily_cap_exceeded",
                         now.replace(hour=0,minute=0,second=0,microsecond=0)),
                        ("max_monthly_total","category_monthly_cap_exceeded",
                         now.replace(day=1,hour=0,minute=0,second=0,microsecond=0))):
                        if is_number(cfg.get(key)):
                            tot=conn.execute(
                              "SELECT COALESCE(SUM(amount),0) s FROM checks WHERE org_id=? AND category=? AND created_at>=?",
                              (org_id,category,since.isoformat())).fetchone()["s"]
                            if tot+amount>cfg[key]:
                                rule_hit(rule,code,f"category '{label}' total {tot}+{amount} over cap {cfg[key]}",cfg)
            elif t=="velocity":
                window_min=cfg.get("window_minutes")
                window_min=window_min if is_number(window_min) and window_min>0 else 60
                scope_col="agent_id" if cfg.get("scope")=="agent" else "counterparty_id"
                scope_val=agent_id if scope_col=="agent_id" else counterparty_id
                since=(datetime.now(timezone.utc)-timedelta(minutes=window_min)).isoformat()
                row=conn.execute(
                  f"SELECT COUNT(*) c,COALESCE(SUM(amount),0) s FROM checks WHERE org_id=? AND {scope_col}=? AND created_at>=?",
                  (org_id,scope_val,since)).fetchone()
                max_checks=cfg.get("max_checks",cfg.get("max_checks_per_hour"))
                if is_number(max_checks) and row["c"]>=max_checks:
                    rule_hit(rule,"velocity_checks",
                             f"{row['c']} checks/{int(window_min)}min for {scope_col} (cap {max_checks})",cfg)
                if is_number(cfg.get("max_amount_window")) and row["s"]+amount>cfg["max_amount_window"]:
                    rule_hit(rule,"velocity_window_amount",
                             f"amount velocity {row['s']}+{amount} over cap {cfg['max_amount_window']} per {int(window_min)}min",cfg)
                if is_number(cfg.get("max_amount_per_day")):
                    day=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
                    tot=conn.execute("SELECT COALESCE(SUM(amount),0) s FROM checks WHERE org_id=? AND counterparty_id=? AND created_at>=?",(org_id,counterparty_id,day)).fetchone()["s"]
                    if tot+amount>cfg["max_amount_per_day"]:
                        rule_hit(rule,"velocity_amount","daily amount velocity exceeded",cfg)
                if is_number(cfg.get("max_distinct_counterparties_per_day")):
                    day=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
                    distinct=conn.execute(
                      "SELECT COUNT(DISTINCT counterparty_id) c FROM checks WHERE org_id=? AND agent_id=? AND created_at>=?",
                      (org_id,agent_id,day)).fetchone()["c"]
                    seen=conn.execute(
                      "SELECT 1 FROM checks WHERE org_id=? AND agent_id=? AND counterparty_id=? AND created_at>=? LIMIT 1",
                      (org_id,agent_id,counterparty_id,day)).fetchone()
                    if not seen and distinct>=cfg["max_distinct_counterparties_per_day"]:
                        rule_hit(rule,"velocity_distinct_counterparties",
                                 f"agent already checked {distinct} distinct counterparties/24h (cap {cfg['max_distinct_counterparties_per_day']})",cfg)
    risk=max(0,min(100,risk))
    if hard or risk>=block_at: decision="block"
    elif review_floor or risk>=review_at: decision="review"
    else: decision="allow"
    if decision=="allow" and not reasons:
        reasons.append({"code":"evidence_ok","detail":"Counterparty evidence and mandate checks passed"})
    return {"decision":decision,"risk_score":risk,"counterparty":cp,
      "agent_id":agent_id,"counterparty_id":counterparty_id,"amount":amount,
      "currency":str(body.get("currency","USD"))[:8],"category":category,
      "reasons":reasons,"rules_applied":applied,"checked_at":now_iso(),
      "engine":"mithaq-verify/4.0 evidence-based+org-rules-v2+trustcore"},None

def verify_receipt(conn,body,org_id=None):
    receipt=body.get("receipt") or body
    if not isinstance(receipt,dict) or "payload" not in receipt:
        return None,(400,"receipt.payload is required")
    payload=receipt["payload"]; claimed=receipt.get("hash") or receipt.get("sha256")
    computed=sha256_hex(canonical_json(payload))
    hash_ok=bool(claimed) and hmac.compare_digest(str(claimed),computed)
    stored=None
    rid=receipt.get("id") or (payload.get("id") if isinstance(payload,dict) else None)
    if rid:
        row=conn.execute("SELECT * FROM receipts WHERE id=?",(str(rid),)).fetchone()
        # tenant isolation: another org's stored receipt is never revealed
        if row and (row["org_id"] is None or org_id is None or row["org_id"]==org_id):
            stored={"id":row["id"],"hash":row["hash"],
                    "matches_stored":hmac.compare_digest(row["hash"],computed)}
    valid=hash_ok and (stored is None or stored["matches_stored"])
    return {"valid":valid,"hash_ok":hash_ok,"computed_hash":computed,
      "stored_record":stored,"verified_at":now_iso(),
      "note":"Integrity check over canonical JSON payload (SHA-256). A valid hash proves the payload was not altered; it does not by itself prove real-world delivery."},None

# ------------------------------------------------------------------ stripe
def stripe_request(path,params):
    data=urllib.parse.urlencode(params).encode()
    req=urllib.request.Request(f"https://api.stripe.com/v1{path}",data=data,method="POST",
        headers={"Authorization":f"Bearer {STRIPE_SECRET_KEY}","Content-Type":"application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req,timeout=20) as resp:
        return json.loads(resp.read().decode())
def verify_stripe_signature(payload_bytes,sig_header,secret):
    if not secret or not sig_header: return False
    parts=dict(p.split("=",1) for p in sig_header.split(",") if "=" in p)
    t,v1=parts.get("t"),parts.get("v1")
    if not t or not v1: return False
    try:
        if abs(time.time()-int(t))>300: return False  # replay window
    except ValueError: return False
    expected=hmac.new(secret.encode(),f"{t}.".encode()+payload_bytes,hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected,v1)

# -------------------------------------------------------------------- auth
EMAIL_RE=re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_rate={}; _rate_lock=threading.Lock()
def rate_hit(key,limit,window_s=60):
    now=time.time(); bucket=int(now//window_s)
    with _rate_lock:
        if len(_rate)>20000: _rate.clear()
        k=(key,bucket); _rate[k]=_rate.get(k,0)+1
        return _rate[k]>limit
def hash_password(password,salt):
    return hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),200_000).hex()
DUMMY_SALT="00"*16; DUMMY_HASH=hash_password("dummy-password",DUMMY_SALT)
def create_api_key(conn,user_id,org_id,name,scopes=None):
    scopes=[s for s in (scopes or ["read","check","write"]) if s in SCOPES] or ["read"]
    raw="mv_live_"+secrets.token_urlsafe(32)
    cur=conn.execute("INSERT INTO api_keys(user_id,org_id,name,key_hash,prefix,scopes,created_at) VALUES(?,?,?,?,?,?,?)",
        (user_id,org_id,(name or "default")[:40],sha256_hex(raw),raw[:12],canonical_json(scopes),now_iso()))
    return raw,cur.lastrowid
def orgs_for_user(conn,user_id):
    return [dict(r) for r in conn.execute(
      "SELECT o.id,o.name,o.slug,o.plan,o.billing_status,m.role FROM memberships m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? ORDER BY o.id",(user_id,))]
def resolve_context(conn,headers,cookie_token):
    """Returns ctx dict or None. ctx: user, org, role, scopes, auth_type, org_mismatch"""
    auth=headers.get("Authorization") or ""
    requested=headers.get("X-Org-Id")
    if auth.startswith("Bearer "):
        raw=auth[7:].strip()
        row=conn.execute("SELECT k.*,u.email,u.plan AS user_plan FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=? AND k.revoked=0",(sha256_hex(raw),)).fetchone()
        if not row: return None
        if row["expires_at"] and row["expires_at"]<time.time(): return None
        # write-throttle: last_used is telemetry, not worth a WAL write per request
        lu=row["last_used_at"]
        stale=True
        if lu:
            try: stale=(datetime.now(timezone.utc)-datetime.fromisoformat(lu)).total_seconds()>60
            except Exception: stale=True
        if stale:
            conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?",(now_iso(),row["id"]))
        org=conn.execute("SELECT * FROM orgs WHERE id=?",(row["org_id"],)).fetchone() if row["org_id"] else None
        member=conn.execute("SELECT role FROM memberships WHERE org_id=? AND user_id=?",(row["org_id"],row["user_id"])).fetchone() if row["org_id"] else None
        user=conn.execute("SELECT * FROM users WHERE id=?",(row["user_id"],)).fetchone()
        mismatch=bool(requested and org and str(org["id"])!=str(requested).strip())
        return {"user":user,"org":org,"role":member["role"] if member else "viewer",
                "scopes":json.loads(row["scopes"] or '["read"]'),
                "auth_type":"api_key","key_id":row["id"],"org_mismatch":mismatch}
    if not cookie_token: return None
    user=conn.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",
                      (sha256_hex(cookie_token),time.time())).fetchone()
    if not user: return None
    org=None; role=None
    if requested:
        m=conn.execute("SELECT o.*,m.role FROM memberships m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? AND o.id=?",
                       (user["id"],requested)).fetchone()
        if m: org,role=m,m["role"]
        else: return {"user":user,"org":None,"role":None,"scopes":sorted(SCOPES),
                      "auth_type":"session","org_mismatch":True}
    if org is None:
        m=conn.execute("SELECT o.*,m.role FROM memberships m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? ORDER BY o.id LIMIT 1",(user["id"],)).fetchone()
        if m: org,role=m,m["role"]
    return {"user":user,"org":org,"role":role,"scopes":sorted(SCOPES),
            "auth_type":"session","org_mismatch":False}
def ctx_plan(ctx):
    plan=ctx["org"]["plan"] if ctx and ctx.get("org") else (ctx["user"]["plan"] if ctx else "free")
    return plan,PLANS.get(plan,PLANS["free"])
def usage_this_month(conn,org_id,user_id=None):
    month=datetime.now(timezone.utc).strftime("%Y-%m")
    if org_id:
        return conn.execute("SELECT COUNT(*) c FROM usage WHERE month=? AND (org_id=? OR (org_id IS NULL AND user_id=?))",(month,org_id,user_id)).fetchone()["c"]
    return conn.execute("SELECT COUNT(*) c FROM usage WHERE user_id=? AND month=?",(user_id,month)).fetchone()["c"]
def check_limits(conn,ctx,path):
    plan_name,plan=ctx_plan(ctx)
    org_id=ctx["org"]["id"] if ctx.get("org") else None
    if rate_hit(f"org:{org_id or ctx['user']['id']}",plan["rate_per_min"]):
        return 429,f"Rate limit: {plan['rate_per_min']} requests/minute on {plan_name} plan"
    if path in METERED and usage_this_month(conn,org_id,ctx["user"]["id"])>=plan["monthly_checks"]:
        return 402,f"Monthly quota reached ({plan['monthly_checks']} checks on {plan_name} plan). Upgrade to continue."
    return None
def url_is_public_https(url):
    """SSRF guard for webhook/alert targets."""
    try:
        p=urlparse(url)
        if p.scheme!="https" or not p.hostname: return False
        host=p.hostname.lower()
        if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
            return False
        try:
            ip=ipaddress.ip_address(host)
            return ip.is_global
        except ValueError:
            pass
        for info in socket.getaddrinfo(host,443,proto=socket.IPPROTO_TCP):
            if not ipaddress.ip_address(info[4][0]).is_global: return False
        return True
    except Exception:
        return False
def deliver_http(url,body,headers=None):
    req=urllib.request.Request(url,data=body,method="POST",
        headers={"Content-Type":"application/json",**(headers or {})})
    with urllib.request.urlopen(req,timeout=5) as resp: return f"http_{resp.status}"
def webhook_backoff_s(attempt):
    """Exponential backoff after failed attempt N (1-based), capped."""
    return min(WEBHOOK_RETRY_MAX_S, WEBHOOK_RETRY_BASE_S * (2 ** max(0, attempt - 1)))
def _attempt_delivery(url,body,secret,delivery_id,attempt):
    """One delivery attempt. Returns (status, error_or_None, retryable).
    mock:// URLs are an explicit test hook: mock://fail always fails
    (retryable), any other mock:// is skipped without network traffic."""
    if url.startswith("mock://fail"):
        return "error:SimulatedFailure","simulated failure (mock://fail test hook)",True
    if url.startswith("mock://"):
        return "skipped_mock",None,False
    if not url_is_public_https(url):
        return "blocked_ssrf_guard","target is not a public https URL",False
    sig=hmac.new(secret.encode(),body,hashlib.sha256).hexdigest()
    try:
        status=deliver_http(url,body,{"X-Mithaq-Signature":sig,
            "X-Mithaq-Delivery-Id":str(delivery_id),
            "X-Mithaq-Attempt":str(attempt)})
        code=int(status.split("_",1)[1])
        if code>=400: return status,f"receiver returned HTTP {code}",True
        return status,None,False
    except Exception as e:
        return f"error:{type(e).__name__}",str(e)[:300],True
def fire_webhooks(conn,org_id,event,payload):
    """Attempt 1 immediately; failures are queued for backoff retries and
    every attempt is recorded in webhook_deliveries (the delivery log)."""
    hooks=conn.execute("SELECT * FROM webhooks WHERE org_id=? AND active=1",(org_id,)).fetchall() if org_id else []
    for h in hooks:
        events=json.loads(h["events"] or "[]")
        if events and event not in events: continue
        body=canonical_json({"event":event,"data":payload})
        cur=conn.execute(
          "INSERT INTO webhook_deliveries(webhook_id,event,status,attempts,payload,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
          (h["id"],event,"pending",1,body,now_iso(),now_iso()))
        did=cur.lastrowid
        status,error,retryable=_attempt_delivery(h["url"],body.encode(),h["secret"],did,1)
        if retryable and WEBHOOK_MAX_ATTEMPTS>1:
            conn.execute(
              "UPDATE webhook_deliveries SET status='pending_retry',last_error=?,next_retry_at=?,updated_at=? WHERE id=?",
              (error or status,time.time()+webhook_backoff_s(1),now_iso(),did))
        else:
            final="failed" if retryable else status
            conn.execute(
              "UPDATE webhook_deliveries SET status=?,last_error=?,next_retry_at=NULL,updated_at=? WHERE id=?",
              (final,error,now_iso(),did))
def process_due_webhook_retries(conn=None,now=None,limit=50):
    """Deliver due retries. Returns number processed. Safe to call from the
    background worker or tests (inject `now` for determinism)."""
    own=conn is None
    conn=conn or db()
    now=time.time() if now is None else now
    processed=0
    try:
        rows=conn.execute(
          "SELECT d.*,w.url,w.secret,w.active FROM webhook_deliveries d "
          "JOIN webhooks w ON w.id=d.webhook_id "
          "WHERE d.status='pending_retry' AND d.next_retry_at IS NOT NULL AND d.next_retry_at<=? "
          "ORDER BY d.next_retry_at LIMIT ?",(now,limit)).fetchall()
        for d in rows:
            attempt=(d["attempts"] or 1)+1
            if not d["active"]:
                conn.execute("UPDATE webhook_deliveries SET status='cancelled_inactive',next_retry_at=NULL,updated_at=? WHERE id=?",
                             (now_iso(),d["id"])); processed+=1; continue
            status,error,retryable=_attempt_delivery(
                d["url"],(d["payload"] or "").encode(),d["secret"],d["id"],attempt)
            if retryable and attempt<WEBHOOK_MAX_ATTEMPTS:
                conn.execute(
                  "UPDATE webhook_deliveries SET status='pending_retry',attempts=?,last_error=?,next_retry_at=?,updated_at=? WHERE id=?",
                  (attempt,error or status,now+webhook_backoff_s(attempt),now_iso(),d["id"]))
            else:
                final="failed" if retryable else status
                conn.execute(
                  "UPDATE webhook_deliveries SET status=?,attempts=?,last_error=?,next_retry_at=NULL,updated_at=? WHERE id=?",
                  (final,attempt,error,now_iso(),d["id"]))
            processed+=1
        conn.commit()
        return processed
    finally:
        if own: conn.close()
def _background_worker():
    """Retry due webhooks + record an honest status heartbeat each minute.
    Heartbeats only exist from when v3 actually runs — no backfilled uptime."""
    last_ping=0.0
    while True:
        try:
            process_due_webhook_retries()
            if time.time()-last_ping>=60:
                conn=db()
                try:
                    conn.execute("INSERT INTO status_pings(ok,created_at) VALUES(1,?)",(now_iso(),))
                    conn.execute("DELETE FROM status_pings WHERE created_at<?",
                                 ((datetime.now(timezone.utc)-timedelta(days=120)).isoformat(),))
                    conn.commit()
                finally: conn.close()
                last_ping=time.time()
        except Exception:
            pass
        time.sleep(15)
def fire_alerts(conn,org_id,event,payload):
    if not org_id: return
    for a in conn.execute("SELECT * FROM alerts WHERE org_id=? AND active=1",(org_id,)).fetchall():
        events=json.loads(a["events"] or "[]")
        if events and event not in events: continue
        status="queued_mock"
        try:
            if a["channel"]=="webhook" and a["target"].startswith("mock://"):
                status="skipped_mock"
            elif a["channel"]=="webhook" and url_is_public_https(a["target"]):
                status=deliver_http(a["target"],canonical_json({"event":event,"data":payload}).encode())
            elif a["channel"]=="telegram" and TELEGRAM_BOT_TOKEN:
                status=deliver_http(f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                    canonical_json({"chat_id":a["target"],"text":f"Mithaq Verify {event}: {canonical_json(payload)[:800]}"}).encode())
            elif a["channel"]=="email" and SMTP_HOST:
                msg=EmailMessage(); msg["Subject"]=f"Mithaq Verify alert: {event}"
                msg["From"]=SMTP_FROM; msg["To"]=a["target"]
                msg.set_content(canonical_json(payload))
                with smtplib.SMTP(SMTP_HOST,SMTP_PORT,timeout=10) as s:
                    s.starttls()
                    if SMTP_USER: s.login(SMTP_USER,SMTP_PASS)
                    s.send_message(msg)
                status="sent_smtp"
        except Exception as e: status=f"error:{type(e).__name__}"
        conn.execute("INSERT INTO alert_events(org_id,alert_id,event,channel,status,details,created_at) VALUES(?,?,?,?,?,?,?)",
                     (org_id,a["id"],event,a["channel"],status,canonical_json({"decision":payload.get("decision")}),now_iso()))
INTEGRATION_RECIPES=[
 {"id":"slack","name":"Slack","description":"Post block/review alerts to a Slack channel via incoming webhook.",
  "steps":["Create a Slack incoming webhook for your channel","Add it under Alerts as channel=webhook with events risk_check.blocked, case.created","Or save it here as an integration config"],
  "example":{"channel":"webhook","target":"https://hooks.slack.com/services/XXX","events":["risk_check.blocked"]}},
 {"id":"telegram","name":"Telegram","description":"Get instant alerts in a Telegram chat (set TELEGRAM_BOT_TOKEN on server, target = chat id).",
  "steps":["Create a bot with @BotFather","Add bot to your group, get chat id","Add alert channel=telegram target=<chat_id>"],
  "example":{"channel":"telegram","target":"-1001234567890","events":["case.created"]}},
 {"id":"zapier","name":"Zapier / Make","description":"Send signed webhooks to Zapier/Make catch hooks to automate anything.",
  "steps":["Create a Catch Hook in Zapier/Make","Add it as a webhook in Mithaq Verify","Verify X-Mithaq-Signature HMAC-SHA256 in your zap"],
  "example":{"url":"https://hooks.zapier.com/hooks/catch/XXX/YYY","events":["risk_check.completed"]}},
 {"id":"email","name":"Email","description":"Email alerts via SMTP configured on the server (SMTP_* env).",
  "steps":["Set SMTP_HOST/USER/PASS/FROM env","Add alert channel=email target=you@company.com"],
  "example":{"channel":"email","target":"ops@company.com","events":["risk_check.blocked"]}},
]

def _zero_fill_days(rows,days,fields):
    """Chart-ready daily series: every day in range present, zeros filled."""
    by={r["day"]:r for r in rows}
    today=datetime.now(timezone.utc).date()
    out=[]
    for i in range(days-1,-1,-1):
        day=(today-timedelta(days=i)).isoformat()
        row=dict(by.get(day,{"day":day}))
        row["day"]=day
        for f in fields: row.setdefault(f,0)
        out.append(row)
    return out

# ------------------------------------------------------------------ server
class Handler(BaseHTTPRequestHandler):
    server_version="MithaqVerify/4.0"
    def log_message(self,*a): pass
    def _headers(self,code,ctype,length,extra=None):
        self.send_response(code)
        self.send_header("Content-Type",ctype)
        self.send_header("Content-Length",str(length))
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=(), payment=()")
        self.send_header("X-Request-Id",secrets.token_hex(8))
        if ctype.startswith("application/json"):
            self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy",
          "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()
    def send_json(self,code,obj,extra=None):
        body=json.dumps(obj,ensure_ascii=False).encode()
        self._headers(code,"application/json; charset=utf-8",len(body),extra)
        self.wfile.write(body)
    def send_bytes(self,code,data,ctype,extra=None):
        self._headers(code,ctype,len(data),extra); self.wfile.write(data)
    def send_file(self,path,ctype):
        p=Path(path)
        if not p.exists(): return self.send_json(404,{"error":"not_found"})
        self.send_bytes(200,p.read_bytes(),ctype)
    def read_json(self):
        try: length=int(self.headers.get("Content-Length") or 0)
        except ValueError: length=0
        if length>256_000:
            self._too_large=True; return None
        raw=self.rfile.read(length) if length else b"{}"
        self._raw=raw
        def bad_const(x): raise ValueError(x)
        try:
            obj=json.loads(raw.decode() or "{}",parse_constant=bad_const)
            return obj if isinstance(obj,dict) else None
        except Exception: return None
    def cookie(self,name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k,v=part.strip().split("=",1)
                if k==name: return v
        return None
    def ctx(self,conn):
        return resolve_context(conn,self.headers,self.cookie("mv_session"))
    def require(self,conn,min_role="viewer",scope=None):
        """Returns ctx or None after sending error."""
        ctx=self.ctx(conn)
        if not ctx:
            self.send_json(401,{"error":"api_key_or_session_required"}); return None
        if ctx.get("org_mismatch"):
            self.send_json(403,{"error":"org_access_denied"}); return None
        if not ctx.get("org"):
            self.send_json(403,{"error":"no_organization"}); return None
        if ROLES.get(ctx["role"],0)<ROLES[min_role]:
            self._audit_denial(conn,ctx,"role_denied",{"required":min_role,"role":ctx["role"]})
            self.send_json(403,{"error":"insufficient_role","required":min_role,"role":ctx["role"]}); return None
        if scope and "admin" not in ctx["scopes"] and scope not in ctx["scopes"]:
            self._audit_denial(conn,ctx,"scope_denied",{"required":scope,"scopes":ctx["scopes"]})
            self.send_json(403,{"error":"insufficient_scope","required":scope,"scopes":ctx["scopes"]}); return None
        return ctx
    def _audit_denial(self,conn,ctx,action,details):
        try:
            audit(conn,ctx["user"]["id"],action,
                  {**details,"path":urlparse(self.path).path,"auth_type":ctx.get("auth_type")},
                  ctx["org"]["id"] if ctx.get("org") else None)
            conn.commit()
        except Exception:
            conn.rollback()
    def profile(self,conn,ctx):
        plan_name,plan=ctx_plan(ctx)
        org=ctx["org"]; used=usage_this_month(conn,org["id"] if org else None,ctx["user"]["id"])
        return {"email":ctx["user"]["email"],"plan":plan_name,
          "billing_status":org["billing_status"] if org else ctx["user"]["billing_status"],
          "billing_mode":"stripe" if STRIPE_SECRET_KEY else "mock",
          "usage":{"checks_this_month":used,"monthly_limit":plan["monthly_checks"],
                   "remaining":max(0,plan["monthly_checks"]-used)},
          "orgs":orgs_for_user(conn,ctx["user"]["id"]),
          "current_org":({"id":org["id"],"name":org["name"],"slug":org["slug"],
                          "plan":org["plan"],"role":ctx["role"]} if org else None),
          "role":ctx["role"],"scopes":ctx["scopes"],
          "onboarding":onboarding_state(conn,org["id"]) if org else None,
          "created_at":ctx["user"]["created_at"],"version":VERSION}
    def admin_ok(self):
        tok=self.headers.get("X-Admin-Token") or ""
        return bool(ADMIN_TOKEN) and hmac.compare_digest(tok,ADMIN_TOKEN)

    # --------------------------------------------------------------- GET
    def do_GET(self):
        parsed=urlparse(self.path); path=parsed.path.rstrip("/") or "/"
        q={k:v[0] for k,v in parse_qs(parsed.query).items()}
        conn=db()
        try:
            static_map={"/":"index.html","/docs":"docs.html","/dashboard":"dashboard.html",
                        "/status":"status.html","/admin":"admin.html"}
            if path in static_map:
                return self.send_file(STATIC/static_map[path],"text/html; charset=utf-8")
            if path=="/static/style.css": return self.send_file(STATIC/"style.css","text/css")
            if path=="/static/app.js": return self.send_file(STATIC/"app.js","text/javascript")
            if path=="/openapi.json": return self.send_file(ROOT/"openapi.json","application/json")
            if path in ("/health","/api/status"):
                try:
                    conn.execute("SELECT 1"); db_ok=True
                except Exception: db_ok=False
                since24=(datetime.now(timezone.utc)-timedelta(hours=24)).isoformat()
                history=[]
                if db_ok:
                    first=conn.execute("SELECT MIN(created_at) m FROM status_pings").fetchone()["m"]
                    rows={r["day"]:r["c"] for r in conn.execute(
                      "SELECT substr(created_at,1,10) day,COUNT(*) c FROM status_pings "
                      "WHERE created_at>=? GROUP BY day",
                      ((datetime.now(timezone.utc)-timedelta(days=90)).isoformat(),))}
                    today=datetime.now(timezone.utc).date()
                    for i in range(89,-1,-1):
                        day=(today-timedelta(days=i)).isoformat()
                        beats=rows.get(day,0)
                        history.append({"day":day,"heartbeats":beats,
                          "coverage_pct":round(min(100.0,beats/1440*100),1) if beats else None})
                else:
                    first=None
                return self.send_json(200 if db_ok else 503,{
                  "status":"ok" if db_ok else "degraded","service":"mithaq-verify",
                  "version":VERSION,"uptime_s":round(time.time()-STARTED_AT),
                  "started_at":datetime.fromtimestamp(STARTED_AT,timezone.utc).isoformat(),
                  "db":"ok" if db_ok else "error","db_backend":DB_BACKEND,
                  "billing_mode":"stripe" if STRIPE_SECRET_KEY else "mock",
                  "components":{
                    "api":{"status":"operational" if db_ok else "degraded"},
                    "database":{"status":"operational" if db_ok else "outage","backend":DB_BACKEND},
                    "billing":{"status":"operational" if STRIPE_SECRET_KEY else "mock_mode",
                               "note":"Mock billing until Stripe keys are configured; no real charges." if not STRIPE_SECRET_KEY else "Stripe connected."},
                    "webhooks":{"status":"operational",
                                "pending_retries":conn.execute("SELECT COUNT(*) c FROM webhook_deliveries WHERE status='pending_retry'").fetchone()["c"] if db_ok else None,
                                "max_attempts":WEBHOOK_MAX_ATTEMPTS},
                    "alerts":{"status":"operational"}},
                  "checks_24h":conn.execute("SELECT COUNT(*) c FROM checks WHERE created_at>=?",(since24,)).fetchone()["c"] if db_ok else None,
                  "orgs":conn.execute("SELECT COUNT(*) c FROM orgs").fetchone()["c"] if db_ok else None,
                  "checks_total":conn.execute("SELECT COUNT(*) c FROM checks").fetchone()["c"] if db_ok else None,
                  "history_90d":history,
                  "history_since":first,
                  "history_note":"Self-recorded 1-minute heartbeats since v3 deployment; "
                                 "days before history_since have no data (null), not invented uptime.",
                  "incidents":[],"maintenance":None})
            if path=="/api/scopes":
                return self.send_json(200,{"scopes":SCOPE_MATRIX,
                  "note":"admin implies all scopes. Sessions carry all scopes; "
                         "API keys only their own. /auth/me is the only "
                         "authenticated endpoint without a scope requirement."})
            if path=="/api/plans":
                return self.send_json(200,{"plans":PLANS,
                  "billing_mode":"stripe" if STRIPE_SECRET_KEY else "mock"})
            if path.startswith("/admin/"):
                if not self.admin_ok():
                    return self.send_json(403,{"error":"admin_token_required"})
                if path=="/admin/stats":
                    return self.send_json(200,{
                      "users":conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
                      "orgs":conn.execute("SELECT COUNT(*) c FROM orgs").fetchone()["c"],
                      "agents":conn.execute("SELECT COUNT(*) c FROM agents").fetchone()["c"],
                      "checks_total":conn.execute("SELECT COUNT(*) c FROM checks").fetchone()["c"],
                      "open_cases":conn.execute("SELECT COUNT(*) c FROM cases WHERE status='open'").fetchone()["c"],
                      "evidence_events":conn.execute("SELECT COUNT(*) c FROM evidence").fetchone()["c"],
                      "plans":{r["plan"]:r["c"] for r in conn.execute("SELECT plan,COUNT(*) c FROM orgs GROUP BY plan")},
                      "note":"Real counts only. No fake customers or revenue."})
                if path=="/admin/orgs":
                    rows=[dict(r) for r in conn.execute(
                      "SELECT o.id,o.name,o.slug,o.plan,o.billing_status,o.created_at,"
                      "(SELECT COUNT(*) FROM memberships m WHERE m.org_id=o.id) members,"
                      "(SELECT COUNT(*) FROM checks c WHERE c.org_id=o.id) checks FROM orgs o ORDER BY o.id")]
                    return self.send_json(200,{"orgs":rows})
                return self.send_json(404,{"error":"not_found"})
            # everything below needs auth
            if path=="/auth/me":
                ctx=self.require(conn)
                if ctx: return self.send_json(200,self.profile(conn,ctx))
                return
            if path=="/dashboard/usage":
                ctx=self.require(conn)
                if ctx: return self.send_json(200,self.profile(conn,ctx))
                return
            if path=="/dashboard/keys":
                ctx=self.require(conn,"admin","admin")
                if not ctx: return
                rows=[{**dict(r),"scopes":json.loads(r["scopes"] or "[]")} for r in conn.execute(
                  "SELECT id,name,prefix,scopes,org_id,created_at,revoked,last_used_at FROM api_keys WHERE org_id=? ORDER BY id DESC",(ctx["org"]["id"],))]
                return self.send_json(200,{"keys":rows})
            if path=="/orgs":
                ctx=self.require(conn,"viewer","read")
                if ctx: return self.send_json(200,{"orgs":orgs_for_user(conn,ctx["user"]["id"])})
                return
            m=re.match(r"^/orgs/(\d+)/members$",path)
            if m:
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                oid=int(m.group(1))
                if oid!=ctx["org"]["id"]:
                    return self.send_json(403,{"error":"org_access_denied"})
                members=[dict(r) for r in conn.execute(
                  "SELECT u.id AS user_id,u.email,m.role,m.created_at FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY m.created_at",(oid,))]
                invites=[dict(r) for r in conn.execute(
                  "SELECT id,email,role,expires_at,accepted_at,created_at FROM invitations WHERE org_id=? ORDER BY id DESC",(oid,))]
                return self.send_json(200,{"members":members,"invitations":invites})
            if path=="/v1/rules":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                rows=[{**dict(r),"config":json.loads(r["config"] or "{}")} for r in conn.execute(
                  "SELECT id,name,type,config,enabled,priority,created_at FROM rules WHERE org_id=? ORDER BY priority,id",(ctx["org"]["id"],))]
                return self.send_json(200,{"rules":rows})
            if path=="/v1/cases":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                status=q.get("status","open")
                sql=("SELECT cs.id,cs.check_id,cs.status,cs.resolution,cs.notes,cs.created_at,cs.resolved_at,"
                     "c.agent_id,c.counterparty_id,c.amount,c.currency,c.decision,c.risk_score,c.reasons "
                     "FROM cases cs JOIN checks c ON c.id=cs.check_id WHERE cs.org_id=?")
                args=[ctx["org"]["id"]]
                if status!="all": sql+=" AND cs.status=?"; args.append(status)
                sql+=" ORDER BY cs.id DESC LIMIT 200"
                rows=[]
                for r in conn.execute(sql,args):
                    d=dict(r); d["reasons"]=json.loads(d["reasons"] or "[]"); rows.append(d)
                return self.send_json(200,{"cases":rows})
            if path=="/v1/checks":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                rows=[]
                for r in conn.execute("SELECT * FROM checks WHERE org_id=? ORDER BY id DESC LIMIT 200",(ctx["org"]["id"],)):
                    d=dict(r); d["reasons"]=json.loads(d["reasons"] or "[]"); rows.append(d)
                return self.send_json(200,{"checks":rows})
            if path=="/v1/analytics":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                try: days=max(1,min(365,int(q.get("days","30"))))
                except ValueError: days=30
                since=(datetime.now(timezone.utc)-timedelta(days=days)).isoformat()
                oid=ctx["org"]["id"]
                tot=conn.execute("SELECT COUNT(*) checks,"
                  "SUM(CASE WHEN decision='allow' THEN 1 ELSE 0 END) allow_c,SUM(CASE WHEN decision='review' THEN 1 ELSE 0 END) review_c,SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END) block_c,"
                  "COALESCE(AVG(risk_score),0) avg_risk,COALESCE(SUM(amount),0) amount_checked "
                  "FROM checks WHERE org_id=? AND created_at>=?",(oid,since)).fetchone()
                by_day=[dict(r) for r in conn.execute(
                  "SELECT substr(created_at,1,10) day,COUNT(*) checks,SUM(CASE WHEN decision='allow' THEN 1 ELSE 0 END) allow_c,"
                  "SUM(CASE WHEN decision='review' THEN 1 ELSE 0 END) review_c,SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END) block_c FROM checks "
                  "WHERE org_id=? AND created_at>=? GROUP BY day ORDER BY day",(oid,since))]
                for d in by_day:
                    d["allow"],d["review"],d["block"]=d.pop("allow_c") or 0,d.pop("review_c") or 0,d.pop("block_c") or 0
                by_day=_zero_fill_days(by_day,days,("checks","allow","review","block"))
                by_category=[dict(r) for r in conn.execute(
                  "SELECT COALESCE(category,'uncategorized') category,COUNT(*) checks,"
                  "SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END) blocks,COALESCE(SUM(amount),0) amount "
                  "FROM checks WHERE org_id=? AND created_at>=? GROUP BY category ORDER BY checks DESC LIMIT 20",(oid,since))]
                by_currency=[dict(r) for r in conn.execute(
                  "SELECT currency,COUNT(*) checks,COALESCE(SUM(amount),0) amount FROM checks "
                  "WHERE org_id=? AND created_at>=? GROUP BY currency ORDER BY checks DESC",(oid,since))]
                dist=[{"bucket":b,"count":conn.execute(
                    "SELECT COUNT(*) c FROM checks WHERE org_id=? AND created_at>=? AND risk_score>=? AND risk_score<?",
                    (oid,since,lo,hi)).fetchone()["c"]}
                  for b,lo,hi in [("0-24",0,25),("25-44",25,45),("45-74",45,75),("75-100",75,101)]]
                top=[dict(r) for r in conn.execute(
                  "SELECT counterparty_id,COUNT(*) checks,SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END) blocks,AVG(risk_score) avg_risk "
                  "FROM checks WHERE org_id=? AND created_at>=? GROUP BY counterparty_id ORDER BY checks DESC LIMIT 10",(oid,since))]
                return self.send_json(200,{"days":days,"totals":{
                    "checks":tot["checks"],"allow":tot["allow_c"] or 0,"review":tot["review_c"] or 0,
                    "block":tot["block_c"] or 0,"avg_risk":round(tot["avg_risk"],1),
                    "amount_checked":tot["amount_checked"]},
                  "by_day":by_day,"risk_distribution":dist,"top_counterparties":top,
                  "by_category":by_category,"by_currency":by_currency,
                  "decision_rates":{k:(round((tot[k+"_c"] or 0)/tot["checks"]*100,1) if tot["checks"] else 0.0)
                                    for k in ("allow","review","block")}})
            if path=="/v1/analytics/usage":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                try: days=max(1,min(365,int(q.get("days","30"))))
                except ValueError: days=30
                oid=ctx["org"]["id"]
                since=(datetime.now(timezone.utc)-timedelta(days=days)).isoformat()
                usage_rows={r["day"]:r["c"] for r in conn.execute(
                  "SELECT substr(created_at,1,10) day,COUNT(*) c FROM usage "
                  "WHERE org_id=? AND created_at>=? GROUP BY day",(oid,since))}
                check_rows=[dict(r) for r in conn.execute(
                  "SELECT substr(created_at,1,10) day,COUNT(*) checks,"
                  "SUM(CASE WHEN decision='allow' THEN 1 ELSE 0 END) allow_c,"
                  "SUM(CASE WHEN decision='review' THEN 1 ELSE 0 END) review_c,"
                  "SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END) block_c,"
                  "COALESCE(AVG(risk_score),0) avg_risk FROM checks "
                  "WHERE org_id=? AND created_at>=? GROUP BY day",(oid,since))]
                for d in check_rows:
                    d["allow"],d["review"],d["block"]=d.pop("allow_c") or 0,d.pop("review_c") or 0,d.pop("block_c") or 0
                    d["avg_risk"]=round(d["avg_risk"],1)
                series=_zero_fill_days(check_rows,days,("checks","allow","review","block","avg_risk"))
                for d in series: d["metered_calls"]=usage_rows.get(d["day"],0)
                plan_name,plan=ctx_plan(ctx)
                used=usage_this_month(conn,oid,ctx["user"]["id"])
                now=datetime.now(timezone.utc)
                dim=calendar.monthrange(now.year,now.month)[1]
                projected=round(used/now.day*dim) if now.day else used
                return self.send_json(200,{"days":days,"series":series,
                  "by_endpoint":[dict(r) for r in conn.execute(
                    "SELECT endpoint,COUNT(*) calls FROM usage WHERE org_id=? AND created_at>=? "
                    "GROUP BY endpoint ORDER BY calls DESC",(oid,since))],
                  "by_category":[dict(r) for r in conn.execute(
                    "SELECT COALESCE(category,'uncategorized') category,COUNT(*) checks,"
                    "SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END) blocks,COALESCE(SUM(amount),0) amount "
                    "FROM checks WHERE org_id=? AND created_at>=? GROUP BY category ORDER BY checks DESC LIMIT 20",(oid,since))],
                  "top_agents":[dict(r) for r in conn.execute(
                    "SELECT agent_id,COUNT(*) checks FROM checks WHERE org_id=? AND created_at>=? "
                    "GROUP BY agent_id ORDER BY checks DESC LIMIT 10",(oid,since))],
                  "quota":{"plan":plan_name,"used_this_month":used,
                    "monthly_limit":plan["monthly_checks"],
                    "remaining":max(0,plan["monthly_checks"]-used),
                    "pct_used":round(used/plan["monthly_checks"]*100,1) if plan["monthly_checks"] else 0.0,
                    "projected_month_end":projected,
                    "projection_basis":"linear estimate: used/day_of_month*days_in_month — an estimate, not a bill"},
                  "totals":{"metered_calls":sum(usage_rows.values()),
                            "checks":sum(d["checks"] for d in series)}})
            if path=="/v1/alerts":
                ctx=self.require(conn,"analyst","read")
                if not ctx: return
                rows=[{**dict(r),"events":json.loads(r["events"] or "[]")} for r in conn.execute(
                  "SELECT id,channel,target,events,active,created_at FROM alerts WHERE org_id=?",(ctx["org"]["id"],))]
                return self.send_json(200,{"alerts":rows})
            if path=="/v1/alerts/events":
                ctx=self.require(conn,"analyst","read")
                if not ctx: return
                rows=[dict(r) for r in conn.execute(
                  "SELECT id,event,channel,status,created_at FROM alert_events WHERE org_id=? ORDER BY id DESC LIMIT 100",(ctx["org"]["id"],))]
                return self.send_json(200,{"events":rows})
            if path=="/v1/integrations":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                configs=[{**dict(r),"config":json.loads(r["config"] or "{}")} for r in conn.execute(
                  "SELECT provider,config,created_at FROM integrations WHERE org_id=?",(ctx["org"]["id"],))]
                return self.send_json(200,{"recipes":INTEGRATION_RECIPES,"configs":configs})
            if path=="/v1/audit":
                ctx=self.require(conn,"analyst","read")
                if not ctx: return
                rows=[]
                for r in conn.execute(
                    "SELECT a.id,a.action,a.details,a.created_at,u.email FROM audit a LEFT JOIN users u ON u.id=a.user_id "
                    "WHERE a.org_id=? ORDER BY a.id DESC LIMIT 200",(ctx["org"]["id"],)):
                    d=dict(r); d["details"]=json.loads(d["details"] or "{}"); rows.append(d)
                return self.send_json(200,{"audit":rows})
            if path=="/v1/onboarding":
                ctx=self.require(conn,"viewer","read")
                if ctx: return self.send_json(200,onboarding_state(conn,ctx["org"]["id"]))
                return
            if path=="/v1/export":
                ctx=self.require(conn,"analyst","read")
                if not ctx: return
                typ=q.get("type","checks"); fmt=q.get("format","json"); oid=ctx["org"]["id"]
                if typ=="checks":
                    rows=[dict(r) for r in conn.execute("SELECT id,agent_id,counterparty_id,amount,currency,category,decision,risk_score,created_at FROM checks WHERE org_id=? ORDER BY id",(oid,))]
                elif typ=="cases":
                    rows=[dict(r) for r in conn.execute("SELECT id,check_id,status,resolution,notes,created_at,resolved_at FROM cases WHERE org_id=? ORDER BY id",(oid,))]
                elif typ=="audit":
                    rows=[dict(r) for r in conn.execute("SELECT id,user_id,action,details,created_at FROM audit WHERE org_id=? ORDER BY id",(oid,))]
                else: return self.send_json(400,{"error":"type must be checks|cases|audit"})
                audit(conn,ctx["user"]["id"],"export",{"type":typ,"format":fmt,"rows":len(rows)},oid); conn.commit()
                if fmt=="csv":
                    buf=io.StringIO()
                    if rows:
                        w=csv.DictWriter(buf,fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
                    return self.send_bytes(200,buf.getvalue().encode(),"text/csv; charset=utf-8",
                        {"Content-Disposition":f'attachment; filename="mithaq-{typ}.csv"'})
                return self.send_bytes(200,json.dumps({typ:rows},ensure_ascii=False).encode(),
                    "application/json",{"Content-Disposition":f'attachment; filename="mithaq-{typ}.json"'})
            if path=="/v1/webhooks":
                ctx=self.require(conn,"analyst","read")
                if not ctx: return
                rows=[dict(r) for r in conn.execute(
                  "SELECT id,url,events,active,created_at FROM webhooks WHERE org_id=?",(ctx["org"]["id"],))]
                return self.send_json(200,{"webhooks":rows})
            if path=="/v1/webhooks/deliveries":
                ctx=self.require(conn,"analyst","read")
                if not ctx: return
                sql=("SELECT d.id,d.webhook_id,d.event,d.status,d.attempts,d.next_retry_at,"
                     "d.last_error,d.created_at,d.updated_at FROM webhook_deliveries d "
                     "JOIN webhooks w ON w.id=d.webhook_id WHERE w.org_id=?")
                args=[ctx["org"]["id"]]
                if q.get("status"): sql+=" AND d.status=?"; args.append(q["status"])
                if q.get("webhook_id"): sql+=" AND d.webhook_id=?"; args.append(q["webhook_id"])
                try: limit=max(1,min(500,int(q.get("limit","100"))))
                except ValueError: limit=100
                sql+=" ORDER BY d.id DESC LIMIT ?"; args.append(limit)
                rows=[dict(r) for r in conn.execute(sql,args)]
                summary={r["status"]:r["c"] for r in conn.execute(
                  "SELECT d.status,COUNT(*) c FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id "
                  "WHERE w.org_id=? GROUP BY d.status",(ctx["org"]["id"],))}
                return self.send_json(200,{"deliveries":rows,"summary":summary,
                  "retry_policy":{"max_attempts":WEBHOOK_MAX_ATTEMPTS,
                    "base_backoff_s":WEBHOOK_RETRY_BASE_S,"max_backoff_s":WEBHOOK_RETRY_MAX_S,
                    "schedule":"exponential: base * 2^(attempt-1), capped"}})
            if path=="/billing/invoices":
                ctx=self.require(conn,"admin","read")
                if not ctx: return
                rows=[dict(r) for r in conn.execute(
                  "SELECT id,plan,amount_usd,status,period,created_at FROM invoices WHERE org_id=? ORDER BY id DESC",(ctx["org"]["id"],))]
                return self.send_json(200,{"invoices":rows,
                  "billing_mode":"stripe" if STRIPE_SECRET_KEY else "mock"})
            if path=="/billing/portal":
                ctx=self.require(conn,"owner","admin")
                if not ctx: return
                org=ctx["org"]
                if STRIPE_SECRET_KEY and org["stripe_customer_id"]:
                    try:
                        s=stripe_request("/billing_portal/sessions",
                            {"customer":org["stripe_customer_id"],"return_url":f"{PUBLIC_URL}/dashboard"})
                        return self.send_json(200,{"url":s["url"],"mode":"stripe"})
                    except Exception as e:
                        return self.send_json(502,{"error":f"stripe_error:{e}"})
                return self.send_json(200,{"url":None,"mode":"mock",
                  "note":"Mock billing: no Stripe keys configured, no real charges. Connect Stripe after company formation."})
            if path=="/v1/passports":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                rows=[{**dict(r),"capabilities":json.loads(r["capabilities"] or "[]")} for r in conn.execute(
                  "SELECT agent_id,owner_id,name,capabilities,model,endpoint,hash,created_at FROM passports WHERE org_id=? ORDER BY created_at DESC LIMIT 200",(ctx["org"]["id"],))]
                return self.send_json(200,{"passports":rows})
            m=re.match(r"^/v1/passports/([^/]+)$",path)
            if m:
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                aid=urllib.parse.unquote(m.group(1))[:128]
                row=conn.execute("SELECT * FROM passports WHERE agent_id=?",(aid,)).fetchone()
                if not row or row["org_id"] not in (None,ctx["org"]["id"]):
                    return self.send_json(404,{"error":"passport_not_found"})
                p={**dict(row),"capabilities":json.loads(row["capabilities"] or "[]")}
                p["hash_valid"]=hmac.compare_digest(row["hash"],trustcore.passport_hash(p))
                p["trust"]=trust_score(conn,aid)
                return self.send_json(200,p)
            if path=="/v1/mandates":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                rows=[json.loads(r["payload"]) for r in conn.execute(
                  "SELECT payload FROM mandates WHERE org_id=? ORDER BY created_at DESC LIMIT 200",(ctx["org"]["id"],))]
                return self.send_json(200,{"mandates":rows})
            if path=="/v1/evaluators":
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                rows=[dict(r) for r in conn.execute(
                  "SELECT evaluator_id,name,stake,created_at FROM evaluators WHERE org_id=? ORDER BY created_at DESC LIMIT 200",(ctx["org"]["id"],))]
                return self.send_json(200,{"evaluators":rows})
            m=re.match(r"^/v1/agents/([^/]+)/trust-score$",path)
            if m:
                ctx=self.require(conn,"viewer","read")
                if not ctx: return
                err=check_limits(conn,ctx,path)
                if err: return self.send_json(err[0],{"error":err[1]})
                return self.send_json(200,trust_score(conn,urllib.parse.unquote(m.group(1))[:128]))
            return self.send_json(404,{"error":"not_found","path":path})
        finally: conn.close()

    # -------------------------------------------------------------- POST
    def do_POST(self):
        # Serialize metered write paths in-process: fair queue, no busy-retry storms.
        if urlparse(self.path).path.rstrip("/") in METERED:
            with WRITE_LOCK:
                return self._do_post()
        return self._do_post()
    def _do_post(self):
        path=urlparse(self.path).path.rstrip("/") or "/"
        self._too_large=False
        body=self.read_json()
        if body is None:
            return self.send_json(413 if self._too_large else 400,
                                  {"error":"invalid_json_or_too_large"})
        conn=db()
        try:
            ip=self.client_address[0]
            if path=="/auth/signup":
                if rate_hit(f"signup:{ip}",20,3600):
                    return self.send_json(429,{"error":"too_many_signups"})
                email=str(body.get("email","")).strip().lower()[:160]
                password=str(body.get("password",""))
                if not EMAIL_RE.match(email) or len(password)<8:
                    return self.send_json(400,{"error":"valid email and password >= 8 chars required"})
                if conn.execute("SELECT 1 FROM users WHERE email=?",(email,)).fetchone():
                    return self.send_json(409,{"error":"email_already_registered"})
                salt=secrets.token_hex(16)
                cur=conn.execute("INSERT INTO users(email,pass_hash,salt,created_at) VALUES(?,?,?,?)",
                                 (email,hash_password(password,salt),salt,now_iso()))
                uid=cur.lastrowid
                org_name=str(body.get("org_name") or (email.split("@")[0]+" org"))
                oid=create_org(conn,uid,org_name)
                raw,kid=create_api_key(conn,uid,oid,"default")
                onboarding_mark(conn,oid,"create_key")
                audit(conn,uid,"signup",{},oid); conn.commit()
                return self._session(conn,uid,201,{"email":email,"plan":"free",
                    "org_id":oid,"api_key":raw,"note":"Store this key now; it is shown once."})
            if path=="/auth/login":
                email=str(body.get("email","")).strip().lower()[:160]
                if rate_hit(f"login:{ip}:{email}",10,300):
                    return self.send_json(429,{"error":"too_many_login_attempts"})
                row=conn.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
                candidate=hash_password(str(body.get("password","")),
                                        row["salt"] if row else DUMMY_SALT)
                if not row or not hmac.compare_digest(row["pass_hash"],candidate):
                    return self.send_json(401,{"error":"invalid_credentials"})
                org=conn.execute("SELECT org_id FROM memberships WHERE user_id=? ORDER BY org_id LIMIT 1",(row["id"],)).fetchone()
                audit(conn,row["id"],"login",{},org["org_id"] if org else None); conn.commit()
                return self._session(conn,row["id"],200,{"email":email,"plan":row["plan"]})
            if path=="/auth/logout":
                token=self.cookie("mv_session")
                if token:
                    conn.execute("DELETE FROM sessions WHERE token_hash=?",(sha256_hex(token),)); conn.commit()
                return self.send_json(200,{"ok":True},
                    {"Set-Cookie":"mv_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"})
            if path=="/billing/webhook":
                if STRIPE_WEBHOOK_SECRET:
                    if not verify_stripe_signature(self._raw,self.headers.get("Stripe-Signature",""),STRIPE_WEBHOOK_SECRET):
                        return self.send_json(400,{"error":"bad_signature"})
                elif STRIPE_SECRET_KEY:
                    return self.send_json(400,{"error":"webhook_secret_not_configured"})
                event=body; obj=(event.get("data") or {}).get("object") or {}
                if event.get("type") in ("checkout.session.completed","customer.subscription.updated"):
                    email=(obj.get("customer_email") or (obj.get("customer_details") or {}).get("email"))
                    plan=(obj.get("metadata") or {}).get("plan")
                    org_id=(obj.get("metadata") or {}).get("org_id")
                    if plan in PLANS and (org_id or email):
                        if org_id:
                            conn.execute("UPDATE orgs SET plan=?,billing_status='active',stripe_customer_id=COALESCE(?,stripe_customer_id) WHERE id=?",
                                         (plan,obj.get("customer"),org_id))
                            self._invoice(conn,int(org_id),plan,"paid_stripe")
                        elif email:
                            u=conn.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone()
                            if u:
                                m=conn.execute("SELECT org_id FROM memberships WHERE user_id=? AND role='owner' ORDER BY org_id LIMIT 1",(u["id"],)).fetchone()
                                if m:
                                    conn.execute("UPDATE orgs SET plan=?,billing_status='active',stripe_customer_id=COALESCE(?,stripe_customer_id) WHERE id=?",
                                                 (plan,obj.get("customer"),m["org_id"]))
                                    self._invoice(conn,m["org_id"],plan,"paid_stripe")
                if event.get("type")=="customer.subscription.deleted":
                    conn.execute("UPDATE orgs SET plan='free',billing_status='cancelled' WHERE stripe_customer_id=?",(obj.get("customer"),))
                audit(conn,None,"billing_webhook",{"type":event.get("type")}); conn.commit()
                return self.send_json(200,{"received":True,"mode":"stripe" if STRIPE_SECRET_KEY else "mock"})
            if path.startswith("/admin/"):
                if not self.admin_ok():
                    return self.send_json(403,{"error":"admin_token_required"})
                m=re.match(r"^/admin/orgs/(\d+)/plan$",path)
                if m:
                    plan=str(body.get("plan",""))
                    if plan not in PLANS: return self.send_json(400,{"error":"unknown plan"})
                    oid=int(m.group(1))
                    if not conn.execute("SELECT 1 FROM orgs WHERE id=?",(oid,)).fetchone():
                        return self.send_json(404,{"error":"org_not_found"})
                    conn.execute("UPDATE orgs SET plan=? WHERE id=?",(plan,oid))
                    audit(conn,None,"admin_plan_change",{"org_id":oid,"plan":plan},oid); conn.commit()
                    return self.send_json(200,{"ok":True,"org_id":oid,"plan":plan})
                return self.send_json(404,{"error":"not_found"})
            if path=="/invitations/accept":
                ctx=self.require(conn,"viewer","write")
                if not ctx: return
                token=str(body.get("token",""))
                inv=conn.execute("SELECT * FROM invitations WHERE token_hash=? AND accepted_at IS NULL",(sha256_hex(token),)).fetchone()
                if not inv or inv["expires_at"]<time.time():
                    return self.send_json(400,{"error":"invalid_or_expired_invitation"})
                if inv["email"]!=ctx["user"]["email"]:
                    return self.send_json(403,{"error":"invitation_email_mismatch"})
                conn.execute("INSERT INTO memberships(org_id,user_id,role,created_at) VALUES(?,?,?,?) "
                             "ON CONFLICT(org_id,user_id) DO UPDATE SET role=excluded.role",
                             (inv["org_id"],ctx["user"]["id"],inv["role"],now_iso()))
                conn.execute("UPDATE invitations SET accepted_at=? WHERE id=?",(now_iso(),inv["id"]))
                audit(conn,ctx["user"]["id"],"invitation_accepted",{"role":inv["role"]},inv["org_id"]); conn.commit()
                return self.send_json(200,{"ok":True,"org_id":inv["org_id"],"role":inv["role"]})
            # ---- org management
            if path=="/orgs":
                ctx=self.require(conn,"viewer","admin")
                if not ctx: return
                name=str(body.get("name","")).strip()[:120]
                if not name: return self.send_json(400,{"error":"name required"})
                oid=create_org(conn,ctx["user"]["id"],name)
                audit(conn,ctx["user"]["id"],"org_created",{"name":name},oid); conn.commit()
                return self.send_json(201,{"id":oid,"name":name,"role":"owner","plan":"free"})
            m=re.match(r"^/orgs/(\d+)/invite$",path)
            if m:
                ctx=self.require(conn,"admin","admin")
                if not ctx: return
                oid=int(m.group(1))
                if oid!=ctx["org"]["id"]: return self.send_json(403,{"error":"org_access_denied"})
                email=str(body.get("email","")).strip().lower()[:160]
                role=str(body.get("role","viewer"))
                if not EMAIL_RE.match(email) or role not in ROLES:
                    return self.send_json(400,{"error":"valid email and role required"})
                if role=="owner" and ctx["role"]!="owner":
                    return self.send_json(403,{"error":"only_owner_invites_owner"})
                plan_name,plan=ctx_plan(ctx)
                seats=conn.execute("SELECT COUNT(*) c FROM memberships WHERE org_id=?",(oid,)).fetchone()["c"]
                pending=conn.execute("SELECT COUNT(*) c FROM invitations WHERE org_id=? AND accepted_at IS NULL AND expires_at>?",(oid,time.time())).fetchone()["c"]
                if seats+pending>=plan["seats"]:
                    return self.send_json(402,{"error":f"seat limit {plan['seats']} on {plan_name} plan"})
                token="mvinv_"+secrets.token_urlsafe(32)
                conn.execute("INSERT INTO invitations(org_id,email,role,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                             (oid,email,role,sha256_hex(token),time.time()+7*86400,now_iso()))
                onboarding_mark(conn,oid,"invite_team")
                audit(conn,ctx["user"]["id"],"member_invited",{"email":email,"role":role},oid); conn.commit()
                return self.send_json(201,{"invite_token":token,
                    "accept_url":f"{PUBLIC_URL}/dashboard?invite={token}",
                    "note":"Shown once. Share securely; expires in 7 days. No email was sent unless SMTP is configured by the operator."})
            m=re.match(r"^/orgs/(\d+)/members/(\d+)/(role|remove)$",path)
            if m:
                ctx=self.require(conn,"admin","admin")
                if not ctx: return
                oid,uid,action=int(m.group(1)),int(m.group(2)),m.group(3)
                if oid!=ctx["org"]["id"]: return self.send_json(403,{"error":"org_access_denied"})
                target=conn.execute("SELECT role FROM memberships WHERE org_id=? AND user_id=?",(oid,uid)).fetchone()
                if not target: return self.send_json(404,{"error":"member_not_found"})
                owners=conn.execute("SELECT COUNT(*) c FROM memberships WHERE org_id=? AND role='owner'",(oid,)).fetchone()["c"]
                if target["role"]=="owner" and owners<=1 and (action=="remove" or body.get("role")!="owner"):
                    return self.send_json(400,{"error":"cannot_remove_last_owner"})
                if action=="remove":
                    conn.execute("DELETE FROM memberships WHERE org_id=? AND user_id=?",(oid,uid))
                    audit(conn,ctx["user"]["id"],"member_removed",{"user_id":uid},oid)
                else:
                    role=str(body.get("role",""))
                    if role not in ROLES: return self.send_json(400,{"error":"unknown role"})
                    if role=="owner" and ctx["role"]!="owner":
                        return self.send_json(403,{"error":"only_owner_grants_owner"})
                    conn.execute("UPDATE memberships SET role=? WHERE org_id=? AND user_id=?",(role,oid,uid))
                    audit(conn,ctx["user"]["id"],"member_role_changed",{"user_id":uid,"role":role},oid)
                conn.commit(); return self.send_json(200,{"ok":True})
            # ---- keys
            if path=="/dashboard/keys":
                ctx=self.require(conn,"admin","admin")
                if not ctx: return
                scopes=body.get("scopes")
                if scopes is not None and (not isinstance(scopes,list) or not scopes or any(x not in SCOPES for x in scopes)):
                    return self.send_json(400,{"error":"scopes must be a non-empty subset of read|check|write|admin"})
                raw,kid=create_api_key(conn,ctx["user"]["id"],ctx["org"]["id"],
                                       str(body.get("name","key")),body.get("scopes"))
                onboarding_mark(conn,ctx["org"]["id"],"create_key")
                audit(conn,ctx["user"]["id"],"api_key_created",{"key_id":kid},ctx["org"]["id"]); conn.commit()
                return self.send_json(201,{"id":kid,"api_key":raw,"note":"Shown once; store securely."})
            if path=="/dashboard/keys/revoke":
                ctx=self.require(conn,"admin","admin")
                if not ctx: return
                conn.execute("UPDATE api_keys SET revoked=1 WHERE id=? AND org_id=?",(body.get("id"),ctx["org"]["id"]))
                audit(conn,ctx["user"]["id"],"api_key_revoked",{"id":body.get("id")},ctx["org"]["id"]); conn.commit()
                return self.send_json(200,{"ok":True})
            if path=="/dashboard/keys/rotate":
                ctx=self.require(conn,"admin","admin")
                if not ctx: return
                old=conn.execute("SELECT * FROM api_keys WHERE id=? AND org_id=? AND revoked=0",
                                 (body.get("id"),ctx["org"]["id"])).fetchone()
                if not old: return self.send_json(404,{"error":"key_not_found"})
                conn.execute("UPDATE api_keys SET revoked=1 WHERE id=?",(old["id"],))
                raw,kid=create_api_key(conn,ctx["user"]["id"],ctx["org"]["id"],old["name"],
                                       json.loads(old["scopes"] or "[]"))
                audit(conn,ctx["user"]["id"],"api_key_rotated",{"old":old["id"],"new":kid},ctx["org"]["id"]); conn.commit()
                return self.send_json(201,{"id":kid,"api_key":raw,"note":"Old key revoked. New key shown once."})
            # ---- billing
            if path=="/billing/checkout":
                ctx=self.require(conn,"owner","admin")
                if not ctx: return
                plan=str(body.get("plan",""))
                if plan not in PLANS or plan=="free":
                    return self.send_json(400,{"error":"choose starter, growth or enterprise"})
                org=ctx["org"]
                if STRIPE_SECRET_KEY and STRIPE_PRICE_IDS.get(plan):
                    try:
                        s=stripe_request("/checkout/sessions",{"mode":"subscription",
                          "customer_email":ctx["user"]["email"],
                          "line_items[0][price]":STRIPE_PRICE_IDS[plan],
                          "line_items[0][quantity]":"1",
                          "success_url":f"{PUBLIC_URL}/dashboard?billing=success",
                          "cancel_url":f"{PUBLIC_URL}/dashboard?billing=cancel",
                          "metadata[plan]":plan,"metadata[org_id]":str(org["id"])})
                        return self.send_json(200,{"url":s["url"],"mode":"stripe"})
                    except Exception as e:
                        return self.send_json(502,{"error":f"stripe_error:{e}"})
                if body.get("mock_activate"):
                    conn.execute("UPDATE orgs SET plan=?,billing_status='mock' WHERE id=?",(plan,org["id"]))
                    conn.execute("UPDATE users SET plan=? WHERE id=?",(plan,ctx["user"]["id"]))
                    self._invoice(conn,org["id"],plan,"paid_mock")
                    onboarding_mark(conn,org["id"],"choose_plan")
                    audit(conn,ctx["user"]["id"],"mock_plan_activated",{"plan":plan},org["id"]); conn.commit()
                return self.send_json(200,{"url":None,"mode":"mock","plan":plan,
                  "price_usd":PLANS[plan]["price_usd"],
                  "note":"Mock billing: Stripe not configured yet (pending company formation). No real charge was made. Alternative: Telegram Stars subscriptions."})
            # ---- rules
            if path=="/v1/rules":
                ctx=self.require(conn,"admin","write")
                if not ctx: return
                rtype=str(body.get("type","")); name=str(body.get("name",""))[:80]
                cfg=body.get("config") or {}
                if rtype not in RULE_TYPES or not name or not isinstance(cfg,dict):
                    return self.send_json(400,{"error":"name and valid type/config required",
                                               "types":sorted(RULE_TYPES)})
                cfg_err=None
                if rtype=="thresholds" and not (is_number(cfg.get("review_at")) or is_number(cfg.get("block_at"))):
                    cfg_err="thresholds needs review_at and/or block_at numbers"
                elif rtype in ("allowlist","blocklist","counterparty_list") and not (
                        isinstance(cfg.get("counterparties") or cfg.get("entries"),list)
                        and (cfg.get("counterparties") or cfg.get("entries"))):
                    cfg_err=f"{rtype} needs non-empty counterparties list"
                elif rtype=="counterparty_list" and cfg.get("mode") not in ("allow","block"):
                    cfg_err="counterparty_list needs mode allow|block"
                elif rtype=="category_cap" and not any(is_number(cfg.get(k)) for k in
                        ("max_amount","max_daily_total","max_monthly_total")):
                    cfg_err="category_cap needs max_amount and/or max_daily_total and/or max_monthly_total"
                elif rtype=="velocity" and not any(is_number(cfg.get(k)) for k in
                        ("max_checks","max_checks_per_hour","max_amount_per_day",
                         "max_amount_window","max_distinct_counterparties_per_day")):
                    cfg_err="velocity needs a numeric cap (max_checks, max_amount_window, max_amount_per_day, max_distinct_counterparties_per_day)"
                elif rtype=="max_amount" and not is_number(cfg.get("limit")):
                    cfg_err="max_amount needs numeric limit"
                elif rtype=="min_trust" and not is_number(cfg.get("score")):
                    cfg_err="min_trust needs numeric score"
                if not cfg_err and cfg.get("action") not in (None,"block","review"):
                    cfg_err="action must be block or review"
                if cfg_err:
                    return self.send_json(400,{"error":cfg_err})
                plan_name,plan=ctx_plan(ctx)
                count=conn.execute("SELECT COUNT(*) c FROM rules WHERE org_id=?",(ctx["org"]["id"],)).fetchone()["c"]
                if count>=plan["rules"]:
                    return self.send_json(402,{"error":f"rule limit {plan['rules']} on {plan_name} plan"})
                cur=conn.execute("INSERT INTO rules(org_id,name,type,config,enabled,priority,created_at) VALUES(?,?,?,?,?,?,?)",
                    (ctx["org"]["id"],name,rtype,canonical_json(cfg),
                     0 if body.get("enabled") is False else 1,
                     int(body["priority"]) if is_number(body.get("priority")) else 100,now_iso()))
                onboarding_mark(conn,ctx["org"]["id"],"set_rule")
                audit(conn,ctx["user"]["id"],"rule_created",{"id":cur.lastrowid,"type":rtype},ctx["org"]["id"]); conn.commit()
                return self.send_json(201,{"id":cur.lastrowid,"name":name,"type":rtype,"config":cfg})
            m=re.match(r"^/v1/rules/(\d+)/(toggle|delete)$",path)
            if m:
                ctx=self.require(conn,"admin","write")
                if not ctx: return
                rid=int(m.group(1))
                row=conn.execute("SELECT * FROM rules WHERE id=? AND org_id=?",(rid,ctx["org"]["id"])).fetchone()
                if not row: return self.send_json(404,{"error":"rule_not_found"})
                if m.group(2)=="delete":
                    conn.execute("DELETE FROM rules WHERE id=?",(rid,))
                else:
                    conn.execute("UPDATE rules SET enabled=? WHERE id=?",(0 if row["enabled"] else 1,rid))
                audit(conn,ctx["user"]["id"],f"rule_{m.group(2)}",{"id":rid},ctx["org"]["id"]); conn.commit()
                return self.send_json(200,{"ok":True})
            # ---- cases
            m=re.match(r"^/v1/cases/(\d+)/resolve$",path)
            if m:
                ctx=self.require(conn,"analyst","write")
                if not ctx: return
                action=str(body.get("action",""))
                if action not in ("approve","reject"):
                    return self.send_json(400,{"error":"action must be approve or reject"})
                cid=int(m.group(1))
                case=conn.execute("SELECT * FROM cases WHERE id=? AND org_id=?",(cid,ctx["org"]["id"])).fetchone()
                if not case: return self.send_json(404,{"error":"case_not_found"})
                if case["status"]!="open": return self.send_json(409,{"error":"case_already_resolved"})
                conn.execute("UPDATE cases SET status='resolved',resolution=?,notes=?,resolved_by=?,resolved_at=? WHERE id=?",
                             (action,str(body.get("notes",""))[:2000],ctx["user"]["id"],now_iso(),cid))
                audit(conn,ctx["user"]["id"],"case_resolved",{"case_id":cid,"action":action},ctx["org"]["id"])
                fire_alerts(conn,ctx["org"]["id"],"case.resolved",{"case_id":cid,"resolution":action})
                conn.commit()
                return self.send_json(200,{"ok":True,"case_id":cid,"resolution":action})
            # ---- alerts / integrations / onboarding
            if path=="/v1/alerts":
                ctx=self.require(conn,"admin","write")
                if not ctx: return
                channel=str(body.get("channel","")); target=str(body.get("target",""))[:300]
                if channel not in ("webhook","telegram","email") or not target:
                    return self.send_json(400,{"error":"channel webhook|telegram|email and target required"})
                if channel=="webhook" and not (target.startswith("mock://") or url_is_public_https(target)):
                    return self.send_json(400,{"error":"webhook target must be a public https URL"})
                if channel=="email" and not EMAIL_RE.match(target):
                    return self.send_json(400,{"error":"valid email target required"})
                cur=conn.execute("INSERT INTO alerts(org_id,channel,target,events,created_at) VALUES(?,?,?,?,?)",
                    (ctx["org"]["id"],channel,target,canonical_json(body.get("events") or []),now_iso()))
                audit(conn,ctx["user"]["id"],"alert_created",{"channel":channel},ctx["org"]["id"]); conn.commit()
                return self.send_json(201,{"id":cur.lastrowid,"channel":channel})
            if path=="/v1/integrations":
                ctx=self.require(conn,"admin","write")
                if not ctx: return
                provider=str(body.get("provider",""))[:40]
                if provider not in {r["id"] for r in INTEGRATION_RECIPES}:
                    return self.send_json(400,{"error":"unknown provider"})
                cfg=body.get("config") or {}
                # never store obvious secrets in plain config
                cfg={k:v for k,v in cfg.items() if not re.search(r"secret|token|password|key",k,re.I)}
                conn.execute("INSERT INTO integrations(org_id,provider,config,created_at) VALUES(?,?,?,?) "
                             "ON CONFLICT(org_id,provider) DO UPDATE SET config=excluded.config",
                             (ctx["org"]["id"],provider,canonical_json(cfg),now_iso()))
                audit(conn,ctx["user"]["id"],"integration_saved",{"provider":provider},ctx["org"]["id"]); conn.commit()
                return self.send_json(201,{"provider":provider,"config":cfg})
            if path=="/v1/onboarding":
                ctx=self.require(conn,"analyst","write")
                if not ctx: return
                step=str(body.get("step",""))
                if step not in ONBOARDING_STEPS:
                    return self.send_json(400,{"error":"unknown step","steps":ONBOARDING_STEPS})
                onboarding_mark(conn,ctx["org"]["id"],step,1 if body.get("done",True) else 0)
                conn.commit()
                return self.send_json(200,onboarding_state(conn,ctx["org"]["id"]))
            m=re.match(r"^/v1/webhooks/deliveries/(\d+)/retry$",path)
            if m:
                ctx=self.require(conn,"admin","write")
                if not ctx: return
                did=int(m.group(1))
                d=conn.execute(
                  "SELECT d.* FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id "
                  "WHERE d.id=? AND w.org_id=?",(did,ctx["org"]["id"])).fetchone()
                if not d: return self.send_json(404,{"error":"delivery_not_found"})
                if d["status"] not in ("pending_retry","failed"):
                    return self.send_json(409,{"error":"delivery_not_retryable","status":d["status"]})
                # manual retry grants one more attempt even if exhausted
                conn.execute(
                  "UPDATE webhook_deliveries SET status='pending_retry',next_retry_at=?,"
                  "attempts=?,updated_at=? WHERE id=?",
                  (time.time(),min(d["attempts"] or 1,max(0,WEBHOOK_MAX_ATTEMPTS-1)),now_iso(),did))
                audit(conn,ctx["user"]["id"],"webhook_delivery_retry",{"delivery_id":did},ctx["org"]["id"])
                conn.commit()
                process_due_webhook_retries(conn)
                row=conn.execute("SELECT id,webhook_id,event,status,attempts,next_retry_at,last_error,created_at,updated_at "
                                 "FROM webhook_deliveries WHERE id=?",(did,)).fetchone()
                return self.send_json(200,{"delivery":dict(row)})
            # ---- core API
            if path.startswith("/v1/"):
                scope="check" if path in METERED else "write"
                min_role="analyst" if path in METERED else "admin"
                ctx=self.require(conn,min_role,scope)
                if not ctx: return
                err=check_limits(conn,ctx,path)
                if err: return self.send_json(err[0],{"error":err[1]})
                oid=ctx["org"]["id"]
                if path=="/v1/agents":
                    agent_id=str(body.get("id","")).strip()[:128]
                    if not agent_id: return self.send_json(400,{"error":"agent id required (<=128 chars)"})
                    existing=conn.execute("SELECT * FROM agents WHERE id=?",(agent_id,)).fetchone()
                    if existing and existing["org_id"] not in (None,oid):
                        return self.send_json(409,{"error":"agent_owned_by_another_org"})
                    conn.execute("INSERT INTO agents(id,owner_user_id,org_id,name,owner_verified,created_at,metadata) VALUES(?,?,?,?,?,?,?) "
                                 "ON CONFLICT(id) DO UPDATE SET name=excluded.name,org_id=excluded.org_id,owner_user_id=excluded.owner_user_id",
                        (agent_id,ctx["user"]["id"],oid,str(body.get("name",""))[:120],
                         1 if body.get("owner_verified") else 0,now_iso(),
                         canonical_json(body.get("metadata") or {})))
                    audit(conn,ctx["user"]["id"],"agent_registered",{"agent_id":agent_id},oid); conn.commit()
                    return self.send_json(201,trust_score(conn,agent_id))
                m=re.match(r"^/v1/agents/([^/]+)/evidence$",path)
                if m:
                    agent_id=urllib.parse.unquote(m.group(1))[:128]
                    kind=str(body.get("kind",""))
                    if kind not in EVIDENCE_WEIGHTS:
                        return self.send_json(400,{"error":"kind must be one of "+", ".join(EVIDENCE_WEIGHTS)})
                    agent=conn.execute("SELECT * FROM agents WHERE id=?",(agent_id,)).fetchone()
                    if agent and agent["org_id"] not in (None,oid):
                        return self.send_json(403,{"error":"evidence_for_other_org_agent_forbidden"})
                    if not agent:
                        conn.execute("INSERT INTO agents(id,owner_user_id,org_id,created_at) VALUES(?,?,?,?)",
                                     (agent_id,ctx["user"]["id"],oid,now_iso()))
                    amt=body.get("amount")
                    conn.execute("INSERT INTO evidence(agent_id,org_id,kind,amount,details,created_at) VALUES(?,?,?,?,?,?)",
                        (agent_id,oid,kind,amt if is_number(amt) else None,
                         canonical_json(body.get("details") or {}),now_iso()))
                    audit(conn,ctx["user"]["id"],"evidence_recorded",{"agent_id":agent_id,"kind":kind},oid); conn.commit()
                    return self.send_json(201,trust_score(conn,agent_id))
                if path=="/v1/receipts":
                    payload=body.get("payload")
                    if not isinstance(payload,dict):
                        return self.send_json(400,{"error":"payload object required"})
                    rid=str(payload.get("id") or ("rcpt_"+secrets.token_hex(8)))[:128]
                    existing=conn.execute("SELECT org_id FROM receipts WHERE id=?",(rid,)).fetchone()
                    if existing and existing["org_id"] not in (None,oid):
                        return self.send_json(409,{"error":"receipt_owned_by_another_org"})
                    payload={**payload,"id":rid}; h=sha256_hex(canonical_json(payload))
                    conn.execute("INSERT OR REPLACE INTO receipts(id,agent_id,org_id,payload,hash,created_at) VALUES(?,?,?,?,?,?)",
                        (rid,payload.get("agent_id"),oid,canonical_json(payload),h,now_iso()))
                    conn.commit()
                    return self.send_json(201,{"id":rid,"payload":payload,"hash":h})
                if path=="/v1/risk-check":
                    result,error=risk_check(conn,body,oid)
                    if error: return self.send_json(error[0],{"error":error[1]})
                    cur=conn.execute("INSERT INTO checks(org_id,user_id,agent_id,counterparty_id,amount,currency,category,decision,risk_score,reasons,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (oid,ctx["user"]["id"],result["agent_id"],result["counterparty_id"],
                         result["amount"],result["currency"],result.get("category"),
                         result["decision"],result["risk_score"],canonical_json(result["reasons"]),now_iso()))
                    result["check_id"]=cur.lastrowid
                    if result["decision"]=="review":
                        cc=conn.execute("INSERT INTO cases(org_id,check_id,created_at) VALUES(?,?,?)",
                                        (oid,cur.lastrowid,now_iso()))
                        result["case_id"]=cc.lastrowid
                    self._meter(conn,ctx,path)
                    onboarding_mark(conn,oid,"first_check")
                    audit(conn,ctx["user"]["id"],"risk_check",
                          {"decision":result["decision"],"risk":result["risk_score"],"check_id":cur.lastrowid},oid)
                    fire_webhooks(conn,oid,"risk_check.completed",result)
                    fire_alerts(conn,oid,f"risk_check.{result['decision']}",result)
                    if result["decision"]=="review":
                        fire_alerts(conn,oid,"case.created",result)
                    conn.commit()
                    return self.send_json(200,result)
                if path=="/v1/verify-receipt":
                    result,error=verify_receipt(conn,body,oid)
                    if error: return self.send_json(error[0],{"error":error[1]})
                    self._meter(conn,ctx,path)
                    audit(conn,ctx["user"]["id"],"verify_receipt",{"valid":result["valid"]},oid); conn.commit()
                    return self.send_json(200,result)
                if path=="/v1/passports":
                    agent_id=str(body.get("agent_id","")).strip()[:128]
                    if not agent_id: return self.send_json(400,{"error":"agent_id required"})
                    caps=body.get("capabilities") or []
                    if not isinstance(caps,list) or len(caps)>50 or any(not isinstance(c,str) for c in caps):
                        return self.send_json(400,{"error":"capabilities must be a list of <=50 strings"})
                    existing=conn.execute("SELECT org_id FROM passports WHERE agent_id=?",(agent_id,)).fetchone()
                    if existing and existing["org_id"] not in (None,oid):
                        return self.send_json(409,{"error":"passport_owned_by_another_org"})
                    p={"agent_id":agent_id,"owner_id":str(body.get("owner_id",""))[:128],
                       "name":str(body.get("name",""))[:120],"capabilities":caps,
                       "model":str(body.get("model",""))[:120],"endpoint":str(body.get("endpoint",""))[:300],
                       "created_at":now_iso()}
                    p["hash"]=trustcore.passport_hash(p)
                    conn.execute("INSERT INTO passports(agent_id,org_id,owner_id,name,capabilities,model,endpoint,hash,created_at) VALUES(?,?,?,?,?,?,?,?,?) "
                                 "ON CONFLICT(agent_id) DO UPDATE SET owner_id=excluded.owner_id,name=excluded.name,capabilities=excluded.capabilities,model=excluded.model,endpoint=excluded.endpoint,hash=excluded.hash,org_id=excluded.org_id",
                        (agent_id,oid,p["owner_id"],p["name"],canonical_json(caps),p["model"],p["endpoint"],p["hash"],p["created_at"]))
                    if not conn.execute("SELECT 1 FROM agents WHERE id=?",(agent_id,)).fetchone():
                        conn.execute("INSERT INTO agents(id,owner_user_id,org_id,name,created_at) VALUES(?,?,?,?,?)",
                                     (agent_id,ctx["user"]["id"],oid,p["name"],now_iso()))
                    audit(conn,ctx["user"]["id"],"passport_registered",{"agent_id":agent_id},oid); conn.commit()
                    return self.send_json(201,{**p,"trust":trust_score(conn,agent_id)})
                if path=="/v1/mandates":
                    agent_id=str(body.get("agent_id","")).strip()[:128]
                    if not agent_id or not is_number(body.get("max_amount")) or body["max_amount"]<0:
                        return self.send_json(400,{"error":"agent_id and non-negative max_amount required"})
                    cats=body.get("allowed_categories") or []
                    if not isinstance(cats,list) or any(not isinstance(c,str) for c in cats):
                        return self.send_json(400,{"error":"allowed_categories must be a list of strings"})
                    mnd={"mandate_id":str(body.get("mandate_id") or ("mnd_"+secrets.token_hex(8)))[:128],
                         "agent_id":agent_id,"owner_id":str(body.get("owner_id",""))[:128],
                         "max_amount":body["max_amount"],"currency":str(body.get("currency","USD"))[:8],
                         "allowed_categories":cats,
                         "min_counterparty_trust":body.get("min_counterparty_trust") if is_number(body.get("min_counterparty_trust")) else None,
                         "expires_at":body.get("expires_at"),
                         "approval_threshold":body.get("approval_threshold") if is_number(body.get("approval_threshold")) else None}
                    existing=conn.execute("SELECT org_id FROM mandates WHERE mandate_id=?",(mnd["mandate_id"],)).fetchone()
                    if existing and existing["org_id"] not in (None,oid):
                        return self.send_json(409,{"error":"mandate_owned_by_another_org"})
                    mnd["hash"]=trustcore.mandate_hash(mnd)
                    conn.execute("INSERT OR REPLACE INTO mandates(mandate_id,org_id,agent_id,payload,hash,created_at) VALUES(?,?,?,?,?,?)",
                        (mnd["mandate_id"],oid,agent_id,canonical_json(mnd),mnd["hash"],now_iso()))
                    audit(conn,ctx["user"]["id"],"mandate_created",{"mandate_id":mnd["mandate_id"]},oid); conn.commit()
                    return self.send_json(201,mnd)
                if path=="/v1/mandates/verify":
                    mnd=body.get("mandate")
                    if not isinstance(mnd,dict) and body.get("mandate_id"):
                        row=conn.execute("SELECT payload,org_id FROM mandates WHERE mandate_id=?",(str(body["mandate_id"])[:128],)).fetchone()
                        if not row or row["org_id"] not in (None,oid):
                            return self.send_json(404,{"error":"mandate_not_found"})
                        mnd=json.loads(row["payload"])
                    if not isinstance(mnd,dict):
                        return self.send_json(400,{"error":"mandate object or mandate_id required"})
                    cp_trust=body.get("counterparty_trust")
                    if cp_trust is None and body.get("counterparty_id"):
                        cp_trust=trust_score(conn,str(body["counterparty_id"])[:128])["trust_score"]
                    valid,violations=trustcore.verify_mandate(mnd,body.get("amount"),body.get("category"),cp_trust)
                    audit(conn,ctx["user"]["id"],"mandate_verified",{"valid":valid},oid); conn.commit()
                    return self.send_json(200,{"valid":valid,"violations":violations,
                        "mandate_id":mnd.get("mandate_id"),"verified_at":now_iso()})
                if path=="/v1/receipts/chain/verify":
                    result=trustcore.verify_chain(body.get("receipts"))
                    audit(conn,ctx["user"]["id"],"receipt_chain_verified",{"valid":result["valid"],"length":result["length"]},oid); conn.commit()
                    return self.send_json(200,result)
                if path=="/v1/evaluators":
                    eid=str(body.get("evaluator_id","")).strip()[:128]
                    stake=body.get("stake",0)
                    if not eid or not is_number(stake) or stake<0:
                        return self.send_json(400,{"error":"evaluator_id and non-negative stake required"})
                    existing=conn.execute("SELECT org_id FROM evaluators WHERE evaluator_id=?",(eid,)).fetchone()
                    if existing and existing["org_id"] not in (None,oid):
                        return self.send_json(409,{"error":"evaluator_owned_by_another_org"})
                    conn.execute("INSERT INTO evaluators(evaluator_id,org_id,name,stake,created_at) VALUES(?,?,?,?,?) "
                                 "ON CONFLICT(evaluator_id) DO UPDATE SET name=excluded.name,stake=excluded.stake,org_id=excluded.org_id",
                        (eid,oid,str(body.get("name",""))[:120],stake,now_iso()))
                    audit(conn,ctx["user"]["id"],"evaluator_registered",{"evaluator_id":eid},oid); conn.commit()
                    return self.send_json(201,{"evaluator_id":eid,"name":str(body.get("name",""))[:120],"stake":stake,
                        "note":"Stake is recorded for scoring weight only; no real funds are held."})
                if path=="/v1/evaluators/score":
                    result,error=trustcore.evaluator_score(body.get("votes"))
                    if error: return self.send_json(400,{"error":error})
                    audit(conn,ctx["user"]["id"],"evaluator_scored",{"decision":result["decision"]},oid); conn.commit()
                    return self.send_json(200,result)
                if path=="/v1/guarantee/quote":
                    ts=body.get("trust_score"); ev=body.get("evidence_events",0)
                    if ts is None and body.get("counterparty_id"):
                        t=trust_score(conn,str(body["counterparty_id"])[:128])
                        ts,ev=t["trust_score"],t["evidence_events"]
                    if ts is not None and (not is_number(ts) or ts<0 or ts>100):
                        return self.send_json(400,{"error":"trust_score must be 0-100 or null"})
                    result,error=trustcore.guarantee_quote(body.get("amount"),ts,
                        str(body.get("category","other")),ev if is_number(ev) else 0)
                    if error: return self.send_json(400,{"error":error})
                    audit(conn,ctx["user"]["id"],"guarantee_quoted",{"eligibility":result["eligibility"]},oid); conn.commit()
                    return self.send_json(200,result)
                if path=="/v1/webhooks":
                    url=str(body.get("url",""))[:500]
                    if not (url.startswith("mock://") or url_is_public_https(url)):
                        return self.send_json(400,{"error":"webhook url must be a public https:// URL"})
                    plan_name,plan=ctx_plan(ctx)
                    count=conn.execute("SELECT COUNT(*) c FROM webhooks WHERE org_id=? AND active=1",(oid,)).fetchone()["c"]
                    if count>=plan["webhooks"]:
                        return self.send_json(402,{"error":f"webhook limit {plan['webhooks']} on {plan_name} plan"})
                    secret="whsec_"+secrets.token_urlsafe(24)
                    cur=conn.execute("INSERT INTO webhooks(user_id,org_id,url,secret,events,created_at) VALUES(?,?,?,?,?,?)",
                        (ctx["user"]["id"],oid,url,secret,canonical_json(body.get("events") or []),now_iso()))
                    onboarding_mark(conn,oid,"connect_webhook")
                    audit(conn,ctx["user"]["id"],"webhook_created",{"id":cur.lastrowid},oid); conn.commit()
                    return self.send_json(201,{"id":cur.lastrowid,"secret":secret,
                        "note":"Verify X-Mithaq-Signature HMAC-SHA256."})
            return self.send_json(404,{"error":"not_found","path":path})
        finally: conn.close()
    def _invoice(self,conn,org_id,plan,status):
        conn.execute("INSERT INTO invoices(org_id,plan,amount_usd,status,period,created_at) VALUES(?,?,?,?,?,?)",
            (org_id,plan,PLANS[plan]["price_usd"],status,
             datetime.now(timezone.utc).strftime("%Y-%m"),now_iso()))
    def _meter(self,conn,ctx,path):
        conn.execute("INSERT INTO usage(user_id,org_id,endpoint,created_at,month) VALUES(?,?,?,?,?)",
            (ctx["user"]["id"],ctx["org"]["id"] if ctx.get("org") else None,path,now_iso(),
             datetime.now(timezone.utc).strftime("%Y-%m")))
    def _session(self,conn,uid,code,payload):
        token=secrets.token_urlsafe(32)
        conn.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",
                     (sha256_hex(token),uid,time.time()+30*86400))
        conn.commit()
        secure="; Secure" if PUBLIC_URL.startswith("https://") else ""
        return self.send_json(code,payload,{
          "Set-Cookie":f"mv_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure}"})

def main():
    init_db()
    threading.Thread(target=_background_worker,daemon=True,name="mv-worker").start()
    server=ThreadingHTTPServer(("0.0.0.0",PORT),Handler)
    server.daemon_threads=True
    print(f"Mithaq Verify SaaS v{VERSION} on http://0.0.0.0:{PORT} "
          f"(db={DB_BACKEND}, billing={'stripe' if STRIPE_SECRET_KEY else 'mock'})")
    server.serve_forever()
if __name__=="__main__":
    main()
