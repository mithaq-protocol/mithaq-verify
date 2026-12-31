"""Mithaq Verify v4 trust core: passports, mandates, receipt chains,
evaluator scoring, guarantee pricing. Pure stdlib, evidence-honest.
Guarantee quotes are pricing estimates only — not insurance, no coverage
is sold or promised until a licensed partner exists."""
import hashlib, hmac, json, math
from datetime import datetime, timezone

def canonical(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
def sha(o): return hashlib.sha256(canonical(o).encode()).hexdigest()
def is_num(v): return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)

def passport_hash(p):
    core = {k: p.get(k) for k in ("agent_id","owner_id","name","capabilities","model","endpoint","created_at")}
    return sha(core)

def mandate_hash(m):
    core = {k: m.get(k) for k in ("mandate_id","agent_id","owner_id","max_amount","currency",
            "allowed_categories","min_counterparty_trust","expires_at","approval_threshold")}
    return sha(core)

def verify_mandate(mandate, amount, category=None, counterparty_trust=None, now=None):
    """Return (valid, violations list)."""
    v = []
    if not isinstance(mandate, dict): return False, [{"code":"mandate_not_object"}]
    if not is_num(amount) or amount < 0: return False, [{"code":"invalid_amount"}]
    claimed = mandate.get("hash")
    if claimed and not hmac.compare_digest(str(claimed), mandate_hash(mandate)):
        v.append({"code":"mandate_hash_mismatch","detail":"Mandate contents were altered after signing"})
    if is_num(mandate.get("max_amount")) and amount > mandate["max_amount"]:
        v.append({"code":"amount_exceeds_mandate","detail":f"{amount} > {mandate['max_amount']}"})
    exp = mandate.get("expires_at")
    if exp:
        try:
            dt = datetime.fromisoformat(str(exp).replace("Z","+00:00"))
            if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
            if dt < (now or datetime.now(timezone.utc)):
                v.append({"code":"mandate_expired"})
        except ValueError:
            v.append({"code":"mandate_expiry_invalid"})
    allowed = mandate.get("allowed_categories")
    if isinstance(allowed, list) and allowed and category and category not in allowed:
        v.append({"code":"category_not_allowed","detail":str(category)})
    floor = mandate.get("min_counterparty_trust")
    if is_num(floor) and (counterparty_trust is None or counterparty_trust < floor):
        v.append({"code":"below_trust_floor","detail":f"requires >= {floor}"})
    needs_approval = is_num(mandate.get("approval_threshold")) and amount >= mandate["approval_threshold"]
    return (not v), v + ([{"code":"owner_approval_required","detail":"Amount at/above approval threshold"}] if needs_approval and not v else [])

def verify_chain(receipts):
    """Receipts: [{payload, hash, prev_hash}]. Genesis prev_hash null/'0'*64."""
    if not isinstance(receipts, list) or not receipts:
        return {"valid": False, "length": 0, "errors": [{"index": None, "code": "empty_chain"}]}
    errors = []; prev = None
    for i, r in enumerate(receipts):
        if not isinstance(r, dict) or "payload" not in r:
            errors.append({"index": i, "code": "malformed_receipt"}); continue
        computed = sha(r["payload"])
        if not r.get("hash") or not hmac.compare_digest(str(r["hash"]), computed):
            errors.append({"index": i, "code": "hash_mismatch"})
        expected_prev = prev if i else None
        got = r.get("prev_hash")
        if i == 0:
            if got not in (None, "", "0"*64):
                errors.append({"index": i, "code": "genesis_prev_not_null"})
        elif got != expected_prev:
            errors.append({"index": i, "code": "chain_break","detail":"prev_hash does not match previous receipt hash"})
        prev = r.get("hash") or computed
    return {"valid": not errors, "length": len(receipts), "errors": errors,
            "head_hash": prev,
            "note": "Chain integrity proves ordering and non-alteration of payloads; it does not prove real-world delivery."}

def evaluator_score(votes):
    """votes: [{evaluator_id, verdict: approve|reject, weight?, stake?}]"""
    if not isinstance(votes, list) or not votes:
        return None, "votes list required"
    seen = set(); approve = reject = 0.0; detail = []
    for v in votes:
        if not isinstance(v, dict): return None, "each vote must be an object"
        eid = str(v.get("evaluator_id","")).strip()
        verdict = v.get("verdict")
        if not eid or verdict not in ("approve","reject"):
            return None, "evaluator_id and verdict approve|reject required"
        if eid in seen: return None, f"duplicate evaluator {eid}"
        seen.add(eid)
        w = v.get("weight", 1.0)
        if not is_num(w) or w <= 0 or w > 100: return None, "weight must be in (0,100]"
        stake = v.get("stake", 0)
        if not is_num(stake) or stake < 0: return None, "stake must be >= 0"
        eff = w * (1 + min(stake, 10000) / 10000)  # stake boosts at most 2x
        if verdict == "approve": approve += eff
        else: reject += eff
        detail.append({"evaluator_id": eid, "verdict": verdict, "effective_weight": round(eff,4)})
    total = approve + reject
    pct = round(100 * approve / total, 1) if total else 0
    decision = "approve" if pct >= 66.7 else "reject" if pct <= 33.3 else "contested"
    return {"decision": decision, "approve_pct": pct, "approve_weight": round(approve,4),
            "reject_weight": round(reject,4), "evaluators": len(seen), "votes": detail,
            "quorum_met": len(seen) >= 3,
            "note": "Weighted evaluator consensus; quorum is 3 evaluators. Contested outcomes need human/owner review."}, None

CATEGORY_RISK = {"digital_goods":1.0,"software":0.8,"services":1.2,"physical_goods":1.5,
                 "financial":2.0,"crypto":2.2,"data":1.4,"other":1.3}
def guarantee_quote(amount, trust_score=None, category="other", evidence_events=0):
    if not is_num(amount) or amount <= 0 or amount > 1e9:
        return None, "amount must be a positive number"
    cat = category if category in CATEGORY_RISK else "other"
    base_bps = 150  # 1.5% escrow/guarantee baseline
    if trust_score is None:
        trust_bps, eligibility = 400, "review_required"
        reason = "No evidence-based trust score yet; highest premium band and manual review."
    elif trust_score >= 90: trust_bps, eligibility, reason = 25, "eligible", "High proven trust."
    elif trust_score >= 80: trust_bps, eligibility, reason = 60, "eligible", "Good proven trust."
    elif trust_score >= 55: trust_bps, eligibility, reason = 150, "eligible", "Medium trust."
    elif trust_score >= 35: trust_bps, eligibility, reason = 350, "review_required", "Low trust; manual review."
    else: trust_bps, eligibility, reason = 800, "not_eligible", "Critical trust score; guarantee declined."
    if evidence_events and evidence_events < 3 and eligibility == "eligible":
        eligibility = "review_required"; reason += " Thin evidence history."
    premium_bps = round((base_bps + trust_bps) * CATEGORY_RISK[cat])
    premium = round(amount * premium_bps / 10000, 2)
    cap = round(amount * (0.95 if eligibility=="eligible" else 0.5), 2)
    return {"amount": amount, "category": cat, "trust_score": trust_score,
            "premium_bps": premium_bps, "premium": premium,
            "premium_pct": round(premium_bps/100, 2),
            "coverage_cap": cap, "eligibility": eligibility, "reason": reason,
            "disclaimer": "Pricing estimate only. This is not insurance and no coverage is sold or promised; a licensed guarantee/insurance partner is required before any real coverage."}, None
