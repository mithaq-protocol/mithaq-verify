// Mithaq Verify SDK (JavaScript, zero dependencies, Node 18+ / browsers)
// const mv = new MithaqVerify({ apiKey: process.env.MITHAQ_KEY, baseUrl: "https://verify.example.com" });
// const r = await mv.riskCheck({ agent_id: "a", counterparty_id: "b", amount: 250,
//   mandate: { max_amount: 500, min_counterparty_trust: 55 } });
// if (r.decision === "block") throw new Error("Blocked: " + r.reasons.map(x => x.code).join(","));

export class MithaqVerify {
  constructor({ apiKey, baseUrl = "" } = {}) {
    if (!apiKey) throw new Error("MithaqVerify: apiKey is required");
    this.apiKey = apiKey;
    this.baseUrl = baseUrl.replace(/\/$/, "");
  }
  async _call(method, path, body) {
    const res = await fetch(this.baseUrl + path, {
      method,
      headers: { "Content-Type": "application/json",
                 "Authorization": `Bearer ${this.apiKey}` },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`Mithaq Verify ${res.status}: ${data.error || "error"}`);
    return data;
  }
  riskCheck({ agent_id, counterparty_id, amount, currency = "USD", mandate, category }) {
    return this._call("POST", "/v1/risk-check",
      { agent_id, counterparty_id, amount, currency, mandate, category });
  }
  verifyReceipt(receipt) { return this._call("POST", "/v1/verify-receipt", { receipt }); }
  trustScore(agentId) {
    return this._call("GET", `/v1/agents/${encodeURIComponent(agentId)}/trust-score`);
  }
  registerAgent(id, opts = {}) { return this._call("POST", "/v1/agents", { id, ...opts }); }
  recordEvidence(agentId, kind, details = {}) {
    return this._call("POST", `/v1/agents/${encodeURIComponent(agentId)}/evidence`,
      { kind, details });
  }
  issueReceipt(payload) { return this._call("POST", "/v1/receipts", { payload }); }
  createWebhook(url, events = ["risk_check.completed"]) {
    return this._call("POST", "/v1/webhooks", { url, events });
  }
  // SaaS v2/v3 (scoped key: read for GETs, write for POSTs)
  analytics(days = 30) { return this._call("GET", `/v1/analytics?days=${days}`); }
  cases(status = "open") { return this._call("GET", `/v1/cases?status=${status}`); }
  resolveCase(id, action, notes = "") {
    return this._call("POST", `/v1/cases/${id}/resolve`, { action, notes });
  }
  rules() { return this._call("GET", "/v1/rules"); }
  createRule(name, type, config) {
    return this._call("POST", "/v1/rules", { name, type, config });
  }
  usageAnalytics(days = 30) { return this._call("GET", `/v1/analytics/usage?days=${days}`); }
  webhookDeliveries({ status, webhookId, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit });
    if (status) q.set("status", status);
    if (webhookId) q.set("webhook_id", webhookId);
    return this._call("GET", `/v1/webhooks/deliveries?${q}`);
  }
  retryDelivery(id) { return this._call("POST", `/v1/webhooks/deliveries/${id}/retry`, {}); }
}
export default MithaqVerify;
