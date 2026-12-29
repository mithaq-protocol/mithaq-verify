'use strict';
/* Mithaq Verify SaaS v3 frontend. XSS-safe: dynamic data only via textContent/createElement. */
const $ = id => document.getElementById(id);

/* ---------------- i18n ---------------- */
const I18N = {
  en: {
    home:'Home', docs:'Docs', dashboard:'Dashboard', status:'Status', pricing:'Pricing',
    logout:'Log out', login:'Log in', signup:'Sign up', email:'Email', password:'Password',
    dash_title:'Mithaq Verify Dashboard', create_account:'Create account + API key',
    tab_overview:'Overview', tab_cases:'Cases', tab_rules:'Rules', tab_team:'Team',
    tab_keys:'API Keys', tab_integrations:'Integrations', tab_alerts:'Alerts',
    tab_audit:'Audit', tab_billing:'Billing', tab_onboarding:'Onboarding',
    tab_settings:'Settings', tab_test:'Live Test',
    plan:'Plan', usage_month:'Usage this month', checks:'Checks', allow:'Allow',
    review:'Review', block:'Block', avg_risk:'Avg risk', amount_checked:'Amount checked',
    checks_by_day:'Checks by day', decisions:'Decisions', risk_dist:'Risk distribution',
    top_counterparties:'Top counterparties', counterparty:'Counterparty', blocks:'Blocks',
    days:'Days', refresh:'Refresh', export_csv:'Export CSV', export_json:'Export JSON',
    loading:'Loading…', empty:'Nothing here yet.', error_prefix:'Error: ',
    cases_title:'Review queue', case_status:'Status', open:'Open', approved:'Approved',
    rejected:'Rejected', all:'All', agent:'Agent', amount:'Amount', risk:'Risk',
    decision:'Decision', reasons:'Reasons', notes:'Notes', created:'Created',
    approve:'Approve', reject:'Reject', resolve_notes:'Resolution notes (optional)',
    rules_title:'Risk rules', rule_type:'Type', rule_name:'Name', enabled:'Enabled',
    disabled:'Disabled', add_rule:'Add rule', toggle:'Toggle', del:'Delete',
    thresholds:'Thresholds', allowlist:'Allowlist', blocklist:'Blocklist',
    velocity:'Velocity', max_amount:'Max amount', min_trust:'Min trust',
    review_at:'Review at score ≥', block_at:'Block at score ≥',
    ids_list:'IDs (one per line or comma-separated)', max_checks:'Max checks',
    window_minutes:'Window (minutes)', currency:'Currency', min_trust_val:'Minimum trust score',
    config:'Config', actions:'Actions',
    team_title:'Team members', invite:'Invite member', role:'Role', owner:'Owner',
    admin:'Admin', member:'Member', viewer:'Viewer', remove:'Remove', change:'Change',
    invitations:'Pending invitations', invite_sent:'Invitation created — share this accept link:',
    accept_invite:'Accept invitation', invite_token:'Invitation token',
    keys_title:'API keys', keys_note:'Keys are stored hashed and shown only once. Scopes limit what a key can do; rotation issues a new secret.',
    key_name:'Key name', scopes:'Scopes', create_key:'Create key', rotate:'Rotate',
    revoke:'Revoke', prefix:'Prefix', org:'Organization', active:'Active', revoked:'Revoked',
    key_once:'Save it now — shown only once:', copy:'Copy', copied:'Copied',
    integrations_title:'Integrations', recipes:'Recipes', your_configs:'Your configurations',
    provider:'Provider', config_json:'Config (JSON)', save:'Save', steps:'Steps', example:'Example',
    alerts_title:'Alerts', channel:'Channel', target:'Target (URL / chat id / email)',
    events:'Events', add_alert:'Add alert', alert_events:'Recent alert events',
    audit_title:'Audit log', action:'Action', details:'Details', by:'By',
    billing_title:'Billing', upgrade:'Upgrade', subscribe:'Subscribe via Stripe',
    portal:'Billing portal', invoices:'Invoices', invoice:'Invoice', total:'Total',
    onboarding_title:'Getting started', onboarding_sub:'Complete these steps to go live.',
    settings_title:'Settings', current_org:'Current organization', switch_org:'Switch organization',
    create_org:'Create organization', org_name:'Organization name', language:'Language',
    theme:'Theme', dark:'Dark', light:'Light', account:'Account', billing_status:'Billing status',
    billing_mode:'Billing mode', mock_note:'mock mode — no real charge',
    test_title:'Live risk-check test', test_key:'API key', test_cp:'counterparty_id',
    test_amount:'Amount', test_agent:'agent_id', run_check:'Run check',
    hero_badge:'The trust layer for the agent economy',
    hero_h1:'Before your agent pays, ask Mithaq: is the counterparty trustworthy?',
    hero_p:'One API risk check returns a clear decision — allow, review, or block — built on real deal and dispute evidence, your own rules, and mandate limits, not promises.',
    hero_cta:'Start free — 100 checks/month', hero_docs:'API Docs',
    f_risk:'Risk Check', f_risk_p:'Agent identity + mandate limits + counterparty + amount → risk score, decision, clear reasons.',
    f_trust:'Trust Score', f_trust_p:'Evidence-only trust score: completed/failed deals and disputes. Without enough evidence the score is null — we never invent numbers.',
    f_cases:'Review Queue', f_cases_p:'Borderline checks land in a human review queue. Approve or reject with notes, fully audited.',
    f_rules:'Your Rules', f_rules_p:'Thresholds, allow/block lists, velocity caps, max amount and minimum trust — enforced on every check.',
    f_team:'Teams & Organizations', f_team_p:'Invite teammates with roles, switch organizations, scope API keys per org and rotate them safely.',
    f_alerts:'Alerts & Integrations', f_alerts_p:'Webhook, Telegram and email alerts on risky decisions, plus ready-made integration recipes.',
    f_analytics:'Analytics & Export', f_analytics_p:'Decision analytics, risk distribution, top counterparties, audit log and CSV/JSON export.',
    f_receipt:'Verify Receipt', f_receipt_p:'Verify hash-signed receipt integrity before accepting delivery or releasing payment.',
    try_h:'Try it in one call', honest_h:'Our honesty is the product',
    honest_p:'Mithaq is at launch stage: no claimed customers or revenue. The MithaqEscrowV3 contract is proven on Ethereum Sepolia testnet only (not real money), and an external audit is required before any mainnet launch. Billing is currently in explicit mock mode until company formation and Stripe connection complete — nothing will be charged without clear notice.',
    footer_note:'Mithaq Verify · Trust infrastructure for the agent economy',
    status_title:'Service status', last_updated:'Last updated', uptime:'Uptime',
    version:'Version', database:'Database', checks_total:'Total checks', orgs:'Organizations',
    operational:'Operational', unreachable:'Unreachable',
    admin_title:'Admin', admin_token:'Admin token', load:'Load', stats:'Statistics',
    set_plan:'Set plan', admin_note:'Token is kept in sessionStorage only and sent as X-Admin-Token.',
    docs_title:'API Documentation',
    remaining:'remaining this month', of:'/', saved:'Saved', done:'Done',
    step_create_key:'Create an API key', step_first_check:'Run your first risk check',
    step_add_rule:'Add a risk rule', step_invite_team:'Invite a teammate',
    step_setup_alert:'Set up an alert', step_add_webhook:'Add a webhook / integration',
    step_upgrade:'Choose a plan', step_verify_receipt:'Verify a receipt',
    confirm_remove:'Remove this member?', confirm_revoke:'Revoke this key?',
    confirm_delete:'Delete this rule?', confirm_rotate:'Rotate this key? The old secret stops working.',
    invalid_json:'Invalid JSON config', accepted:'Invitation accepted',
    org_created:'Organization created', switched:'Organization switched',
    analyst:'Analyst', category_cap:'Category cap', counterparty_list:'Counterparty list',
    category:'Category', max_daily:'Max daily total', mode:'Mode (allow/block)',
    action_review:'Action (block/review)', distinct_cp:'Max distinct counterparties/day',
    usage_by_day:'Metered usage by day', by_category:'Checks by category',
    webhook_deliveries:'Webhook delivery log',
    webhook_deliveries_p:'Failed deliveries retry automatically with exponential backoff; every attempt is logged here.',
    attempts:'Attempts', next_retry:'Next retry', retry:'Retry now',
    components:'Components', history_90d:'Last 90 days (self-recorded heartbeats)',
    live_checking:'Checking live status…', live_ok:'All systems operational',
    step_create_org:'Create your organization', step_set_rule:'Add a risk rule',
    step_connect_webhook:'Connect a webhook', step_choose_plan:'Choose a plan',
    v3_h:'New in v3',
    v3_rules:'Risk rules v2', v3_rules_p:'Category caps (single/daily/monthly), counterparty allow/block lists with expiry and wildcards, velocity windows and distinct-counterparty caps — with block or review actions.',
    v3_hooks:'Webhook retries', v3_hooks_p:'Failed webhook deliveries retry with exponential backoff and a full delivery log you can inspect and re-drive manually.',
    v3_usage:'Usage analytics', v3_usage_p:'Chart-ready daily usage, category and endpoint breakdowns, and honest quota projection against your plan.',
    v3_scopes:'Scoped keys, enforced', v3_scopes_p:'read / check / write / admin scopes are enforced on every endpoint, and every denial is audit-logged.',
    faq_h:'FAQ',
    faq1_q:'What if a counterparty has no history?',
    faq1_p:'Its trust score is null (insufficient evidence) — we never invent a number. The check still returns a decision with clear reasons, usually review.',
    faq2_q:'Are you charging real money today?',
    faq2_p:'No. Billing is in explicit mock mode until company formation and Stripe connection complete. Nothing is charged without clear notice.',
    faq3_q:'Can I limit what an API key can do?',
    faq3_p:'Yes: read, check, write and admin scopes, enforced server-side on every endpoint. A check-only key cannot read your data, invite members, or touch billing.'
  },
  ar: {
    home:'الرئيسية', docs:'المستندات', dashboard:'لوحة التحكم', status:'الحالة', pricing:'الأسعار',
    logout:'تسجيل خروج', login:'تسجيل دخول', signup:'حساب جديد', email:'البريد الإلكتروني', password:'كلمة السر',
    dash_title:'لوحة تحكم Mithaq Verify', create_account:'إنشاء حساب + مفتاح API',
    tab_overview:'نظرة عامة', tab_cases:'حالات المراجعة', tab_rules:'القواعد', tab_team:'الفريق',
    tab_keys:'مفاتيح API', tab_integrations:'التكاملات', tab_alerts:'التنبيهات',
    tab_audit:'سجل التدقيق', tab_billing:'الفوترة', tab_onboarding:'البدء',
    tab_settings:'الإعدادات', tab_test:'تجربة حية',
    plan:'الخطة', usage_month:'الاستخدام هذا الشهر', checks:'الفحوصات', allow:'سماح',
    review:'مراجعة', block:'حظر', avg_risk:'متوسط المخاطر', amount_checked:'المبلغ المفحوص',
    checks_by_day:'الفحوصات يومياً', decisions:'القرارات', risk_dist:'توزيع المخاطر',
    top_counterparties:'أبرز الأطراف المقابلة', counterparty:'الطرف المقابل', blocks:'الحظر',
    days:'الأيام', refresh:'تحديث', export_csv:'تصدير CSV', export_json:'تصدير JSON',
    loading:'جارٍ التحميل…', empty:'لا شيء هنا بعد.', error_prefix:'خطأ: ',
    cases_title:'قائمة المراجعة البشرية', case_status:'الحالة', open:'مفتوحة', approved:'مقبولة',
    rejected:'مرفوضة', all:'الكل', agent:'الوكيل', amount:'المبلغ', risk:'المخاطر',
    decision:'القرار', reasons:'الأسباب', notes:'ملاحظات', created:'أُنشئت',
    approve:'قبول', reject:'رفض', resolve_notes:'ملاحظات القرار (اختياري)',
    rules_title:'قواعد المخاطر', rule_type:'النوع', rule_name:'الاسم', enabled:'مفعّلة',
    disabled:'معطّلة', add_rule:'إضافة قاعدة', toggle:'تبديل', del:'حذف',
    thresholds:'العتبات', allowlist:'قائمة السماح', blocklist:'قائمة الحظر',
    velocity:'السرعة/التكرار', max_amount:'الحد الأقصى للمبلغ', min_trust:'الحد الأدنى للثقة',
    review_at:'مراجعة عند درجة ≥', block_at:'حظر عند درجة ≥',
    ids_list:'المعرّفات (واحد في كل سطر أو مفصولة بفواصل)', max_checks:'أقصى عدد فحوصات',
    window_minutes:'النافذة (دقائق)', currency:'العملة', min_trust_val:'أدنى درجة ثقة',
    config:'الإعدادات', actions:'إجراءات',
    team_title:'أعضاء الفريق', invite:'دعوة عضو', role:'الدور', owner:'مالك',
    admin:'مدير', member:'عضو', viewer:'مشاهد', remove:'إزالة', change:'تغيير',
    invitations:'الدعوات المعلّقة', invite_sent:'أُنشئت الدعوة — شارك رابط القبول:',
    accept_invite:'قبول دعوة', invite_token:'رمز الدعوة',
    keys_title:'مفاتيح API', keys_note:'المفاتيح مخزنة مهشّرة وتظهر مرة واحدة فقط. النطاقات (scopes) تحدّ صلاحيات المفتاح، والتدوير يصدر سراً جديداً.',
    key_name:'اسم المفتاح', scopes:'النطاقات', create_key:'إنشاء مفتاح', rotate:'تدوير',
    revoke:'إلغاء', prefix:'البادئة', org:'المنظمة', active:'فعّال', revoked:'ملغي',
    key_once:'احفظه الآن — يظهر مرة واحدة فقط:', copy:'نسخ', copied:'تم النسخ',
    integrations_title:'التكاملات', recipes:'وصفات جاهزة', your_configs:'إعداداتك',
    provider:'المزوّد', config_json:'الإعدادات (JSON)', save:'حفظ', steps:'الخطوات', example:'مثال',
    alerts_title:'التنبيهات', channel:'القناة', target:'الهدف (رابط / معرّف محادثة / بريد)',
    events:'الأحداث', add_alert:'إضافة تنبيه', alert_events:'أحداث تنبيه حديثة',
    audit_title:'سجل التدقيق', action:'الإجراء', details:'التفاصيل', by:'بواسطة',
    billing_title:'الفوترة', upgrade:'الترقية', subscribe:'اشترك عبر Stripe',
    portal:'بوابة الفوترة', invoices:'الفواتير', invoice:'فاتورة', total:'الإجمالي',
    onboarding_title:'البدء خطوة بخطوة', onboarding_sub:'أكمل هذه الخطوات للإطلاق.',
    settings_title:'الإعدادات', current_org:'المنظمة الحالية', switch_org:'تبديل المنظمة',
    create_org:'إنشاء منظمة', org_name:'اسم المنظمة', language:'اللغة',
    theme:'المظهر', dark:'داكن', light:'فاتح', account:'الحساب', billing_status:'حالة الفوترة',
    billing_mode:'وضع الفوترة', mock_note:'وضع تجريبي — لا خصم حقيقي',
    test_title:'تجربة فحص مخاطر حية', test_key:'مفتاح API', test_cp:'counterparty_id',
    test_amount:'المبلغ', test_agent:'agent_id', run_check:'افحص الآن',
    hero_badge:'طبقة الثقة لاقتصاد الوكلاء',
    hero_h1:'قبل ما وكيلك يدفع، اسأل ميثاق: هل الطرف الثاني جدير بالثقة؟',
    hero_p:'فحص مخاطر واحد عبر API يعطيك قراراً واضحاً: سماح، مراجعة، أو حظر — مبنياً على أدلة الصفقات والنزاعات الحقيقية وقواعدك الخاصة وحدود التفويض، لا على وعود.',
    hero_cta:'ابدأ مجاناً — 100 فحص/شهر', hero_docs:'مستندات API',
    f_risk:'فحص المخاطر', f_risk_p:'هوية الوكيل + حدود التفويض + الطرف المقابل + المبلغ ← درجة مخاطر وقرار وأسباب واضحة.',
    f_trust:'درجة الثقة', f_trust_p:'درجة ثقة من الأدلة فقط: صفقات مكتملة وفاشلة ونزاعات. بلا أدلة كافية الدرجة فارغة — لا نخترع أرقاماً.',
    f_cases:'قائمة المراجعة', f_cases_p:'الفحوصات الحدّية تصل لقائمة مراجعة بشرية. اقبل أو ارفض مع ملاحظات، وكل شيء موثّق.',
    f_rules:'قواعدك أنت', f_rules_p:'عتبات، قوائم سماح/حظر، حدود تكرار، حد أقصى للمبلغ وحد أدنى للثقة — تُطبّق على كل فحص.',
    f_team:'الفرق والمنظمات', f_team_p:'ادعُ زملاءك بأدوار محددة، بدّل بين المنظمات، حدّد نطاقات مفاتيح API لكل منظمة ودوّرها بأمان.',
    f_alerts:'تنبيهات وتكاملات', f_alerts_p:'تنبيهات Webhook وTelegram وبريد عند القرارات الخطرة، ووصفات تكامل جاهزة.',
    f_analytics:'تحليلات وتصدير', f_analytics_p:'تحليلات القرارات وتوزيع المخاطر وأبرز الأطراف وسجل تدقيق وتصدير CSV/JSON.',
    f_receipt:'التحقق من الإيصالات', f_receipt_p:'تحقق من سلامة الإيصالات الموقعة بالهاش قبل اعتماد أي تسليم أو دفع.',
    try_h:'جرّبه في سطر واحد', honest_h:'صدقنا هو منتجنا',
    honest_p:'ميثاق في مرحلة الإطلاق: لا عملاء ولا إيرادات مدّعاة. عقد الضمان MithaqEscrowV3 مثبت على شبكة Ethereum Sepolia التجريبية فقط (ليس مالاً حقيقياً)، والتدقيق الخارجي شرط قبل أي إطلاق على الشبكة الرئيسية. الفوترة حالياً بوضع تجريبي Mock حتى اكتمال تأسيس الشركة وربط Stripe — لن يُخصم منك شيء دون إعلان واضح.',
    footer_note:'Mithaq Verify · بنية الثقة لاقتصاد الوكلاء',
    status_title:'حالة الخدمة', last_updated:'آخر تحديث', uptime:'مدة التشغيل',
    version:'الإصدار', database:'قاعدة البيانات', checks_total:'إجمالي الفحوصات', orgs:'المنظمات',
    operational:'تعمل', unreachable:'لا يمكن الوصول',
    admin_title:'الإدارة', admin_token:'رمز الإدارة', load:'تحميل', stats:'الإحصائيات',
    set_plan:'تعيين الخطة', admin_note:'الرمز يُحفظ في sessionStorage فقط ويُرسل في ترويسة X-Admin-Token.',
    docs_title:'مستندات API',
    remaining:'متبقٍ هذا الشهر', of:'/', saved:'تم الحفظ', done:'تم',
    step_create_key:'أنشئ مفتاح API', step_first_check:'شغّل أول فحص مخاطر',
    step_add_rule:'أضف قاعدة مخاطر', step_invite_team:'ادعُ زميلاً للفريق',
    step_setup_alert:'فعّل تنبيهاً', step_add_webhook:'أضف Webhook / تكاملاً',
    step_upgrade:'اختر خطة', step_verify_receipt:'تحقق من إيصال',
    confirm_remove:'إزالة هذا العضو؟', confirm_revoke:'إلغاء هذا المفتاح؟',
    confirm_delete:'حذف هذه القاعدة؟', confirm_rotate:'تدوير هذا المفتاح؟ السر القديم سيتوقف.',
    invalid_json:'إعدادات JSON غير صالحة', accepted:'تم قبول الدعوة',
    org_created:'أُنشئت المنظمة', switched:'تم تبديل المنظمة',
    analyst:'محلّل', category_cap:'سقف فئة', counterparty_list:'قائمة أطراف',
    category:'الفئة', max_daily:'أقصى مجموع يومي', mode:'الوضع (allow/block)',
    action_review:'الإجراء (block/review)', distinct_cp:'أقصى أطراف مختلفة/يوم',
    usage_by_day:'الاستخدام المحسوب يومياً', by_category:'الفحوصات حسب الفئة',
    webhook_deliveries:'سجل تسليم Webhooks',
    webhook_deliveries_p:'التسليمات الفاشلة تُعاد تلقائياً بتراجع أسي، وكل محاولة مسجلة هنا.',
    attempts:'المحاولات', next_retry:'الإعادة التالية', retry:'أعد الآن',
    components:'المكوّنات', history_90d:'آخر 90 يوماً (نبضات مسجلة ذاتياً)',
    live_checking:'جارٍ فحص الحالة الحية…', live_ok:'كل الأنظمة تعمل',
    step_create_org:'أنشئ منظمتك', step_set_rule:'أضف قاعدة مخاطر',
    step_connect_webhook:'اربط Webhook', step_choose_plan:'اختر خطة',
    v3_h:'الجديد في v3',
    v3_rules:'قواعد مخاطر v2', v3_rules_p:'أسقف فئات (مفرد/يومي/شهري)، قوائم سماح/حظر بانتهاء وأنماط، نوافذ سرعة وحدود أطراف مختلفة — بإجراء حظر أو مراجعة.',
    v3_hooks:'إعادة Webhooks', v3_hooks_p:'التسليمات الفاشلة تُعاد بتراجع أسي مع سجل تسليم كامل يمكنك فحصه وإعادة تشغيله يدوياً.',
    v3_usage:'تحليلات الاستخدام', v3_usage_p:'استخدام يومي جاهز للرسوم، تفصيل حسب الفئة ونقطة النهاية، وتوقع صادق لحصة خطتك.',
    v3_scopes:'مفاتيح بنطاقات مفروضة', v3_scopes_p:'نطاقات read / check / write / admin مفروضة على كل نقطة نهاية، وكل رفض مسجل في التدقيق.',
    faq_h:'أسئلة شائعة',
    faq1_q:'ماذا لو لم يكن للطرف المقابل أي سجل؟',
    faq1_p:'درجة ثقته فارغة (أدلة غير كافية) — لا نخترع رقماً أبداً. الفحص يعطي قراراً بأسباب واضحة، غالباً مراجعة.',
    faq2_q:'هل تخصمون مالاً حقيقياً اليوم؟',
    faq2_p:'لا. الفوترة بوضع تجريبي Mock صريح حتى اكتمال تأسيس الشركة وربط Stripe. لا خصم دون إعلان واضح.',
    faq3_q:'هل أستطيع تحديد صلاحيات مفتاح API؟',
    faq3_p:'نعم: نطاقات read وcheck وwrite وadmin مفروضة خادمياً على كل نقطة نهاية. مفتاح check فقط لا يقرأ بياناتك ولا يدعو أعضاء ولا يلمس الفوترة.'
  }
};
let LANG = localStorage.getItem('mv_lang') ||
  (location.pathname.indexOf('docs') !== -1 ? 'en' : 'ar');
if (!I18N[LANG]) LANG = 'ar';
const t = k => (I18N[LANG] && I18N[LANG][k]) || I18N.en[k] || k;

function applyI18n() {
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
  const lb = $('langBtn'); if (lb) lb.textContent = LANG === 'ar' ? 'EN' : 'عربي';
}
function toggleLang() {
  LANG = LANG === 'ar' ? 'en' : 'ar';
  localStorage.setItem('mv_lang', LANG);
  applyI18n();
  if (window.__mvMe) renderAll();          // re-render dynamic dashboard text
  if (window.__mvStatus) renderStatus(window.__mvStatus);
}

/* ---------------- theme ---------------- */
function applyTheme() {
  const th = localStorage.getItem('mv_theme') ||
    (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = th;
  const b = $('themeBtn'); if (b) b.textContent = th === 'dark' ? '☀' : '☾';
}
function toggleTheme() {
  const cur = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('mv_theme', cur);
  applyTheme();
  if (window.__mvAnalytics) drawCharts(window.__mvAnalytics);
}

/* ---------------- DOM helpers (XSS-safe) ---------------- */
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function clear(node) { if (node) node.textContent = ''; return node; }
function btn(label, cls, onClick) {
  const b = el('button', 'btn ' + (cls || ''), label);
  b.type = 'button'; b.addEventListener('click', onClick); return b;
}
function chip(text, cls) { return el('span', 'chip ' + (cls || text || ''), text); }
function table(headers, rows) {
  const wrap = el('div', 'table-wrap'), tb = el('table'), thead = el('thead'), tr = el('tr');
  headers.forEach(h => tr.appendChild(el('th', '', h)));
  thead.appendChild(tr); tb.appendChild(thead);
  const body = el('tbody');
  rows.forEach(cells => {
    const r = el('tr');
    cells.forEach(c => {
      const td = el('td');
      if (c instanceof Node) td.appendChild(c);
      else td.textContent = (c === undefined || c === null || c === '') ? '—' : String(c);
      r.appendChild(td);
    });
    body.appendChild(r);
  });
  tb.appendChild(body); wrap.appendChild(tb); return wrap;
}
function emptyBox(container, msg) { clear(container).appendChild(el('div', 'empty', msg || t('empty'))); }
function errBox(container, e) { clear(container).appendChild(el('div', 'empty error', t('error_prefix') + (e.message || e))); }
function toast(msg, isErr) {
  const n = $('toast'); if (!n) return;
  n.textContent = msg; n.className = 'show' + (isErr ? ' err' : '');
  clearTimeout(n._h); n._h = setTimeout(() => { n.className = ''; }, 3600);
}
const fmtDate = s => (s ? String(s).slice(0, 16).replace('T', ' ') : '—');
const fmtNum = n => (n === undefined || n === null || isNaN(+n)) ? '—' : (+n).toLocaleString(LANG === 'ar' ? 'ar' : 'en');
function reasonsText(r) {
  if (!r) return '—';
  if (typeof r === 'string') return r;
  if (Array.isArray(r)) return r.map(x => typeof x === 'string' ? x : (x.code || x.detail || JSON.stringify(x))).join(', ') || '—';
  return JSON.stringify(r);
}
const asArray = (d, key) => Array.isArray(d) ? d : (Array.isArray(d && d[key]) ? d[key] : []);

/* ---------------- API ---------------- */
async function api(path, opts = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  const org = localStorage.getItem('mv_org');
  if (org) headers['X-Org-Id'] = org;
  const r = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || data.message || ('HTTP ' + r.status));
  return data;
}
const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body || {}) });

async function downloadExport(format, type) {
  try {
    const headers = {};
    const org = localStorage.getItem('mv_org');
    if (org) headers['X-Org-Id'] = org;
    const r = await fetch('/v1/export?format=' + encodeURIComponent(format) +
      '&type=' + encodeURIComponent(type), { credentials: 'same-origin', headers });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const blob = await r.blob();
    const a = el('a'); a.href = URL.createObjectURL(blob);
    a.download = 'mithaq-' + type + '.' + format;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}
function exportButtons(type) {
  const row = el('div', 'row');
  row.appendChild(btn(t('export_csv'), 'outline small', () => downloadExport('csv', type)));
  row.appendChild(btn(t('export_json'), 'outline small', () => downloadExport('json', type)));
  return row;
}

/* ---------------- Dashboard ---------------- */
const SCOPES = ['read', 'check', 'write', 'admin'];
const ONBOARDING_STEPS = ['create_org', 'create_key', 'first_check',
  'invite_team', 'set_rule', 'connect_webhook', 'choose_plan'];

function currentOrgId(me) {
  return localStorage.getItem('mv_org') ||
    (me && me.current_org && String(me.current_org.id)) ||
    (me && me.orgs && me.orgs[0] && String(me.orgs[0].id)) || '';
}

async function signup() {
  const msg = clear($('suMsg'));
  try {
    const d = await post('/auth/signup', { email: $('suEmail').value.trim(), password: $('suPass').value });
    msg.appendChild(el('span', 'ok', t('done')));
    if (d.api_key) showNewKey(d.api_key);
    await afterAuth();
  } catch (e) { msg.appendChild(el('span', 'error', e.message)); }
}
async function login() {
  const msg = clear($('liMsg'));
  try {
    await post('/auth/login', { email: $('liEmail').value.trim(), password: $('liPass').value });
    await afterAuth();
  } catch (e) { msg.appendChild(el('span', 'error', e.message)); }
}
async function logout() {
  try { await post('/auth/logout', {}); } catch (e) { /* ignore */ }
  localStorage.removeItem('mv_org'); location.reload();
}
async function afterAuth() {
  const pending = sessionStorage.getItem('mv_invite');
  if (pending) {
    try { await post('/invitations/accept', { token: pending }); toast(t('accepted')); }
    catch (e) { toast(t('error_prefix') + e.message, true); }
    sessionStorage.removeItem('mv_invite');
  }
  await refreshMe();
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(b =>
    b.setAttribute('aria-selected', b.dataset.tab === name ? 'true' : 'false'));
  document.querySelectorAll('.tab-panel').forEach(p =>
    p.classList.toggle('active', p.id === 'panel-' + name));
  const loaders = { overview: loadOverview, cases: loadCases, rules: loadRules,
    team: loadTeam, keys: loadKeys, integrations: loadIntegrations, alerts: loadAlerts,
    audit: loadAudit, billing: loadBilling, onboarding: loadOnboarding, settings: loadSettings };
  if (loaders[name]) loaders[name]();
}

async function refreshMe() {
  const me = await api('/auth/me');
  window.__mvMe = me;
  if ($('authBox')) $('authBox').style.display = 'none';
  if ($('dash')) $('dash').style.display = 'block';
  if ($('logoutBtn')) $('logoutBtn').style.display = 'inline-flex';
  renderAll();
  return me;
}
function renderAll() {
  const me = window.__mvMe; if (!me) return;
  renderOrgSwitcher(me);
  renderAccount(me);
  const active = document.querySelector('.tab[aria-selected="true"]');
  switchTab(active ? active.dataset.tab : 'overview');
}
function renderOrgSwitcher(me) {
  const sel = $('orgSelect'); if (!sel) return;
  clear(sel);
  const orgs = me.orgs && me.orgs.length ? me.orgs :
    (me.current_org ? [me.current_org] : []);
  orgs.forEach(o => {
    const opt = el('option', '', (o.name || ('#' + o.id)) + (o.plan ? ' · ' + o.plan : ''));
    opt.value = String(o.id); sel.appendChild(opt);
  });
  const cur = currentOrgId(me);
  if (cur) { sel.value = cur; localStorage.setItem('mv_org', cur); }
  sel.style.display = orgs.length ? '' : 'none';
}
function renderAccount(me) {
  const box = $('accountInfo'); if (!box) return;
  clear(box);
  const dl = el('dl', 'kv');
  const add = (k, v) => { dl.appendChild(el('dt', '', k)); dl.appendChild(el('dd', '', v == null ? '—' : v)); };
  add(t('email'), me.email);
  add(t('plan'), (me.current_org && me.current_org.plan) || me.plan);
  add(t('current_org'), me.current_org ? (me.current_org.name + ' (' + (me.current_org.role || '') + ')') : '—');
  add(t('billing_status'), me.billing_status);
  add(t('billing_mode'), me.billing_mode + (me.billing_mode === 'mock' ? ' — ' + t('mock_note') : ''));
  if (me.usage) add(t('usage_month'),
    fmtNum(me.usage.checks_this_month) + ' / ' + fmtNum(me.usage.monthly_limit) +
    ' (' + fmtNum(me.usage.remaining) + ' ' + t('remaining') + ')');
  box.appendChild(dl);
  const sBox = $('settingsAccount');
  if (sBox) { clear(sBox); sBox.appendChild(dl.cloneNode(true)); }
  const planEl = $('planName');
  if (planEl) planEl.textContent = (me.current_org && me.current_org.plan) || me.plan || '—';
  const billEl = $('billingInfo');
  if (billEl) billEl.textContent = t('billing_status') + ': ' + (me.billing_status || '—') +
    ' · ' + t('billing_mode') + ': ' + (me.billing_mode || '—') +
    (me.billing_mode === 'mock' ? ' (' + t('mock_note') + ')' : '');
  const usageEl = $('usageStat');
  if (usageEl && me.usage) usageEl.textContent =
    fmtNum(me.usage.checks_this_month) + ' / ' + fmtNum(me.usage.monthly_limit);
}

/* ---- Overview + canvas charts (no libraries) ---- */
async function loadOverview() {
  const days = ($('analyticsDays') && $('analyticsDays').value) || 30;
  try {
    const d = await api('/v1/analytics?days=' + encodeURIComponent(days));
    window.__mvAnalytics = d;
    renderOverview(d);
    try {
      const u = await api('/v1/analytics/usage?days=' + encodeURIComponent(days));
      window.__mvUsage = u; renderUsage(u);
    } catch (e) { /* usage chart is additive; overview already rendered */ }
  } catch (e) {
    const c = $('overviewStats'); if (c) errBox(c, e);
  }
}
function statCard(label, value) {
  const c = el('div', 'card flat');
  c.appendChild(el('div', 'stat-label', label));
  c.appendChild(el('div', 'stat', value));
  return c;
}
function renderOverview(d) {
  const tot = d.totals || {};
  const box = clear($('overviewStats'));
  box.appendChild(statCard(t('checks'), fmtNum(tot.checks)));
  box.appendChild(statCard(t('allow'), fmtNum(tot.allow)));
  box.appendChild(statCard(t('review'), fmtNum(tot.review)));
  box.appendChild(statCard(t('block'), fmtNum(tot.block)));
  box.appendChild(statCard(t('avg_risk'), tot.avg_risk == null ? '—' : (+tot.avg_risk).toFixed(1)));
  box.appendChild(statCard(t('amount_checked'), fmtNum(tot.amount_checked)));
  const top = clear($('topCounterparties'));
  const rows = asArray(d, 'top_counterparties');
  if (!rows.length) emptyBox(top);
  else top.appendChild(table([t('counterparty'), t('checks'), t('blocks'), t('avg_risk')],
    rows.map(r => [r.counterparty_id, fmtNum(r.checks), fmtNum(r.blocks),
      r.avg_risk == null ? '—' : (+r.avg_risk).toFixed(1)])));
  drawCharts(d);
}
function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
function setupCanvas(cv) {
  if (!cv) return null;
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth || 600, h = cv.clientHeight || 260;
  cv.width = w * dpr; cv.height = h * dpr;
  const ctx = cv.getContext('2d'); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  return { ctx, w, h };
}
function drawCharts(d) {
  if (!d) return;
  drawByDay(d); drawDonut(d); drawRiskDist(d);
  if (window.__mvUsage) drawUsage(window.__mvUsage);
}
function renderUsage(u) {
  const cats = clear($('byCategory'));
  if (cats) {
    const rows = asArray(u, 'by_category');
    if (!rows.length) emptyBox(cats);
    else cats.appendChild(table([t('category'), t('checks'), t('blocks'), t('amount')],
      rows.map(r => [r.category, fmtNum(r.checks), fmtNum(r.blocks), fmtNum(r.amount)])));
  }
  const q = u.quota || {}, qEl = $('quotaInfo');
  if (qEl) qEl.textContent = fmtNum(q.used_this_month) + ' / ' + fmtNum(q.monthly_limit) +
    ' (' + (q.pct_used == null ? '—' : q.pct_used + '%') + ') · projected ~' +
    fmtNum(q.projected_month_end);
  drawUsage(u);
}
function drawUsage(u) {
  const s = setupCanvas($('chartUsage')); if (!s) return;
  const { ctx, w, h } = s, rows = asArray(u, 'series');
  ctx.fillStyle = cssVar('--on-surface-variant'); ctx.font = '12px system-ui';
  if (!rows.length) { ctx.fillText(t('empty'), 12, 24); return; }
  const pad = 34, cw = w - pad - 8, ch = h - 44;
  const max = Math.max(1, ...rows.map(r => +r.metered_calls || 0));
  const bw = Math.max(2, cw / rows.length - 3);
  ctx.strokeStyle = cssVar('--outline-variant');
  ctx.beginPath(); ctx.moveTo(pad, 8); ctx.lineTo(pad, 8 + ch); ctx.lineTo(pad + cw, 8 + ch); ctx.stroke();
  ctx.fillText(String(max), 2, 16);
  rows.forEach((r, i) => {
    const bh = ((+r.metered_calls || 0) / max) * ch;
    const x = pad + 2 + i * (cw / rows.length);
    ctx.fillStyle = cssVar('--primary');
    if (bh > 0) ctx.fillRect(x, 8 + ch - bh, bw, bh);
    if (rows.length <= 14 || i % Math.ceil(rows.length / 10) === 0) {
      ctx.fillStyle = cssVar('--on-surface-variant');
      ctx.fillText(String(r.day || '').slice(5), x, h - 8);
    }
  });
}
function drawByDay(d) {
  const s = setupCanvas($('chartByDay')); if (!s) return;
  const { ctx, w, h } = s, rows = asArray(d, 'by_day');
  ctx.fillStyle = cssVar('--on-surface-variant'); ctx.font = '12px system-ui';
  if (!rows.length) { ctx.fillText(t('empty'), 12, 24); return; }
  const pad = 34, cw = w - pad - 8, ch = h - 44;
  const max = Math.max(1, ...rows.map(r => (+r.allow || 0) + (+r.review || 0) + (+r.block || 0)));
  const bw = Math.max(2, cw / rows.length - 3);
  const series = [['allow', cssVar('--allow')], ['review', cssVar('--review')], ['block', cssVar('--block')]];
  ctx.strokeStyle = cssVar('--outline-variant');
  ctx.beginPath(); ctx.moveTo(pad, 8); ctx.lineTo(pad, 8 + ch); ctx.lineTo(pad + cw, 8 + ch); ctx.stroke();
  ctx.fillText(String(max), 2, 16);
  rows.forEach((r, i) => {
    let y = 8 + ch;
    const x = pad + 2 + i * (cw / rows.length);
    series.forEach(([k, color]) => {
      const bh = ((+r[k] || 0) / max) * ch;
      if (bh > 0) { ctx.fillStyle = color; ctx.fillRect(x, y - bh, bw, bh); y -= bh; }
    });
    if (rows.length <= 14 || i % Math.ceil(rows.length / 10) === 0) {
      ctx.fillStyle = cssVar('--on-surface-variant');
      ctx.fillText(String(r.day || '').slice(5), x, h - 8);
    }
  });
}
function drawDonut(d) {
  const s = setupCanvas($('chartDonut')); if (!s) return;
  const { ctx, w, h } = s, tot = d.totals || {};
  const parts = [['allow', +tot.allow || 0, cssVar('--allow')],
    ['review', +tot.review || 0, cssVar('--review')], ['block', +tot.block || 0, cssVar('--block')]];
  const sum = parts.reduce((a, p) => a + p[1], 0);
  ctx.font = '13px system-ui'; ctx.fillStyle = cssVar('--on-surface-variant');
  if (!sum) { ctx.fillText(t('empty'), 12, 24); return; }
  const cx = Math.min(w / 2, 150), cy = h / 2, R = Math.min(h / 2 - 14, 92);
  let a = -Math.PI / 2;
  parts.forEach(([, v, color]) => {
    const sweep = (v / sum) * Math.PI * 2;
    ctx.beginPath(); ctx.arc(cx, cy, R, a, a + sweep);
    ctx.arc(cx, cy, R * 0.58, a + sweep, a, true); ctx.closePath();
    ctx.fillStyle = color; ctx.fill(); a += sweep;
  });
  ctx.fillStyle = cssVar('--on-surface'); ctx.font = 'bold 20px system-ui';
  ctx.textAlign = 'center'; ctx.fillText(fmtNum(sum), cx, cy + 7); ctx.textAlign = 'start';
  parts.forEach(([k, v, color], i) => {
    const x = cx + R + 26, y = cy - 30 + i * 30;
    ctx.fillStyle = color; ctx.fillRect(x, y - 11, 13, 13);
    ctx.fillStyle = cssVar('--on-surface'); ctx.font = '14px system-ui';
    ctx.fillText(t(k) + ': ' + fmtNum(v) + ' (' + Math.round(v / sum * 100) + '%)', x + 20, y);
  });
}
function drawRiskDist(d) {
  const s = setupCanvas($('chartRisk')); if (!s) return;
  const { ctx, w, h } = s, rows = asArray(d, 'risk_distribution');
  ctx.fillStyle = cssVar('--on-surface-variant'); ctx.font = '12px system-ui';
  if (!rows.length) { ctx.fillText(t('empty'), 12, 24); return; }
  const pad = 34, cw = w - pad - 8, ch = h - 44;
  const max = Math.max(1, ...rows.map(r => +r.count || 0));
  const bw = Math.max(6, cw / rows.length - 8);
  ctx.strokeStyle = cssVar('--outline-variant');
  ctx.beginPath(); ctx.moveTo(pad, 8); ctx.lineTo(pad, 8 + ch); ctx.lineTo(pad + cw, 8 + ch); ctx.stroke();
  rows.forEach((r, i) => {
    const bh = ((+r.count || 0) / max) * ch;
    const x = pad + 4 + i * (cw / rows.length);
    ctx.fillStyle = cssVar('--primary');
    ctx.fillRect(x, 8 + ch - bh, bw, bh);
    ctx.fillStyle = cssVar('--on-surface-variant');
    ctx.fillText(String(r.bucket), x, h - 8);
    ctx.fillText(fmtNum(r.count), x, 8 + ch - bh - 4);
  });
}

/* ---- Cases ---- */
async function loadCases() {
  const box = $('casesList'); if (!box) return;
  const status = ($('caseStatus') && $('caseStatus').value) || 'open';
  emptyBox(box, t('loading'));
  try {
    const d = await api('/v1/cases' + (status ? '?status=' + encodeURIComponent(status) : ''));
    const cases = asArray(d, 'cases');
    clear(box);
    if (!cases.length) { emptyBox(box); return; }
    cases.forEach(c => box.appendChild(caseCard(c)));
  } catch (e) { errBox(box, e); }
}
function caseCard(c) {
  const card = el('div', 'card flat'); card.style.marginBottom = '14px';
  const head = el('div', 'row');
  head.appendChild(el('strong', '', '#' + c.id));
  head.appendChild(chip(c.status || 'open'));
  if (c.decision) head.appendChild(chip(c.decision));
  head.appendChild(el('span', 'muted', fmtDate(c.created_at)));
  card.appendChild(head);
  const dl = el('dl', 'kv');
  const add = (k, v) => { dl.appendChild(el('dt', '', k)); dl.appendChild(el('dd', '', v == null ? '—' : v)); };
  add(t('agent'), c.agent_id); add(t('counterparty'), c.counterparty_id);
  add(t('amount'), fmtNum(c.amount)); add(t('risk'), c.risk_score);
  add(t('reasons'), reasonsText(c.reasons));
  if (c.notes) add(t('notes'), c.notes);
  if (c.check_id) add('check_id', c.check_id);
  card.appendChild(dl);
  if ((c.status || 'open') === 'open') {
    const notes = el('textarea'); notes.rows = 2; notes.placeholder = t('resolve_notes');
    card.appendChild(notes);
    const row = el('div', 'row');
    const resolve = async action => {
      try {
        await post('/v1/cases/' + encodeURIComponent(c.id) + '/resolve',
          { action, notes: notes.value.trim() });
        toast(t('done')); loadCases();
      } catch (e) { toast(t('error_prefix') + e.message, true); }
    };
    row.appendChild(btn(t('approve'), '', () => resolve('approve')));
    row.appendChild(btn(t('reject'), 'danger', () => resolve('reject')));
    card.appendChild(row);
  }
  return card;
}

/* ---- Rules ---- */
function ruleConfigFields() {
  const type = $('ruleType').value, box = clear($('ruleConfigFields'));
  const field = (labelKey, id, typeAttr, val) => {
    box.appendChild(el('label', '', t(labelKey)));
    const i = el('input'); i.id = id; i.type = typeAttr || 'number'; if (val !== undefined) i.value = val;
    box.appendChild(i); return i;
  };
  const idsField = () => {
    box.appendChild(el('label', '', t('ids_list')));
    const ta = el('textarea'); ta.id = 'rcIds'; ta.rows = 4; box.appendChild(ta);
  };
  if (type === 'thresholds') { field('review_at', 'rcReview', 'number', 50); field('block_at', 'rcBlock', 'number', 80); }
  else if (type === 'allowlist' || type === 'blocklist') idsField();
  else if (type === 'counterparty_list') {
    field('mode', 'rcMode', 'text', 'block'); idsField();
    field('action_review', 'rcAction', 'text', 'block');
  } else if (type === 'category_cap') {
    field('category', 'rcCategory', 'text', 'data');
    field('amount', 'rcAmount', 'number', 1000);
    field('max_daily', 'rcDaily', 'number', 5000);
    field('action_review', 'rcAction', 'text', 'block');
  } else if (type === 'velocity') {
    field('max_checks', 'rcMax', 'number', 100);
    field('window_minutes', 'rcWindow', 'number', 60);
    field('distinct_cp', 'rcDistinct', 'number', '');
  } else if (type === 'max_amount') field('amount', 'rcAmount', 'number', 1000);
  else if (type === 'min_trust') field('min_trust_val', 'rcTrust', 'number', 55);
}
function collectRuleConfig() {
  const type = $('ruleType').value, v = id => { const n = $(id); return n ? n.value.trim() : ''; };
  const ids = () => v('rcIds').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  if (type === 'thresholds') return { review_at: +v('rcReview'), block_at: +v('rcBlock') };
  if (type === 'allowlist' || type === 'blocklist') return { counterparties: ids() };
  if (type === 'counterparty_list')
    return { mode: v('rcMode') || 'block', counterparties: ids(), action: v('rcAction') || 'block' };
  if (type === 'category_cap') {
    const cfg = { category: v('rcCategory'), action: v('rcAction') || 'block' };
    if (v('rcAmount')) cfg.max_amount = +v('rcAmount');
    if (v('rcDaily')) cfg.max_daily_total = +v('rcDaily');
    return cfg;
  }
  if (type === 'velocity') {
    const cfg = { max_checks: +v('rcMax'), window_minutes: +v('rcWindow') || 60 };
    if (v('rcDistinct')) cfg.max_distinct_counterparties_per_day = +v('rcDistinct');
    return cfg;
  }
  if (type === 'max_amount') return { limit: +v('rcAmount') };
  if (type === 'min_trust') return { score: +v('rcTrust') };
  return {};
}
async function createRule() {
  try {
    await post('/v1/rules', { type: $('ruleType').value, name: $('ruleName').value.trim() || $('ruleType').value,
      config: collectRuleConfig(), enabled: $('ruleEnabled').checked });
    toast(t('saved')); $('ruleName').value = ''; loadRules();
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}
async function loadRules() {
  const box = $('rulesList'); if (!box) return;
  if ($('ruleType') && !$('ruleConfigFields').children.length) ruleConfigFields();
  emptyBox(box, t('loading'));
  try {
    const d = await api('/v1/rules');
    const rules = asArray(d, 'rules');
    clear(box);
    if (!rules.length) { emptyBox(box); return; }
    box.appendChild(table([t('rule_name'), t('rule_type'), t('config'), t('enabled'), t('actions')],
      rules.map(r => {
        const acts = el('div', 'row');
        acts.appendChild(btn(t('toggle'), 'outline small', async () => {
          try { await post('/v1/rules/' + encodeURIComponent(r.id) + '/toggle', {}); loadRules(); }
          catch (e) { toast(t('error_prefix') + e.message, true); }
        }));
        acts.appendChild(btn(t('del'), 'danger small', async () => {
          if (!confirm(t('confirm_delete'))) return;
          try { await post('/v1/rules/' + encodeURIComponent(r.id) + '/delete', {}); loadRules(); }
          catch (e) { toast(t('error_prefix') + e.message, true); }
        }));
        const cfg = typeof r.config === 'string' ? r.config : JSON.stringify(r.config || {});
        return [r.name, chip(t(r.type) !== r.type ? t(r.type) : r.type, ''), cfg,
          chip(r.enabled ? t('enabled') : t('disabled'), r.enabled ? 'active' : 'revoked'), acts];
      })));
  } catch (e) { errBox(box, e); }
}

/* ---- Team ---- */
async function loadTeam() {
  const box = $('teamList'); if (!box) return;
  const orgId = currentOrgId(window.__mvMe);
  if (!orgId) { emptyBox(box); return; }
  emptyBox(box, t('loading'));
  try {
    const d = await api('/orgs/' + encodeURIComponent(orgId) + '/members');
    clear(box);
    const members = asArray(d, 'members');
    if (members.length) box.appendChild(table([t('email'), t('role'), t('actions')],
      members.map(m => {
        const uid = m.user_id != null ? m.user_id : m.id;
        const sel = el('select'); sel.style.width = 'auto'; sel.style.margin = '0';
        ['owner', 'admin', 'analyst', 'viewer'].forEach(r => {
          const o = el('option', '', t(r)); o.value = r; if (m.role === r) o.selected = true; sel.appendChild(o);
        });
        const acts = el('div', 'row');
        acts.appendChild(sel);
        acts.appendChild(btn(t('change'), 'outline small', async () => {
          try {
            await post('/orgs/' + encodeURIComponent(orgId) + '/members/' +
              encodeURIComponent(uid) + '/role', { role: sel.value });
            toast(t('saved')); loadTeam();
          } catch (e) { toast(t('error_prefix') + e.message, true); }
        }));
        acts.appendChild(btn(t('remove'), 'danger small', async () => {
          if (!confirm(t('confirm_remove'))) return;
          try {
            await post('/orgs/' + encodeURIComponent(orgId) + '/members/' +
              encodeURIComponent(uid) + '/remove', {});
            loadTeam();
          } catch (e) { toast(t('error_prefix') + e.message, true); }
        }));
        return [m.email || m.name || ('#' + uid), chip(t(m.role) !== m.role ? t(m.role) : (m.role || '')), acts];
      })));
    else emptyBox(box);
    const inv = asArray(d, 'invitations');
    const invBox = clear($('invitationsList'));
    if (inv.length) invBox.appendChild(table([t('email'), t('role'), t('case_status'), t('created')],
      inv.map(i => [i.email, i.role, chip(i.status || 'pending'), fmtDate(i.created_at)])));
    else emptyBox(invBox);
  } catch (e) { errBox(box, e); }
}
async function inviteMember() {
  const orgId = currentOrgId(window.__mvMe);
  const out = clear($('inviteOut'));
  try {
    const d = await post('/orgs/' + encodeURIComponent(orgId) + '/invite',
      { email: $('inviteEmail').value.trim(), role: $('inviteRole').value });
    out.appendChild(el('p', 'ok', t('invite_sent')));
    const link = d.accept_url || (location.origin + '/dashboard?invite=' + (d.invite_token || ''));
    const inp = el('input', 'ltr'); inp.readOnly = true; inp.value = link;
    out.appendChild(inp);
    out.appendChild(btn(t('copy'), 'tonal small', () => {
      inp.select(); if (navigator.clipboard) navigator.clipboard.writeText(link);
      toast(t('copied'));
    }));
    loadTeam();
  } catch (e) { out.appendChild(el('p', 'error', e.message)); }
}
async function acceptInvite() {
  const token = $('acceptToken').value.trim();
  if (!token) return;
  try {
    await post('/invitations/accept', { token });
    toast(t('accepted')); await refreshMe();
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}

/* ---- API keys ---- */
function showNewKey(key) {
  const box = $('newKey'); if (!box) return;
  box.style.display = 'block'; clear(box);
  box.appendChild(el('p', 'ok', t('key_once')));
  const pre = el('pre'); pre.textContent = key; box.appendChild(pre);
  box.appendChild(btn(t('copy'), 'tonal small', () => {
    if (navigator.clipboard) navigator.clipboard.writeText(key); toast(t('copied'));
  }));
  if ($('testKey')) $('testKey').value = key;
}
function renderScopeChecks() {
  const box = $('keyScopes'); if (!box || box.children.length) return;
  SCOPES.forEach(s => {
    const lab = el('label', 'check');
    const cb = el('input'); cb.type = 'checkbox'; cb.value = s; cb.checked = s === 'read' || s === 'check';
    lab.appendChild(cb); lab.appendChild(el('span', '', s)); box.appendChild(lab);
  });
}
async function createKey() {
  const scopes = [...document.querySelectorAll('#keyScopes input:checked')].map(i => i.value);
  try {
    const d = await post('/dashboard/keys',
      { name: $('keyName').value.trim() || 'key', scopes });
    if (d.api_key) showNewKey(d.api_key);
    toast(t('saved')); loadKeys();
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}
async function loadKeys() {
  renderScopeChecks();
  const box = $('keysList'); if (!box) return;
  emptyBox(box, t('loading'));
  try {
    const d = await api('/dashboard/keys');
    const keys = asArray(d, 'keys');
    clear(box);
    if (!keys.length) { emptyBox(box); return; }
    box.appendChild(table(['#', t('key_name'), t('prefix'), t('scopes'), t('org'), t('created'), t('case_status'), t('actions')],
      keys.map(k => {
        const scopes = el('span');
        (Array.isArray(k.scopes) ? k.scopes : []).forEach(s => scopes.appendChild(chip(s, '')));
        if (!scopes.children.length) scopes.textContent = '—';
        const acts = el('div', 'row');
        if (!k.revoked) {
          acts.appendChild(btn(t('rotate'), 'outline small', async () => {
            if (!confirm(t('confirm_rotate'))) return;
            try {
              const d2 = await post('/dashboard/keys/rotate', { id: k.id });
              if (d2.api_key) showNewKey(d2.api_key);
              loadKeys();
            } catch (e) { toast(t('error_prefix') + e.message, true); }
          }));
          acts.appendChild(btn(t('revoke'), 'danger small', async () => {
            if (!confirm(t('confirm_revoke'))) return;
            try { await post('/dashboard/keys/revoke', { id: k.id }); loadKeys(); }
            catch (e) { toast(t('error_prefix') + e.message, true); }
          }));
        }
        const prefix = el('span', 'ltr', (k.prefix || '') + '…');
        return [k.id, k.name, prefix, scopes, k.org_id, fmtDate(k.created_at),
          chip(k.revoked ? t('revoked') : t('active'), k.revoked ? 'revoked' : 'active'), acts];
      })));
  } catch (e) { errBox(box, e); }
}

/* ---- Integrations ---- */
async function loadIntegrations() {
  const box = $('integrationsList'); if (!box) return;
  emptyBox(box, t('loading'));
  try {
    const d = await api('/v1/integrations');
    clear(box);
    const recipes = asArray(d, 'recipes');
    if (recipes.length) {
      const grid = el('div', 'grid');
      recipes.forEach(r => {
        const card = el('div', 'card flat');
        card.appendChild(el('h3', '', r.name || r.id));
        if (r.description) card.appendChild(el('p', '', r.description));
        const steps = Array.isArray(r.steps) ? r.steps : [];
        if (steps.length) {
          card.appendChild(el('strong', '', t('steps')));
          const ol = el('ol');
          steps.forEach(s => ol.appendChild(el('li', '', typeof s === 'string' ? s : JSON.stringify(s))));
          card.appendChild(ol);
        }
        if (r.example) {
          card.appendChild(el('strong', '', t('example')));
          const pre = el('pre');
          pre.textContent = typeof r.example === 'string' ? r.example : JSON.stringify(r.example, null, 2);
          card.appendChild(pre);
        }
        card.appendChild(btn(t('save') + ': ' + (r.id || r.name), 'tonal small', () => {
          $('integrationProvider').value = r.id || r.name || '';
          $('integrationProvider').focus();
        }));
        grid.appendChild(card);
      });
      box.appendChild(grid);
    } else emptyBox(box);
    const cfgBox = clear($('integrationConfigs'));
    const configs = asArray(d, 'configs');
    if (configs.length) cfgBox.appendChild(table([t('provider'), t('config'), t('created')],
      configs.map(c => [c.provider,
        typeof c.config === 'string' ? c.config : JSON.stringify(c.config || {}),
        fmtDate(c.created_at)])));
    else emptyBox(cfgBox);
  } catch (e) { errBox(box, e); }
}
async function saveIntegration() {
  let config = {};
  const raw = $('integrationConfig').value.trim();
  if (raw) {
    try { config = JSON.parse(raw); }
    catch (e) { toast(t('invalid_json'), true); return; }
  }
  try {
    await post('/v1/integrations', { provider: $('integrationProvider').value.trim(), config });
    toast(t('saved')); loadIntegrations();
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}

/* ---- Alerts ---- */
async function loadAlerts() {
  const box = $('alertsList'); if (!box) return;
  emptyBox(box, t('loading'));
  try {
    const d = await api('/v1/alerts');
    const alerts = asArray(d, 'alerts');
    clear(box);
    if (alerts.length) box.appendChild(table([t('channel'), t('target'), t('events'), t('created')],
      alerts.map(a => [chip(a.channel || ''), a.target,
        Array.isArray(a.events) ? a.events.join(', ') : a.events, fmtDate(a.created_at)])));
    else emptyBox(box);
  } catch (e) { errBox(box, e); }
  loadDeliveries();
  const evBox = $('alertEvents'); if (!evBox) return;
  try {
    const d = await api('/v1/alerts/events');
    const evs = asArray(d, 'events');
    clear(evBox);
    if (evs.length) evBox.appendChild(table([t('events'), t('channel'), t('case_status'), t('created')],
      evs.map(e => [e.event || e.type, e.channel, chip(e.status || ''), fmtDate(e.created_at)])));
    else emptyBox(evBox);
  } catch (e) { errBox(evBox, e); }
}
async function createAlert() {
  const events = [...document.querySelectorAll('#alertEventsCheck input:checked')].map(i => i.value);
  try {
    await post('/v1/alerts', { channel: $('alertChannel').value,
      target: $('alertTarget').value.trim(), events });
    toast(t('saved')); loadAlerts();
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}

/* ---- Audit ---- */
async function loadAudit() {
  const box = $('auditList'); if (!box) return;
  emptyBox(box, t('loading'));
  try {
    const d = await api('/v1/audit');
    const rows = asArray(d, 'audit');
    clear(box);
    if (!rows.length) { emptyBox(box); return; }
    box.appendChild(table(['#', t('action'), t('details'), t('by'), t('created')],
      rows.map(a => [a.id, a.action,
        typeof a.details === 'string' ? a.details : JSON.stringify(a.details || {}),
        a.email, fmtDate(a.created_at)])));
  } catch (e) { errBox(box, e); }
}

/* ---- Billing ---- */
async function checkout() {
  const msg = clear($('billMsg'));
  try {
    const d = await post('/billing/checkout', { plan: $('planSelect').value });
    if (d.url) location.href = d.url;
    else msg.appendChild(el('span', 'ok', d.note || JSON.stringify(d)));
  } catch (e) { msg.appendChild(el('span', 'error', e.message)); }
}
async function portal() {
  const msg = clear($('billMsg'));
  try {
    const d = await api('/billing/portal');
    if (d.url) location.href = d.url;
    else msg.appendChild(el('span', 'ok', d.note || JSON.stringify(d)));
  } catch (e) { msg.appendChild(el('span', 'error', e.message)); }
}
async function loadBilling() {
  if (window.__mvMe) renderAccount(window.__mvMe);
  const box = $('invoicesList'); if (!box) return;
  emptyBox(box, t('loading'));
  try {
    const d = await api('/billing/invoices');
    const inv = asArray(d, 'invoices');
    clear(box);
    if (!inv.length) { emptyBox(box); return; }
    box.appendChild(table([t('invoice'), t('total'), t('case_status'), t('created')],
      inv.map(i => {
        const link = i.url || i.hosted_invoice_url;
        const name = link ? (() => { const a = el('a', '', i.id || i.number || 'invoice');
          a.href = link; a.target = '_blank'; a.rel = 'noopener'; return a; })()
          : (i.id || i.number);
        const total = i.amount_paid != null ? i.amount_paid :
          (i.total != null ? i.total : i.amount);
        return [name, total == null ? '—' : fmtNum(total) + ' ' + (i.currency || ''),
          chip(i.status || ''), fmtDate(i.created_at || i.created)];
      })));
  } catch (e) { errBox(box, e); }
}

/* ---- Onboarding ---- */
function onboardingState(me) {
  const ob = (me && me.onboarding) || {};
  const steps = ob.steps || {};
  const state = {};
  if (Array.isArray(steps)) steps.forEach(s => {
    if (typeof s === 'string') state[s] = false;
    else if (s && s.step) state[s.step] = !!(s.done || s.completed);
  });
  else Object.keys(steps).forEach(k => {
    const v = steps[k];
    state[k] = typeof v === 'object' && v !== null ? !!(v.done || v.completed) : !!v;
  });
  return state;
}
async function loadOnboarding() {
  const box = $('onboardingList'); if (!box) return;
  try { window.__mvMe = await api('/auth/me'); } catch (e) { /* keep cached */ }
  const state = onboardingState(window.__mvMe);
  const known = ONBOARDING_STEPS.filter(s => s in state);
  const extra = Object.keys(state).filter(s => !ONBOARDING_STEPS.includes(s));
  const all = (known.length || extra.length) ? [...known, ...extra] : ONBOARDING_STEPS;
  clear(box);
  const doneCount = all.filter(s => state[s]).length;
  const bar = el('div', 'progress');
  const fill = el('div'); fill.style.width = (all.length ? doneCount / all.length * 100 : 0) + '%';
  bar.appendChild(fill); box.appendChild(bar);
  box.appendChild(el('p', 'muted', doneCount + ' / ' + all.length));
  all.forEach(step => {
    const row = el('div', 'step' + (state[step] ? ' done' : ''));
    const cb = el('input'); cb.type = 'checkbox'; cb.checked = !!state[step];
    cb.addEventListener('change', async () => {
      try {
        const d = await post('/v1/onboarding', { step, done: cb.checked });
        if (d && d.onboarding && window.__mvMe) window.__mvMe.onboarding = d.onboarding;
        toast(t('saved')); loadOnboarding();
      } catch (e) { cb.checked = !cb.checked; toast(t('error_prefix') + e.message, true); }
    });
    row.appendChild(cb);
    const labelKey = 'step_' + step;
    row.appendChild(el('span', 'step-title', t(labelKey) !== labelKey ? t(labelKey) : step));
    box.appendChild(row);
  });
}

/* ---- Settings / orgs ---- */
function loadSettings() {
  if (window.__mvMe) { renderAccount(window.__mvMe); renderOrgSwitcher(window.__mvMe); }
  const box = $('settingsOrgs'); if (!box || !window.__mvMe) return;
  const orgs = window.__mvMe.orgs || [];
  clear(box);
  if (!orgs.length) { emptyBox(box); return; }
  box.appendChild(table([t('org'), t('role'), t('plan'), t('actions')],
    orgs.map(o => [o.name || ('#' + o.id), o.role, o.plan,
      btn(t('switch_org'), 'outline small', () => switchOrg(String(o.id)))])));
}
async function switchOrg(id) {
  localStorage.setItem('mv_org', id);
  toast(t('switched'));
  try { await refreshMe(); } catch (e) { toast(t('error_prefix') + e.message, true); }
}
async function createOrg() {
  const name = $('newOrgName').value.trim(); if (!name) return;
  try {
    const d = await post('/orgs', { name });
    const id = d.id || (d.org && d.org.id);
    if (id) localStorage.setItem('mv_org', String(id));
    toast(t('org_created')); $('newOrgName').value = '';
    await refreshMe();
  } catch (e) { toast(t('error_prefix') + e.message, true); }
}

/* ---- Live test ---- */
async function testCheck() {
  const out = $('testOut'); out.style.display = 'block'; out.textContent = '…';
  try {
    const headers = { 'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + $('testKey').value.trim() };
    const org = localStorage.getItem('mv_org');
    if (org) headers['X-Org-Id'] = org;
    const r = await fetch('/v1/risk-check', { method: 'POST', credentials: 'same-origin', headers,
      body: JSON.stringify({ agent_id: $('testAgent').value.trim() || 'my-agent',
        counterparty_id: $('testCp').value.trim(),
        amount: Number($('testAmt').value), currency: 'USD',
        mandate: { max_amount: 500, category: 'data', allowed_categories: ['data'] } }) });
    out.textContent = JSON.stringify(await r.json().catch(() => ({})), null, 2);
    try { window.__mvMe = await api('/auth/me'); renderAccount(window.__mvMe); } catch (e) { /* ignore */ }
  } catch (e) { out.textContent = e.message; }
}

async function loadDeliveries() {
  const box = $('webhookDeliveries'); if (!box) return;
  try {
    const d = await api('/v1/webhooks/deliveries?limit=50');
    const rows = asArray(d, 'deliveries');
    clear(box);
    if (!rows.length) { emptyBox(box); return; }
    box.appendChild(table(['#', t('events'), t('case_status'), t('attempts'),
      t('next_retry'), t('created'), t('actions')],
      rows.map(r => {
        const acts = el('span');
        if (r.status === 'pending_retry' || r.status === 'failed') {
          acts.appendChild(btn(t('retry'), 'outline small', async () => {
            try {
              await post('/v1/webhooks/deliveries/' + encodeURIComponent(r.id) + '/retry', {});
              toast(t('done')); loadDeliveries();
            } catch (e) { toast(t('error_prefix') + e.message, true); }
          }));
        }
        return [r.id, r.event, chip(r.status || ''), r.attempts,
          r.next_retry_at ? new Date(r.next_retry_at * 1000).toLocaleString() : '—',
          fmtDate(r.created_at), acts];
      })));
  } catch (e) { errBox(box, e); }
}

/* ---------------- Status page ---------------- */
function renderStatus(d) {
  const box = $('statusBox'); if (!box) return;
  clear(box);
  const up = d && (d.status === 'ok' || d.status === 'operational' || d.status === 'up');
  const head = el('h2');
  head.appendChild(el('span', 'status-dot ' + (up ? 'up' : 'down')));
  head.appendChild(el('span', '', up ? t('operational') : (d && d.status ? d.status : t('unreachable'))));
  box.appendChild(head);
  const dl = el('dl', 'kv');
  const add = (k, v) => { dl.appendChild(el('dt', '', k)); dl.appendChild(el('dd', '', v == null ? '—' : v)); };
  if (d) {
    add(t('version'), d.version);
    add(t('uptime'), d.uptime_s == null ? '—' : fmtNum(d.uptime_s) + 's');
    add(t('database'), typeof d.db === 'object' ? JSON.stringify(d.db) : d.db);
    add(t('billing_mode'), d.billing_mode);
    add(t('checks_total'), fmtNum(d.checks_total));
    add(t('orgs'), fmtNum(d.orgs));
  }
  add(t('last_updated'), new Date().toLocaleTimeString());
  box.appendChild(dl);
  const compBox = $('statusComponents');
  if (compBox && d && d.components) {
    clear(compBox);
    compBox.appendChild(table([t('components'), t('case_status')],
      Object.keys(d.components).map(k => {
        const c = d.components[k] || {};
        const label = c.status === 'operational' ? t('operational') : (c.status || '—');
        return [k, chip(label, c.status === 'operational' ? 'active' : 'pending')];
      })));
  }
  const hist = $('statusHistory');
  if (hist && d && Array.isArray(d.history_90d)) {
    clear(hist);
    d.history_90d.forEach(day => {
      const bar = el('i');
      const cov = day.coverage_pct;
      bar.className = cov == null ? '' : (cov >= 95 ? 'ok' : 'partial');
      bar.style.height = (cov == null ? 10 : Math.max(12, cov)) + '%';
      bar.title = day.day + ': ' + (cov == null ? 'no data' : cov + '% heartbeat coverage');
      hist.appendChild(bar);
    });
    const note = $('statusHistoryNote');
    if (note) note.textContent = d.history_note || '';
  }
}
async function pollStatus() {
  try {
    const r = await fetch('/api/status', { credentials: 'same-origin' });
    const d = await r.json().catch(() => null);
    window.__mvStatus = d; renderStatus(d);
  } catch (e) { window.__mvStatus = null; renderStatus(null); }
}

/* ---------------- Admin page ---------------- */
async function adminApi(path, opts = {}) {
  const token = sessionStorage.getItem('mv_admin_token') || '';
  const r = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, {
    headers: Object.assign({ 'Content-Type': 'application/json', 'X-Admin-Token': token }, opts.headers || {})
  }));
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}
async function loadAdmin() {
  const token = $('adminToken').value.trim();
  if (token) sessionStorage.setItem('mv_admin_token', token);
  const statsBox = $('adminStats'), orgsBox = $('adminOrgs');
  emptyBox(statsBox, t('loading')); emptyBox(orgsBox, t('loading'));
  try {
    const stats = await adminApi('/admin/stats');
    clear(statsBox);
    const grid = el('div', 'grid');
    Object.keys(stats).forEach(k => {
      const v = stats[k];
      grid.appendChild(statCard(k, typeof v === 'object' ? JSON.stringify(v) : fmtNum(v) === '—' ? v : fmtNum(v)));
    });
    statsBox.appendChild(grid);
  } catch (e) { errBox(statsBox, e); }
  try {
    const d = await adminApi('/admin/orgs');
    const orgs = asArray(d, 'orgs');
    clear(orgsBox);
    if (!orgs.length) { emptyBox(orgsBox); return; }
    orgsBox.appendChild(table(['#', t('org'), t('plan'), t('email'), t('created'), t('actions')],
      orgs.map(o => {
        const sel = el('select'); sel.style.width = 'auto'; sel.style.margin = '0';
        ['free', 'starter', 'growth', 'enterprise'].forEach(p => {
          const opt = el('option', '', p); opt.value = p;
          if (o.plan === p) opt.selected = true; sel.appendChild(opt);
        });
        const acts = el('div', 'row'); acts.appendChild(sel);
        acts.appendChild(btn(t('set_plan'), 'small', async () => {
          try {
            await adminApi('/admin/orgs/' + encodeURIComponent(o.id) + '/plan',
              { method: 'POST', body: JSON.stringify({ plan: sel.value }) });
            toast(t('saved')); loadAdmin();
          } catch (e) { toast(t('error_prefix') + e.message, true); }
        }));
        return [o.id, o.name, chip(o.plan || ''), o.owner_email || o.email, fmtDate(o.created_at), acts];
      })));
  } catch (e) { errBox(orgsBox, e); }
}

/* ---------------- Init (per page, guarded) ---------------- */
document.addEventListener('DOMContentLoaded', () => {
  applyTheme(); applyI18n();
  const params = new URLSearchParams(location.search);
  const invite = params.get('invite') || params.get('token');
  if (invite) sessionStorage.setItem('mv_invite', invite);

  document.querySelectorAll('.tab').forEach(b =>
    b.addEventListener('click', () => switchTab(b.dataset.tab)));
  const orgSel = $('orgSelect');
  if (orgSel) orgSel.addEventListener('change', () => switchOrg(orgSel.value));
  if ($('ruleType')) $('ruleType').addEventListener('change', ruleConfigFields);
  if ($('caseStatus')) $('caseStatus').addEventListener('change', loadCases);
  if ($('analyticsDays')) $('analyticsDays').addEventListener('change', loadOverview);
  window.addEventListener('resize', () => {
    if (window.__mvAnalytics && $('chartByDay')) drawCharts(window.__mvAnalytics);
  });

  if ($('dash')) {  // dashboard page
    refreshMe().catch(() => { /* not logged in: auth box stays visible */ });
  }
  if ($('statusBox')) { pollStatus(); setInterval(pollStatus, 15000); }
  if ($('liveStatus')) {
    fetch('/api/status', { credentials: 'same-origin' })
      .then(r => r.json()).then(d => {
        const up = d && d.status === 'ok';
        $('liveDot').className = 'status-dot ' + (up ? 'up' : 'down');
        $('liveStatus').textContent = up
          ? t('live_ok') + ' · v' + (d.version || '')
          : t('unreachable');
      }).catch(() => { $('liveStatus').textContent = t('unreachable'); });
  }
  if ($('adminToken')) {
    const saved = sessionStorage.getItem('mv_admin_token');
    if (saved) { $('adminToken').value = saved; loadAdmin(); }
  }
});
