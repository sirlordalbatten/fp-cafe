// Risk & compliance: a risk register you can build in the browser (with live signals showing which risks are
// active right now), common policy violations and how a SOC handles them, and the standards and laws behind it
// all. Laws and standards come from /data/grc.json (official links re-checked weekly, headlines on every
// refresh). Nothing here is invented: live numbers come from the feeds, or the line isn't shown.
import { $, h, html, put, ext, ago, store, arr, obj, num, str, modal, toast, fmtNum } from "../core.js";
import { load, loaded, cveList } from "../data.js";
import { live } from "../live.js";
import { brief } from "../cvebrief.js";
import { sfx } from "../audio.js";
import { PRIMER, RISK_CATS, RISKS, VIOL_CATS, VIOLATIONS, VIOL_STEPS, GLOSSARY, band, L_WORDS, I_WORDS, TREAT, STATUS } from "../content/grc.js";

const TABS = [["risk", "Risk register"], ["policy", "Policy violations"], ["std", "Standards & laws"]];
const KINDS = { standard: "Standard", framework: "Framework", law: "Law", guide: "Guidance" };
const REGIONS = { global: "Global", us: "United States", eu: "European Union", uk: "United Kingdom", sg: "Singapore", au: "Australia" };
const SEV = { high: "High", med: "Medium", low: "Low" };
const MAX_ROWS = 100;
let tab = ["risk", "policy", "std"].includes(store.get("grcTab")) ? store.get("grcTab") : "risk";
let data = null, trap = null, signals = {};
const f = { risk: { q: "", cat: "" }, policy: { q: "", cat: "", sev: "" }, std: { q: "", kind: "", region: "" } };

// ---------- my register (this browser only) ----------
const clampInt = (v, lo, hi, d) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
const pick = (v, list, d) => (list.some(([k]) => k === v) ? v : d);
const isDay = (v) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v));
const today = () => new Date().toISOString().slice(0, 10);
const plusDays = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
function reg() {
  return arr(store.get("riskReg", [])).slice(0, MAX_ROWS).map((r) => obj(r)).filter((r) => str(r.n, 140)).map((r, i) => ({
    key: str(r.key, 24) || "r" + i, ref: str(r.ref, 24), n: str(r.n, 140), cat: pick(r.cat, RISK_CATS, "tech"),
    L: clampInt(r.L, 1, 5, 3), I: clampInt(r.I, 1, 5, 3), owner: str(r.owner, 60), treat: pick(r.treat, TREAT, "reduce"),
    status: pick(r.status, STATUS, "open"), review: isDay(r.review) ? r.review : plusDays(90), note: str(r.note, 200) }));
}
const saveReg = (rows) => store.set("riskReg", rows.slice(0, MAX_ROWS));

export async function mount(sec) {
  html(sec, `<div class="vh"><h1>Risk &amp; compliance</h1><p>Cyber risk, policy violations and the standards behind them, explained in a few minutes each. Laws and standards link to the official pages, checked every week; headlines and live risk signals update with the feeds.</p></div>
  <div class="seg wraptabs" id="grcTabs" role="tablist" aria-label="Risk and compliance sections"></div>
  <div id="grcBody"></div>`);
  put($("#grcTabs"), TABS.map(([k, l]) => h("button" + (k === tab ? ".on" : ""), { type: "button", role: "tab", "aria-selected": String(k === tab), dataset: { t: k } }, l)));
  $("#grcTabs").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b || b.dataset.t === tab) return; tab = b.dataset.t; store.set("grcTab", tab);
    [...$("#grcTabs").children].forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-selected", String(x === b)); }); render(); });
  render();
  [data] = await Promise.all([load("grc"), load("cves"), load("news")]);
  try { const r = await fetch("/api/trap", { headers: { Accept: "application/json" }, credentials: "omit" }); trap = r.ok ? await r.json() : null; } catch { trap = null; }
  refreshSignals(); render();
}
export async function refresh() {
  data = await load("grc"); refreshSignals();
  if (tab === "risk") { signalsUI(); library(); }
  else if (tab === "policy") newsList("grcEnf", "enforcement", "grcEnfAge");
  else { standards(); newsList("grcNews", "news", "grcRegAge"); newsList("grcEnf2", "enforcement", "grcEnfAge2"); }
}
export function onLive() { refreshSignals(); if (tab === "risk") { signalsUI(); library(); } }

function render() {
  const body = $("#grcBody"); if (!body) return;
  if (tab === "risk") riskTab(body); else if (tab === "policy") policyTab(body); else stdTab(body);
}
const primer = (k) => h("div.grc-primer", PRIMER[k].map(([t, d]) => h("div.gp", h("b", t), h("p", d))));
const searchBox = (id, ph, val, on) => { const i = h("input.search", { id, type: "search", placeholder: ph, "aria-label": ph, maxlength: "60", autocomplete: "off", value: val });
  i.addEventListener("input", () => on(i.value.trim().toLowerCase())); return i; };
const selectBox = (label, opts, val, on) => { const s = h("select", { "aria-label": label }, opts.map(([k, l]) => h("option", { value: k, selected: k === val }, l)));
  s.addEventListener("change", () => on(s.value)); return s; };
const tags = (list, cls = "") => h("span.grc-tags", list.map((x) => h("span.gtag" + cls, x)));

// ---------- live signals ----------
function refreshSignals() {
  const now = Date.now(); const s = {};
  const c = loaded("cves");
  const kev7 = arr(c?.kev).filter((k) => k.added && now - Date.parse(k.added + "T12:00:00Z") < 7 * 864e5).length;
  const urgent = cveList(c).filter((x) => !x.kev && x.date && x.date.length > 10 && now - Date.parse(x.date) < 864e5 && brief(x).urgency.level === "now").length;
  if (kev7 || urgent) s.kev = [kev7 ? `${kev7} exploited CVE${kev7 > 1 ? "s" : ""} added to CISA KEV in 7 days` : `${urgent} new CVE${urgent > 1 ? "s" : ""} rated "patch now" today`, "#menu"];
  const ev = arr(live("events")).filter((e) => now - Date.parse(e.t) < 864e5);
  const ransom = ev.filter((e) => e.k === "ransom").length, c2 = ev.filter((e) => e.k === "c2").length;
  if (ransom) s.ransom = [`${fmtNum(ransom)} ransomware leak-site claims in 24 hours`, "#malware"];
  if (c2) s.c2 = [`${fmtNum(c2)} new botnet C2 servers seen in 24 hours`, "#lounge"];
  const mal = live("map")?.email?.malicious;
  if (typeof mal === "number" && mal > 0) s.phish = [`${mal}% of email Cloudflare scanned was malicious`, "#phishsim"];
  const news = loaded("news");
  const week = (n) => n.d && now - Date.parse(n.d) < 7 * 864e5;
  const stealer = [...arr(news?.security), ...arr(news?.soc)].filter((n) => week(n) && /infostealer|stealer|session (hijack|token)|cookie theft|token theft|credential/i.test(n.t || "")).length;
  if (stealer) s.infostealer = [`${stealer} headline${stealer > 1 ? "s" : ""} on stolen credentials this week`, "#brew"];
  const ai = arr(news?.ai).filter((n) => week(n) && /prompt injection|agent|jailbreak|exfiltrat|data leak/i.test(`${n.t} ${n.x}`)).length;
  if (ai) s.ai = [`${ai} AI security headline${ai > 1 ? "s" : ""} this week`, "#ai"];
  const hp = num(trap?.today, 0, 0);
  if (trap?.on && hp) s.honeypot = [`${fmtNum(hp)} probes hit this site's honeypot today`, "#trap"];
  signals = s;
}

// ---------- risk tab ----------
function riskTab(body) {
  put(body, primer("risk"),
    h("section.panel.grc-sig", { "aria-labelledby": "grcSigH" }, h("div.ph", h("h3", { id: "grcSigH" }, "Active right now"), h("span.muted.small", "risks with live evidence from today's feeds")), h("div", { id: "grcSig" })),
    h("div.grc-layout",
      h("div",
        h("div.filters", searchBox("grcRq", "Search risks, e.g. ransomware, supplier, AI", f.risk.q, (v) => { f.risk.q = v; library(); }),
          selectBox("Category", [["", "All categories"], ...RISK_CATS], f.risk.cat, (v) => { f.risk.cat = v; library(); }), h("span.muted.small", { id: "grcRn" })),
        h("div.grc-list", { id: "grcLib" })),
      h("aside.stack",
        h("section.panel", h("div.ph", h("h3", "My risk register"), h("span.muted.small", { id: "grcRegN" })), h("div", { id: "grcHeat" }),
          h("p.muted.small", "Saved in this browser only. Nothing is sent anywhere.")),
        h("section.panel", h("div.ph", h("h3", "Words you'll hear")),
          searchBox("grcGq", "Search terms", "", (v) => glossary(v)), h("dl.grc-gloss", { id: "grcGloss", tabindex: "0", "aria-label": "Glossary of risk and compliance terms" })))),
    h("section.panel.grc-reg", { "aria-labelledby": "grcRegH" }, h("div.ph", h("h3", { id: "grcRegH" }, "Register"), h("div.row", { id: "grcRegBtns" })), h("div", { id: "grcReg" }), h("div", { id: "grcAdd" })));
  signalsUI(); library(); register(); glossary("");
}
function signalsUI() {
  const box = $("#grcSig"); if (!box) return;
  const active = RISKS.filter((r) => r.signal && signals[r.signal]);
  if (!active.length) { put(box, h("p.muted.small", loaded("cves") ? "No live signals right now. The feeds are checked every few minutes while this page is open." : "Checking the live feeds…")); return; }
  put(box, h("ul.grc-sigs", active.map((r) => h("li", h("button.linkbtn", { type: "button", onclick: () => openRisk(r) }, r.n), h("span", signals[r.signal][0]), h("a.small", { href: signals[r.signal][1] }, "See the data")))));
}
function library() {
  const box = $("#grcLib"); if (!box) return;
  const { q, cat } = f.risk;
  const list = RISKS.filter((r) => (!cat || r.cat === cat) && (!q || `${r.n} ${r.asset} ${r.threat} ${r.controls.join(" ")} ${r.iso.join(" ")} ${r.csf.join(" ")}`.toLowerCase().includes(q)));
  $("#grcRn").textContent = `${list.length} of ${RISKS.length}`;
  const mine = new Set(reg().map((r) => r.ref).filter(Boolean));
  if (!list.length) { put(box, h("p.muted", "No risks match. Try another word, or add your own below.")); return; }
  put(box, list.map((r) => { const s = r.L * r.I, [, bk, bl] = band(s);
    return h("article.grc-card", h("div.gc-top", h("span.gtag", RISK_CATS.find((c) => c[0] === r.cat)[1]), h("span.gscore.b-" + bk, `${bl} · ${s}`), r.signal && signals[r.signal] ? h("span.glive", "Live") : null),
      h("h4", h("button.linkbtn", { type: "button", onclick: () => openRisk(r) }, r.n)), h("p.small", r.threat),
      h("div.row", h("button.btn.sm" + (mine.has(r.id) ? ".on" : ".ghost"), { type: "button", disabled: mine.has(r.id), onclick: () => addRisk(r) }, mine.has(r.id) ? "In my register" : "Add to my register"),
        h("button.linkbtn.small", { type: "button", onclick: () => openRisk(r) }, "Controls and KRI"))); }));
}
function openRisk(r) {
  const s = r.L * r.I, [, bk, bl] = band(s);
  modal([h("p.cert-by", RISK_CATS.find((c) => c[0] === r.cat)[1]), h("h2", r.n),
    h("p", h("b", "What could happen: "), r.threat), h("p", h("b", "Assets at risk: "), r.asset),
    h("p", h("b", "Typical score: "), h("span.gscore.b-" + bk, `${bl} · ${s}`), ` likelihood ${r.L} (${L_WORDS[r.L]}) × impact ${r.I} (${I_WORDS[r.I]}). Adjust it for your organisation.`),
    r.signal && signals[r.signal] ? h("p.note", h("b", "Live: "), signals[r.signal][0], ". ", h("a", { href: signals[r.signal][1] }, "See the data")) : null,
    h("h3.sub3", "Controls that reduce it"), h("ul.tight", r.controls.map((c) => h("li", c))),
    h("p", h("b", "Key risk indicator: "), r.kri),
    h("p.small", h("b", "ISO 27001 Annex A: "), r.iso.join(", "), h("br"), h("b", "NIST CSF: "), r.csf.join(", "))], { label: r.n });
}
function addRisk(r) {
  const rows = reg(); if (rows.length >= MAX_ROWS) { toast(`The register holds up to ${MAX_ROWS} risks.`); return; }
  rows.push({ key: "r" + Date.now().toString(36), ref: r.id, n: r.n, cat: r.cat, L: r.L, I: r.I, owner: "", treat: "reduce", status: "open", review: plusDays(90), note: "" });
  saveReg(rows); sfx("stamp"); toast("Added to your register"); library(); register();
}
function heat(rows) {
  const count = {}; rows.forEach((r) => { const k = r.L + "-" + r.I; count[k] = (count[k] || 0) + 1; });
  const cells = [];
  for (let L = 5; L >= 1; L--) {
    cells.push(h("span.rhm-ax", String(L)));
    for (let I = 1; I <= 5; I++) { const n = count[L + "-" + I] || 0; const [, bk] = band(L * I);
      cells.push(h("span.rhm-cell.b-" + bk + (n ? ".has" : ""), { title: `Likelihood ${L} × impact ${I}: ${n} risk${n === 1 ? "" : "s"}` }, n ? String(n) : "")); }
  }
  cells.push(h("span.rhm-ax"), ...[1, 2, 3, 4, 5].map((i) => h("span.rhm-ax", String(i))));
  return h("div.rhm-wrap", h("span.rhm-yl", "Likelihood"), h("div.rhm", { role: "img", "aria-label": `Heat map of ${rows.length} risks by likelihood and impact` }, cells), h("span.rhm-xl", "Impact"));
}
function register() {
  const box = $("#grcReg"); if (!box) return;
  const rows = reg().sort((a, b) => b.L * b.I - a.L * a.I);
  const overdue = rows.filter((r) => r.status !== "done" && r.review < today()).length;
  $("#grcRegN").textContent = rows.length ? `${rows.length} risk${rows.length === 1 ? "" : "s"}${overdue ? `, ${overdue} overdue for review` : ""}` : "";
  put($("#grcHeat"), rows.length ? heat(rows) : h("p.muted.small", "Add risks from the list, or your own, to see them on a heat map."));
  put($("#grcRegBtns"), rows.length ? [h("button.btn.sm.ghost", { type: "button", onclick: exportCsv }, "Export CSV"),
    h("button.linkbtn.small", { type: "button", onclick: () => { if (confirmClear()) { saveReg([]); register(); library(); toast("Register cleared"); } } }, "Clear")] : []);
  const edit = (key, field, val) => { const all = reg(); const r = all.find((x) => x.key === key); if (!r) return; r[field] = val; saveReg(all); register(); };
  put(box, rows.length ? h("div.tablewrap", h("table.grc-table", h("thead", h("tr", ["Risk", "L", "I", "Score", "Owner", "Treatment", "Status", "Review by", ""].map((x) => h("th", { scope: "col" }, x)))),
    h("tbody", rows.map((r) => { const s = r.L * r.I, [, bk, bl] = band(s); const late = r.status !== "done" && r.review < today();
      const num5 = (field, words) => { const sel = h("select", { "aria-label": `${field === "L" ? "Likelihood" : "Impact"} for ${r.n}` }, [1, 2, 3, 4, 5].map((n) => h("option", { value: String(n), selected: n === r[field] }, `${n} ${words[n]}`)));
        sel.addEventListener("change", () => edit(r.key, field, Number(sel.value))); return sel; };
      const own = h("input.inp.sm", { type: "text", value: r.owner, placeholder: "Who owns it", maxlength: "60", "aria-label": `Owner for ${r.n}` }); own.addEventListener("change", () => { const all = reg(); const x = all.find((y) => y.key === r.key); if (x) { x.owner = own.value.trim().slice(0, 60); saveReg(all); } });
      const tr = selectBox(`Treatment for ${r.n}`, TREAT, r.treat, (v) => edit(r.key, "treat", v));
      const st = selectBox(`Status for ${r.n}`, STATUS, r.status, (v) => edit(r.key, "status", v));
      const rv = h("input.inp.sm", { type: "date", value: r.review, "aria-label": `Review date for ${r.n}` }); rv.addEventListener("change", () => { if (isDay(rv.value)) edit(r.key, "review", rv.value); });
      return h("tr" + (late ? ".late" : ""), h("td", h("b", r.n), late ? h("span.glate", "Review overdue") : null), h("td", num5("L", L_WORDS)), h("td", num5("I", I_WORDS)),
        h("td", h("span.gscore.b-" + bk, `${bl} · ${s}`)), h("td", own), h("td", tr), h("td", st), h("td", rv),
        h("td", h("button.iconbtn.sm", { type: "button", "aria-label": `Remove ${r.n}`, onclick: () => { saveReg(reg().filter((x) => x.key !== r.key)); register(); library(); } }, "Remove"))); }))))
    : h("p.muted", "Your register is empty. Pick risks above, or add your own below. Score each one, give it an owner and a review date, then export it as CSV for a spreadsheet."));
  addForm();
}
function confirmClear() { return reg().length < 3 || window.confirm("Remove every risk from your register?"); }
function addForm() {
  const box = $("#grcAdd"); if (!box || box.childElementCount) return;
  const n = h("input.inp", { type: "text", placeholder: "Your own risk, e.g. Payroll system has no MFA", maxlength: "140", "aria-label": "New risk" });
  const cat = selectBox("Category", RISK_CATS, "tech", () => {});
  const L = selectBox("Likelihood", [1, 2, 3, 4, 5].map((x) => [String(x), `Likelihood ${x}`]), "3", () => {});
  const I = selectBox("Impact", [1, 2, 3, 4, 5].map((x) => [String(x), `Impact ${x}`]), "3", () => {});
  const add = () => { const name = n.value.trim(); if (name.length < 4) { toast("Describe the risk in a few words first."); n.focus(); return; }
    const rows = reg(); if (rows.length >= MAX_ROWS) { toast(`The register holds up to ${MAX_ROWS} risks.`); return; }
    rows.push({ key: "r" + Date.now().toString(36), ref: "", n: name, cat: cat.value, L: Number(L.value), I: Number(I.value), owner: "", treat: "reduce", status: "open", review: plusDays(90), note: "" });
    saveReg(rows); n.value = ""; sfx("stamp"); register(); };
  n.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
  put(box, h("div.grc-addrow", n, cat, L, I, h("button.btn.sm", { type: "button", onclick: add }, "Add risk")));
}
// Spreadsheet apps run cells that start with = + - @ as formulas, so those are prefixed with a quote.
const csvCell = (v) => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
function exportCsv() {
  const rows = reg();
  const lines = [["Risk", "Category", "Likelihood", "Impact", "Score", "Rating", "Owner", "Treatment", "Status", "Review by", "ISO 27001 Annex A", "Suggested controls"]]
    .concat(rows.map((r) => { const lib = RISKS.find((x) => x.id === r.ref); const s = r.L * r.I;
      return [r.n, RISK_CATS.find((c) => c[0] === r.cat)[1], r.L, r.I, s, band(s)[2], r.owner, TREAT.find((t) => t[0] === r.treat)[1], STATUS.find((t) => t[0] === r.status)[1], r.review,
        lib ? lib.iso.join(" ") : "", lib ? lib.controls.join("; ") : ""]; }));
  const blob = new Blob([lines.map((l) => l.map(csvCell).join(",")).join("\r\n")], { type: "text/csv" });
  const a = h("a", { download: `risk-register-${today()}.csv` }); a.setAttribute("href", URL.createObjectURL(blob));   // blob: URL we just made ourselves
  document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); sfx("pop");
}
function glossary(q) {
  const box = $("#grcGloss"); if (!box) return;
  const list = GLOSSARY.filter(([t, d]) => !q || `${t} ${d}`.toLowerCase().includes(q));
  put(box, list.length ? list.flatMap(([t, d]) => [h("dt", t), h("dd", d)]) : [h("dd.muted", "No terms match.")]);
}

// ---------- policy tab ----------
function policyTab(body) {
  put(body, primer("policy"),
    h("div.grc-layout",
      h("div",
        h("div.filters", searchBox("grcPq", "Search violations, e.g. USB, AI, admin", f.policy.q, (v) => { f.policy.q = v; violations(); }),
          selectBox("Category", [["", "All categories"], ...VIOL_CATS], f.policy.cat, (v) => { f.policy.cat = v; violations(); }),
          selectBox("Severity", [["", "Any severity"], ["high", "High"], ["med", "Medium"], ["low", "Low"]], f.policy.sev, (v) => { f.policy.sev = v; violations(); }),
          h("span.muted.small", { id: "grcPn" })),
        h("div.grc-list", { id: "grcViol" })),
      h("aside.stack",
        h("section.panel", h("div.ph", h("h3", "When you find one")), h("ol.grc-steps", VIOL_STEPS.map(([t, d]) => h("li", h("b", t), h("span", d))))),
        h("section.panel", h("div.ph", h("h3", "Insider and enforcement cases"), h("span.muted.small", { id: "grcEnfAge" })), h("ul.hl", { id: "grcEnf" })))));
  violations(); newsList("grcEnf", "enforcement", "grcEnfAge");
}
function violations() {
  const box = $("#grcViol"); if (!box) return;
  const { q, cat, sev } = f.policy;
  const list = VIOLATIONS.filter((v) => (!cat || v.cat === cat) && (!sev || v.sev === sev) && (!q || `${v.n} ${v.what} ${v.examples.join(" ")} ${v.detect.join(" ")} ${v.iso.join(" ")}`.toLowerCase().includes(q)));
  $("#grcPn").textContent = `${list.length} of ${VIOLATIONS.length}`;
  if (!list.length) { put(box, h("p.muted", "No violations match. Try another word or clear the filters.")); return; }
  put(box, list.map((v) => h("details.grc-card.grc-v",
    h("summary", h("div.gc-top", h("span.gtag", VIOL_CATS.find((c) => c[0] === v.cat)[1]), h("span.gsev.s-" + v.sev, SEV[v.sev])), h("h4", v.n), h("p.small", v.what)),
    h("div.gv-body", h("h5", "Examples"), h("ul.tight", v.examples.map((x) => h("li", x))),
      h("h5", "How the SOC spots it"), h("ul.tight", v.detect.map((x) => h("li", x))),
      h("h5", "How it's usually handled"), h("p", v.handle),
      h("p.small.muted", "ISO 27001 Annex A: ", v.iso.join(", "))))));
}

// ---------- standards tab ----------
function stdTab(body) {
  put(body, primer("std"),
    h("div.grc-layout",
      h("div",
        h("div.filters", searchBox("grcSq", "Search, e.g. ISO, breach, Singapore, AI", f.std.q, (v) => { f.std.q = v; standards(); }),
          selectBox("Type", [["", "All types"], ...Object.entries(KINDS)], f.std.kind, (v) => { f.std.kind = v; standards(); }),
          selectBox("Region", [["", "All regions"], ...Object.entries(REGIONS)], f.std.region, (v) => { f.std.region = v; standards(); }),
          h("span.muted.small", { id: "grcSn" })),
        h("div.grc-grid", { id: "grcStd" })),
      h("aside.stack",
        h("section.panel", h("div.ph", h("h3", "Regulation in the news"), h("span.muted.small", { id: "grcRegAge" })), h("ul.hl", { id: "grcNews" })),
        h("section.panel", h("div.ph", h("h3", "Fines and lawsuits"), h("span.muted.small", { id: "grcEnfAge2" })), h("ul.hl", { id: "grcEnf2" })))));
  standards(); newsList("grcNews", "news", "grcRegAge"); newsList("grcEnf2", "enforcement", "grcEnfAge2");
}
function standards() {
  const box = $("#grcStd"); if (!box) return;
  const items = arr(data?.items);
  if (!items.length) { put(box, h("p.muted", data === null ? "Loading the list…" : "The list appears after the next data refresh.")); $("#grcSn").textContent = ""; return; }
  const { q, kind, region } = f.std;
  const list = items.filter((c) => (!kind || c.kind === kind) && (!region || c.region === region) && (!q || `${c.n} ${c.by} ${c.for} ${c.what} ${c.ideas.join(" ")} ${REGIONS[c.region]}`.toLowerCase().includes(q)));
  const checked = data?.checked ? `Links checked ${ago(data.checked)}` : "Links are checked weekly";
  $("#grcSn").textContent = `${list.length} of ${items.length}. ${checked}.`;
  if (!list.length) { put(box, h("p.muted", "Nothing matches. Try another word or clear the filters.")); return; }
  put(box, list.map((c) => h("button.grc-std.k-" + c.kind, { type: "button", onclick: () => openStd(c) },
    h("span.gc-top", h("span.gtag", KINDS[c.kind]), h("span.gtag.r", REGIONS[c.region])), h("b", c.n), h("span.small", c.what))));
}
function openStd(c) {
  modal([h("p.cert-by", `${c.by} · ${KINDS[c.kind]} · ${REGIONS[c.region]}`), h("h2", c.n), h("p", c.what), h("p", h("b", "Who it's for: "), c.for),
    h("h3.sub3", "Key ideas"), h("ul.tight", c.ideas.map((x) => h("li", x))),
    h("p.note.ok", h("b", "For the SOC: "), c.soc),
    h("div.row", ext(c.u, c.ok ? "Official page" : "Publisher's site")),
    c.ok ? null : h("p.muted.small", "The official page moved recently, so this links to the publisher's home page.")], { label: c.n });
}
function newsList(id, key, ageId) {
  const box = $("#" + id); if (!box) return;
  const list = arr(data?.[key]);
  const age = $("#" + ageId); if (age) age.textContent = data?.generated ? `updated ${ago(data.generated)}` : "";
  put(box, list.length ? list.map((n) => h("li", ext(n.u, n.t), h("span.hm", `${n.s}${n.d ? " · " + ago(n.d) : ""}`)))
    : [h("li.muted", data === null ? "Loading…" : "No matching headlines in the latest feeds. Checked again at the next refresh.")]);
}
