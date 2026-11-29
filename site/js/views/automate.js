// Automation lab: SOC automation recipes the way strong teams build them. Each recipe has a trigger, steps,
// the point where a human signs off, guardrails and what to measure; it exports as a vendor-neutral YAML
// playbook. "This week" ranks recipes by what the live feeds show right now, so the list isn't static.
import { $, h, html, put, ext, store, obj, arr, num, toast, copyText, fmtNum } from "../core.js";
import { load, loaded, cveList } from "../data.js";
import { live } from "../live.js";
import { brief } from "../cvebrief.js";
import { CATS, LEVELS, VERBS, RECIPES, PRINCIPLES, SOURCES } from "../content/automation.js";

let cat = "all", level = 0, q = "", signals = {}, trap = null;
const plan = () => obj(store.get("autoPlan", {}));   // { recipeId: runsPerDay }
const savePlan = (p) => store.set("autoPlan", p);

export async function mount(sec) {
  html(sec, `<div class="vh"><h1>Automation lab</h1><p>What strong SOCs automate, as recipes your team can copy. Each one has a trigger, the steps, where a person signs off, guardrails and what to measure. Export any recipe as a vendor-neutral YAML playbook for Tines, Shuffle, n8n, Splunk SOAR, Google SecOps, Sentinel or your own scripts.</p></div>
  <section class="panel au-now" aria-labelledby="auNowH"><div class="ph"><h3 id="auNowH">Worth automating this week</h3><span class="muted small">from today's live feeds</span></div><div id="auNow" class="au-sig"></div></section>
  <div class="au-layout">
    <div>
      <div class="filters"><input class="search" id="auQ" type="search" placeholder="Search: phishing, KEV, isolate, Sigma" aria-label="Search recipes">
        <label class="sortl">Level <select id="auL"><option value="0">Any</option><option value="1">Start here</option><option value="2">Next</option><option value="3">Advanced</option></select></label></div>
      <div class="seg wrap" id="auCats" role="group" aria-label="Category"></div>
      <div id="auList" class="au-list"></div>
    </div>
    <aside class="stack au-side">
      <section class="panel" aria-labelledby="auPlanH"><div class="ph"><h3 id="auPlanH">Your team's plan</h3></div><div id="auPlan"></div></section>
      <section class="panel"><div class="ph"><h3>Rules that keep automation safe</h3></div><ol class="au-pr" id="auPr"></ol></section>
      <section class="panel"><div class="ph"><h3>Where these come from</h3></div><ul class="tight" id="auSrc"></ul></section>
    </aside>
  </div>`);
  put($("#auCats"), [["all", "All"], ...CATS].map(([k, l]) => h("button" + (k === cat ? ".on" : ""), { type: "button", dataset: { c: k }, "aria-pressed": String(k === cat) }, l)));
  $("#auCats").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; cat = b.dataset.c;
    [...$("#auCats").children].forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); }); list(); });
  $("#auQ").addEventListener("input", () => { q = $("#auQ").value.trim().toLowerCase(); list(); });
  $("#auL").addEventListener("change", () => { level = Number($("#auL").value); list(); });
  put($("#auPr"), PRINCIPLES.map(([t, d]) => h("li", h("b", t), h("span", " " + d))));
  put($("#auSrc"), SOURCES.map(([t, u]) => h("li", ext(u, t))));
  await Promise.all([load("cves"), load("news")]);
  try { const r = await fetch("/api/trap", { headers: { Accept: "application/json" } }); trap = r.ok ? await r.json() : null; } catch { trap = null; }
  refreshSignals(); list(); planUI();
}
export function onLive() { refreshSignals(); list(); }

// ---------- live signals ----------
function refreshSignals() {
  const now = Date.now(); const s = {};
  const c = loaded("cves");
  const kev7 = arr(c?.kev).filter((k) => k.added && now - Date.parse(k.added + "T12:00:00Z") < 7 * 864e5).length;
  if (kev7) s.kev = [kev7, `${kev7} exploited CVE${kev7 > 1 ? "s" : ""} added to CISA KEV in 7 days`];
  const fresh = cveList(c).filter((x) => !x.kev && x.date && x.date.length > 10 && now - Date.parse(x.date) < 864e5);
  const urgent = fresh.filter((x) => brief(x).urgency.level === "now").length;
  if (urgent) s.cve = [urgent, `${urgent} new CVE${urgent > 1 ? "s" : ""} rated "patch now" in 24 hours`];
  const ev = arr(live("events")).filter((e) => now - Date.parse(e.t) < 864e5);
  const ransom = ev.filter((e) => e.k === "ransom").length, c2 = ev.filter((e) => e.k === "c2").length;
  if (ransom) s.ransom = [ransom, `${ransom} ransomware leak-site claims in 24 hours`];
  if (c2) s.c2 = [c2, `${c2} new botnet C2 servers seen in 24 hours`];
  const mal = live("map")?.email?.malicious;
  if (typeof mal === "number" && mal > 0) s.phish = [mal, `${mal}% of email Cloudflare scanned was malicious`];
  const news = [...arr(loaded("news")?.security), ...arr(loaded("news")?.ai)].filter((n) => /infostealer|stealer|session (hijack|token)|cookie theft|token theft/i.test(n.t || ""));
  if (news.length) s.infostealer = [news.length, `${news.length} headline${news.length > 1 ? "s" : ""} on infostealers and session theft`];
  const hp = arr(trap?.kinds).filter((k) => k.kind === "canary" || k.kind === "depth3").reduce((a, k) => a + num(k.n, 0, 0), 0);
  if (hp) s.honeypot = [hp, `${hp} honeypot visitor${hp > 1 ? "s" : ""} went for the keys this week`];
  signals = s;
  const box = $("#auNow"); if (!box) return;
  const hits = RECIPES.filter((r) => s[r.signal]);
  put(box, hits.length ? hits.slice(0, 6).map((r) => h("button.au-chip", { type: "button", onclick: () => openRecipe(r.id) }, h("b", r.n), h("span", s[r.signal][1])))
    : [h("p.muted.small", "Nothing urgent in the live feeds right now. Start with the recipes marked 'Start here'.")]);
}

// ---------- recipes ----------
function matches(r) {
  if (cat !== "all" && r.cat !== cat) return false;
  if (level && r.level !== level) return false;
  if (q && !`${r.n} ${r.pain} ${r.trigger} ${r.steps.map((s) => s[1]).join(" ")} ${r.from}`.toLowerCase().includes(q)) return false;
  return true;
}
function list() {
  const box = $("#auList"); if (!box) return;
  const rows = RECIPES.filter(matches).sort((a, b) => (signals[b.signal] ? 1 : 0) - (signals[a.signal] ? 1 : 0) || a.level - b.level);
  put(box, rows.length ? rows.map(card) : [h("p.muted", "No recipe matches. Try another word or category.")]);
}
function card(r) {
  const p = plan(); const inPlan = Object.hasOwn(p, r.id);
  const catName = (CATS.find((c) => c[0] === r.cat) || [])[1] || r.cat;
  const sig = signals[r.signal];
  return h("details.au-card" + (sig ? ".hot" : ""), { id: "au-" + r.id },
    h("summary", h("span.au-top", h("span.au-lv.l" + r.level, LEVELS[r.level]), h("span.muted.small", catName), sig ? h("span.au-why", "Why now: " + sig[1]) : null),
      h("b.au-n", r.n), h("span.au-pain", r.pain)),
    h("div.au-body",
      h("p", h("b", "Trigger: "), r.trigger),
      h("ol.au-steps", r.steps.map(([v, t]) => h("li", h("span.au-v.v-" + v, VERBS[v]), h("span", t)))),
      h("div.au-two",
        h("div", h("p.lbl", "Guardrails"), h("ul.tight", r.guard.map((g) => h("li", g)))),
        h("div", h("p.lbl", "Measure"), h("ul.tight", r.measure.map((m) => h("li", m))))),
      h("p.muted.small", `Saves about ${r.saves} analyst minute${r.saves === 1 ? "" : "s"} per run. Pattern from: ${r.from}.`),
      h("div.row",
        h("button.btn.sm" + (inPlan ? ".on" : ""), { type: "button", onclick: () => { const x = plan(); if (inPlan) delete x[r.id]; else x[r.id] = r.runs; savePlan(x); list(); planUI(); toast(inPlan ? "Removed from your plan" : "Added to your plan"); } }, inPlan ? "In your plan" : "Add to plan"),
        h("button.btn.ghost.sm", { type: "button", onclick: () => copyText(yaml(r), "Playbook copied as YAML") }, "Copy YAML"),
        h("button.btn.ghost.sm", { type: "button", onclick: () => download(`${r.id}.playbook.yaml`, yaml(r), "text/yaml") }, "Download YAML"))));
}
function openRecipe(id) {
  cat = "all"; q = ""; level = 0; $("#auQ").value = ""; $("#auL").value = "0";
  [...$("#auCats").children].forEach((x) => x.classList.toggle("on", x.dataset.c === "all")); list();
  const d = $("#au-" + id); if (d) { d.open = true; d.scrollIntoView({ behavior: "smooth", block: "start" }); }
}

// ---------- exports ----------
const yq = (s) => JSON.stringify(String(s));   // JSON strings are valid YAML scalars
export function yaml(r) {
  const L = [`# ${r.n}`, `# Vendor-neutral playbook from FP Café's Automation lab. Map each step to your platform's actions.`,
    `name: ${yq(r.n)}`, `id: ${r.id}`, `category: ${yq((CATS.find((c) => c[0] === r.cat) || [])[1] || r.cat)}`, `maturity: ${yq(LEVELS[r.level])}`,
    `problem: ${yq(r.pain)}`, `trigger: ${yq(r.trigger)}`, "steps:"];
  r.steps.forEach(([v, t], i) => { L.push(`  - id: step${i + 1}`, `    type: ${v}`, `    action: ${yq(t)}`, `    on_error: ${v === "act" ? "stop_and_page_human" : "continue_and_note"}`); if (v === "ask") L.push("    timeout_minutes: 30"); });
  L.push("approvals:", ...r.steps.filter(([v]) => v === "ask").map(([, t]) => `  - ${yq(t)}`));
  if (!r.steps.some(([v]) => v === "ask")) L.push("  []");
  L.push("guardrails:", ...r.guard.map((g) => `  - ${yq(g)}`), "metrics:", ...r.measure.map((m) => `  - ${yq(m)}`),
    `estimate:`, `  analyst_minutes_saved_per_run: ${r.saves}`, `  typical_runs_per_day: ${r.runs}`, `source: ${yq(r.from)}`, "");
  return L.join("\n");
}
function download(name, body, type) {
  const a = h("a", { download: name }); a.setAttribute("href", URL.createObjectURL(new Blob([body], { type })));   // blob: URL we just made ourselves
  document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}

// ---------- the team plan and its savings ----------
function planUI() {
  const box = $("#auPlan"); if (!box) return;
  const p = plan(); const ids = Object.keys(p).filter((id) => RECIPES.some((r) => r.id === id));
  if (!ids.length) { put(box, h("p.muted.small", "Add recipes to see how many analyst hours they'd give back each month. Your plan stays in this browser.")); return; }
  const rows = ids.map((id) => ({ r: RECIPES.find((x) => x.id === id), runs: num(p[id], 0, 0, 100000) }));
  const hours = (x) => (x.runs * x.r.saves * 30) / 60;
  const total = rows.reduce((a, x) => a + hours(x), 0);
  put(box,
    h("p.au-total", h("b", fmtNum(Math.round(total))), h("span", " analyst hours back each month"), h("span.muted.small", ` about ${(total / 160).toFixed(1)} full-time people`)),
    h("ul.au-plan", rows.map((x) => { const inp = h("input.search", { type: "number", min: "0", max: "100000", step: "any", value: String(x.runs), "aria-label": `Runs a day for ${x.r.n}` });
      inp.addEventListener("change", () => { const y = plan(); y[x.r.id] = num(inp.value, 0, 0, 100000); savePlan(y); planUI(); });
      return h("li", h("span.au-pn", x.r.n), h("label.au-runs", inp, h("span.muted.small", "runs a day")), h("b", `${Math.round(hours(x))} h`)); })),
    h("p.muted.small", "Runs a day start at a typical mid-size SOC. Change them to your own numbers."),
    h("div.row", h("button.btn.sm", { type: "button", onclick: () => copyText(planMd(rows, total), "Plan copied as Markdown") }, "Copy plan"),
      h("button.btn.ghost.sm", { type: "button", onclick: () => download("soc-automation-plan.md", planMd(rows, total), "text/markdown") }, "Download plan"),
      h("button.btn.ghost.sm", { type: "button", onclick: () => download("soc-automation-playbooks.yaml", rows.map((x) => yaml(x.r)).join("---\n"), "text/yaml") }, "All playbooks")));
}
function planMd(rows, total) {
  const order = [...rows].sort((a, b) => a.r.level - b.r.level);
  return [`# SOC automation plan`, "", `Estimated analyst time returned: **${Math.round(total)} hours a month** (about ${(total / 160).toFixed(1)} FTE).`, "",
    "| Order | Automation | Maturity | Runs/day | Min saved/run | Hours/month |", "|---|---|---|---|---|---|",
    ...order.map((x, i) => `| ${i + 1} | ${x.r.n} | ${LEVELS[x.r.level]} | ${x.runs} | ${x.r.saves} | ${Math.round((x.runs * x.r.saves * 30) / 60)} |`), "",
    ...order.flatMap((x) => [`## ${x.r.n}`, `**Problem:** ${x.r.pain}`, `**Trigger:** ${x.r.trigger}`, "", ...x.r.steps.map(([v, t], i) => `${i + 1}. **${VERBS[v]}:** ${t}`), "",
      "**Guardrails:**", ...x.r.guard.map((g) => `- ${g}`), "", "**Measure:**", ...x.r.measure.map((m) => `- ${m}`), ""]),
    "_Made with FP Café's Automation lab (https://fpcafe.albux.dev/#automate)._", ""].join("\n");
}
