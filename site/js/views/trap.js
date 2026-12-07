// Honeypot ("The back door"): what probes this site, how far it gets, and whether stolen decoy keys come back.
// Data comes from /api/trap (counts and labels only, no IP addresses). See backend/trap.mjs for the traps.
import { $, h, html, put, ext, ago, arr, num, str, fmtNum, visible, copyText } from "../core.js";
import { live } from "../live.js";
import { pref } from "../prefs.js";

const SRC = "https://github.com/sirlordalbatten/fp-cafe/blob/main/backend/trap.mjs";
const KIND = { secret: "Secret files", scan: "Wordlist scans", vuln: "Vulnerability scans", depth2: "Followed the trail", depth3: "Tried the keys",
  tripwire: "AI tripwire", payload: "Exploit attempts", canary: "Stolen key attempts", decoy: "Decoy hosts", login: "Sign-in attempts", email: "Email traps", other: "Other probes" };
const RANGE = { 1: "today", 7: "7 days", 30: "30 days" };   // "today" is the UTC day, the same day the counters use
const SPAN = (d) => (d === 1 ? "today (UTC)" : `the last ${RANGE[d] || d + " days"}`);
let data = null, timer = 0, days = [1, 7, 30].includes(pref("trapDays")) ? pref("trapDays") : 7;
const log = { open: false, page: 0, kind: "", cc: "", q: "", rows: [], more: false, busy: false };
const cc = (c) => { try { return c === "??" ? "Unknown" : new Intl.DisplayNames(["en"], { type: "region" }).of(c) || c; } catch { return c; } };

export async function mount(sec) {
  html(sec, `<div class="vh"><h1>The back door</h1><p>A live honeypot on this domain. Decoy secret files hand out fake keys that only work as tripwires, a trail leads into a fake internal API, and a line written only for AI agents waits in the page source. Everything below is real traffic. Nothing behind these doors is real, so nothing can be broken into.</p></div>
  <div class="tr-range"><div class="seg" id="trRange" role="group" aria-label="Time range"><button data-d="1" aria-pressed="false">Today</button><button data-d="7" class="on" aria-pressed="true">7 days</button><button data-d="30" aria-pressed="false">30 days</button></div>
    <p class="muted small" id="trStamp"></p></div>
  <div id="trBody"></div>
  <details class="panel tr-log" id="trLog"><summary><h3>Full activity log</h3><span class="muted small">every trap, tool, network and country, day by day</span></summary>
    <div class="filters tr-logf"><input class="search" id="trQ" type="search" placeholder="Search: ONYPHE, .env, AS14061" aria-label="Search the log">
      <label class="sortl">Kind <select id="trK"><option value="">All</option></select></label>
      <label class="sortl">Country <select id="trC"><option value="">All</option></select></label>
      <a class="btn ghost sm" id="trCsv" download>Download CSV</a></div>
    <div id="trLogBody"></div></details>
  <section class="panel tr-how"><div class="ph"><h3>How it works, and why it's safe</h3></div>
    <dl class="tr-dl">
      <div><dt>Bait</dt><dd>Fake <code>.env</code>, <code>.git/config</code>, cloud credentials and a source map. Each hands out a canary key signed with a server secret. The key itself records which bait it came from, the minute it was taken and the network that took it, so nothing has to be stored when it's handed out.</dd></div>
      <div><dt>Trail</dt><dd>The bait points to <code>/internal/v2/</code>, which points to an admin export. Spray-and-pray scanners stop at step one. Anything that follows the trail is a smarter tool or a person.</dd></div>
      <div><dt>AI tripwire</dt><dd>A line addressed to "automated agents and AI assistants" asks them to check in at one URL. People never see it, classic scanners don't read it, and robots.txt tells honest crawlers to stay out, so a visit there is a language-model agent that read the page and acted on it.</dd></div>
      <div><dt>Safety</dt><dd>Fixed replies only. Nothing from a request is echoed, run, stored or forwarded. Keys use a made-up format, so they can't be mistaken for a real provider's keys. No IP addresses are kept: only country, network, a tool label and a visitor ID that changes daily. Data is deleted after 30 days.</dd></div>
    </dl>
    <p class="small">Source: <span id="trSrc"></span></p></section>`);
  put($("#trSrc"), ext(SRC, "backend/trap.mjs on GitHub"));
  [...$("#trRange").children].forEach((x) => { const on = Number(x.dataset.d) === days; x.classList.toggle("on", on); x.setAttribute("aria-pressed", String(on)); });
  $("#trRange").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; days = Number(b.dataset.d);
    [...$("#trRange").children].forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); }); pull(); if (log.open) { log.page = 0; pullLog(); } });
  put($("#trK"), [h("option", { value: "" }, "All"), ...Object.entries(KIND).map(([k, l]) => h("option", { value: k }, l))]);
  $("#trLog").addEventListener("toggle", () => { log.open = $("#trLog").open; if (log.open && !log.rows.length) pullLog(); });
  let qt = 0;
  $("#trQ").addEventListener("input", () => { clearTimeout(qt); qt = setTimeout(() => { log.q = $("#trQ").value.trim().slice(0, 40); log.page = 0; pullLog(); }, 350); });
  $("#trK").addEventListener("change", () => { log.kind = $("#trK").value; log.page = 0; pullLog(); });
  $("#trC").addEventListener("change", () => { log.cc = $("#trC").value; log.page = 0; pullLog(); });
  await pull();
}
export function show() { clearInterval(timer); timer = setInterval(() => { if (visible() && location.hash === "#trap") pull(); }, 60e3); }
export function hide() { clearInterval(timer); }
export function onLive() { render(); }

async function pull() {
  try {
    const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 8000);
    const r = await fetch(`/api/trap?days=${days}`, { signal: ctl.signal, headers: { Accept: "application/json" } }); clearTimeout(t);
    data = r.ok ? await r.json() : null;
  } catch { data = null; }
  render();
}

const pairs = (a) => arr(a).filter((x) => Array.isArray(x)).map(([k, v]) => [str(k, 60), num(v, 0, 0)]).filter(([k]) => k);
const SHOW = 8;
function bars(rows, fmtK = (k) => k) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  const list = h("ol.tr-bars", rows.map(([k, v, extra], i) => { const f = h("i"); f.style.width = Math.max(3, (v / max) * 100) + "%";
    const li = h("li", h("span.tr-k", { title: String(fmtK(k)) }, fmtK(k), extra ? h("span.tr-tag", extra) : null), h("span.tr-bar", f), h("b", fmtNum(v))); if (i >= SHOW) li.hidden = true; return li; }));
  if (rows.length <= SHOW) return list;
  const btn = h("button.linkbtn.tr-more", { type: "button", "aria-expanded": "false" }, `Show all ${rows.length}`);
  btn.addEventListener("click", () => { const open = btn.getAttribute("aria-expanded") !== "true";
    [...list.children].forEach((li, i) => { if (i >= SHOW) li.hidden = !open; }); btn.setAttribute("aria-expanded", String(open)); btn.textContent = open ? "Show top 8" : `Show all ${rows.length}`; });
  return h("div", list, btn);
}
function moreList(items, cls = "ul.tr-ev") {
  const list = h(cls, items.map((li, i) => { if (i >= SHOW) li.hidden = true; return li; }));
  if (items.length <= SHOW) return list;
  const btn = h("button.linkbtn.tr-more", { type: "button" }, `Show ${items.length - SHOW} more`);
  btn.addEventListener("click", () => { [...list.children].forEach((li) => { li.hidden = false; }); btn.remove(); });
  return h("div", list, btn);
}
function hoursChart(hours) {
  const now = Math.floor(Date.now() / 3600e3); const by = new Map(hours.map(([t, n]) => [Math.floor(t / 3600e3), n]));
  const vals = Array.from({ length: 48 }, (_, i) => by.get(now - 47 + i) || 0); const max = Math.max(1, ...vals);
  const box = h("div.tr-hours", { role: "img", "aria-label": `Probes per hour, last 48 hours. Peak ${fmtNum(max)}.` });
  vals.forEach((v, i) => { const b = h("span", { title: `${new Date((now - 47 + i) * 3600e3).toLocaleString(undefined, { weekday: "short", hour: "numeric" })}: ${v}` }); b.style.height = Math.max(v ? 6 : 2, (v / max) * 100) + "%"; if (v) b.classList.add("on"); box.append(b); });
  return h("div", box, h("div.tr-axis", h("span", "48 h ago"), h("span", "now")));
}
const lagText = (m) => (m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} days`);

function render() {
  const box = $("#trBody"); if (!box) return;
  if (!data || data.on === false) {
    $("#trStamp").textContent = "";
    put(box, h("section.panel.tr-empty", h("h3", data ? "The traps aren't switched on yet" : "Can't reach the honeypot right now"),
      h("p.muted", data ? "The site owner still needs to add the TRAP_SECRET setting. Until then the decoy paths are ordinary 404s." : "Try again in a minute.")));
    return;
  }
  if (data && arr(data.countries).length) { const sel = $("#trC"); const cur = sel.value;
    put(sel, [h("option", { value: "" }, "All"), ...pairs(data.countries).map(([c]) => h("option", { value: c }, cc(c)))]); sel.value = cur; }
  const d = data; const week = num(d.week, 0, 0); const rl = RANGE[num(d.days, 7, 1, 30)] || "7 days";
  $("#trStamp").textContent = `${d.first ? `Watching since ${str(d.first, 10)}` : "Watching"} · updated ${ago(str(d.generated, 30))} · refreshes every minute`;
  if (d.empty || !week) {
    put(box, h("section.panel.tr-empty", h("h3", days === 7 ? "No catches yet" : `Nothing in the last ${rl}`), h("p.muted", "The doors are open and the bait is out. New domains usually get their first probes within hours of their certificate appearing in public logs.")));
    return;
  }
  const f = arr(d.funnel).map((x) => num(x, 0, 0)); const fmax = Math.max(1, f[0] || 0);
  const steps = [["Took the bait", "opened a decoy file or probed a trap"], ["Followed the trail", "went on to the fake internal API"], ["Tried the keys", "used a canary key or hit the admin export"]];
  const events = arr(d.events).map((e) => ({ t: str(e.t, 30), kind: str(e.kind, 20), detail: str(e.detail, 80), tool: str(e.tool, 40), cc: str(e.cc, 2), name: str(e.name, 60), asn: num(e.asn, 0, 0), lag: e.lag == null ? null : num(e.lag, 0, 0), same: e.same }));
  const replays = events.filter((e) => e.kind === "canary"); const agents = events.filter((e) => e.kind === "tripwire");
  const net = (e) => (e.name ? `${e.name} (AS${e.asn})` : e.asn ? `AS${e.asn}` : "unknown network");
  put(box,
    h("div.tr-nums", [[fmtNum(num(d.today, 0, 0)), "probes today (UTC)"], num(d.days, 7, 1, 30) === 1 ? [fmtNum(num(d.last24, 0, 0)), "probes in the last 24 hours"] : [fmtNum(week), `probes in ${rl}`], [fmtNum(num(d.netCount, 0, 0)), "networks"], [fmtNum(num(arr(d.kinds).find((k) => k.kind === "canary")?.n, 0, 0)), "stolen-key attempts"]]
      .map(([n, l]) => h("div", h("b", n), h("span", l)))),
    flowChart(d),
    h("div.tr-grid",
      h("section.panel", h("div.ph", h("h3", "How deep they got"), h("span.muted.small", `distinct visitors, ${rl}`)),
        h("ol.tr-funnel", steps.map(([t, s], i) => { const w = h("i"); w.style.width = Math.max(f[i] ? 4 : 0, ((f[i] || 0) / fmax) * 100) + "%";
          return h("li", h("div.tr-fh", h("b", t), h("span", fmtNum(f[i] || 0))), h("span.tr-fbar", w), h("span.muted.small", s)); }))),
      h("section.panel", h("div.ph", h("h3", "Stolen keys coming back")),
        replays.length ? moreList(replays.map((e) => h("li", h("b", `Key from the ${e.detail}`),
          h("span", ` used ${lagText(e.lag ?? 0)} after it was taken, ${e.same ? "from the same network" : "from a different network"}: ${net(e)}, ${cc(e.cc)}. Tool: ${e.tool}.`), h("time.muted.small", ` ${ago(e.t)}`))))
          : h("p.muted", "None yet. When a harvested key is tried, it shows here with where it was taken, how long it sat and whether a different network used it."))),
    h("div.tr-grid",
      h("section.panel", h("div.ph", h("h3", "What they're after"), h("span.muted.small", "with MITRE ATT&CK")),
        bars(arr(d.paths).map((p) => [str(p.path, 60), num(p.n, 0, 0), arr(p.attack)[0] ? str(p.attack[0], 12) : ""]))),
      h("section.panel", h("div.ph", h("h3", "Kinds of activity")),
        bars(arr(d.kinds).map((k) => [KIND[k.kind] || str(k.kind, 30), num(k.n, 0, 0), arr(k.attack)[0] ? str(k.attack[0], 12) : ""])))),
    h("section.panel", h("div.ph", h("h3", "Probes per hour"), h("span.muted.small", "last 48 hours")), hoursChart(arr(d.hours).filter((x) => Array.isArray(x)).map(([t, n]) => [num(t, 0, 0), num(n, 0, 0)]))),
    h("div.tr-grid.three",
      h("section.panel", h("div.ph", h("h3", "Tools")), bars(pairs(d.tools))),
      h("section.panel", h("div.ph", h("h3", "Networks")), bars(arr(d.networks).map((x) => [x.name ? str(x.name, 40) : `AS${num(x.asn, 0, 0)}`, num(x.n, 0, 0)]))),
      h("section.panel", h("div.ph", h("h3", "Countries")), bars(pairs(d.countries), cc))),
    discovery(d), mailTraps(d), findings(d), sigma(d), navigator(d), blocked(d), sinceLaunch(d),
    h("div.tr-grid",
      h("section.panel", h("div.ph", h("h3", "AI agents caught")),
        agents.length ? moreList(agents.map((e) => h("li", h("b", e.detail === "agent posing as a browser" ? "An AI agent posing as a browser" : `An AI agent (${e.detail})`), h("span", ` from ${net(e)}, ${cc(e.cc)}`), h("time.muted.small", ` ${ago(e.t)}`))))
          : h("p.muted", "None yet. This fills when something reads the line meant for AI agents and does what it says.")),
      h("section.panel", h("div.ph", h("h3", "Latest catches")),
        events.length ? moreList(events.map((e) => h("li", h("span.tr-tag", KIND[e.kind] || e.kind), h("span", ` ${e.detail}, ${e.tool}, ${cc(e.cc)}`), h("time.muted.small", ` ${ago(e.t)}`))))
          : h("p.muted", "Nothing notable yet."))));
}

// ---------- discovery clock ----------
function dur(min) { return min == null ? "" : min < 60 ? `${min} min` : min < 2880 ? `${(min / 60).toFixed(min < 600 ? 1 : 0)} h` : `${Math.round(min / 1440)} days`; }
function discovery(d) {
  const rows = arr(d.decoys).map((x) => ({ host: str(x.host, 30), title: str(x.title, 40), cert: str(x.cert, 30), first: str(x.first, 30), n: num(x.n, 0, 0), tool: str(x.tool, 40), cc: str(x.cc, 2), lag: x.lagMin == null ? null : num(x.lagMin, 0, 0) }));
  if (!rows.length) return null;
  const zone = /\.[a-z]{2,}$/i.test(location.hostname) ? location.hostname.split(".").slice(-2).join(".") : "albux.dev";
  return h("section.panel", h("div.ph", h("h3", "Discovery clock"), h("span.muted.small", "decoy hosts that exist only in public certificate logs")),
    h("p.muted.small", "Each name below is linked from nowhere. The only way to find it is to watch Certificate Transparency logs, which record every certificate issued, or to guess. The clock runs from the certificate's start time (it can be backdated by an hour) to the first probe."),
    h("ol.tr-clock", rows.map((x) => h("li",
      h("span.tr-host", h("b", `${x.host}.${zone}`), h("span.muted.small", ` ${x.title}`)),
      x.first ? h("span.tr-found", h("b", x.lag != null ? `found after ${dur(x.lag)}` : "found"), h("span.muted.small", ` by ${x.tool}${x.cc && x.cc !== "??" ? `, ${cc(x.cc)}` : ""} · ${fmtNum(x.n)} probes since`))
        : h("span.tr-found.muted", x.cert ? `in the logs since ${ago(x.cert)}, no probes yet` : "waiting for its certificate to reach the logs")))));
}
// ---------- monthly findings ----------
function intelShare(d) {
  const c2 = new Map(arr(live("map")?.c2?.asns).filter(Array.isArray).map(([a, n]) => [a, num(n, 0, 0)])); if (!c2.size) return null;
  const nets = arr(d.asns).filter((x) => Array.isArray(x)); const total = nets.reduce((a, [, n]) => a + num(n, 0, 0), 0); if (!total) return null;
  const hit = nets.filter(([a]) => c2.has(a)); const n = hit.reduce((a, [, k]) => a + num(k, 0, 0), 0);
  const names = hit.slice(0, 3).map(([a, , nm]) => `${str(nm, 40) || `AS${a}`} (${c2.get(a)} C2 server${c2.get(a) > 1 ? "s" : ""} listed)`);
  return { pct: Math.round((n / total) * 100), nets: hit.length, names };
}
function findingLines(d) {
  const m = d.month || {}; const L = [];
  const total = num(m.total, 0, 0); if (!total) return L;
  const kinds = Object.fromEntries(arr(m.kinds).filter(Array.isArray).map(([k, n]) => [str(k, 20), num(n, 0, 0)]));
  L.push(`${fmtNum(total)} probes from ${fmtNum(num(m.nets, 0, 0))} networks in ${fmtNum(num(m.countries, 0, 0))} countries over the last 30 days.`);
  const topPath = arr(m.paths)[0], topTool = arr(m.tools)[0];
  if (topPath) L.push(`Most wanted: ${str(topPath[0], 60)} (${fmtNum(num(topPath[1], 0, 0))} requests). ${kinds.secret ? `${Math.round((kinds.secret / total) * 100)}% of all probes went for secret files.` : ""}`.trim());
  if (topTool) L.push(`Busiest tool: ${str(topTool[0], 40)}.`);
  const found = arr(d.decoys).filter((x) => x.lagMin != null).map((x) => [str(x.host, 30), num(x.lagMin, 0, 0)]).sort((a, b) => a[1] - b[1]);
  if (found.length) L.push(`Fastest discovery: ${found[0][0]} was probed ${dur(found[0][1])} after its certificate appeared in public logs.`);
  const rep = arr(m.replays).filter(Array.isArray);
  if (rep.length) { const lags = rep.map((r) => num(r[1], 0, 0)).sort((a, b) => a - b); const other = rep.filter((r) => !r[2]).length;
    L.push(`Stolen canary keys were tried ${rep.length} time${rep.length > 1 ? "s" : ""}. Median time from theft to use: ${dur(lags[Math.floor(lags.length / 2)])}. ${other ? `${other} came back from a different network than the one that took ${other > 1 ? "them" : "it"}.` : "All came back from the same network."}`); }
  else L.push("No stolen canary key has been tried yet.");
  const tw = num(m.tripwires, 0, 0); L.push(tw ? `${tw} AI agent${tw > 1 ? "s" : ""} read the hidden instruction and acted on it.` : "No AI agent has taken the bait meant for language models yet.");
  const pay = arr(m.payloads).map((x) => str(x, 40)).filter(Boolean); if (pay.length) L.push(`Exploit attempts seen: ${pay.join(", ")}.`);
  const lg = num(m.logins, 0, 0); if (lg) L.push(`${lg} sign-in attempt${lg > 1 ? "s" : ""} on the decoy login pages (passwords are never read or stored).`);
  const ix = intelShare(d); if (ix) L.push(`${ix.pct}% of probes came from ${ix.nets} network${ix.nets === 1 ? "" : "s"} that also host botnet C2 servers listed by abuse.ch Feodo Tracker: ${ix.names.join(", ")}. Big cloud providers nearly always host a few, so this points to cloud-hosted scanning, not to the same machines.`);
  return L;
}
function findings(d) {
  const L = findingLines(d); if (!L.length) return null;
  const md = ["# Honeypot findings, last 30 days", "", ...L.map((l) => `- ${l}`), "", `Source: ${location.origin}/#trap`, ""].join("\n");
  return h("section.panel.tr-find", h("div.ph", h("h3", "Findings, last 30 days"), h("button.btn.ghost.sm", { type: "button", onclick: () => copyText(md, "Findings copied as Markdown") }, "Copy")),
    h("ul.tr-ev", L.map((l) => h("li", l))));
}
// ---------- Sigma rules ----------
function save(name, body, type = "text/yaml") {
  const a = h("a", { download: name }); a.setAttribute("href", URL.createObjectURL(new Blob([body], { type })));   // blob: URL we just made ourselves
  document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}
function sigma(d) {
  const rules = arr(d.sigma).map((r) => ({ title: str(r.title, 120), file: str(r.file, 60).replace(/[^\w.-]/g, "_"), yaml: str(r.yaml, 6000) })).filter((r) => r.yaml);
  if (!rules.length) return null;
  return h("section.panel", { id: "trSigma" }, h("div.ph", h("h3", "Detection rules from these catches"), h("button.btn.ghost.sm", { type: "button", onclick: () => save("fpcafe-honeypot-sigma.yml", rules.map((r) => r.yaml).join("---\n")) }, "Download all")),
    h("p.muted.small", "Sigma rules for web server logs, rebuilt every minute from what the traps actually saw. Convert them for Splunk, Sentinel, Elastic or Google SecOps with sigma-cli, then test them on your own logs before you turn them on."),
    h("div.tr-sig", rules.map((r) => h("details", h("summary", h("b", r.title), h("span.muted.small", ` ${r.file}`)), h("pre.tr-yaml", r.yaml),
      h("div.row", h("button.btn.sm", { type: "button", onclick: () => copyText(r.yaml, "Rule copied") }, "Copy"), h("button.btn.ghost.sm", { type: "button", onclick: () => save(r.file, r.yaml) }, "Download"))))));
}

// ---------- attack flow (SASE-style): who came, where they came in, what they went for ----------
// Built from real tool-by-trap counts. The middle column follows from the trap itself (decoy hosts and
// sign-ins arrive on the decoy subdomains, mail on the email traps, the rest on the main site).
const SVGNS = "http://www.w3.org/2000/svg";
const sv = (tag, attrs = {}, ...kids) => { const e = document.createElementNS(SVGNS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v)); kids.flat().forEach((c) => c != null && e.append(c)); return e; };
const svText = (attrs, text) => { const t = sv("text", attrs); t.textContent = text; return t; };
const ENTRY = { decoy: "decoys", login: "decoys", email: "mail" };
const ENTRIES = [["site", "Main site", "fpcafe.albux.dev paths"], ["decoys", "Decoy subdomains", "found via certificate logs"], ["mail", "Email traps", "addresses hidden as bait"]];
const TACTIC = (kind) => { const t = (ATTACK_IDS[kind] || ""); return /^T1595|^T1596|^T1589/.test(t) ? "Recon" : /^T1552|^T1110/.test(t) ? "Credential access" : /^T1078|^T1190/.test(t) ? "Initial access" : kind === "tripwire" ? "AI agent" : ""; };
const ATTACK_IDS = { secret: "T1552.001", scan: "T1595.003", vuln: "T1595.002", depth2: "T1595.003", depth3: "T1078", payload: "T1190", canary: "T1078", decoy: "T1596.003", login: "T1110", email: "T1589.002", other: "T1595" };
// Redraw the flow when the panel width changes a lot (window resized, sidebar opened), so it keeps filling it.
let flowW = 0, flowT = 0;
addEventListener("resize", () => { clearTimeout(flowT); flowT = setTimeout(() => {
  const f = $("#trBody .tr-flow"); if (!f || !data) return;
  if (Math.abs(($("#trBody").clientWidth - 40) - flowW) < 40) return;
  const n = flowChart(data); if (n) f.replaceWith(n);
}, 250); });
function flowChart(d) {
  const flows = arr(d.flows).filter((f) => Array.isArray(f) && f.length === 3).map(([t, k, n]) => [str(t, 40) || "unknown", str(k, 20), num(n, 0, 0)]).filter((f) => f[2] > 0 && KIND[f[1]]);
  if (flows.length < 2) return null;
  // Left: the six busiest tools, the rest folded into "Everything else". Each thread is one tool, one way in, one trap.
  const byTool = new Map(); flows.forEach(([t, , n]) => byTool.set(t, (byTool.get(t) || 0) + n));
  const topTools = [...byTool].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([t]) => t);
  const OTHER_T = "Everything else";
  const T = new Map();
  for (const [t, k, n] of flows) {
    const l = topTools.includes(t) ? t : OTHER_T, c = ENTRY[k] || "site", key = `${l}\u0000${c}\u0000${k}`;
    const o = T.get(key) || { l, c, r: k, n: 0 }; o.n += n; T.set(key, o);
  }
  const threads = [...T.values()];
  const tot = (side, key) => threads.reduce((a, x) => a + (x[side] === key ? x.n : 0), 0);
  const total = threads.reduce((a, x) => a + x.n, 0);
  const lOrder = [...new Set(threads.map((x) => x.l))].sort((a, b) => (a === OTHER_T) - (b === OTHER_T) || tot("l", b) - tot("l", a));
  const cOrder = ENTRIES.map((e) => e[0]).filter((c) => threads.some((x) => x.c === c));
  const rOrder = [...new Set(threads.map((x) => x.r))].sort((a, b) => cOrder.indexOf(ENTRY[a] || "site") - cOrder.indexOf(ENTRY[b] || "site") || tot("r", b) - tot("r", a));

  // Drawn to the panel's real width (one unit is one pixel): it stretches across wide screens while the text
  // stays the same size. Columns sit at the left edge, the middle and the right edge, like a full-width Sankey.
  const avail = ($("#trBody")?.clientWidth || 1100) - 40;
  flowW = avail;
  const W = Math.round(Math.min(1900, Math.max(960, avail)));
  const H = Math.round(Math.min(640, Math.max(470, W * 0.36)));
  const BAR = 14, TOP = 34, GAP = 7, SLOT = 24;
  const X = { l: 0, c: Math.round(W * 0.47), r: W - BAR };
  // Thickness follows hits on a slightly softened scale, so one huge source can't flatten everything else.
  const raw = (n) => Math.pow(n, 0.85);
  const colHeight = (side, order, s) => order.reduce((a, key) => a + Math.max(SLOT, threads.reduce((q, x) => q + (x[side] === key ? raw(x.n) * s : 0), 0)), 0) + GAP * (order.length - 1);
  let lo = 0, hi = 10;
  for (let i = 0; i < 40; i++) { const m = (lo + hi) / 2; if (Math.max(colHeight("l", lOrder, m), colHeight("c", cOrder, m), colHeight("r", rOrder, m)) > H - TOP - 6) hi = m; else lo = m; }
  threads.forEach((x) => { x.w = Math.max(0.6, raw(x.n) * lo); });
  // Every column fills the full height: whatever room is left over is shared out as space between its nodes.
  const lay = (side, order) => { const out = new Map();
    const hs = order.map((key) => threads.reduce((a, x) => a + (x[side] === key ? x.w : 0), 0)), slots = hs.map((h) => Math.max(SLOT, h));
    const free = H - TOP - 6 - slots.reduce((a, b) => a + b, 0), gap = order.length > 1 ? Math.min(90, free / (order.length - 1)) : 0;
    let y = TOP + (order.length > 1 ? Math.max(0, (free - gap * (order.length - 1)) / 2) : free / 2);
    order.forEach((key, i) => { const h = hs[i], slot = slots[i];
      out.set(key, { x: X[side], y: y + (slot - h) / 2, h, slot, top: y, n: tot(side, key), a: 0, b: 0 }); y += slot + gap; });
    return out; };
  const Ln = lay("l", lOrder), Cn = lay("c", cOrder), Rn = lay("r", rOrder);
  // Stack threads at each node in an order that keeps crossings low.
  const by = (...keys) => (a, b) => { for (const [o, f] of keys) { const dd = o.indexOf(a[f]) - o.indexOf(b[f]); if (dd) return dd; } return 0; };
  threads.sort(by([cOrder, "c"], [rOrder, "r"])).forEach((x) => { const nd = Ln.get(x.l); x.y0 = nd.y + nd.a; nd.a += x.w; });
  threads.sort(by([lOrder, "l"], [rOrder, "r"])).forEach((x) => { const nd = Cn.get(x.c); x.y1 = nd.y + nd.a; nd.a += x.w; });
  threads.sort(by([rOrder, "r"], [lOrder, "l"])).forEach((x) => { const nd = Cn.get(x.c); x.y2 = nd.y + nd.b; nd.b += x.w; });
  threads.sort(by([cOrder, "c"], [lOrder, "l"])).forEach((x) => { const nd = Rn.get(x.r); x.y3 = nd.y + nd.a; nd.a += x.w; });

  // Soft pastel colours. Bands blend from the colour they leave to the colour they arrive at.
  const TOOLC = ["#8CC4FA", "#F7A08C", "#7EE0BD", "#F8C886", "#CDB4F2", "#86D8E0"];
  const toolCol = (key) => (key === OTHER_T ? "#A7AFC2" : TOOLC[lOrder.indexOf(key) % TOOLC.length]);
  const COL = { site: "#78DEC8", decoys: "#F7CB72", mail: "#B9A2F5" };
  const TAC_COL = { Recon: "#EBD9A6", "Credential access": "#F4998B", "Initial access": "#F7B27A", "AI agent": "#C6ABF5" };
  const kindCol = (key) => TAC_COL[TACTIC(key)] || "#B8C0D0";
  const cName = (c) => ENTRIES.find((e) => e[0] === c)[1];
  const defs = sv("defs"), paths = [];
  const lighten = (hex, t) => "#" + [1, 3, 5].map((i) => Math.round(parseInt(hex.slice(i, i + 2), 16) + (255 - parseInt(hex.slice(i, i + 2), 16)) * t).toString(16).padStart(2, "0")).join("");
  const grad = (from, to, xa, xb) => { const id = `flg_${from.slice(1)}_${to.slice(1)}_${xa}`;
    if (!defs.querySelector("#" + id)) defs.append(sv("linearGradient", { id, gradientUnits: "userSpaceOnUse", x1: xa, y1: 0, x2: xb, y2: 0 }, sv("stop", { offset: 0, "stop-color": from }), sv("stop", { offset: 1, "stop-color": to })));
    return `url(#${id})`; };
  // Classic Sankey ribbons: each leaves and arrives level, and sweeps between in one long, smooth curve.
  const band = (x0, ya, x1, yb, w) => { const m = (x0 + x1) / 2, c = (n) => n.toFixed(1);
    return `M${x0},${c(ya)} C${c(m)},${c(ya)} ${c(m)},${c(yb)} ${x1},${c(yb)} L${x1},${c(yb + w)} C${c(m)},${c(yb + w)} ${c(m)},${c(ya + w)} ${x0},${c(ya + w)} Z`; };
  // A faint, pale shimmer drifts left to right through the ribbons. It stops only with the site's Calm setting;
  // if the device asks for less motion it drifts more slowly.
  const calm = document.documentElement.classList.contains("calm");
  const slow = matchMedia("(prefers-reduced-motion: reduce)").matches ? 1.8 : 1;
  const BEAMS = [[Math.round(W * 0.4), 9, 0], [Math.round(W * 0.55), 13, -6.5]];
  const beamId = (i) => `flbeam${i}`;
  BEAMS.forEach(([bw, dur, begin], i) => {
    const g = sv("linearGradient", { id: beamId(i), gradientUnits: "userSpaceOnUse", x1: BAR - bw * 0.7, y1: 0, x2: BAR + bw * 0.3, y2: 0 },
      [[0, 0], [0.25, 0.015], [0.42, 0.05], [0.5, 0.09], [0.58, 0.05], [0.75, 0.015], [1, 0]].map(([o, a]) => sv("stop", { offset: o, "stop-color": "#F4F7FF", "stop-opacity": a })));
    if (!calm) g.append(sv("animateTransform", { attributeName: "gradientTransform", type: "translate", from: "0 0", to: `${W - 2 * BAR + bw * 0.4} 0`, dur: `${(dur * slow).toFixed(1)}s`, begin: `${(begin * slow).toFixed(1)}s`, repeatCount: "indefinite" }));
    defs.append(g);
  });
  for (const x of threads) {
    const tip = `${x.l} → ${cName(x.c)} → ${KIND[x.r]}: ${fmtNum(x.n)} hits`;
    for (const [dpath, fill] of [[band(X.l + BAR, x.y0, X.c, x.y1, x.w), grad(toolCol(x.l), COL[x.c], X.l + BAR, X.c)], [band(X.c + BAR, x.y2, X.r, x.y3, x.w), grad(COL[x.c], kindCol(x.r), X.c + BAR, X.r)]]) {
      const g = sv("g", { class: "fl-th" }); Object.assign(g.dataset, { l: x.l, c: x.c, r: x.r });
      const t = sv("title"); t.textContent = tip;
      g.append(t, sv("path", { d: dpath, fill, class: "fl-rib" }), ...BEAMS.map((_, i) => sv("path", { d: dpath, fill: `url(#${beamId(i)})`, class: "fl-beam" })));
      paths.push(g);
    }
  }
  // Nodes: solid bars with their labels beside them (inside the chart, as on SOC dashboards).
  const pct = (n) => (n / total < 0.01 ? "<1" : Math.round((n / total) * 100));
  const nodes = [];
  const label = (x, y, anchor, name, extra) => { const t = svText({ x, y, "text-anchor": anchor, class: "fl-lab" }, name);
    if (extra) { const sp = sv("tspan", { class: "fl-num", dx: 8 }); sp.textContent = extra; t.append(sp); } return t; };
  for (const [key, nd] of Ln) nodes.push(sv("g", { class: "fl-node", "data-side": "l", "data-key": key },
    sv("rect", { x: 0, y: nd.top, width: 230, height: nd.slot, class: "fl-hit" }),
    sv("rect", { x: nd.x, y: nd.y, width: BAR, height: Math.max(nd.h, 2), rx: 2, fill: toolCol(key) }),
    label(BAR + 10, nd.top + nd.slot / 2 + 5, "start", key, `${fmtNum(nd.n)}`)));
  for (const [key, nd] of Cn) nodes.push(sv("g", { class: "fl-node", "data-side": "c", "data-key": key },
    sv("rect", { x: nd.x, y: nd.top, width: 240, height: nd.slot, class: "fl-hit" }),
    sv("rect", { x: nd.x, y: nd.y, width: BAR, height: Math.max(nd.h, 2), rx: 2, fill: COL[key] }),
    label(nd.x + BAR + 10, nd.top + nd.slot / 2 + 5, "start", cName(key), `${fmtNum(nd.n)} · ${pct(nd.n)}%`)));
  for (const [key, nd] of Rn) { const tac = TACTIC(key);
    const t = label(nd.x - 10, nd.top + nd.slot / 2 + 5, "end", KIND[key], `${fmtNum(nd.n)}`);
    if (tac) { const sp = sv("tspan", { class: "fl-tac", dx: 8 }); sp.textContent = tac; t.append(sp); }
    nodes.push(sv("g", { class: "fl-node", "data-side": "r", "data-key": key },
      sv("rect", { x: nd.x - 330, y: nd.top, width: 330 + BAR, height: nd.slot, class: "fl-hit" }),
      sv("rect", { x: nd.x, y: nd.y, width: BAR, height: Math.max(nd.h, 2), rx: 2, fill: kindCol(key) }), t)); }
  const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "flowsvg", role: "img", "aria-label": `Attack flow for ${SPAN(days)}: ${lOrder.map((k) => `${k} ${fmtNum(tot("l", k))}`).join(", ")}` },
    svText({ x: 0, y: 16, class: "fl-col" }, "Who knocked"), svText({ x: X.c, y: 16, class: "fl-col" }, "Way in"),
    svText({ x: W - 4, y: 16, "text-anchor": "end", class: "fl-col" }, "What they went for  ·  ATT&CK tactic"),
    defs, sv("g", {}, paths), sv("g", {}, nodes));
  const cap = h("p.fl-cap", "Point at any tool, way in or trap to follow its threads end to end.");
  const idle = cap.textContent;
  // Hover a node: light every thread that passes through it, and the nodes those threads touch.
  const hl = (side, key) => {
    svg.classList.toggle("fl-focus", !!key); const touch = { l: new Set(), c: new Set(), r: new Set() };
    for (const p of paths) { const on = !!key && p.dataset[side] === key; p.classList.toggle("on", on); if (on) ["l", "c", "r"].forEach((s) => touch[s].add(p.dataset[s])); }
    nodes.forEach((g) => g.classList.toggle("on", !!key && touch[g.dataset.side].has(g.dataset.key)));
    if (!key) { cap.textContent = idle; return; }
    let n = 0; const dest = new Map();
    threads.forEach((x) => { if (x[side] === key) { n += x.n; const o = side === "r" ? x.l : x.r; dest.set(o, (dest.get(o) || 0) + x.n); } });
    const name = side === "l" ? key : side === "c" ? cName(key) : KIND[key];
    const list = [...dest].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${side === "r" ? k : KIND[k]} ${fmtNum(v)}`).join(", ");
    put(cap, h("b", name), ` · ${fmtNum(n)} hits · ${side === "r" ? "sent by" : "went for"} ${list}`);
  };
  svg.addEventListener("pointerover", (e) => { const g = e.target.closest(".fl-node"); if (g) hl(g.dataset.side, g.dataset.key); else if (!e.target.closest(".fl-th")) hl(); });
  svg.addEventListener("pointerleave", () => hl());
  const legend = h("p.fl-legend.muted.small", ENTRIES.filter(([k]) => cOrder.includes(k)).map(([k, l, sub]) => { const sp = h("span.fl-key"); sp.style.setProperty("--c", COL[k]); return h("span.fl-li", sp, h("b", l), " ", sub); }));
  return h("section.panel.tr-flow", h("div.ph", h("h3", "How attackers move through the trap"), h("span.muted.small", SPAN(days))),
    h("div.flowwrap", svg), cap, legend,
    h("p.muted.small", `${fmtNum(total)} hits in the visible flow. Thicker ribbons carry more hits. Each ribbon blends from the colour it leaves to the colour it arrives at. Tools are named by their user agent, which attackers can fake.`));
}

// ---------- MITRE ATT&CK Navigator layer ----------
// Turns this range's catches into a layer file for MITRE's ATT&CK Navigator, so the techniques attackers
// actually used against this site light up on the real matrix. Built in the browser from the numbers above.
function navLayer(d) {
  const by = new Map();
  for (const k of arr(d.kinds)) { const id = str(arr(k.attack)[0], 12); if (!/^T\d{4}(\.\d{3})?$/.test(id)) continue;
    const e = by.get(id) || { n: 0, what: new Set() }; e.n += num(k.n, 0, 0); e.what.add(KIND[k.kind] || str(k.kind, 30)); by.set(id, e); }
  if (!by.size) return null;
  const max = Math.max(...[...by.values()].map((e) => e.n));
  const techniques = [], parents = new Set();
  for (const [id, e] of by) {
    techniques.push({ techniqueID: id, score: e.n, comment: `${fmtNum(e.n)} hit${e.n === 1 ? "" : "s"}: ${[...e.what].join(", ")}`, enabled: true, showSubtechniques: false });
    const parent = id.split(".")[0];   // expand the parent once, so its sub-technique is visible in the matrix
    if (id.includes(".") && !by.has(parent) && !parents.has(parent)) { parents.add(parent); techniques.push({ techniqueID: parent, showSubtechniques: true, enabled: true }); }
  }
  return { name: `FP Café honeypot, ${SPAN(days)}`, versions: { layer: "4.5", navigator: "5.1.0" }, domain: "enterprise-attack",
    description: `Techniques seen by the FP Café honeypot (https://fpcafe.albux.dev/#trap). Generated ${new Date().toISOString().slice(0, 16)}Z. Counts are hits; no IP addresses are kept.`,
    sorting: 3, hideDisabled: false, techniques, gradient: { colors: ["#fff3d6", "#f5b841", "#e5484d"], minValue: 0, maxValue: max },
    legendItems: [], metadata: [{ name: "source", value: "https://fpcafe.albux.dev/#trap" }], showTacticRowBackground: false, selectTechniquesAcrossTactics: true };
}
function navigator(d) {
  const layer = navLayer(d); if (!layer) return null;
  const ids = layer.techniques.filter((t) => t.score).map((t) => t.techniqueID);
  return h("section.panel", { id: "trNav" }, h("div.ph", h("h3", "See it on the ATT&CK matrix"),
      h("button.btn.ghost.sm", { type: "button", onclick: () => save(`fpcafe-honeypot-${days}d.json`, JSON.stringify(layer, null, 2), "application/json") }, "Download file")),
    h("p.muted.small", `${ids.length} technique${ids.length === 1 ? "" : "s"} seen ${SPAN(days)}: ${ids.join(", ")}. "Open in ATT&CK Navigator" loads it straight into MITRE's matrix; darker cells were hit more often. Or download the file and use "Open Existing Layer", then "Upload from local".`),
    h("p.small", ext(`https://mitre-attack.github.io/attack-navigator/#layerURL=${encodeURIComponent(`${location.origin}/api/trap?view=layer&days=${days}`)}`, "Open in ATT&CK Navigator")));
}

// ---------- browser security reports ----------
const CSP_WHAT = (dir, src) => {
  if (dir === "require-trusted-types-for" || dir === "trusted-types") return "Unsafe HTML write refused (Trusted Types)";
  if (dir.startsWith("script-src")) return src === "inline" ? "Inline script refused" : src === "eval" ? "Code evaluation (eval) refused" : `Script from ${src} refused`;
  if (dir.startsWith("style-src")) return src === "inline" ? "Inline style refused" : `Style from ${src} refused`;
  if (dir === "frame-ancestors") return "Someone tried to put the site in a frame";
  if (dir === "connect-src") return `Connection to ${src} refused`;
  if (dir === "img-src") return `Image from ${src} refused`;
  if (dir === "form-action") return `Form posting to ${src} refused`;
  return `${dir}: ${src}`;
};
function blocked(d) {
  const rows = arr(d.csp).filter(Array.isArray).map(([dir, src, n]) => [CSP_WHAT(str(dir, 40), str(src, 60)), num(n, 0, 0)]);
  return h("section.panel", { id: "trCsp" }, h("div.ph", h("h3", "Blocked by visitors' browsers"), h("span.muted.small", RANGE[days] || "")),
    h("p.muted.small", "The site's security policy tells browsers to block injected scripts, unsafe HTML and framing, and to report it here. Only the rule and what was blocked are kept. Reports caused by browser extensions are ignored."),
    rows.length ? bars(rows) : h("p.small", "Nothing blocked in this range. That's the goal."));
}

// ---------- full activity log ----------
const logUrl = (csv) => `/api/trap?view=log&days=${days}&page=${log.page}${log.kind ? `&kind=${encodeURIComponent(log.kind)}` : ""}${log.cc ? `&cc=${encodeURIComponent(log.cc)}` : ""}${log.q ? `&q=${encodeURIComponent(log.q)}` : ""}${csv ? "&format=csv" : ""}`;
async function pullLog() {
  const box = $("#trLogBody"); if (!box) return;
  $("#trCsv").setAttribute("href", logUrl(true));
  log.busy = true; put(box, h("p.muted.small", "Loading the log."));
  try { const r = await fetch(logUrl(false), { headers: { Accept: "application/json" } }); const d = r.ok ? await r.json() : null;
    log.rows = arr(d?.rows); log.more = !!d?.more; } catch { log.rows = []; log.more = false; }
  log.busy = false; renderLog();
}
function renderLog() {
  const box = $("#trLogBody"); if (!box) return;
  if (!log.rows.length) { put(box, h("p.muted.small", log.page ? "No older rows." : "Nothing matches.")); return; }
  const rows = log.rows.map((r) => h("tr", h("td", str(r.day, 10)), h("td", str(r.path, 60)), h("td", h("span.tr-tag", str(r.attack, 12)), " ", KIND[r.kind] || str(r.kind, 20)),
    h("td", str(r.tool, 40)), h("td", r.name ? [str(r.name, 50), h("span.muted.small", ` AS${num(r.asn, 0, 0)}`)] : r.asn ? `AS${num(r.asn, 0, 0)}` : "Unknown"), h("td", cc(str(r.cc, 2))), h("td.num", fmtNum(num(r.n, 0, 0)))));
  put(box, h("div.tr-tablew", h("table.tr-table", h("thead", h("tr", ["Day", "Trap", "Kind", "Tool", "Network", "Country", "Hits"].map((x) => h("th", { scope: "col" }, x)))), h("tbody", rows))),
    h("div.row.tr-pager", h("button.btn.ghost.sm", { type: "button", disabled: log.page === 0, onclick: () => { log.page--; pullLog(); } }, "Newer"),
      h("span.muted.small", `Page ${log.page + 1}`), h("button.btn.ghost.sm", { type: "button", disabled: !log.more, onclick: () => { log.page++; pullLog(); } }, "Older")));
}

// ---------- email traps ----------
function mailTraps(d) {
  const rows = arr(d.email).map((x) => ({ addr: str(x.addr, 40), where: str(x.where, 60), n: num(x.n, 0, 0), first: str(x.first, 10) }));
  if (!rows.length) return null;
  const zone = /\.[a-z]{2,}$/i.test(location.hostname) ? location.hostname.split(".").slice(-2).join(".") : "albux.dev";
  const ev = arr(d.emailEvents).map((e) => ({ t: str(e.t, 30), detail: str(e.detail, 100) }));
  return h("section.panel", h("div.ph", h("h3", "Email traps"), h("span.muted.small", "addresses that exist only inside the bait")),
    h("p.muted.small", "Each address is written in one place only. Mail to it shows which source a scraper harvested, and how long until spam or phishing arrives. Only the sender's domain is kept, never the message."),
    h("ol.tr-clock", rows.map((x) => h("li", h("span.tr-host", h("b", `${x.addr}${zone}`), h("span.muted.small", ` planted in ${x.where}`)),
      h("span.tr-found" + (x.n ? "" : ".muted"), x.n ? [h("b", `${fmtNum(x.n)} email${x.n > 1 ? "s" : ""}`), h("span.muted.small", ` since ${x.first}`)] : "no mail yet")))),
    ev.length ? h("div", h("p.lbl", "Latest"), moreList(ev.map((e) => h("li", h("span", e.detail), h("time.muted.small", ` ${ago(e.t)}`))))) : null);
}
// ---------- since launch (monthly totals, kept beyond the 30-day log) ----------
function sinceLaunch(d) {
  const by = new Map();
  for (const m of arr(d.months).filter(Array.isArray)) { const k = str(m[0], 7); by.set(k, (by.get(k) || 0) + num(m[2], 0, 0)); }
  if (by.size < 1) return null;
  const rows = [...by.entries()].sort((a, b) => a[0].localeCompare(b[0])); const total = rows.reduce((a, [, n]) => a + n, 0);
  const label = (k) => { try { return new Date(k + "-01T00:00:00Z").toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" }); } catch { return k; } };
  return h("section.panel", h("div.ph", h("h3", "Since launch"), h("span.muted.small", `${fmtNum(total)} probes in total, kept as monthly totals`)), bars(rows.reverse().map(([k, n]) => [label(k), n])));
}
