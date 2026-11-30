// About: what FP Café is, who runs it, and how it's built. Written for two readers at once: recruiters and
// managers get the plain-English version first, engineers get the architecture and security choices. The
// numbers at the top are read live from the site's own feeds; any that aren't available are left out.
import { $, h, html, put, ext, ago, arr, num, fmtNum } from "../core.js";
import { load, loaded } from "../data.js";
import { OWNER, SOURCES } from "../content/site.js";

const SKILLS = [
  ["Threat intelligence", "Live CVEs ranked by exploitation, malware families and ransomware activity.", [["CVE menu", "menu"], ["Malware bar", "malware"]]],
  ["Detection engineering", "Searchable Sigma, Splunk, KQL and YARA-L rules, plus Sigma rules generated from real honeypot traffic.", [["Detection lab", "detect"], ["Honeypot", "trap"]]],
  ["Deception and honeypots", "Decoy pages, fake credentials that alert when reused, decoy subdomains and email traps.", [["Honeypot", "trap"]]],
  ["Incident response", "Playbooks, an incident drill and a guide for when you're under attack.", [["SOC playbook", "playbook"], ["Under attack", "underattack"]]],
  ["Security automation", "Automation recipes with human sign-off, and data pipelines that run on a schedule.", [["Automation lab", "automate"]]],
  ["Risk and compliance", "A working risk register, policy violation handling and the main standards and laws.", [["Risk & compliance", "grc"]]],
  ["Secure web development", "Strict content security policy, no cookies or trackers, input validation and automated tests.", []],
  ["Cloud and email security", "Serverless on Cloudflare, DNSSEC, CAA, and SPF, DKIM and DMARC set to reject.", []],
];
const STACK = [
  ["Your browser", "Static pages and plain JavaScript modules. No framework, no build step, no third-party scripts apart from Cloudflare's privacy-friendly analytics."],
  ["Cloudflare Pages and Functions", "Serve the site and a few small APIs: live feeds, the honeypot and an opt-in leaderboard. Every API route is on an allowlist."],
  ["Cloudflare D1 and a Worker", "A small database for honeypot statistics (no IP addresses stored) and a separate Worker for the decoy subdomains and email traps."],
  ["GitHub Actions", "Scheduled pipelines fetch, validate and publish the data every few minutes to every few hours. Secrets live only in GitHub and Cloudflare."],
];
const SECURITY = [
  "Content security policy blocks inline scripts, inline styles, frames and form posts.",
  "Trusted Types: the browser refuses any HTML that didn't pass through one small, reviewed piece of code.",
  "Third-party build actions are pinned to exact versions, so a hijacked dependency can't slip in.",
  "Everything from outside is validated twice: when the pipeline fetches it and again in your browser.",
  "Data from feeds is added to the page as text, never as HTML.",
  "No logins, cookies or trackers. Your progress stays in your browser.",
  "HTTPS only with HSTS, DNSSEC and CAA records on the domain.",
  "Automated tests, security checks and secret scanning on every push.",
  "A security.txt file and a published way to report vulnerabilities.",
];
const RULES = [
  ["Nothing is made up", "Every number comes from a named source. If a source is down, the page says so instead of guessing."],
  ["Every item links to its source", "So you can check it yourself."],
  ["Freshness is always shown", "Lists say how old their newest item is, so stale data can't pass as new."],
  ["No victim names", "Ransomware is shown as counts only."],
];

export async function mount(sec) {
  html(sec, `<div class="ab-hero">
    <p class="ab-kick">About this site</p>
    <h1>A live security operations portfolio, built to be used.</h1>
    <p class="ab-lead" id="abLead"></p>
  </div>
  <div class="ab-nums" id="abNums" aria-live="polite"></div>
  <div class="ab-two">
    <section class="panel ab-read"><h2>In plain English</h2><ul class="ab-list" id="abPlain"></ul></section>
    <section class="panel ab-read"><h2>For engineers</h2><ul class="ab-list" id="abTech"></ul></section>
  </div>
  <section class="ab-sec"><h2>What it demonstrates</h2><div class="ab-skills" id="abSkills"></div></section>
  <section class="ab-sec" id="abHow"><h2>How it works</h2><ol class="ab-flow" id="abFlow"></ol></section>
  <div class="ab-two">
    <section class="panel"><h2>Security choices</h2><ul class="tight" id="abSec"></ul></section>
    <section class="panel"><h2>House rules for data</h2><dl class="ab-rules" id="abRules"></dl></section>
  </div>
  <section class="ab-sec" id="abSources"><h2>Data sources</h2><p class="muted">Live data is checked every few minutes, with a full refresh every few hours. Every item on the site links back to its source.</p><ul class="ab-src" id="abSrc"></ul></section>
  <section class="panel ab-contact"><h2>Get in touch</h2><div id="abContact"></div></section>`);
  $("#abLead").textContent = `FP Café is a break room for security analysts with real, live threat data: what's being exploited today, what attackers are scanning for, and a honeypot that catches them in the act. It's designed, deployed and run by one blue teamer.`;
  put($("#abPlain"), [
    ["What it is", "A website for security operations (SOC) teams, with live threat information, training tools and games."],
    ["Why it matters", "It shows day-to-day SOC skills working on real data, not a tutorial copied from a course."],
    ["Is it real?", "Yes. It runs on the public internet and catches real attackers. The numbers on this page are live."],
    ["Who built it", `One blue teamer. ${OWNER.role}.`],
  ].map(([t, d]) => h("li", h("b", t), h("span", d))));
  put($("#abTech"), [
    ["Stack", "Static ES modules on Cloudflare Pages, Pages Functions, D1 and Workers. Python and GitHub Actions for data."],
    ["Data", `${SOURCES.length} public sources, validated against a schema at fetch time and again in the browser.`],
    ["Honeypot", "Decoy routes, HMAC-signed canary tokens, certificate-transparency timing and ATT&CK mapping. No IPs stored."],
    ["Quality", "Unit tests for the pipeline and APIs, security checks and secret scanning on every push."],
  ].map(([t, d]) => h("li", h("b", t), h("span", d))));
  put($("#abSkills"), SKILLS.map(([t, d, links]) => h("div.ab-skill", h("h3", t), h("p", d),
    links.length ? h("p.ab-go", links.map(([l, v]) => h("a", { href: "#" + v }, l))) : null)));
  put($("#abFlow"), STACK.map(([t, d]) => h("li", h("b", t), h("span", d))));
  put($("#abSec"), SECURITY.map((x) => h("li", x)));
  put($("#abRules"), RULES.flatMap(([t, d]) => [h("dt", t), h("dd", d)]));
  put($("#abSrc"), SOURCES.map(([n, u, w]) => h("li", u.startsWith("#") ? h("a", { href: u }, n) : ext(u, n), h("span.muted", w))));
  put($("#abContact"),
    h("p", "Questions, feedback or a role you think I'd fit? Email is the only way in: there are no forms on this site, on purpose, so there's nothing extra to attack."),
    h("ul.ab-mail", h("li", h("b", "General: "), mailto(OWNER.email)), h("li", h("b", "Security issues: "), mailto(OWNER.security), h("span.muted", ". Please read the "), ext(OWNER.policy, "security policy", "ab-inl"), h("span.muted", " first.")),
      h("li", h("b", "Source code: "), ext(OWNER.repo, "GitHub"))));
  nums();
  await Promise.all([load("cves"), load("detections")]);
  let trap = null;
  try { const r = await fetch("/api/trap", { headers: { Accept: "application/json" }, credentials: "omit" }); trap = r.ok ? await r.json() : null; } catch { trap = null; }
  nums(trap);
}
export function refresh() { nums(); }
// #about?how and #about?sources jump to that part of the page (after the router's scroll to the top).
export function show() {
  const part = { how: "abHow", sources: "abSources" }[(location.hash.split("?")[1] || "").toLowerCase()];
  if (part) setTimeout(() => $("#" + part)?.scrollIntoView({ block: "start" }), 0);
}
// mailto links are written by hand here because h() only allows https and in-page (#) links.
function mailto(addr) { const a = h("a"); a.setAttribute("href", "mailto:" + addr); a.textContent = addr; return a; }

let lastTrap = null;
function nums(trap) {
  if (trap !== undefined) lastTrap = trap;
  const t = lastTrap; const out = [];
  if (t?.on && Array.isArray(t.months)) {
    const rows = t.months.filter((m) => Array.isArray(m) && /^\d{4}-\d{2}$/.test(String(m[0])));
    const total = rows.reduce((a, m) => a + num(m[2], 0, 0), 0);
    const firstMonth = rows.map((m) => String(m[0])).sort()[0];
    const since = firstMonth ? new Date(firstMonth + "-01T00:00:00Z").toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" }) : "";
    if (total) out.push([fmtNum(total), "probes caught by the honeypot", since ? `since ${since}` : "since launch", "#trap"]);
  }
  if (t?.on && num(t.today, 0, 0)) out.push([fmtNum(num(t.today, 0, 0)), "probes today", "live", "#trap"]);
  const c = loaded("cves");
  if (c?.stats?.kevTotal) out.push([fmtNum(c.stats.kevTotal), "exploited CVEs tracked", c.generated ? `updated ${ago(c.generated)}` : "", "#menu"]);
  const d = loaded("detections");
  const rules = arr(d?.rules).length;
  if (rules) out.push([fmtNum(rules), "detection rules indexed", d.generated ? `updated ${ago(d.generated)}` : "", "#detect"]);
  out.push([String(SOURCES.length), "public data sources", "each item links back", "#about"]);
  put($("#abNums"), out.map(([n, l, s, href]) => h("a.ab-num", { href }, h("b", n), h("span", l), s ? h("small", s) : null)));
}
