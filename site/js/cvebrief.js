// The gist of a CVE in plain words: what the weakness is, who can reach it, which versions are hit,
// what fixes it and how soon to patch. Built only from the CVE's own data (CWE, CVSS vector, versions,
// CISA KEV, exploit signals, EPSS). When a piece is missing it says so instead of guessing.
import { h, ext, ago } from "./core.js";
import { CWE } from "./content/cwe.js";

const EDGE = /vpn|firewall|gateway|netscaler|citrix|fortios|fortigate|forti|pan-os|globalprotect|ivanti|connect secure|sonicwall|sonicos|\basa\b|big-ip|\bf5\b|router|sd-wan|zyxel|draytek|juniper|check point|exchange|sharepoint|confluence|moveit|gitlab|jenkins/i;
const TEXT_WEAK = [[/sql injection/i, "SQL injection"], [/cross[- ]site scripting|\bxss\b/i, "Cross-site scripting (XSS)"], [/command injection/i, "Command injection"],
  [/path traversal|directory traversal/i, "Path traversal"], [/deseriali[sz]ation/i, "Unsafe deserialization"], [/use[- ]after[- ]free/i, "Use after free"],
  [/buffer overflow|out-of-bounds write/i, "Memory corruption"], [/server-side request forgery|\bssrf\b/i, "Server-side request forgery (SSRF)"],
  [/authentication bypass/i, "Authentication bypass"], [/privilege escalation|elevation of privilege/i, "Privilege escalation"],
  [/remote code execution/i, "Remote code execution"], [/denial of service/i, "Denial of service"], [/csrf|cross-site request forgery/i, "Cross-site request forgery (CSRF)"],
  [/hard-?coded/i, "Hard-coded secret"], [/file upload/i, "Unrestricted file upload"], [/information disclosure|sensitive information/i, "Information leak"]];

export const product = (c) => (c.product || c.vendor || "this product").replace(/\s+/g, " ").trim();

export function parseVector(v) {
  const m = {}; const s = String(v || "");
  for (const part of s.split("/").slice(1)) { const [k, x] = part.split(":"); if (k && x) m[k] = x; }
  const v4 = s.startsWith("CVSS:4");
  return { ok: !!m.AV, av: m.AV, pr: m.PR, ui: m.UI, ac: m.AC, at: m.AT, c: v4 ? m.VC : m.C, i: v4 ? m.VI : m.I, a: v4 ? m.VA : m.A, scope: m.S === "C" || (v4 && (m.SC === "H" || m.SI === "H")) };
}

export function weakness(c) {
  for (const id of c.cwe || []) if (CWE[id]) return { name: CWE[id][0], does: CWE[id][1], id };
  const named = (c.cwen || []).find(Boolean);
  if (named) return { name: named, does: "", id: (c.cwe || [])[0] || "" };
  const t = `${c.title || ""} ${c.desc || ""}`;
  for (const [rx, name] of TEXT_WEAK) if (rx.test(t)) return { name, does: "", id: "" };
  return { name: "Security flaw", does: "", id: "" };
}

/** Who can hit it, from the CVSS vector, or from the description when there is no vector yet. */
export function reach(c) {
  const p = parseVector(c.vector);
  if (!p.ok) {
    const t = `${c.title || ""} ${c.desc || ""}`;
    if (/unauthenticated|without authentication|no authentication|unauthorized remote/i.test(t)) return { p, short: "no login needed", long: "The description says no login is needed. No CVSS vector yet.", remote: true, noauth: true, noclick: true, guessed: true };
    if (/remote(ly)? attacker|from remote|over the network/i.test(t)) return { p, short: "remote", long: "Reachable over the network, per the description. No CVSS vector yet.", remote: true, noauth: false, noclick: false, guessed: true };
    return { p, short: "", long: "No CVSS vector yet, so reach is unknown.", remote: false, noauth: false, noclick: false, guessed: true };
  }
  const remote = p.av === "N", noauth = p.pr === "N", noclick = p.ui === "N";
  let long, short;
  if (p.av === "N") {
    if (noauth && noclick) { long = "Anyone who can reach it over the network. No login, no clicks."; short = "no login, no clicks"; }
    else if (noauth) { long = "Over the network with no login, but a user has to open a link or file."; short = "needs a user to click"; }
    else if (p.pr === "L") { long = "Over the network, but the attacker needs a normal user account."; short = "needs a user login"; }
    else { long = "Over the network, but the attacker needs an admin account."; short = "needs an admin login"; }
  } else if (p.av === "A") { long = "Only from the same local network or Wi-Fi."; short = "same network only"; }
  else if (p.av === "L") { long = "The attacker needs to be on the machine already."; short = "local access"; }
  else { long = "Needs physical access to the device."; short = "physical access"; }
  if (p.ac === "H" || p.at === "P") long += " Hard to pull off reliably.";
  return { p, short, long, remote, noauth, noclick, guessed: false };
}

function impact(p) {
  if (!p.ok) return "";
  const H = (x) => x === "H";
  if (H(p.c) && H(p.i) && H(p.a)) return p.scope ? "Full takeover, and it can spread beyond the product." : "Full takeover of the product.";
  const bits = [H(p.c) ? "read sensitive data" : p.c === "L" ? "read some data" : "", H(p.i) ? "change data or settings" : p.i === "L" ? "change some data" : "", H(p.a) ? "take it down" : p.a === "L" ? "slow it down" : ""].filter(Boolean);
  return bits.length ? "An attacker could " + bits.join(", ").replace(/, ([^,]*)$/, " and $1") + "." : "Limited impact.";
}

export const LEVELS = { now: ["Patch now", "u-now"], week: ["This week", "u-week"], cycle: ["Next patch cycle", "u-cycle"], check: ["Not scored yet", "u-check"] };

export function urgency(c, r = reach(c)) {
  const why = []; const cvss = c.cvss ?? null; const edge = EDGE.test(`${c.vendor} ${c.product} ${c.title}`);
  if (c.kev) why.push("CISA confirms it is being exploited");
  else if (c.exploit === "active") why.push("reported as exploited in the wild");
  if (c.ransomware) why.push("used by ransomware gangs");
  if (c.exploit === "poc") why.push("exploit code is public");
  if (r.remote && r.noauth && r.noclick) why.push("no login or clicks needed");
  if (edge) why.push("internet-facing product");
  if (c.epss != null && c.epss >= 0.05) why.push(`${(c.epss * 100).toFixed(c.epss < 0.1 ? 1 : 0)}% chance of exploitation in 30 days (EPSS)`);
  if (cvss != null) why.push(`CVSS ${cvss.toFixed(1)}`);
  const exploited = c.kev || c.exploit === "active" || c.ransomware;
  const wide = r.remote && r.noauth;
  let level;
  if (exploited || (wide && r.noclick && (cvss >= 9 || (c.exploit === "poc" && cvss >= 7))) || (edge && wide && cvss >= 7)) level = "now";
  else if (cvss >= 7 || (c.exploit === "poc" && r.remote) || (c.epss ?? 0) >= 0.1 || (wide && cvss >= 6)) level = "week";
  else if (cvss != null) level = "cycle";
  else level = c.exploit === "poc" ? "week" : "check";
  return { level, label: LEVELS[level][0], cls: LEVELS[level][1], why };
}

const refUrl = (r) => (typeof r === "string" ? r : r?.u || "");
export function fixLink(c) {
  const refs = (c.refs || []).map((r) => (typeof r === "string" ? { u: r, k: "vendor-advisory" } : r)).filter((r) => r.u);
  return refs.find((r) => r.k === "vendor-advisory") || refs.find((r) => r.k === "patch") || refs.find((r) => r.k === "release-notes") || null;
}

/** Everything the brief needs, as plain data. */
export function brief(c) {
  const w = weakness(c); const r = reach(c); const u = urgency(c, r); const p = product(c);
  const fixed = c.fixed || []; const aff = c.affected || [];
  const todo = [];
  if (fixed.length) todo.push(fixed.length === 1 ? `Update ${p} to ${fixed[0]} or later.` : `Update ${p} to the fixed release for your branch: ${fixed.slice(0, 3).join(", ")}.`);
  else if (c.action) todo.push(c.action);
  else todo.push(`No fixed version is listed yet. Follow the vendor's advisory and apply the fix when it lands.`);
  if (r.remote && r.noauth && u.level !== "cycle") todo.push("Until it's patched, keep it off the open internet: VPN, IP allowlist or WAF rule.");
  if (c.kev || c.exploit === "active" || c.exploit === "poc") todo.push(`Check its logs for exploitation attempts${c.date || c.published ? ` since ${String(c.date || c.published).slice(0, 10)}` : ""}.`);
  if (c.due) todo.push(`CISA deadline for US federal agencies: ${c.due}.`);
  const gist = `${w.name} in ${p}${aff.length ? " " + shortAff(aff) : ""}${r.short ? `, ${r.short}` : ""}.${fixed.length ? ` Fixed in ${fixed[0]}${fixed.length > 1 ? " and others" : ""}.` : ""}`;
  return { weak: w, reach: r, urgency: u, impact: impact(r.p), affected: aff, fixed, todo, gist, fix: fixLink(c), product: p };
}
const tidy = (v) => v.replace(/\b[0-9a-f]{20,40}\b/g, (m) => m.slice(0, 8));   // commit hashes: first 8 characters are enough
function shortAff(a) {
  const v = a.map(tidy);
  if (v[0] === "all versions") return "(all versions)";
  return v.length === 1 ? v[0] : v.length === 2 ? `${v[0]}, ${v[1]}` : `${v[0]}, ${v[1]} and ${v.length - 2} more`;
}

// ---------- DOM ----------
export const urgencyPill = (u) => h("span.upill." + u.cls, u.label);

/** One-line gist for lists. */
export function gistLine(c) { const b = brief(c); return h("span.gist", urgencyPill(b.urgency), h("span.gist-t", b.gist)); }

/** The brief block for the CVE detail view. */
export function briefBlock(c) {
  const b = brief(c);
  const row = (k, v) => (v ? h("div.cb-row", h("dt", k), h("dd", v)) : null);
  const vers = b.affected.length ? b.affected.map(tidy).join("; ") : "Not listed yet. Check the vendor advisory.";
  return h("section.cbrief." + b.urgency.cls, { "aria-label": "The gist" },
    h("div.cb-head", urgencyPill(b.urgency), h("p.cb-gist", b.gist)),
    b.urgency.why.length ? h("p.cb-why", "Why: " + b.urgency.why.join(" · ")) : null,
    h("dl.cb-grid",
      row("Weakness", [b.weak.name, b.weak.does ? h("span.muted", ` lets an attacker ${b.weak.does}.`) : null, b.weak.id ? h("span.mono.muted.small", ` ${b.weak.id}`) : null]),
      row("Who can hit it", b.reach.long),
      row("Damage", b.impact),
      row("Affected", vers + (c.more ? ` Plus ${c.more} other product${c.more > 1 ? "s" : ""}.` : "")),
      row("Fixed in", b.fixed.length ? b.fixed.join(", ") : c.action ? "See the action below." : "No fixed version listed yet.")),
    h("h3.sub3", "Do this"), h("ol.cb-todo", b.todo.map((t) => h("li", t))),
    b.fix ? h("p.cb-link", ext(b.fix.u, b.fix.k === "patch" ? "The patch" : b.fix.k === "release-notes" ? "Release notes" : "Vendor advisory")) : null,
    c.pub ? h("p.muted.small", `Published by ${c.cna || "the CVE Program"} ${ago(c.pub)}${c.cvss == null ? ". NVD hasn't scored it yet." : "."}`) : null);
}
export { refUrl };
