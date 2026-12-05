// Toolbox, part two: Magic decoder and recipes, WHOIS (RDAP), DNS and email security, timeline builder and
// QR code reader. Magic, timeline and QR run entirely in the browser. WHOIS asks the official registry through
// /api/rdap; DNS asks Cloudflare's public DNS-over-HTTPS resolver. Both only run when the analyst asks.
import { h, put, ext, copyText, fmtNum } from "./core.js";
import { magic, identify, runRecipe, asText, describeBytes, OPS, OP_ORDER, stepLabel, entropy } from "./magic.js";
import { unwrap, homograph, defang, refang } from "./ti.js";
import { sfx } from "./audio.js";

const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const pretty = (s, n = 20000) => (s.length > n ? s.slice(0, n) + `\n… (${fmtNum(s.length - n)} more characters)` : s);
function hexdump(b, max = 512) {
  const rows = []; for (let i = 0; i < Math.min(b.length, max); i += 16) {
    const c = b.subarray(i, i + 16);
    rows.push(i.toString(16).padStart(6, "0") + "  " + Array.from(c, (x) => x.toString(16).padStart(2, "0")).join(" ").padEnd(48) + "  " + Array.from(c, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join(""));
  }
  return rows.join("\n") + (b.length > max ? `\n… ${fmtNum(b.length - max)} more bytes` : "");
}
const printable = (b) => { let p = 0; const n = Math.min(b.length, 2048); for (let i = 0; i < n; i++) { const c = b[i]; if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || c >= 0xc2) p++; } return n ? p / n : 1; };
function showBytes(b) {
  const what = describeBytes(b);
  const isText = printable(b) > 0.9;
  return [what ? h("p.note", what) : null,
    h("pre.codebox.out.magic-out", isText ? pretty(asText(b)) : hexdump(b)),
    h("p.muted.small", `${fmtNum(b.length)} bytes · entropy ${entropy(b).toFixed(2)} bits per byte${isText ? "" : " · shown as hex because it isn't text"}`)];
}

// ---------- Magic decoder + recipe ----------
export function magicTool(box) {
  const inp = h("textarea.tall", { spellcheck: "false", "aria-label": "Encoded input", placeholder: "Paste anything encoded: base64, hex, URL encoding, \\x escapes, char codes, gzip, XOR… or a hash, token or key to identify." });
  inp.value = "H4sIAAAAAAACAwXBsQ6DIBAA0F+5uKgDh9g0aV1thy526KCrykUw5CByCb/f91IsdGVHIYDimEAVcN5aYlA7VJ/3As1ERX23k3aBiQRn2sbgiaXFVywc4mp/cnk+mtqJpEFr83zg3aDpOuxvOst6UI8pm7qt/idx6xxvAAAA";   // a gzipped PowerShell download cradle, base64-encoded
  let mode = "magic", steps = [];
  const seg = h("div.seg", { role: "group", "aria-label": "Mode" },
    h("button.on", { type: "button", dataset: { m: "magic" }, "aria-pressed": "true" }, "Magic (automatic)"), h("button", { type: "button", dataset: { m: "recipe" }, "aria-pressed": "false" }, "Recipe (manual)"));
  const recipeBox = h("div.recipe"); recipeBox.hidden = true;
  const out = h("div.magic-res", { "aria-live": "polite" });
  const setMode = (m) => { mode = m; [...seg.children].forEach((b) => { const on = b.dataset.m === m; b.classList.toggle("on", on); b.setAttribute("aria-pressed", String(on)); }); recipeBox.hidden = m !== "recipe"; go(); };
  seg.addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) setMode(b.dataset.m); });

  // recipe builder
  const opSel = h("select", { "aria-label": "Operation" }, OP_ORDER.map((k) => h("option", { value: k }, OPS[k].label)));
  const argIn = h("input.inp.sm", { type: "text", placeholder: "", "aria-label": "Operation setting", maxlength: "64" }); argIn.hidden = true;
  const syncArg = () => { const a = OPS[opSel.value].arg; argIn.hidden = !a; if (a) { argIn.placeholder = a.name; argIn.value = a.def; } };
  opSel.addEventListener("change", syncArg); syncArg();
  const list = h("ol.recipe-steps");
  const drawSteps = (log = []) => put(list, steps.length ? steps.map((s, i) => h("li" + (log[i] && !log[i].ok ? ".bad" : ""), h("span", stepLabel(s)), log[i] && !log[i].ok ? h("span.muted.small", " " + log[i].error) : null,
    h("button.iconbtn.sm", { type: "button", "aria-label": "Remove " + stepLabel(s), onclick: () => { steps.splice(i, 1); go(); } }, "Remove"))) : [h("li.muted", "No steps yet. Add one above, or run Magic and choose \"Edit as recipe\".")]);
  put(recipeBox, h("div.row.recipe-add", opSel, argIn, h("button.btn.sm", { type: "button", onclick: () => { steps.push({ op: opSel.value, arg: OPS[opSel.value].arg ? argIn.value.trim() : undefined }); sfx("tick"); go(); } }, "Add step"),
    h("button.linkbtn.small", { type: "button", onclick: () => { steps = []; go(); } }, "Clear")), list);

  let gen = 0;
  const go = debounce(async () => {
    const me = ++gen; const v = inp.value;
    if (!v.trim()) { put(out, h("p.muted", "Paste something above.")); drawSteps(); return; }
    if (mode === "recipe") {
      const r = await runRecipe(v, steps); if (me !== gen) return; drawSteps(r.log);
      put(out, showBytes(r.bytes), h("div.row", h("button.btn.sm", { type: "button", onclick: () => copyText(asText(r.bytes), "Copied") }, "Copy output")));
      return;
    }
    const ids = identify(v);
    put(out, h("p.muted.small", "Working it out…"));
    const res = await magic(v); if (me !== gen) return;
    const idBox = ids.length ? h("div.magic-id", ids.map((x) => h("p.note" + (/credential|revoke|rotate|secret/i.test(x.note) ? ".bad" : ""), h("b", x.name + ". "), x.note))) : null;
    if (!res.length || res[0].score < 0.45) {
      put(out, idBox, h("p", ids.length ? "" : "No encoding found. ", h("span.muted", "It may be plain text, encrypted, or an encoding that needs a key. Try Recipe mode to apply steps by hand.")), showBytes(new TextEncoder().encode(v.trim())));
      return;
    }
    const best = res[0];
    put(out, idBox,
      h("div.magic-chain", h("span.muted.small", "Found: "), best.chain.map((s, i) => [i ? h("span.mc-arrow", "→") : null, h("span.mc-step", stepLabel(s))])),
      showBytes(best.bytes),
      h("div.row", h("button.btn.sm", { type: "button", onclick: () => copyText(best.text, "Copied") }, "Copy output"),
        h("button.btn.ghost.sm", { type: "button", onclick: () => { steps = best.chain.map((s) => ({ ...s })); setMode("recipe"); } }, "Edit as recipe"),
        h("button.btn.ghost.sm", { type: "button", onclick: () => { inp.value = best.text; go(); } }, "Use output as input")),
      res.length > 1 ? h("details.magic-alt", h("summary.small", `${res.length - 1} other possibilit${res.length === 2 ? "y" : "ies"}`),
        h("ul.tight.small", res.slice(1).map((r) => h("li", h("b", r.chain.map(stepLabel).join(" → ")), ": ", h("code", r.text.slice(0, 90).replace(/[^\x20-\x7e]/g, "·")))))) : null);
    sfx("tick");
  });
  inp.addEventListener("input", go);
  put(box, h("p.muted.small", "Finds and peels off layers automatically: Base64, Base32, Base58, Ascii85, hex, URL and HTML encoding, \\x and \\u escapes, character codes, binary, octal, quoted-printable, ROT13 and ROT47, reversing, Morse, gzip and deflate, UTF-16 and single-byte XOR. It also recognises hashes, tokens, keys and encrypted data that can't be decoded. Nothing is run, and nothing leaves your browser."),
    inp, seg, recipeBox, out);
  go();
}

// ---------- WHOIS (RDAP) ----------
const rel = (t) => { const d = Math.round((t - Date.now()) / 864e5); return d === 0 ? "today" : d > 0 ? `in ${fmtNum(d)} day${d === 1 ? "" : "s"}` : `${fmtNum(-d)} day${d === -1 ? "" : "s"} ago`; };
const DATE = (s) => { const t = Date.parse(s); return Number.isFinite(t) ? `${new Date(t).toISOString().slice(0, 10)} (${rel(t)})` : s; };
const EV = { registration: "Registered", expiration: "Expires", "last changed": "Last changed", "last update of RDAP database": "Data as of", transfer: "Transferred" };
export async function fetchWhois(q) {
  const r = await fetch("/api/rdap?q=" + encodeURIComponent(q), { headers: { Accept: "application/json" }, credentials: "omit" });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `Lookup failed (${r.status})`);
  return d;
}
export function renderWhois(d) {
  if (!d.found) return [h("p.note", `No registration found for ${d.query}. For a domain, that usually means it isn't registered (or was just deleted).`)];
  const rows = []; const flags = [];
  const kv = (k, v) => { if (v !== "" && v !== null && v !== undefined && !(Array.isArray(v) && !v.length)) rows.push(h("div.kv", h("span.k", k), h("span.v", Array.isArray(v) ? v.join(", ") : String(v)))); };
  if (d.type === "domain") {
    kv("Domain", d.name + (d.unicode && d.unicode !== d.name ? ` (${d.unicode})` : "")); kv("Registrar", d.registrar + (d.registrarId ? ` (IANA ${d.registrarId})` : ""));
    if (d.ageDays !== null && d.ageDays !== undefined) { if (d.ageDays < 30) flags.push(h("p.note.bad", h("b", `Registered ${d.ageDays} day${d.ageDays === 1 ? "" : "s"} ago. `), "Brand-new domains are a classic phishing sign. Most legitimate senders use domains that are years old."));
      else if (d.ageDays < 180) flags.push(h("p.note", `Registered about ${Math.round(d.ageDays / 30)} months ago: fairly new.`)); }
    kv("Name servers", d.nameservers); kv("DNSSEC", d.dnssec === null ? "" : d.dnssec ? "Signed" : "Not signed");
    if (d.status?.some((s) => /hold|pendingdelete|redemption/i.test(s.replace(/\s/g, "")))) flags.push(h("p.note.bad", "Status shows a hold or pending deletion: the registry or registrar may have suspended it, often for abuse."));
  } else {
    kv(d.type === "ip" ? "Network" : "AS", [d.name, d.handle].filter(Boolean).join(" · ")); kv("Owner", d.org); kv("Range", d.range); kv("CIDR", d.cidrs); kv("Country", d.country); kv("Type", d.kind);
  }
  for (const [k, v] of Object.entries(d.events || {})) if (EV[k]) kv(EV[k], DATE(v));
  kv("Status", d.status);
  if (d.abuse && (d.abuse.email || d.abuse.phone)) kv("Report abuse to", [d.abuse.email, d.abuse.phone].filter(Boolean).join(" · "));
  return [flags, h("div.kvs", rows), h("p.muted.small", "Source: ", ext(d.server, "the official registry (RDAP)"), ". Cached for up to 6 hours.")];
}
export function whoisTool(box, preset = "") {
  const inp = h("input.search", { type: "text", placeholder: "Domain, IP address or AS number, e.g. example.com, 8.8.8.8, AS13335", "aria-label": "Domain, IP or AS number", value: preset, autocomplete: "off", spellcheck: "false" });
  const out = h("div.whois-out", { "aria-live": "polite" });
  const run = async () => {
    const q = inp.value.trim(); if (!q) return;
    put(out, h("p.muted.small", "Asking the registry…"));
    try { put(out, renderWhois(await fetchWhois(q))); sfx("pop"); } catch (e) { put(out, h("p.note.bad", String(e.message || e))); }
  };
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  put(box, h("p.muted.small", "Who registered a domain and when, or who owns an IP address or network, from the official registries (RDAP, the modern WHOIS). Your query goes to this site's server and then to the registry. Personal details are never shown."),
    h("div.row", inp, h("button.btn.primary", { type: "button", onclick: run }, "Look up")), out);
  if (preset) run();
}

// ---------- DNS and email security ----------
const DOH = "https://cloudflare-dns.com/dns-query";
export async function doh(name, type) {
  const r = await fetch(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { Accept: "application/dns-json" }, credentials: "omit", referrerPolicy: "no-referrer" });
  if (!r.ok) throw new Error(`DNS lookup failed (${r.status})`);
  const d = await r.json(); return { status: d.Status, ad: !!d.AD, answers: (d.Answer || []).filter((a) => a && typeof a.data === "string").map((a) => ({ type: a.type, data: a.data.slice(0, 600), ttl: a.TTL })) };
}
const TYPES = { 1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 2: "NS", 16: "TXT", 257: "CAA", 6: "SOA", 12: "PTR" };
const unq = (s) => s.replace(/^"|"$/g, "").replace(/" "/g, "");
export function mailVerdict({ txt, dmarc, mx, mtasts, dkim }) {
  const v = []; const spf = txt.filter((t) => /^v=spf1/i.test(t));
  if (!spf.length) v.push(["bad", "No SPF record: any server can claim to send this domain's email."]);
  else if (spf.length > 1) v.push(["bad", "More than one SPF record: that's an error, and receivers treat SPF as broken."]);
  else { const s = spf[0]; v.push(/\+all/.test(s) ? ["bad", "SPF ends with +all: it allows every server on the internet. That's worse than no SPF."] : /-all/.test(s) ? ["ok", "SPF ends with -all: unlisted servers are rejected."] : /~all/.test(s) ? ["ok", "SPF ends with ~all (soft fail): unlisted servers are marked suspicious."] : ["warn", "SPF has no strict ending (-all or ~all)."]); }
  const dm = dmarc.find((t) => /^v=DMARC1/i.test(t));
  if (!dm) v.push(["bad", "No DMARC record: spoofed email using this exact domain is unlikely to be blocked."]);
  else { const p = (dm.match(/;\s*p=(\w+)/i) || [])[1]?.toLowerCase(); v.push(p === "reject" ? ["ok", "DMARC policy is reject: spoofed mail should be refused."] : p === "quarantine" ? ["ok", "DMARC policy is quarantine: spoofed mail should go to spam."] : ["warn", "DMARC policy is none: it only monitors, so spoofed mail still gets delivered."]); }
  if (!mx.length) v.push(["info", "No MX records: this domain doesn't receive email. If it also sends none, publish \"v=spf1 -all\" and a reject DMARC so nobody can send as it."]);
  if (mtasts) v.push(["ok", "MTA-STS is set up: mail to this domain must use encrypted connections."]);
  if (dkim.length) v.push(["ok", `DKIM keys found for selector${dkim.length > 1 ? "s" : ""} ${dkim.join(", ")}.`]);
  return v;
}
export function dnsTool(box, preset = "") {
  const inp = h("input.search", { type: "text", placeholder: "Domain (example.com) or IP address for reverse DNS", "aria-label": "Domain or IP", value: preset, autocomplete: "off", spellcheck: "false" });
  const out = h("div.dns-out", { "aria-live": "polite" });
  const run = async () => {
    let q = refang(inp.value.trim()).toLowerCase(); if (!q) return;
    try { q = new URL(q.includes("://") ? q : "http://" + q).hostname; } catch { /* keep */ }
    put(out, h("p.muted.small", "Asking public DNS…"));
    try {
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) {
        const r = await doh(q.split(".").reverse().join(".") + ".in-addr.arpa", "PTR");
        put(out, h("div.kvs", h("div.kv", h("span.k", "Reverse DNS"), h("span.v", r.answers.map((a) => a.data).join(", ") || "None"))),
          h("p.muted.small", "Reverse DNS is set by whoever owns the IP range, so treat it as a hint, not proof."));
        return;
      }
      const types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"];
      const [recs, dmarc, mtasts, ...dk] = await Promise.all([Promise.all(types.map((t) => doh(q, t))), doh("_dmarc." + q, "TXT"), doh("_mta-sts." + q, "TXT"),
        ...["selector1", "selector2", "google", "default", "k1", "s1"].map((s) => doh(`${s}._domainkey.${q}`, "TXT").then((r) => (r.answers.some((a) => /p=/.test(a.data)) ? s : null)).catch(() => null))]);
      if (recs[0].status === 3) { put(out, h("p.note.bad", `${q} doesn't exist in DNS (NXDOMAIN).`)); return; }
      const byType = {}; recs.forEach((r) => r.answers.forEach((a) => { const t = TYPES[a.type] || a.type; (byType[t] ||= new Set()).add(t === "TXT" ? unq(a.data) : a.data); }));
      const txt = [...(byType.TXT || [])]; const mx = [...(byType.MX || [])];
      const verdict = mailVerdict({ txt, dmarc: dmarc.answers.map((a) => unq(a.data)), mx, mtasts: mtasts.answers.some((a) => /v=STSv1/i.test(a.data)), dkim: dk.filter(Boolean) });
      put(out,
        h("h4.sub4", "Email security"), h("ul.verdict", verdict.map(([k, t]) => h("li.v-" + k, t))),
        h("h4.sub4", "Records"), h("div.kvs", Object.entries(byType).map(([t, set]) => h("div.kv", h("span.k", t), h("span.v", [...set].map((x) => h("code.rec", x)))))),
        dmarc.answers.length ? h("div.kvs", h("div.kv", h("span.k", "DMARC"), h("span.v", h("code.rec", unq(dmarc.answers[0].data))))) : null,
        h("p.muted.small", `DNSSEC: ${recs[0].ad ? "validated" : "not validated"}. Source: Cloudflare public DNS (1.1.1.1) over HTTPS. DKIM can only be checked for common selector names.`));
      sfx("pop");
    } catch (e) { put(out, h("p.note.bad", String(e.message || e))); }
  };
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  put(box, h("p.muted.small", "DNS records plus an email-security check: SPF, DMARC, DKIM and MTA-STS. Use it to judge whether a sender's domain can be spoofed. Queries go to Cloudflare's public DNS resolver."),
    h("div.row", inp, h("button.btn.primary", { type: "button", onclick: run }, "Check")), out);
  if (preset) run();
}

// ---------- Timeline builder ----------
const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
/** Finds the first timestamp in a log line. offsetMin applies to times written without a time zone. dmy: 01/02 means 1 February. */
export function findTime(line, { offsetMin = 0, dmy = false, year = new Date().getUTCFullYear() } = {}) {
  const naive = (Y, M, D, h = 0, m = 0, s = 0, ms = 0) => Date.UTC(Y, M, D, h, m, s, ms) - offsetMin * 60e3;
  let m;
  if ((m = line.match(/(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?/))) {
    const ms = m[7] ? Number(m[7].slice(0, 3).padEnd(3, "0")) : 0;
    if (m[8]) { const t = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.${String(ms).padStart(3, "0")}${m[8].length === 5 ? m[8].slice(0, 3) + ":" + m[8].slice(3) : m[8]}`); if (Number.isFinite(t)) return { t, raw: m[0], how: "ISO 8601" }; }
    return { t: naive(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], ms), raw: m[0], how: "date and time" };
  }
  if ((m = line.match(/\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]/))) {
    const t = Date.parse(`${m[3]}-${String(MON[m[2].toLowerCase()] + 1).padStart(2, "0")}-${m[1]}T${m[4]}:${m[5]}:${m[6]}${m[7].slice(0, 3)}:${m[7].slice(3)}`); if (Number.isFinite(t)) return { t, raw: m[0], how: "web server log" };
  }
  if ((m = line.match(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})[ ,T]+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([AP]M)?/i))) {
    let hh = +m[4]; if (m[7]) { hh %= 12; if (/p/i.test(m[7])) hh += 12; }
    const [D, M] = dmy ? [+m[1], +m[2]] : [+m[2], +m[1]]; if (M >= 1 && M <= 12 && D >= 1 && D <= 31) return { t: naive(+m[3], M - 1, D, hh, +m[5], +(m[6] || 0)), raw: m[0], how: dmy ? "day/month/year" : "month/day/year" };
  }
  if ((m = line.match(/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/i))) return { t: naive(year, MON[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]), raw: m[0], how: "syslog (year assumed)" };
  if ((m = line.match(/\b(1\d{12})\b/))) return { t: +m[1], raw: m[1], how: "epoch ms" };
  if ((m = line.match(/\b(1\d{9})(?:\.\d+)?\b/))) return { t: +m[1] * 1000, raw: m[0], how: "epoch seconds" };
  if ((m = line.match(/\b(1[23]\d{16})\b/))) return { t: Math.round(Number(m[1]) / 1e4 - 11644473600000), raw: m[1], how: "Windows FILETIME" };
  return null;
}
const gapText = (ms) => { const s = Math.round(ms / 1000); if (s < 60) return `+${s}s`; if (s < 3600) return `+${Math.floor(s / 60)}m ${s % 60}s`; if (s < 86400) return `+${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`; return `+${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`; };
export function timelineTool(box) {
  const inp = h("textarea.tall", { spellcheck: "false", "aria-label": "Log lines from any sources" });
  inp.value = "2026-11-30T09:14:03Z proxy: user kevin GET hxxp://invoice-share[.]top/doc.zip\n11/30/2026 9:15:41 AM EDR: winword.exe spawned powershell.exe -enc SQBFAFgA (host FIN-LT-042)\nNov 30 09:15:10 fw01 kernel: DROP src=10.20.1.15 dst=185.220.101.4 dport=443\n1796030190 vpn: login kevin from 203.0.113.50 (SG)\n[30/Nov/2026:09:20:55 +0000] \"POST /owa/auth.owa HTTP/1.1\" 302";
  const tz = h("select", { "aria-label": "Time zone of times with no zone" }, [["0", "Times with no zone are UTC"], ["local", "…are in my time zone"], ["480", "…are UTC+8 (Singapore)"], ["-300", "…are UTC−5 (US Eastern)"], ["60", "…are UTC+1 (Central Europe)"]].map(([v, l]) => h("option", { value: v }, l)));
  const dmy = h("label.chk", h("input", { type: "checkbox" }), " Dates are day/month/year");
  const out = h("div.tl-out");
  let rows = [];
  const go = debounce(() => {
    const off = tz.value === "local" ? -new Date().getTimezoneOffset() : Number(tz.value);
    rows = []; const missed = [];
    inp.value.split(/\r?\n/).filter((l) => l.trim()).slice(0, 5000).forEach((line, i) => { const f = findTime(line, { offsetMin: off, dmy: dmy.querySelector("input").checked }); if (f) rows.push({ ...f, line: line.trim(), i }); else missed.push(i + 1); });
    rows.sort((a, b) => a.t - b.t || a.i - b.i);
    put(out, rows.length ? h("div.tablewrap", h("table.tl-table", h("thead", h("tr", ["Time (UTC)", "Gap", "Event"].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", rows.map((r, k) => { const gap = k ? r.t - rows[k - 1].t : 0;
        return h("tr" + (gap > 3600e3 ? ".gap" : ""), h("td.mono", new Date(r.t).toISOString().replace("T", " ").replace(".000Z", "Z")), h("td.mono.muted", k ? gapText(gap) : ""), h("td", h("span.tl-line", r.line.slice(0, 400)), h("span.muted.small", ` ${r.how}`))); }))))
      : h("p.muted", "No timestamps found."),
    missed.length ? h("p.muted.small", `No time found on line${missed.length > 1 ? "s" : ""} ${missed.slice(0, 12).join(", ")}${missed.length > 12 ? "…" : ""}.`) : null,
    rows.length ? h("p.muted.small", `${rows.length} events from ${new Date(rows[0].t).toISOString().slice(0, 16).replace("T", " ")} to ${new Date(rows[rows.length - 1].t).toISOString().slice(0, 16).replace("T", " ")} UTC. Gaps over an hour are highlighted.`) : null);
  });
  [inp, tz, dmy].forEach((x) => x.addEventListener("input", go)); dmy.addEventListener("change", go);
  const csv = () => { const esc = (s) => { let x = String(s); if (/^[=+\-@]/.test(x)) x = "'" + x; return /[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x; };
    copyText(["time_utc,source_format,event", ...rows.map((r) => [new Date(r.t).toISOString(), r.how, r.line].map(esc).join(","))].join("\n"), "Timeline copied as CSV"); };
  put(box, h("p.muted.small", "Paste log lines from different sources (proxy, EDR, firewall, VPN, web server). It finds the timestamp in each, converts everything to UTC and sorts it into one timeline. Understands ISO 8601, US and European dates, syslog, web server logs, epoch and Windows FILETIME."),
    inp, h("div.row", tz, dmy, h("button.btn.sm", { type: "button", onclick: csv }, "Copy as CSV")), out);
  go();
}

// ---------- QR code reader ----------
export function qrTool(box) {
  const out = h("div.qr-out", { "aria-live": "polite" });
  // Chrome and Edge on some systems have a built-in QR reader; everywhere else (Windows included) the bundled
  // open-source decoder (js/vendor/jsqr.js) reads the image pixels. Both run in the browser.
  const native = "BarcodeDetector" in globalThis;
  const decode = async (bmp) => {
    if (native) { try { const c = await new globalThis.BarcodeDetector({ formats: ["qr_code"] }).detect(bmp); if (c.length) return c.map((x) => String(x.rawValue || "")); } catch { /* fall back */ } }
    const { default: jsQR } = await import("./vendor/jsqr.js");
    const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * scale)), hgt = Math.max(1, Math.round(bmp.height * scale));
    const cv = document.createElement("canvas"); cv.width = w; cv.height = hgt;
    const g = cv.getContext("2d", { willReadFrequently: true }); g.drawImage(bmp, 0, 0, w, hgt);
    const r = jsQR(g.getImageData(0, 0, w, hgt).data, w, hgt, { inversionAttempts: "attemptBoth" });
    return r ? [r.data] : [];
  };
  const read = async (file) => {
    if (!file || !/^image\//.test(file.type)) { put(out, h("p.note.bad", "Choose an image file (a screenshot or photo of the QR code).")); return; }
    if (file.size > 15 * 1024 * 1024) { put(out, h("p.note.bad", "That image is over 15 MB.")); return; }
    put(out, h("p.muted.small", "Reading…"));
    try {
      const bmp = await createImageBitmap(file);
      const codes = await decode(bmp); bmp.close?.();
      if (!codes.length) { put(out, h("p.note", "No QR code found. Try a sharper, closer crop.")); return; }
      put(out, codes.slice(0, 5).map(qrResult)); sfx("pop");
    } catch (e) { put(out, h("p.note.bad", "Couldn't read that image: " + String(e.message || e).slice(0, 80))); }
  };
  const file = h("input", { type: "file", accept: "image/*", "aria-label": "QR code image" });
  file.addEventListener("change", () => read(file.files[0]));
  const drop = h("div.dropzone", { tabindex: "0", role: "button", "aria-label": "Drop or paste a QR code image" }, h("b", "Drop, paste or choose a QR code image"), h("span.muted.small", "A screenshot of the email or a photo of the poster works."), file);
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); read(e.dataTransfer.files[0]); });
  const paste = (e) => { if (!drop.isConnected) { document.removeEventListener("paste", paste); return; } const f = [...(e.clipboardData?.files || [])][0]; if (f) read(f); };
  document.addEventListener("paste", paste);
  put(box, h("p.muted.small", "QR phishing (\"quishing\") hides a link in an image so email filters can't see it. Read the code here instead of with your phone. The image never leaves your browser."),
    drop, out);
}
function qrResult(v) {
  const isUrl = /^https?:\/\//i.test(v);
  const notes = [];
  if (isUrl) {
    try {
      const r = unwrap(v); const final = r.final; const host = new URL(final).hostname; const hg = homograph(host);
      if (r.steps.length) notes.push(h("p.note", `Wrapped link: it really goes to ${defang(final)}.`));
      hg.notes.forEach((n) => notes.push(h("p.note.bad", n)));
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) notes.push(h("p.note.bad", "The link uses a raw IP address instead of a domain."));
      return h("div.qr-res", h("p", h("b", "Link: "), h("code", defang(final))), notes, h("p.muted.small", "Don't open it on your phone. Check the domain with the Lookup, WHOIS and DNS tools."),
        h("div.row", h("button.btn.sm", { type: "button", onclick: () => copyText(defang(final), "Copied (defanged)") }, "Copy defanged")));
    } catch { /* fall through */ }
  }
  if (/^WIFI:/i.test(v)) notes.push(h("p.note", "A Wi-Fi network login. Attackers use these to join you to a fake hotspot."));
  if (/^(SMSTO|MATMSG|mailto|tel):/i.test(v)) notes.push(h("p.note", "Starts a text, call or email. Check who it goes to before using it."));
  return h("div.qr-res", h("p", h("b", "Content: "), h("code", v.slice(0, 500))), notes);
}
