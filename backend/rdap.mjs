// Registration lookup (RDAP, the modern WHOIS) for the Toolbox. The browser can't ask every registry
// directly (each has its own server and CORS rules), so this endpoint does it:
//   1. strictly validates the query (a domain, an IP address or an AS number, nothing else);
//   2. picks the official server from IANA's RDAP bootstrap files (data.iana.org), so it only ever contacts
//      the registries IANA lists, over HTTPS;
//   3. returns a short summary: dates, status, registrar, name servers, network owner, abuse contact.
// Personal contact details are never returned (registrant data is redacted anyway); only abuse contacts.
// Results are cached for 6 hours, and each server process answers at most a few uncached lookups a minute.
import { json } from "./core.mjs";

const IANA = "https://data.iana.org/rdap/";
const MULTI = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au", "com.sg", "edu.sg", "gov.sg", "org.sg", "net.sg",
  "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "net.cn", "org.cn", "co.in", "net.in", "org.in", "co.nz", "org.nz", "co.za", "com.my", "com.hk", "com.tw", "co.kr", "com.mx", "com.tr", "co.id", "com.ph", "com.vn", "com.mm"]);

/** Cleans up what the analyst typed. Returns { type: "domain" | "ip" | "asn", value } or null. */
export function parseQuery(raw) {
  let q = String(raw || "").trim().toLowerCase().replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/^hxxp/, "http").slice(0, 300);
  if (!q) return null;
  const asn = q.match(/^as(n)?\s*(\d{1,10})$/) || q.match(/^(\d{1,10})$/);
  if (asn && !/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) { const n = Number(asn[2] ?? asn[1]); return n > 0 && n < 4294967296 ? { type: "asn", value: String(n) } : null; }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) return q.split(".").every((o) => +o <= 255) ? { type: "ip", value: q.split(".").map(Number).join(".") } : null;
  if (q.includes(":") && !q.includes("/") && /^[0-9a-f:.]+$/.test(q.replace(/^\[|\]$/g, ""))) {
    try { const h = new URL(`http://[${q.replace(/^\[|\]$/g, "")}]/`).hostname.slice(1, -1); return { type: "ip", value: h }; } catch { return null; }
  }
  let host = q;
  try { host = new URL(q.includes("://") ? q : "http://" + q).hostname; } catch { return null; }   // also converts to punycode
  host = host.replace(/\.$/, "");
  if (!/^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{1,59}|[a-z]{2,63})$/.test(host)) return null;
  const parts = host.split(".");
  const keep = parts.length > 2 && MULTI.has(parts.slice(-2).join(".")) ? 3 : 2;   // ask about the registered domain, not a subdomain
  return { type: "domain", value: parts.slice(-keep).join(".") };
}

// ---------- IANA bootstrap: which registry answers for this ----------
const boot = new Map();
async function bootstrap(kind, fx = fetch) {
  const hit = boot.get(kind); if (hit && Date.now() - hit.at < 864e5) return hit.data;
  const r = await fx(IANA + kind + ".json", { cf: { cacheTtl: 86400, cacheEverything: true }, signal: AbortSignal.timeout(6000) });
  if (!r.ok) throw new Error("bootstrap unavailable");
  const data = await r.json(); boot.set(kind, { at: Date.now(), data }); return data;
}
const https = (urls) => (urls || []).find((u) => /^https:\/\/[a-z0-9.-]+(:\d+)?\//i.test(u));
const ip4 = (s) => s.split(".").reduce((a, o) => a * 256 + Number(o), 0);
function ip6big(s) {
  const [head, tail = ""] = s.split("::"); const h = head ? head.split(":") : [], t = tail ? tail.split(":") : [];
  const groups = s.includes("::") ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  return groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g || "0", 16)), 0n);
}
export function pickServer(q, data) {
  for (const [keys, urls] of data?.services || []) {
    const base = https(urls); if (!base) continue;
    for (const k of keys) {
      if (q.type === "domain" && q.value.endsWith("." + k.toLowerCase())) return base;
      if (q.type === "asn") { const [lo, hi = lo] = k.split("-").map(Number); if (+q.value >= lo && +q.value <= hi) return base; }
      if (q.type === "ip" && k.includes("/")) {
        const [net, bits] = k.split("/");
        if (!q.value.includes(":") && !net.includes(":")) { const m = bits === "0" ? 0 : (0xffffffff << (32 - bits)) >>> 0; if (((ip4(q.value) & m) >>> 0) === ((ip4(net) & m) >>> 0)) return base; }
        if (q.value.includes(":") && net.includes(":")) { const b = BigInt(bits); const shift = 128n - b; if ((ip6big(q.value) >> shift) === (ip6big(net) >> shift)) return base; }
      }
    }
  }
  return null;
}

// ---------- reading the answer ----------
const vcardOf = (e) => Object.fromEntries((e?.vcardArray?.[1] || []).filter((x) => Array.isArray(x) && typeof x[0] === "string").map((x) => [x[0], Array.isArray(x[3]) ? x[3].join(" ") : String(x[3] ?? "")]));
function entities(list, out = []) { for (const e of list || []) { if (e && typeof e === "object") { out.push(e); entities(e.entities, out); } } return out; }
const clip = (s, n = 120) => String(s ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n);
const okEmail = (s) => /^[^\s@<>]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}$/i.test(s) ? s : "";
function events(d) { const o = {}; for (const e of d.events || []) if (e?.eventAction && e.eventDate) o[clip(e.eventAction, 40)] = clip(e.eventDate, 40); return o; }
function abuseOf(all) {
  const a = all.find((e) => (e.roles || []).includes("abuse")); if (!a) return null;
  const v = vcardOf(a); return { name: clip(v.fn, 80), email: okEmail(clip(v.email, 120)), phone: clip(v.tel, 40).replace(/^tel:/, "") };
}
export function summarise(q, d, server) {
  const all = entities(d.entities); const ev = events(d);
  const base = { type: q.type, query: q.value, server: clip(server, 200), events: ev, status: (d.status || []).slice(0, 12).map((s) => clip(s, 60)), abuse: abuseOf(all) };
  if (q.type === "domain") {
    const reg = all.find((e) => (e.roles || []).includes("registrar"));
    const created = ev.registration ? Date.parse(ev.registration) : NaN;
    return { ...base, name: clip(d.ldhName || q.value, 255).toLowerCase(), unicode: clip(d.unicodeName, 255),
      registrar: reg ? clip(vcardOf(reg).fn, 120) : "", registrarId: clip(reg?.publicIds?.find((p) => /iana/i.test(p.type))?.identifier, 20),
      nameservers: (d.nameservers || []).slice(0, 13).map((n) => clip(n.ldhName, 255).toLowerCase()).filter(Boolean),
      dnssec: d.secureDNS ? !!d.secureDNS.delegationSigned : null,
      ageDays: Number.isFinite(created) ? Math.floor((Date.now() - created) / 864e5) : null };
  }
  const org = all.find((e) => (e.roles || []).some((r) => r === "registrant" || r === "administrative") && (vcardOf(e).kind === "org" || vcardOf(e).org || vcardOf(e).fn));
  const cidrs = (d.cidr0_cidrs || []).slice(0, 8).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`);
  if (q.type === "ip") return { ...base, name: clip(d.name, 120), handle: clip(d.handle, 80), range: d.startAddress ? `${clip(d.startAddress, 45)} to ${clip(d.endAddress, 45)}` : "",
    cidrs, country: clip(d.country, 4), kind: clip(d.type, 60), org: org ? clip(vcardOf(org).fn || vcardOf(org).org, 120) : "", parent: clip(d.parentHandle, 80) };
  return { ...base, name: clip(d.name, 120), handle: clip(d.handle, 80), range: d.startAutnum ? `AS${d.startAutnum}${d.endAutnum && d.endAutnum !== d.startAutnum ? " to AS" + d.endAutnum : ""}` : "",
    country: clip(d.country, 4), org: org ? clip(vcardOf(org).fn || vcardOf(org).org, 120) : "" };
}

async function readCapped(res, max = 512 * 1024) {
  const reader = res.body?.getReader(); if (!reader) return "";
  const parts = []; let size = 0;
  for (;;) { const { done, value } = await reader.read(); if (done) break; size += value.byteLength; if (size > max) { await reader.cancel(); throw new Error("answer too large"); } parts.push(value); }
  const all = new Uint8Array(size); let o = 0; for (const p of parts) { all.set(p, o); o += p.byteLength; } return new TextDecoder().decode(all);
}
async function rdapGet(url, fx) {
  const r = await fx(url, { headers: { Accept: "application/rdap+json, application/json" }, redirect: "follow", signal: AbortSignal.timeout(8000) });
  if (r.status === 404) return { notFound: true };
  if (r.status === 429) throw new Error("the registry is rate-limiting lookups; try again in a minute");
  if (!r.ok) throw new Error(`the registry answered ${r.status}`);
  if (!/^https:\/\//.test(r.url || url)) throw new Error("refused a non-HTTPS answer");
  return JSON.parse(await readCapped(r));
}

/** The whole lookup. fx is fetch (swappable in tests). */
export async function rdapLookup(raw, fx = fetch) {
  const q = parseQuery(raw);
  if (!q) return { status: 400, body: { error: "Give a domain (example.com), an IP address or an AS number (AS13335)." } };
  const kind = q.type === "domain" ? "dns" : q.type === "asn" ? "asn" : q.value.includes(":") ? "ipv6" : "ipv4";
  const server = pickServer(q, await bootstrap(kind, fx));
  if (!server) return { status: 404, body: { error: q.type === "domain" ? `The .${q.value.split(".").pop()} registry doesn't offer RDAP. Try its own WHOIS website.` : "No registry found for that." } };
  const path = q.type === "domain" ? "domain/" : q.type === "asn" ? "autnum/" : "ip/";
  const url = server + path + encodeURIComponent(q.value);
  const d = await rdapGet(url, fx);
  if (d.notFound) return { status: 200, body: { type: q.type, query: q.value, found: false, server: url } };
  const out = { found: true, ...summarise(q, d, url) };
  // For domains, the registrar's own RDAP record usually has the abuse contact the registry leaves out.
  if (q.type === "domain" && !out.abuse) {
    const rel = (d.links || []).find((l) => l?.rel === "related" && /rdap\+json/.test(l.type || "") && SAFE_HOST.test(l.href || ""));
    if (rel) { try { const r2 = await rdapGet(rel.href, fx); if (!r2.notFound) { const ab = abuseOf(entities(r2.entities)); if (ab) out.abuse = ab; } } catch { /* optional */ } }
  }
  return { status: 200, body: out };
}

// A registrar link must be a plain HTTPS hostname: no IP literals, ports or user:pass@, so a hostile registry
// record can't point this server at something odd.
const SAFE_HOST = /^https:\/\/(?=[^/]*[a-z])[a-z0-9-]+(\.[a-z0-9-]+)+\//i;
// Per server process: a few uncached lookups a minute, so the endpoint can't be used to hammer registries.
const LIM = { win: -1, n: 0 };
const allow = (now, max = 20) => { const w = Math.floor(now / 60e3); if (w !== LIM.win) { LIM.win = w; LIM.n = 0; } return ++LIM.n <= max; };
export async function rdapResponse(request, ctx, fx = fetch) {
  const u = new URL(request.url);
  const q = parseQuery(u.searchParams.get("q"));
  if (!q) return json({ error: "Give a domain (example.com), an IP address or an AS number (AS13335)." }, 400, { "Cache-Control": "no-store" });
  const key = new Request(`${u.origin}/api/rdap?q=${encodeURIComponent(q.type + ":" + q.value)}`);
  const cache = globalThis.caches?.default;
  if (cache) { const hit = await cache.match(key).catch(() => null); if (hit) return hit; }
  if (!allow(Date.now())) return json({ error: "Lots of lookups right now. Try again in a minute." }, 429, { "Retry-After": "60", "Cache-Control": "no-store" });
  let res;
  try { const r = await rdapLookup(q.value, fx); res = json(r.body, r.status, { "Cache-Control": r.status === 200 ? "public, max-age=21600" : "public, max-age=300" }); }
  catch (e) { return json({ error: "Couldn't reach the registry: " + String(e?.message || e).slice(0, 100) }, 502, { "Cache-Control": "no-store" }); }
  if (cache && res.status === 200) { const p = cache.put(key, res.clone()).catch(() => {}); if (ctx?.waitUntil) ctx.waitUntil(p); }
  return res;
}
