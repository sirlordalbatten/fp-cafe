import { test } from "node:test";
import assert from "node:assert/strict";
import { clean, safeUrl, iso, parseFeed, parseFeeds, serveLive, memoryStore, SOURCES, FEEDS, radarWindow, BUDGET, ingest, cleanIsc, cleanCveNew } from "../live.mjs";

const NOW = Date.UTC(2026, 10, 28, 10, 7, 0);

test("clean strips markup, double-escaped tags and control characters", () => {
  assert.equal(clean("<b>Hi</b> &amp;lt;script&amp;gt;alert(1)&amp;lt;/script&amp;gt; \u202e x"), "Hi alert(1) x");
  assert.equal(clean({ a: 1 }), "");
  assert.equal(clean("a".repeat(500), 10).length, 10);
});

test("safeUrl only allows https on listed hosts", () => {
  assert.equal(safeUrl("https://www.cisa.gov/x", ["cisa.gov"]), "https://www.cisa.gov/x");
  assert.equal(safeUrl("https://cisa.gov.evil.example/x", ["cisa.gov"]), "");
  assert.equal(safeUrl("javascript:alert(1)"), "");
  assert.equal(safeUrl("http://cisa.gov/"), "");
  assert.equal(safeUrl("https://user:pw@cisa.gov/", ["cisa.gov"]), "");
});

test("iso understands the formats the feeds use", () => {
  assert.equal(iso("2026-11-26 00:00:00.000000"), "2026-11-26T00:00:00.000Z");
  assert.equal(iso("2026-11-26 10:00:00 UTC"), "2026-11-26T10:00:00.000Z");
  assert.equal(iso("Wed, 25 Nov 2026 10:00:00 GMT"), "2026-11-25T10:00:00.000Z");
  assert.equal(iso("nonsense"), "");
});

test("parseFeed reads RSS and Atom and drops off-site links", () => {
  const rss = `<rss><channel><item><title><![CDATA[Patch now: <b>bug</b>]]></title><link>https://www.bleepingcomputer.com/a</link><pubDate>Wed, 25 Nov 2026 10:00:00 GMT</pubDate></item>
  <item><title>Bad</title><link>https://evil.example/</link><pubDate>Wed, 25 Nov 2026 10:00:00 GMT</pubDate></item></channel></rss>`;
  const a = parseFeed(rss, "BC", ["bleepingcomputer.com"]);
  assert.deepEqual(a, [{ t: "Patch now: bug", u: "https://www.bleepingcomputer.com/a", s: "BC", d: "2026-11-25T10:00:00.000Z" }]);
  const atom = `<feed><entry><title>Hello</title><link rel="alternate" href="https://simonwillison.net/x"/><updated>2026-11-27T08:00:00Z</updated></entry></feed>`;
  assert.equal(parseFeed(atom, "S", ["simonwillison.net"])[0].u, "https://simonwillison.net/x");
});

test("parseFeeds accepts only known feeds, at most four", () => {
  assert.deepEqual(parseFeeds("map,events,../../etc,map,__proto__,cves,news,ai"), ["map", "events", "cves", "news"]);
  assert.deepEqual(parseFeeds(""), []);
});

test("radar window is the last two hours on 15-minute marks", () => {
  assert.equal(radarWindow(NOW), "dateStart=2026-11-28T08:00:00Z&dateEnd=2026-11-28T10:00:00Z");
});

test("ransomware events never carry victim names, domains or descriptions", async () => {
  const rows = [{ victim: "Acme Corp", domain: "acme.example", description: "secret", group: "Akira", country: "us", activity: "Manufacturing", discovered: "2026-11-28 09:00:00.000000" },
    { victim: "X", group: "<script>", country: "DE", discovered: "2026-11-28T08:00:00Z" }];
  const out = await SOURCES.rw.run(async () => rows, {}, NOW);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0], { k: "ransom", t: "2026-11-28T09:00:00.000Z", cc: "US", g: "akira", s: "Manufacturing" });
  assert.ok(!JSON.stringify(out).includes("Acme"));
});

test("serveLive refreshes within budget, caches, and backs off on failure", async () => {
  const calls = [];
  const fx = async (url) => {
    calls.push(url);
    if (url.includes("feodotracker")) return [{ country: "NL", malware: "QakBot", first_seen: "2026-11-27 10:00:00" }, { country: "US", malware: "Emotet", first_seen: "2025-01-01 00:00:00" }];
    if (url.includes("ransomware.live")) throw new Error("down");
    throw new Error("unexpected " + url);
  };
  const store = memoryStore(new Map());
  const a = await serveLive({ feeds: ["events"], env: {}, store, fx, now: NOW });
  // without an abuse.ch key only rw and c2 are eligible; rw costs 2 and c2 costs 1 = budget 3
  assert.equal(BUDGET, 3);
  assert.equal(calls.length, 2);
  assert.deepEqual(a.feeds.events, [{ k: "c2", t: "2026-11-27T10:00:00.000Z", cc: "NL", g: "QakBot" }]);
  assert.equal(a.src.rw.ok, false);
  calls.length = 0;
  const b = await serveLive({ feeds: ["events"], env: {}, store, fx, now: NOW + 60e3 });
  assert.equal(calls.length, 0, "fresh cache and failure back-off mean no upstream calls a minute later");
  assert.deepEqual(b.feeds.events, a.feeds.events);
  await serveLive({ feeds: ["events"], env: {}, store, fx, now: NOW + 6 * 60e3 });
  assert.ok(calls.some((u) => u.includes("ransomware.live")), "failed source is retried after 5 minutes");
});

test("radar sources only run with a token, and fall back to dateRange=1d", async () => {
  const seen = [];
  const fx = async (url, opts) => {
    seen.push(url); assert.equal(opts.headers.Authorization, "Bearer t");
    if (url.includes("dateStart")) throw new Error("HTTP 400");
    return { result: { top_0: [{ originCountryAlpha2: "CN", targetCountryAlpha2: "US", value: "12.5" }, { originCountryAlpha2: "<x>", targetCountryAlpha2: "US", value: "1" }] } };
  };
  const out = await SOURCES["radar:pairs"].run(fx, { CLOUDFLARE_RADAR_TOKEN: "t" }, NOW);
  assert.deepEqual(out.ddos, [["CN", "US", 12.5]]);
  assert.deepEqual(out.waf, []);
  assert.ok(seen.some((u) => u.includes("dateRange=1d")));
  const keys = FEEDS.map.sources.filter((k) => !SOURCES[k].need || ({})[SOURCES[k].need]);
  assert.deepEqual(keys, ["c2", "isc"]);
});

test("NVD fetch asks for the count, then the newest page", async () => {
  const urls = [];
  const item = (id) => ({ cve: { id, published: "2026-11-27T10:00:00.000", descriptions: [{ lang: "en", value: "RCE <b>bad</b>" }], metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N" } }] },
    cisaExploitAdd: "2026-11-27", cisaActionDue: "2026-12-18", cisaVulnerabilityName: "Example RCE", cisaRequiredAction: "Apply updates" } });
  const fx = async (url) => { urls.push(url); return url.includes("resultsPerPage=1&") || url.endsWith("resultsPerPage=1") ? { totalResults: 90, vulnerabilities: [item("CVE-2026-0001")] } : { totalResults: 90, vulnerabilities: [item("CVE-2026-1234"), { cve: { id: "bad" } }] }; };
  const out = await SOURCES["nvd:kev"].run(fx, {}, NOW);
  assert.ok(urls[1].includes("startIndex=50"));
  assert.equal(out.length, 1);
  assert.equal(out[0].desc, "RCE bad");
  const feed = FEEDS.cves.build({ "nvd:kev": { body: out } });
  assert.equal(feed.kev[0].added, "2026-11-27");
  assert.equal(feed.kev[0].title, "Example RCE");
});

test("every source has a sane ttl and cost", () => {
  for (const [k, s] of Object.entries(SOURCES)) {
    assert.ok(s.ttl >= 5 * 60e3, k + " ttl"); assert.ok(s.push ? s.cost === 0 : [1, 2].includes(s.cost), k + " cost"); assert.equal(typeof s.run, "function");
  }
});

const SECRET = "s".repeat(40);
const req = (auth, body, type = "application/json") => new Request("https://fp-cafe.pages.dev/api/ingest", { method: "POST", headers: { "Content-Type": type, ...(auth ? { Authorization: auth } : {}) }, body: JSON.stringify(body) });
const good = { source: "isc", data: { infocon: "Yellow", day: "2026-11-28", ports: [[23, 5000, 9], [22, 2000, 4], ["<x>", 1]] } };

test("ingest is off without a secret and refuses wrong or missing auth", async () => {
  const store = memoryStore(new Map());
  await assert.rejects(ingest({ request: req("Bearer " + SECRET, good), env: {}, store }), (e) => e.status === 404);
  await assert.rejects(ingest({ request: req(null, good), env: { LIVE_INGEST_SECRET: SECRET }, store }), (e) => e.status === 401);
  await assert.rejects(ingest({ request: req("Bearer " + "t".repeat(40), good), env: { LIVE_INGEST_SECRET: SECRET }, store }), (e) => e.status === 401);
  await assert.rejects(ingest({ request: req("Bearer " + SECRET, { source: "nvd:crit", data: {} }), env: { LIVE_INGEST_SECRET: SECRET }, store }), (e) => e.status === 400);
  await assert.rejects(ingest({ request: req("Bearer " + SECRET, good, "text/plain"), env: { LIVE_INGEST_SECRET: SECRET }, store }), (e) => e.status === 415);
  assert.equal((await store.get(["isc"])).isc, undefined);
});

test("pushed ISC data is cleaned, stored and served without the worker calling SANS", async () => {
  const store = memoryStore(new Map());
  const r = await ingest({ request: req("Bearer " + SECRET, good), env: { LIVE_INGEST_SECRET: SECRET }, store, now: NOW });
  assert.deepEqual(r.stored, { infocon: "yellow", day: "2026-11-28", today: 7000, ports: [[23, 5000], [22, 2000]] });
  const calls = [];
  const out = await serveLive({ feeds: ["map"], env: {}, store, fx: async (u) => { calls.push(u); throw new Error("offline"); }, now: NOW + 60e3 });
  assert.deepEqual(out.feeds.map.isc, r.stored);
  assert.ok(!calls.some((u) => u.includes("isc.sans.edu")));
  const later = await serveLive({ feeds: ["map"], env: {}, store, fx: async () => { throw new Error("offline"); }, now: NOW + 4 * 3600e3 });
  assert.equal(later.feeds.map.isc, null, "older than 3 hours is dropped");
  assert.throws(() => cleanIsc({ infocon: "purple", ports: [] }));
});

const cveNew = (over = {}) => ({ id: "CVE-2026-138074", pub: "2026-11-28T16:30:21.637Z", upd: "2026-11-28T16:30:21Z", title: "Sponge <b>JWT</b> hard-coded key", desc: "A vulnerability\u2028 was found",
  vendor: "go-dev-frame", product: "sponge", more: 0, affected: ["1.16.0", "1.16.1"], fixed: [], cwe: [["CWE-321", "Use of Hard-coded Cryptographic Key"], ["javascript:x", "bad"]],
  cvss: 6.9, sev: "medium", vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P", exploit: "poc", auto: null, impact: "",
  refs: [{ u: "https://github.com/go-dev-frame/sponge/issues/153", k: "exploit" }, { u: "javascript:alert(1)", k: "patch" }, { u: "http://plain.example/x", k: "patch" }], cna: "VulDB", ...over });

test("new CVEs from the CVE Program are cleaned field by field", () => {
  const out = cleanCveNew({ items: [cveNew(), cveNew(), cveNew({ id: "CVE-bad" }), cveNew({ id: "CVE-2026-1000", pub: "never" }),
    cveNew({ id: "CVE-2026-138075", pub: "2026-11-28T17:00:00Z", vector: "CVSS:3.1/AV:N<script>", sev: "urgent", exploit: "yes", cvss: 99 })] });
  assert.equal(out.items.length, 2, "duplicates, bad ids and bad dates are dropped");
  const [newest, x] = out.items;
  assert.equal(newest.id, "CVE-2026-138075", "newest first");
  assert.equal(newest.vector, ""); assert.equal(newest.sev, ""); assert.equal(newest.exploit, ""); assert.equal(newest.cvss, null);
  assert.equal(x.pub, "2026-11-28T16:30:21Z");
  assert.equal(x.title, "Sponge JWT hard-coded key");
  assert.ok(!/\u2028/.test(x.desc));
  assert.deepEqual(x.cwe, [["CWE-321", "Use of Hard-coded Cryptographic Key"]]);
  assert.deepEqual(x.refs, [{ u: "https://github.com/go-dev-frame/sponge/issues/153", k: "exploit" }]);
  assert.throws(() => cleanCveNew({ items: "nope" }));
});

test("pushed CVEs are served in the cves feed, and dropped if the job stops", async () => {
  const store = memoryStore(new Map());
  const r = await ingest({ request: req("Bearer " + SECRET, { source: "cvenew", data: { items: [cveNew()] } }), env: { LIVE_INGEST_SECRET: SECRET }, store, now: NOW });
  assert.deepEqual(r.stored, { items: 1, newest: "2026-11-28T16:30:21Z" }, "the reply is a summary, not the data");
  const off = async () => { throw new Error("offline"); };
  const out = await serveLive({ feeds: ["cves"], env: {}, store, fx: off, now: NOW + 60e3 });
  assert.equal(out.feeds.cves.fresh.length, 1);
  assert.ok(Number.isInteger(out.pending));
  const later = await serveLive({ feeds: ["cves"], env: {}, store, fx: off, now: NOW + 3 * 3600e3 });
  assert.deepEqual(later.feeds.cves.fresh, []);
});

test("ingest refuses an oversized source body", async () => {
  const store = memoryStore(new Map());
  const big = { source: "isc", data: { infocon: "green", ports: [[22, 1]], pad: "x".repeat(5000) } };
  await assert.rejects(ingest({ request: req("Bearer " + SECRET, big), env: { LIVE_INGEST_SECRET: SECRET }, store }), (e) => e.status === 413);
});

test("the live API reports the deploy's short commit ID, and nothing else from the environment", async () => {
  const off = async () => { throw new Error("offline"); };
  const out = await serveLive({ feeds: ["cves"], env: { CF_PAGES_COMMIT_SHA: "397c2651a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7", TRAP_SECRET: "x".repeat(40) }, store: memoryStore(new Map()), fx: off, now: NOW });
  assert.equal(out.build, "397c2651a2b3");
  assert.ok(!JSON.stringify(out).includes("xxxx"));
  const bad = await serveLive({ feeds: ["cves"], env: { CF_PAGES_COMMIT_SHA: "<script>" }, store: memoryStore(new Map()), fx: off, now: NOW });
  assert.equal(bad.build, "");
});
