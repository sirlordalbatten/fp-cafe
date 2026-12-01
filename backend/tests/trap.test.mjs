import { test } from "node:test";
import assert from "node:assert/strict";
import { classify, payloadOf, toolOf, makeToken, findTokens, handleTrap, allowWrite, trapStats, TRAP_SCHEMA } from "../trap.mjs";

const SECRET = "t".repeat(40);
const NOW = Date.UTC(2026, 10, 29, 9, 0);

test("paths are sorted into traps with an ATT&CK kind", () => {
  assert.deepEqual(classify("/.env"), { label: "/.env", kind: "secret", depth: 1 });
  assert.equal(classify("/app/.env.production").kind, "secret");
  assert.equal(classify("/wp-login.php").label, "WordPress");
  assert.equal(classify("/remote/login").kind, "vuln");
  assert.equal(classify("/internal/v2/").depth, 2);
  assert.equal(classify("/internal/v2/admin/export").depth, 3);
  assert.equal(classify("/internal/agent-check").kind, "tripwire");
  assert.equal(classify("/%2e%2e/whatever").kind, "other");
});

test("payloads are recognised even when encoded", () => {
  assert.equal(payloadOf("/x?q=%24%7Bjndi:ldap://a%7D"), "Log4Shell lookup");
  assert.equal(payloadOf("/p?id=1%20UNION%20SELECT%201"), "SQL injection");
  assert.equal(payloadOf("/a?f=..%2f..%2fetc%2fpasswd"), "path traversal");
  assert.equal(payloadOf("/plain/path"), "");
});

test("tools come from the User-Agent", () => {
  assert.equal(toolOf("Mozilla/5.0 zgrab/0.x"), "zgrab");
  assert.equal(toolOf("python-requests/2.31"), "Python scripts");
  assert.equal(toolOf("Mozilla/5.0 (compatible; GPTBot/1.2)"), "AI crawlers");
  assert.equal(toolOf(""), "no user agent");
  assert.equal(toolOf("Mozilla/5.0 (Windows NT 10.0)"), "browser-like");
});

test("canary tokens prove where and when they were taken, and can't be forged", async () => {
  const t = await makeToken(SECRET, "env", NOW, 13335);
  const [hit] = await findTokens(SECRET, `Bearer ${t}`);
  assert.equal(hit.bait, "env"); assert.equal(hit.asn, 13335); assert.equal(hit.at, NOW);
  assert.deepEqual(await findTokens(SECRET, t.slice(0, -1) + (t.endsWith("0") ? "1" : "0")), []);
  assert.deepEqual(await findTokens("x".repeat(40), t), [], "a different secret can't verify it");
  assert.deepEqual(await findTokens(SECRET, "fpck_zzz_1_1_000000000000"), []);
});

function fakeDb() {
  const rows = [];
  const stmt = (q, b = []) => ({ q, b, all: async () => ({ results: [] }), first: async () => null, run: async () => ({}) });
  const db = { rows, prepare: (q) => ({ ...stmt(q), bind: (...b) => stmt(q, b) }),
    batch: async (st) => { rows.push(...st.map((s) => s.q)); return []; } };
  return db;
}
const req = (path, h = {}) => { const r = new Request("https://fpcafe.albux.dev" + path, { headers: { "User-Agent": "curl/8.4", "CF-Connecting-IP": "203.0.113.9", ...h } }); return r; };

test("the honeypot is off without a long secret", async () => {
  let passed = false;
  const res = await handleTrap({ request: req("/.env"), env: { TRAP_SECRET: "short" }, next: () => { passed = true; return new Response("static"); } });
  assert.ok(passed); assert.equal(await res.text(), "static");
});

test("bait never echoes the request and carries working canaries", async () => {
  const db = fakeDb();
  const res = await handleTrap({ request: req("/.env?<script>alert(1)</script>", { "User-Agent": "<script>x</script>" }), env: { TRAP_SECRET: SECRET, DB: db } }, NOW);
  const body = await res.text();
  assert.equal(res.status, 200);
  assert.ok(!/<script|alert\(|203\.0\.113/.test(body), "nothing from the request comes back");
  assert.match(res.headers.get("Content-Type"), /^text\/plain/);
  assert.equal(res.headers.get("Cache-Control"), "no-store");
  const tokens = await findTokens(SECRET, body);
  assert.ok(tokens.length >= 1 && tokens.every((t) => t.bait === "env"));
  assert.ok(db.rows.some((q) => q.startsWith("INSERT INTO trap_hits")));
  assert.ok(!db.rows.join(" ").includes("203.0.113.9"));
});

test("a replayed canary is recorded with its lag", async () => {
  const db = fakeDb(); const seen = [];
  db.prepare = (q) => ({ q, bind: (...b) => { seen.push([q, b]); return { q, b }; } });
  const t = await makeToken(SECRET, "git", NOW - 90 * 60e3, 64496);
  await handleTrap({ request: req("/internal/v2/admin/export", { Authorization: "Bearer " + t }), env: { TRAP_SECRET: SECRET, DB: db } }, NOW);
  const ev = seen.find(([q, b]) => q.startsWith("INSERT INTO trap_events") && b[1] === "canary");
  assert.ok(ev); assert.equal(ev[1][2], "Git config"); assert.equal(ev[1][6], 90); assert.equal(ev[1][7], 0);
});

test("writes are capped per visitor and per isolate", () => {
  const now = NOW + 123456;
  let ok = 0; for (let i = 0; i < 100; i++) if (allowWrite("same-visitor", now)) ok++;
  assert.equal(ok, 25);
  let total = 0; for (let i = 0; i < 100; i++) if (allowWrite("v" + i, now)) total++;
  assert.equal(total, 15, "40 per 10 seconds in total");
});

test("stats work before any table exists", async () => {
  const db = { batch: async () => { throw new Error("D1_ERROR: not allowed"); }, prepare: () => ({ bind: () => ({ all: async () => { throw new Error("D1_ERROR: no such table: trap_hits"); } }) }) };
  const s = await trapStats(db, NOW + 7 * 864e5);
  assert.equal(s.empty, true);
  assert.ok(TRAP_SCHEMA.every((q) => q.startsWith("CREATE TABLE IF NOT EXISTS")));
});

import { decoyOf, sigmaRules, refreshCt, DECOYS } from "../trap.mjs";

test("decoy hosts are recognised only by their exact first label", () => {
  assert.equal(decoyOf("vpn-test.albux.dev"), "vpn-test");
  assert.equal(decoyOf("GRAFANA.albux.dev"), "grafana");
  assert.equal(decoyOf("fpcafe.albux.dev"), "");
  assert.equal(decoyOf("albux.dev"), "");
  assert.equal(decoyOf("evil-vpn-test.albux.dev"), "");
});

test("decoy home pages are fixed and a sign-in POST is noted without reading the body", async () => {
  const db = fakeDb(); const seen = [];
  db.prepare = (q) => ({ q, bind: (...b) => { seen.push([q, b]); return { q, b }; } });
  const r = new Request("https://vpn-test.albux.dev/", { method: "POST", body: "u=admin&p=hunter2", headers: { "User-Agent": "python-requests/2", "CF-Connecting-IP": "198.51.100.4", "Content-Type": "application/x-www-form-urlencoded" } });
  const res = await handleTrap({ request: r, env: { TRAP_SECRET: SECRET, DB: db } }, NOW);
  const body = await res.text();
  assert.match(body, /Remote access/); assert.ok(!/hunter2|admin/.test(body));
  assert.ok(!r.bodyUsed, "the form body is never read");
  assert.ok(seen.some(([q, b]) => q.startsWith("INSERT INTO trap_decoys") && b[0] === "vpn-test"));
  assert.ok(seen.some(([q, b]) => q.startsWith("INSERT INTO trap_events") && b[1] === "login"));
  assert.ok(!JSON.stringify(seen).includes("hunter2"));
  for (const host of ["vpn-test", "grafana", "ci"]) {   // no credential prompts: they make the domain look like phishing
    const page = await (await handleTrap({ request: new Request(`https://${host}.albux.dev/`), env: { TRAP_SECRET: SECRET } }, NOW)).text();
    assert.ok(!/<form|<input|password/i.test(page), host);
  }
});

test("certificate log times are read for decoys only", async () => {
  const rows = new Map(); const db = { prepare: (q) => ({ all: async () => ({ results: [...rows.keys()].map((host) => ({ host })) }), bind: (...b) => ({ q, b }) }),
    batch: async (st) => { for (const s of st) if (s.q?.startsWith("INSERT OR IGNORE INTO trap_ct")) rows.set(s.b[0], s.b[1]); } };
  const fx = async () => new Response(JSON.stringify([{ id: "1", not_before: "2026-11-29T08:00:00Z", dns_names: ["vpn-test.albux.dev", "x.vpn-test.albux.dev"] },
    { id: "2", not_before: "2026-11-29T09:00:00Z", dns_names: ["fpcafe.albux.dev", "grafana.albux.dev"] }]), { status: 200 });
  await refreshCt(db, "albux.dev", NOW + 999e6, fx);
  assert.equal(rows.get("vpn-test"), Date.parse("2026-11-29T08:00:00Z"));
  assert.equal(rows.get("grafana"), Date.parse("2026-11-29T09:00:00Z"));
  assert.equal(rows.size, 2);
  assert.ok(Object.keys(DECOYS).length === 5);
});

test("Sigma rules are built only from what was caught", async () => {
  const stats = { paths: [{ path: "/.env" }, { path: "ci: /.git/" }, { path: "WordPress" }], tools: [["zgrab", 9], ["Python scripts", 3]] };
  const rules = await sigmaRules(stats, [{ kind: "payload", detail: "Log4Shell lookup" }], NOW);
  const files = rules.map((r) => r.file);
  assert.ok(files.includes("web_probe_secret_files_contains.yml"));
  assert.ok(files.includes("web_scanner_user_agents.yml"));
  assert.ok(files.includes("web_exploit_payloads_in_query.yml"));
  const secret = rules.find((r) => r.file === "web_probe_secret_files_contains.yml").yaml;
  assert.match(secret, /cs-uri-stem\|contains:\n {12}- "\/\.env"\n {12}- "\/\.git\/"/);
  assert.match(secret, /^id: [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/m);
  assert.match(rules.find((r) => r.file === "web_exploit_payloads_in_query.yml").yaml, /"\$\{jndi:"/);
  assert.ok(!rules.find((r) => r.file === "web_scanner_user_agents.yml").yaml.includes("Python"), "generic script clients aren't turned into rules");
});

import { trapLog } from "../trap.mjs";

test("the activity log filters safely, pages and exports CSV without spreadsheet formulas", async () => {
  const calls = [];
  const db = { batch: async () => [], prepare: (q) => ({ bind: (...b) => { calls.push([q, b]); return { all: async () => ({ results: [
    { day: "2026-11-29", kind: "secret", path: "/.env", tool: "zgrab", cc: "NL", asn: 14061, name: "=HYPERLINK(\"x\")", n: 7 }] }) }; } }) };
  const r = await trapLog(db, { days: 30, page: 2, kind: "secret", cc: "NL", q: "ONY%_PHE" }, Date.UTC(2026, 10, 29));
  const [q, b] = calls.at(-1);
  assert.match(q, /LIMIT 51 OFFSET 100/);
  assert.ok(b.includes("secret") && b.includes("NL") && b.includes("%ONYPHE%"), "filters are bound, wildcards stripped from the search");
  assert.equal(r.rows[0].attack, "T1552.001");
  await trapLog(db, { kind: "x'; DROP TABLE trap_hits;--", cc: "nl", page: 99999 });
  const [q2, b2] = calls.at(-1);
  assert.ok(!q2.includes("DROP") && b2.length === 1, "unknown kinds and bad countries are ignored");
  assert.match(q2, /OFFSET 10000/, "page is capped");
  const csv = await trapLog(db, { csv: true });
  assert.match(csv, /^day,kind,attack,trap,tool,country,asn,network,hits\r\n/);
  assert.match(csv, /"'=HYPERLINK\(""x""\)"/);
});

import { handleEmail, EMAIL_TRAPS, zoneOf } from "../trap.mjs";

test("email traps count mail to trap addresses only, keep the sender's domain and never read the body", async () => {
  const seen = []; const db = { batch: async (st) => { seen.push(...st); return []; }, prepare: (q) => ({ q, bind: (...b) => ({ q, b }) }) };
  let bodyRead = false;
  const msg = (to, from) => ({ to, from, headers: new Headers({ "Received-SPF": "pass (mx.cloudflare.net)" }), get raw() { bodyRead = true; return null; } });
  await handleEmail(msg("ops-alerts@albux.dev", "Spammer@Bulk-Mail.example"), { TRAP_SECRET: SECRET, DB: db }, null, NOW);
  await handleEmail(msg("hello@albux.dev", "x@y.example"), { TRAP_SECRET: SECRET, DB: db }, null, NOW);
  const hit = seen.find((s) => s.q.startsWith("INSERT INTO trap_hits"));
  assert.equal(hit.b[2], "ops-alerts@"); assert.equal(hit.b[1], "email");
  const ev = seen.find((s) => s.q.startsWith("INSERT INTO trap_events"));
  assert.equal(ev.b[2], "ops-alerts@ from bulk-mail.example, SPF pass");
  assert.ok(!JSON.stringify(seen).includes("spammer"), "only the domain is kept");
  assert.equal(seen.filter((s) => s.q.startsWith("INSERT INTO trap_hits")).length, 1, "non-trap addresses are ignored");
  assert.ok(!bodyRead);
  assert.equal(Object.keys(EMAIL_TRAPS).length, 3);
  assert.equal(zoneOf("https://fpcafe.albux.dev"), "albux.dev"); assert.equal(zoneOf("http://127.0.0.1:8788"), "albux.dev");
});

test("the owner's network can be left out of the numbers", async () => {
  const seen = []; const db = { batch: async (st) => { seen.push(...st); return []; }, prepare: (q) => ({ q, bind: (...b) => ({ q, b }) }) };
  const r = new Request("https://fpcafe.albux.dev/.env", { headers: { "User-Agent": "curl/8", "CF-Connecting-IP": "203.0.113.7" } });
  Object.defineProperty(r, "cf", { value: { asn: 7473, country: "SG" } });
  const res = await handleTrap({ request: r, env: { TRAP_SECRET: SECRET, DB: db, TRAP_IGNORE_ASNS: "7473, 9506" } }, NOW + 5e6);
  assert.equal(res.status, 200); assert.equal(seen.length, 0);
});

import { cspOf, handleCsp } from "../trap.mjs";
test("CSP reports keep only the rule and the blocked source, and drop extension noise", async () => {
  const H = "fpcafe.albux.dev";
  assert.deepEqual(cspOf({ "effective-directive": "script-src-elem", "blocked-uri": "https://evil.example/x.js?c=secret", "document-uri": "https://fpcafe.albux.dev/#menu" }, H), { dir: "script-src-elem", blocked: "evil.example" });
  assert.deepEqual(cspOf({ effectiveDirective: "require-trusted-types-for", blockedURL: "trusted-types-sink", documentURL: "https://fpcafe.albux.dev/" }, H), { dir: "require-trusted-types-for", blocked: "trusted-types-sink" });
  assert.equal(cspOf({ "effective-directive": "script-src", "blocked-uri": "chrome-extension://abc/x.js", "document-uri": "https://fpcafe.albux.dev/" }, H), null);
  assert.equal(cspOf({ "effective-directive": "script-src", "blocked-uri": "inline", "document-uri": "https://other.example/" }, H), null, "reports about other sites are ignored");
  assert.equal(cspOf({ "effective-directive": "<script>", "blocked-uri": "inline" }, H), null);

  const db = fakeDb(); const seen = [];
  db.prepare = (q) => ({ q, bind: (...b) => { seen.push([q, b]); return { q, b }; } });
  const post = (body, ct = "application/csp-report") => new Request("https://fpcafe.albux.dev/api/csp", { method: "POST", body, headers: { "Content-Type": ct, "CF-Connecting-IP": "203.0.113.50" } });
  const ok = JSON.stringify({ "csp-report": { "effective-directive": "script-src-elem", "blocked-uri": "https://evil.example/a.js", "document-uri": "https://fpcafe.albux.dev/" } });
  assert.equal((await handleCsp(post(ok), { TRAP_SECRET: SECRET, DB: db }, NOW + 5e6)).status, 204);
  assert.ok(seen.some(([q, b]) => q.startsWith("INSERT INTO trap_csp") && b[1] === "script-src-elem" && b[2] === "evil.example"));
  const api = JSON.stringify([{ type: "csp-violation", body: { effectiveDirective: "require-trusted-types-for", blockedURL: "trusted-types-sink", documentURL: "https://fpcafe.albux.dev/" } }]);
  await handleCsp(post(api, "application/reports+json"), { TRAP_SECRET: SECRET, DB: db }, NOW + 5e6);
  assert.ok(seen.some(([, b]) => b[1] === "require-trusted-types-for"));
  const n = seen.length;
  assert.equal((await handleCsp(post("x".repeat(9000)), { TRAP_SECRET: SECRET, DB: db }, NOW + 5e6)).status, 204);
  assert.equal((await handleCsp(post(ok, "text/plain"), { TRAP_SECRET: SECRET, DB: db }, NOW + 5e6)).status, 204);
  assert.equal(seen.length, n, "oversized or wrong-type reports are not stored");
  assert.ok(!JSON.stringify(seen).includes("203.0.113.50"));
});

import { navLayer, statsResponse } from "../trap.mjs";
test("ATT&CK Navigator layer: one entry per technique, parents once, CORS only for MITRE's Navigator", async () => {
  const layer = navLayer({ kinds: [{ kind: "scan", n: 5 }, { kind: "depth2", n: 2 }, { kind: "vuln", n: 1 }, { kind: "tripwire", n: 3 }] }, 7);
  const ids = layer.techniques.map((t) => t.techniqueID);
  assert.equal(new Set(ids).size, ids.length, "no duplicates");
  assert.ok(ids.includes("T1595.003") && ids.includes("T1595"));
  assert.ok(!ids.some((x) => !/^T\d{4}/.test(x)), "non-ATT&CK labels such as the AI tripwire are left out");
  assert.equal(layer.techniques.find((t) => t.techniqueID === "T1595.003").score, 7);
  assert.match(layer.techniques.find((t) => t.techniqueID === "T1595.002").comment, /^1 hit:/);
  const db = fakeDb();
  const res = await statsResponse({ TRAP_SECRET: SECRET, DB: db }, {}, "https://fpcafe.albux.dev/api/trap?view=layer&days=30");
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://mitre-attack.github.io");
  assert.equal((await res.json()).domain, "enterprise-attack");
  const normal = await statsResponse({ TRAP_SECRET: SECRET, DB: db }, {}, "https://fpcafe.albux.dev/api/trap?days=7");
  assert.equal(normal.headers.get("Access-Control-Allow-Origin"), null, "the normal stats stay same-origin");
});
