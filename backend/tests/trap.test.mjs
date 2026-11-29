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
  const db = { rows, prepare: (q) => ({ q, bind: (...b) => ({ q, b, all: async () => ({ results: [] }) }), all: async () => ({ results: [] }) }),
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
  assert.ok(!/script|alert|203\.0\.113/.test(body), "nothing from the request comes back");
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
  const db = { prepare: () => ({ bind: () => ({ all: async () => { throw new Error("D1_ERROR: no such table: trap_hits"); } }) }) };
  const s = await trapStats(db, NOW + 7 * 864e5);
  assert.equal(s.empty, true);
  assert.ok(TRAP_SCHEMA.every((q) => q.startsWith("CREATE TABLE IF NOT EXISTS")));
});
