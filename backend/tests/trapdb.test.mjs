// Runs the honeypot's stats against a real SQLite database (node:sqlite behind a small D1-shaped adapter),
// to check the daily roll-ups give the same numbers as the raw rows and that shared snapshots avoid re-reading.
import { test } from "node:test";
import assert from "node:assert/strict";
import { record, trapStats, SNAP_TTL } from "../trap.mjs";

// node:sqlite ships with Node 22.13 and later. On an older Node (for example a CI runner) this test is skipped.
const { DatabaseSync } = await import("node:sqlite").catch(() => ({}));

function d1(sqlite) {
  const log = [];
  const stmt = (q, b = []) => ({
    q, b,
    bind: (...x) => stmt(q, x),
    all: async () => { log.push(q); return { results: sqlite.prepare(q).all(...b) }; },
    first: async () => { log.push(q); return sqlite.prepare(q).get(...b) ?? null; },
    run: async () => { log.push(q); sqlite.prepare(q).run(...b); return {}; },
  });
  return { log, prepare: (q) => stmt(q), batch: async (list) => { sqlite.exec("BEGIN"); try { for (const s of list) sqlite.prepare(s.q).run(...s.b); sqlite.exec("COMMIT"); } catch (e) { sqlite.exec("ROLLBACK"); throw e; } return []; } };
}
const NOW = Date.UTC(2026, 11, 1, 6);
const KINDS = ["scan", "secrets", "vuln", "decoy", "depth2", "canary"];
const TOOLS = ["curl", "Go HTTP", "python-requests", "zgrab"];
const CCS = ["US", "SG", "DE", "NL", "CN"];

test("roll-ups match the raw hits, old data is back-filled, and snapshots are shared", { skip: !DatabaseSync && "needs node:sqlite (Node 22.13+)" }, async () => {
  const sqlite = new DatabaseSync(":memory:");
  // An older deployment: trap_hits already has data before the roll-up tables exist.
  sqlite.exec("CREATE TABLE trap_hits (day TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, tool TEXT NOT NULL, cc TEXT NOT NULL, asn INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, kind, path, tool, cc, asn))");
  const ins = sqlite.prepare("INSERT INTO trap_hits VALUES (?, ?, ?, ?, ?, ?, ?)");
  let seed = 7; const rnd = (n) => (seed = (seed * 1103515245 + 12345) % 2 ** 31) % n;
  for (let d = 0; d < 20; d++) {
    const day = new Date(NOW - d * 864e5).toISOString().slice(0, 10);
    for (let i = 0; i < 40; i++) {
      const k = KINDS[rnd(KINDS.length)];
      try { ins.run(day, k, `/${k}/${rnd(6)}`, TOOLS[rnd(4)], CCS[rnd(5)], 64500 + rnd(30), 1 + rnd(5)); } catch { /* duplicate key */ }
    }
  }
  const db = d1(sqlite);
  // New hits after the upgrade go to both trap_hits and the roll-ups.
  for (let i = 0; i < 25; i++) {
    await record(db, { now: NOW - i * 3600e3, kind: "secrets", label: "/.env", depth: 1, tool: "curl", cc: "SG", asn: 64512, asorg: "Example", sid: "s" + i, events: [] });
  }
  const raw = (days) => { const from = new Date(NOW - (days - 1) * 864e5).toISOString().slice(0, 10);
    return { total: sqlite.prepare("SELECT SUM(n) AS n FROM trap_hits WHERE day >= ?").get(from).n,
      kinds: Object.fromEntries(sqlite.prepare("SELECT kind, SUM(n) AS n FROM trap_hits WHERE day >= ? GROUP BY kind").all(from).map((r) => [r.kind, r.n])),
      nets: sqlite.prepare("SELECT COUNT(DISTINCT asn) AS n FROM trap_hits WHERE day >= ?").get(from).n }; };
  for (const days of [1, 7, 30]) {
    const s = await trapStats(db, NOW, days); const r = raw(days);
    assert.equal(s.week, r.total, `total for ${days}d`);
    assert.equal(s.netCount, r.nets, `networks for ${days}d`);
    assert.deepEqual(Object.fromEntries(s.kinds.map((k) => [k.kind, k.n])), r.kinds, `kinds for ${days}d`);
  }
  // Every range comes from the same moment, so they always agree.
  const [a, b, c] = [await trapStats(db, NOW, 1), await trapStats(db, NOW, 7), await trapStats(db, NOW, 30)];
  assert.equal(a.today, b.today); assert.equal(b.today, c.today);
  assert.equal(a.generated, c.generated);
  assert.ok(a.week <= b.week && b.week <= c.week);
  assert.equal(a.week, a.today, "the 1-day range is today");
  // Tool-by-trap flows add up to the same totals, including data that existed before the upgrade.
  const flows30 = c.flows.reduce((x, f) => x + f[2], 0);
  assert.ok(flows30 > 0 && flows30 <= c.week, "flows are a subset of the 30-day total (top 80 pairs)");
  assert.ok(c.flows.every((f) => typeof f[0] === "string" && typeof f[1] === "string" && f[2] > 0));
  // Stats never scan trap_hits; only the one-time back-fill reads it.
  const statsReads = db.log.filter((q) => /FROM trap_hits/.test(q) && !/^INSERT/.test(q));
  assert.equal(statsReads.length, 0, "stats read the roll-ups, not trap_hits");
  // A different server process (empty memory cache) within the TTL reads one snapshot row instead of rebuilding.
  db.log.length = 0;
  const later = NOW + 2 * 60e3;
  const { trapStats: fresh } = await import("../trap.mjs?second=" + Date.now());
  await fresh(db, later, 7);
  assert.ok(db.log.every((q) => !/FROM trap_d[ktcap] /.test(q)), "within the TTL the shared snapshot is used");
  assert.ok(db.log.some((q) => /FROM trap_snap/.test(q)));
  // After the TTL it rebuilds.
  db.log.length = 0;
  await fresh(db, NOW + SNAP_TTL + 61e3, 7);
  assert.ok(db.log.some((q) => /FROM trap_dk/.test(q)));
});
