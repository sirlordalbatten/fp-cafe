-- FP Café leaderboard schema (Cloudflare D1 / SQLite).
-- Paste this into the D1 console once. Safe to run again.
CREATE TABLE IF NOT EXISTS scores (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  game    TEXT    NOT NULL,
  name    TEXT    NOT NULL,
  team    TEXT,                 -- HMAC of the team code, never the code itself
  score   INTEGER NOT NULL,
  day     TEXT    NOT NULL,     -- YYYY-MM-DD (UTC)
  week    TEXT    NOT NULL,     -- YYYY-Www (ISO week)
  created INTEGER NOT NULL,     -- ms since epoch
  daily   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS scores_game_day  ON scores (game, day, score DESC);
CREATE INDEX IF NOT EXISTS scores_game_week ON scores (game, week, score DESC);
CREATE INDEX IF NOT EXISTS scores_team_week ON scores (team, game, week, score DESC);
CREATE TABLE IF NOT EXISTS used_runs (nonce TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rl (k TEXT PRIMARY KEY, win INTEGER NOT NULL, n INTEGER NOT NULL);
-- Cache for /api/live (public threat feeds, refreshed every few minutes). Holds no user data.
CREATE TABLE IF NOT EXISTS live_cache (k TEXT PRIMARY KEY, ts INTEGER NOT NULL, ok INTEGER NOT NULL, body TEXT NOT NULL);
-- Honeypot (backend/trap.mjs). Created automatically on the first catch; listed here for reference.
-- Holds counts, labels, country, network and a daily-rotating pseudonymous ID. No IP addresses.
CREATE TABLE IF NOT EXISTS trap_hits (day TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, tool TEXT NOT NULL, cc TEXT NOT NULL, asn INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, kind, path, tool, cc, asn));
CREATE TABLE IF NOT EXISTS trap_hours (hr INTEGER PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS trap_seen (day TEXT NOT NULL, depth INTEGER NOT NULL, sid TEXT NOT NULL, PRIMARY KEY (day, depth, sid));
CREATE TABLE IF NOT EXISTS trap_asn (asn INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trap_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL, tool TEXT NOT NULL, cc TEXT NOT NULL, asn INTEGER NOT NULL, lag INTEGER, same INTEGER);

-- v6.14.3: daily roll-ups for the honeypot stats, shared stats snapshots (created automatically by backend/trap.mjs)
CREATE TABLE IF NOT EXISTS trap_dk (day TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, kind));
CREATE TABLE IF NOT EXISTS trap_dt (day TEXT NOT NULL, tool TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, tool));
CREATE TABLE IF NOT EXISTS trap_dc (day TEXT NOT NULL, cc TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, cc));
CREATE TABLE IF NOT EXISTS trap_da (day TEXT NOT NULL, asn INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, asn));
CREATE TABLE IF NOT EXISTS trap_dp (day TEXT NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, path, kind));
CREATE TABLE IF NOT EXISTS trap_snap (k TEXT PRIMARY KEY, at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trap_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS trap_csp (day TEXT NOT NULL, directive TEXT NOT NULL, blocked TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, directive, blocked));
