# FP Café ☕

**A break room for SOC analysts.** Live CVEs, malware families, fresh detections, AI-security news, games you can play against your team, and a shift buddy that keeps you sane. Everything refreshes on its own, and nothing gets typed in by hand.

> Live: https://fpcafe.albux.dev

## What's inside
| Section | What it does | Freshness |
|---|---|---|
| **Lounge** | Live threat dashboard: a world map where attack arcs appear, travel and fade continuously, picked by real share of traffic (web attacks and network DDoS from Cloudflare Radar), with real events pulsing in as they happen (ransomware claims, new botnet C2 servers, new malware). Beside it: attack reports so far today, 24-hour attack traffic, most attacked countries and where attacks come from; below it, most attacked industries and exploit types blocked. Then CVE highlights (two exploited, two newest serious ones, each with its one-line gist), most-scanned ports (SANS ISC), ransomware groups this week, the arrivals board and the pager | live (minutes) |
| **The desk** | Tickets walk in while the tab is open. Route them, bounce them to IT or Network, keep the CISO calm, swear at your tools | combinatorial scenes with generated colleagues, where one detail decides the route, plus templates and live CVEs and news |
| **Morning brew** | A two-minute digest: three things to know, numbers for your manager, the latest headlines, and a "latest activity" panel that says how old its newest item is | live (minutes) |
| **CVE menu** | Every CISA KEV entry from the last 120 days plus new critical CVEs from NVD, scored with EPSS, filterable by your stack. "Just in, explained": every new CVE within about 5 minutes of the CVE Program publishing it, with the gist (the weakness in plain words, who can hit it, affected and fixed versions, how soon to patch and why), repeats from one product folded together. Every CVE's detail view opens with the same gist and a short "do this" list | live (5 minutes) |
| **Malware bar** | 32 curated family profiles (how it gets in, what you'll see, how to hunt it) with live activity from Malpedia, abuse.ch and news mentions, plus ransomware leak-site activity (groups, sectors, countries, daily posts; counts only, never victim names) from ransomware.live, and a "live from the wild" panel of new samples, malware URLs and C2 servers | live (minutes) |
| **AI lab** | Built from live data: AI news, AI-product CVEs, security advisories for AI libraries (GitHub Advisory Database), the newest MCP registry servers with a capability and risk read-out, agent walkthroughs generated from today's KEV entry, an active malware family and a new MCP server (with a prompt-injection toggle), and a prompt-injection scanner | live (minutes) |
| **Detection lab** | The newest rules from SigmaHQ, Splunk Security Content, Microsoft Sentinel and Google SecOps, plus "just merged upstream" rule changes as they land, and curated playbooks with triage and tuning notes | live (minutes) |
| **Under attack** | First-response playbooks for 13 incident types (ransomware, BEC, phishing click, account takeover, malware, DDoS, data breach, hacked server, leaked keys, supplier compromise, insider, lost device, extortion): steps for the first 15 minutes, first hour and next 24 hours, what not to do, evidence to keep, an incident clock, timestamped notes, a call tree and a report you can copy or download. Live CISA and NCSC UK advisories, active ransomware gangs and exploited CVEs, plus national CERT, police and regulator contacts for 19 countries with weekly link checks | live (minutes) / weekly |
| **Toolbox** | Investigation tools: a **static sandbox** that takes suspicious files apart without running them (PDF JavaScript and auto-actions, including compressed and #-hex-hidden objects; Office macros decompressed to source, Excel 4.0 sheets, remote templates and DDE; RTF exploits; shortcut commands; OneNote attachments; programs' imports and packing; ZIP contents; scripts and HTML smuggling), Lookup with one-click WHOIS and DNS, a CyberChef-style **Magic decoder** (auto-detects and peels Base64, hex, URL, escapes, char codes, gzip/deflate, UTF-16, ROT and single-byte XOR layers, identifies hashes, tokens, keys and encrypted data) with a manual recipe mode, **WHOIS** via the official RDAP registries, **DNS and email security** (SPF, DMARC, DKIM, MTA-STS), **timeline builder**, **QR code reader** (bundled jsQR), log parser, hunt query builder, file and hash check, IOC extractor, email headers, URL and redirect tools, lookalike domains, user agents, PowerShell decoder, JWT, hash ID, event IDs, ports, time and CIDR | |
| **SOC playbook** | 16 practices from well-run SOCs (Palantir ADS, MITRE 11 Strategies, NCSC, Google SRE and ASO, PEAK, CISA, NIST 800-61r3, GitLab), each with its source and a first-week version; a self-check; a **Surface audit** (where an attacker would look first, and a keep/narrow/remove review of what you expose, inspired by Florian Roth's defensive minimalism); and a live feed from SOC team blogs | every 3 h |
| **Automation lab** | 18 SOC automation recipes in the style of strong teams (reported-phish handling, alert grouping, enrichment, ask-the-user, one-click account containment, ransomware host isolation, war-room setup, KEV-to-ticket, C2 blocks with expiry, rule health, log-source heartbeat, AI first-pass summaries and more). Each has a trigger, steps marked get, enrich, decide, ask or act, guardrails and what to measure, and exports as a vendor-neutral YAML playbook. "Worth automating this week" ranks them by live KEV, CVE, ransomware, C2, phishing and honeypot data, and a team plan totals the analyst hours they'd return and exports as Markdown | live |
| **Honeypot** | "The back door": a live, low-interaction honeypot on the site's own domain. Decoy `.env`, Git, cloud-credential and source-map files hand out signed canary keys that record which bait they came from, when and from which network, so a replay shows harvest-to-use time without storing anything at harvest. A breadcrumb trail into a fake internal API measures how deep each visitor goes, and a line written only for AI agents catches language-model agents that act on page content. Five decoy subdomains that exist only in public certificate logs run a **discovery clock** (certificate to first probe). Three email trap addresses, each planted in one bait only, show which source scrapers harvested. Also: Sigma rules rebuilt every minute from the catches, a check against networks hosting botnet C2 (abuse.ch), and an auto-written 30-day findings summary, a searchable day-by-day activity log with CSV export, and monthly totals kept since launch. Shown with MITRE ATT&CK labels, tools, networks, countries and hourly activity Exports a MITRE ATT&CK Navigator layer of the techniques seen, and shows what visitors' browsers blocked under the CSP and Trusted Types. A SASE-style flow chart shows who came in (tool), through which door (main site, decoy subdomains, email traps) and what they went for, with the ATT&CK tactic. | live (1 minute) |
| **Risk & compliance** | Three parts, each with a two-minute primer and search. **Risk register**: 16 common cyber risks with suggested scores, controls, a key risk indicator and ISO 27001 Annex A and NIST CSF references; risks with live evidence (KEV, ransomware claims, C2, phishing, stolen-credential and AI security headlines, honeypot probes) are flagged "Active right now". Build your own register in the browser with a 5 x 5 heat map, owners, treatments, review dates and CSV export. **Policy violations**: 16 common violations with how the SOC spots them and how they are handled. **Standards & laws**: 27 standards, frameworks and laws (ISO 27001 family, NIST CSF and SPs, CIS, SOC 2, PCI DSS, GDPR, PDPA, NIS2, DORA, EU AI Act and more) with a SOC angle, plus regulation and enforcement headlines | links weekly, headlines with each refresh |
| **About** | What the site is and who runs it, written for recruiters and engineers: live numbers, skills shown, how it is built, security choices, data sources and contact (email only, no forms) | live numbers |
| **Phish sim** | Awareness campaign planner: briefs with a realistic sample message (email, text, chat, poster or call script, made-up organisation, numbered red flags you can reveal), ethics rules, ethics rules, a year of themes, this week's real lures from the news, and a results calculator focused on report rate | |
| **Arcade** | Five games (Swipe the phish, Alert rush, Contain the worm, Needle in the logs, Firewall frenzy) with a daily challenge | |
| **Leaderboards** | Global, team and daily boards, updated live, with server-side anti-cheat | live |
| **SOCdle** | A daily five-letter security word with the category shown up front, up to two letter reveals and a word list that greys out what you've ruled out, plus a decode puzzle | daily |
| **SOC tycoon** | Build a SOC: hire analysts (each one looks different) and threat hunters, add rules, SOAR, intel, AI and an MSSP, take client contracts, survive incidents, avoid burnout | |
| **Password lab** | A strength checker that explains why and names the attack most likely to crack it, a passphrase generator, a daily "crack a colleague", and "How attackers get passwords": 14 methods from spraying and stuffing to rules, masks, Kerberoasting, pass-the-hash and infostealers, each with what it needs, an example, how fast it is, what stops it and what your SOC sees | daily |
| **Shift buddy** | Custom shift hours (including overnight), break plan, wellbeing nudges (posture, water, movement, meals, caffeine cut-off, teammate check-ins, night-shift sleep prep), a checklist you can edit, handover builder and focus timer | |
| **Snack lessons** | 60 hands-on micro-labs, including 19 attack techniques (AS-REP roasting, pass-the-hash, pass-the-ticket, DCSync, LLMNR and NTLM relay, LSASS dumping, DLL side-loading, process injection, SQL injection, XSS, SSRF, command injection, path traversal, web shells, AiTM and device-code phishing, ClickFix, AD CS abuse, vulnerable drivers), a first-months track (triage routine, true vs false positives, severity vs priority, the Pyramid of Pain, persistence, lateral movement, phishing triage, C2 beacons, firewall logs, hashes, Linux commands, ports) plus noise vs agent scrutiny, shrinking the attack surface, BEC, OAuth consent, golden tickets, Linux auth logs, web logs, CloudTrail, KQL, ransomware first hour, EDR tampering, ticket writing, DMARC and more), filterable by topic, plus a daily lab from the newest KEV entry | daily |
| **Certifications** | Blue, red, cloud, DFIR and leadership roadmaps (58 certs, including the GIAC range from SANS, CompTIA, ISC2, ISACA, OffSec, EC-Council, cloud and Kubernetes) with search, an issuer filter, practical tips, a personal plan and cert news. Official links re-checked weekly; no prices or exam codes that go stale | weekly |
| **Pop incidents** | Short timed scenarios generated from templates and live data, so they rarely repeat | |

Your shift partner is one of six analysts (Sunny, Dex, Rin, Theo, Juno, Noor), each with their own personality and lines. Pick or switch in My corner.

Sound is synthesised in the browser with the Web Audio API (no audio files), and only starts after you click something.

## Architecture
```
 GitHub Actions (every 3 h)                       Cloudflare Pages
 ┌──────────────────────────┐   commit data   ┌──────────────────────────────┐
 │ pipeline/refresh.py      │ ──────────────▶ │ site/        static front end │
 │  CISA KEV · NVD · EPSS   │                 │ site/data/   validated JSON   │
 │  Malpedia · abuse.ch     │                 │ functions/   /api/* (Workers) │──▶ D1 (SQLite)
 │  RSS/Atom news + AI/SOC  │
 │  ransomware.live · MCP   │                 └──────────────────────────────┘    leaderboard
 │  Sigma · Splunk · KQL ·  │                              ▲
 │  YARA-L rule repos       │                              │ same origin only
 └──────────────────────────┘                          browser
```
* **Front end**: plain ES modules, no framework and no build step. Each section loads only when you open it.
* **Data pipeline**: Python standard library, plus PyYAML from Ubuntu's signed apt repository. It runs on GitHub's servers, so no server of mine is involved.
* **Backend**: tiny Pages Functions and a D1 database. `/api/run`, `/api/score` and `/api/board` run the leaderboards. `/api/ingest` takes data GitHub Actions pushes with a shared secret (SANS ISC hourly, new CVEs from the CVE Program every 5 minutes) and re-validates every field. `/api/live` fetches fixed public sources (Cloudflare Radar, NVD, abuse.ch, ransomware.live, SANS ISC, GitHub, RSS), validates and trims every field, caches it for 5 to 60 minutes, and serves it to open tabs, so the site stays current between pipeline runs without spending builds.

## Security design
The brief was "fully secured", so the design starts from **as little as possible to attack**, and treats everything that does exist as hostile.

**Browser**
- Strict CSP: `default-src 'none'`. Scripts, styles and fonts come only from this site. The single third-party exception is Cloudflare's cookieless analytics beacon, which is allowed by exact hostname.
- No inline scripts, styles or event handlers anywhere, so the CSP needs no `'unsafe-inline'` or `'unsafe-eval'`.
- Trusted Types enforced (`require-trusted-types-for 'script'`): the browser refuses any HTML write that doesn't go through the policies in `site/js/core.js`, and those refuse markup containing scripts or inline handlers. Anything the browser blocks is reported to `/api/csp` and counted (rule and blocked source only) on the Honeypot tab.
- GitHub Actions are pinned to exact commit SHAs, and jobs that never push don't keep the Git token on disk.
- Every piece of data from the network or the user reaches the page through `textContent`. `innerHTML` is allowed only in a reviewed list of files that insert static art (`scripts/innerhtml-allowlist.txt`), and CI enforces that list.
- Data is validated twice, once by the pipeline and again in the browser. Links are rendered only if they're `https://` and open with `noopener noreferrer`.
- Headers: HSTS (preload), `frame-ancestors 'none'`, `X-Frame-Options: DENY`, COOP/CORP/COEP, `nosniff`, `Referrer-Policy: no-referrer`, a locked-down `Permissions-Policy`, and no wildcard CORS.

**Data pipeline** (`pipeline/refresh.py`)
- HTTPS only, and redirects to anything that isn't HTTPS are refused. Every download has a size cap and a timeout.
- XML with a `DOCTYPE` or `ENTITY` declaration is rejected before parsing, which blocks entity-expansion attacks. YAML is parsed only with `safe_load`.
- All text is stripped of markup, control characters and bidi overrides, then length-capped. Links are kept only for allow-listed hosts.
- Rule repositories are blob-less, shallow clones. Only regular files inside the clone are read: symlinks are skipped, so a malicious upstream can't make the pipeline publish `/etc/passwd`. There's a test for this.
- A failing source never wipes good data. The previous data is kept and marked "stale".
- The commit step refuses to commit anything outside `site/data/`. Only that one job has write permission.

**Live API** (`backend/live.mjs`, `GET /api/live?f=…`)
- Upstream URLs are hard-coded. The request only picks feed names from an allow-list, so it can't be turned into an SSRF proxy.
- Every value is re-validated before it's cached or returned: country codes, CVE and GHSA IDs, hashes, `https` links on allow-listed hosts, and markup-free, length-capped text. RSS is read with fixed patterns, never as HTML.
- Ransomware victim names, domains and descriptions are never read out of the upstream data. Only group, country, sector and time are kept.
- Each request refreshes at most a few stale sources, failures back off for 5 minutes and keep the last good data, and API keys live only in Cloudflare secrets. Unit tests in `backend/tests/live.test.mjs`.
- `POST /api/ingest` is off (404) until `LIVE_INGEST_SECRET` is set, checks the bearer token in constant time before reading the body, caps the body per source (4 KB for ISC, 240 KB for new CVEs), and cleans every field again. The pushing jobs build record URLs from the CVE ID themselves instead of trusting links in the data.

**Honeypot** (`backend/trap.mjs`, `functions/[[path]].js`, `site/_routes.json`)
- `_routes.json` sends only `/api/*` and the decoy paths to code; every other path is a static file. The decoys return fixed text, never echo, run, store or forward anything from the request, and have nothing real behind them.
- Canary keys are HMAC-signed with `TRAP_SECRET` and use a made-up `fpck_` format, so they can't be mistaken for, or reported as, a real provider's keys. Forged or altered keys are ignored.
- Kept per hit: trap label, attack-category label, tool label from the User-Agent, country, network (ASN and name) and a visitor ID (HMAC of IP and day) that rotates daily. No IP addresses. Rows are deleted after 30 days, writes are capped per isolate, and the tables create themselves on the first catch.
- Off (plain 404s) until `TRAP_SECRET` is set.

**Leaderboard API** (`backend/core.mjs`)
- No accounts, cookies or emails. Players opt in with a callsign. Team codes are stored as HMACs, and IP addresses only as salted hashes that rotate daily, used for rate limiting.
- Scores can't simply be posted. A score is accepted only if:
  1. the server signed a run token (HMAC) when the game started;
  2. the token is unused (single-use);
  3. the time between start and submit is plausible for that game;
  4. the score is reachable in that time;
  5. the client solved a proof-of-work bound to the token.
- Per-IP rate limits, a same-origin check on every write, JSON only, 2 KB maximum body, allow-listed names, parameterised SQL, and generic errors.

**Supply chain and CI**
- No runtime dependencies at all. CI runs the site checks, pipeline tests and backend tests, gitleaks over the full history, and CodeQL. Dependabot keeps actions current.
- `main` is protected against force-pushes and deletion. Secret scanning and push protection are on.

### Threat model
| Threat | Mitigation |
|---|---|
| XSS via feed, rule or API data | Pipeline sanitising + browser re-validation + `textContent` rendering + strict CSP + Trusted Types |
| Poisoned upstream feed or rule repo | Size caps, XML entity refusal, `safe_load`, symlink refusal, schema validation, keep last-good data |
| Fake leaderboard scores | Signed single-use run tokens, timing and score plausibility, proof-of-work, rate limits |
| Cross-site abuse of the API | Same-origin check, no CORS headers, JSON-only, `frame-ancestors 'none'` |
| Supply-chain compromise | No third-party runtime code; one analytics origin pinned by hostname |
| Secret leaked in the repo | Nothing secret in code; gitleaks and push protection as backstops; runtime secrets live in Cloudflare and GitHub secrets |
| Malicious change to the site | Protected `main`, CI on every push, the data job can only change `site/data/` |
| Clickjacking / downgrade | `frame-ancestors 'none'`, HSTS preload |
| DDoS / cost abuse | Cloudflare edge, per-IP limits, small fixed-size queries |

## Run and test locally
```bash
./scripts/check.sh                                   # site security checks
python3 -m unittest discover -s pipeline/tests       # pipeline tests (needs python3-yaml)
node --test backend/tests/*.test.mjs                 # leaderboard logic tests
cd site && python3 -m http.server 8000               # front end only (no leaderboard)
```

## Deploy
See [SETUP.md](SETUP.md): Cloudflare Pages (build command: none, output: `site`), a D1 database, one secret, and an optional pair of API keys.
