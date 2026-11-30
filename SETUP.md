# Setting up FP Café

The site already runs on Cloudflare Pages from this repo. These steps switch on the live data and the leaderboards. Everything here fits in the free tiers.

## 1. Live data (GitHub Actions)
The workflow `.github/workflows/refresh-data.yml` runs every 3 hours by itself. To run it straight away:

**GitHub → Actions → refresh-data → Run workflow.**

When it turns green, a commit called `data: refresh …` appears, and Cloudflare redeploys within a minute.

### Optional keys (better data, still free)
Add these under **GitHub → Settings → Secrets and variables → Actions → New repository secret**:

| Secret | What it unlocks | Get it at |
|---|---|---|
| `NVD_API_KEY` | Higher NVD rate limits, so more CVSS scores per run | nvd.nist.gov/developers/request-an-api-key |
| `ABUSECH_AUTH_KEY` | ThreatFox and MalwareBazaar trends in the Malware bar | auth.abuse.ch |
| `CLOUDFLARE_RADAR_TOKEN` | Live attack flows (origin → target arcs, web attacks and DDoS), most attacked industries and how attacks were stopped on the Lounge threat map. Create a Cloudflare API token with only **Account › Radar › Read** | dash.cloudflare.com/profile/api-tokens |

Without them everything still works. The Malware bar then ranks families by news mentions instead of IOC counts.

The AI library advisories use the workflow's built-in `GITHUB_TOKEN`, so there is nothing to add for them. The Under attack contact list lives in `pipeline/contacts.yaml` and the certifications in `pipeline/certs.yaml`, and the Risk & compliance standards and laws in `pipeline/grc.yaml`; the pipeline checks every link in all three once a week and falls back to the organisation's home page if one breaks.

## 2. Leaderboards (Cloudflare D1)
1. **Create the database.** Go to Cloudflare dashboard → **Storage & Databases → D1 → Create**. Name it `fpcafe`.
2. **Create the tables.** Open the database → **Console**. Paste the contents of `db/schema.sql` and run it.
3. **Bind it to the site.** Go to **Workers & Pages → fp-cafe → Settings → Bindings → Add → D1 database**. Set the variable name to `DB` and choose the database `fpcafe`.
4. **Add the signing secret.** Go to **Settings → Variables and Secrets → Add**. Set the type to **Secret**, the name to `RUN_SECRET`, and the value to a long random string. Generate one in the VM:
   ```bash
   openssl rand -base64 48
   ```
   Paste it into Cloudflare and don't store it anywhere else. If it's ever exposed, replace it: old run tokens simply stop working.
5. **Redeploy.** Go to **Deployments → … → Retry deployment** (or push any commit).

Check that it works:
```bash
curl -s "https://fpcafe.albux.dev/api/board?game=phish&period=week"
```
You should get `{"game":"phish","period":"week","rows":[]}`. If you see `leaderboards are not set up yet`, the binding or the secret is missing.

## 3. Live data in minutes (Pages Function `/api/live`)
The 3-hourly pipeline is the full refresh. The fast-moving parts (attack flows, ransomware claims, new C2 servers and malware, new CVEs and KEV entries, news, AI advisories, rule changes) come from `/api/live`, which fetches the public sources itself and caches them for 5 to 60 minutes. No builds are used.

1. **Create the cache table.** Open the D1 database → **Console** and run this one line (it's also at the end of `db/schema.sql`):
   ```sql
   CREATE TABLE IF NOT EXISTS live_cache (k TEXT PRIMARY KEY, ts INTEGER NOT NULL, ok INTEGER NOT NULL, body TEXT NOT NULL);
   ```
   Without it the endpoint still works, but each Cloudflare server keeps its own copy and fetches upstream more often.
2. **Add the keys to Cloudflare** (the GitHub secrets aren't visible to Cloudflare). Go to **Workers & Pages → fp-cafe → Settings → Variables and Secrets → Add**, type **Secret**:

   | Name | Needed for | Value |
   |---|---|---|
   | `CLOUDFLARE_RADAR_TOKEN` | Live attack arcs, most attacked countries and industries, exploit types, phishing in email | The same Radar read-only token you put in GitHub |
   | `ABUSECH_AUTH_KEY` | New malware samples and malware URLs in the live feed | Same key as GitHub, if you have one |
   | `NVD_API_KEY` | Higher NVD limits for new CVEs | Same key as GitHub, if you have one |
   | `GITHUB_TOKEN` | Higher limits for AI advisories and rule changes | A fine-grained token with **no** permissions (public data only), 1-year expiry |
   | `LIVE_INGEST_SECRET` | Live SANS ISC (hourly) and brand-new CVEs (every 5 minutes), pushed from GitHub | A random string, see step 3 |

   Every one is optional. Without the Radar token the map keeps working from the 3-hourly snapshot.
3. **Pushed data: SANS ISC and new CVEs.** Two GitHub workflows push to `/api/ingest`:
   * `isc-live` (hourly): SANS refuses Cloudflare's servers, so GitHub fetches ISC and pushes it.
   * `live-feed` (every 5 minutes): reads the CVE Program's own list (cvelistV5), which has new CVEs hours or days before NVD, and pushes each new one with its versions, fix, CWE, CVSS and exploit signals. The same job then calls `/api/live` for every feed, so sources refresh on time even when nobody has the site open.

   Both use one secret. Make it and put the **same value** in both places:
   ```bash
   openssl rand -hex 32
   ```
   * Cloudflare: **fp-cafe → Settings → Variables and Secrets → Add**, type **Secret**, name `LIVE_INGEST_SECRET`.
   * GitHub: **repo → Settings → Secrets and variables → Actions → New repository secret**, name `LIVE_INGEST_SECRET`.

   Without the secret, `/api/ingest` answers 404 and the workflows skip the push. If the site moves to its own domain, add a repository **variable** (not a secret) `SITE_URL`, for example `https://fpcafe.example`.

   The 5-minute job is free on a **public** repository. On a private one it would use about 9,000 Actions minutes a month, more than the free 2,000, so change its cron to `*/20 * * * *` there. GitHub can start scheduled runs a few minutes late when it is busy; every list on the site shows the age of its newest item, so a late run never looks fresh.
4. **Redeploy** (push any commit, or **Deployments → … → Retry deployment**).

Check it:
```bash
curl -s "https://fpcafe.albux.dev/api/live?f=map,events" | head -c 600
```
The first call after a deploy may show empty parts. Each request refreshes at most a few stale sources (the free plan allows 10 ms of CPU per request), so everything fills in after a few page views.

## 4. Own domain and honeypot
The site runs on `https://fpcafe.albux.dev` (Pages → **Custom domains**). The GitHub jobs use the repository **variable** `SITE_URL` = `https://fpcafe.albux.dev`.

**Redirects** (the old address and the bare domain):
1. **albux.dev and www.albux.dev → the café.** In the albux.dev zone, **DNS → Add record** twice: type `AAAA`, name `@` and then `www`, content `100::`, **Proxied**. (`100::` is a "discard" address; Cloudflare answers before anything reaches it.) Then **Rules → Redirect Rules → Create rule**: "Custom filter expression", Hostname *is in* `albux.dev`, `www.albux.dev`; Then: **Dynamic**, expression `concat("https://fpcafe.albux.dev", http.request.uri.path)`, status **301**, **Preserve query string** on.
2. **fp-cafe.pages.dev → the café.** Account home → **Bulk Redirects** → create a list with one URL redirect: source `fp-cafe.pages.dev`, target `https://fpcafe.albux.dev`, status **301**, and tick **Preserve query string**, **Subpath matching** and **Preserve path suffix** (leave **Include subdomains** off so preview builds still work). Then create a Bulk Redirect rule that uses the list. Move your progress first (step below), because after this the old address can't be opened.
3. **Your progress** lives in the browser per address. On the old address open **Me → Your data → Copy my data**, then on the new address **Me → Your data → Import**.

**Honeypot.** Make a new random value (don't reuse another secret):
```bash
openssl rand -hex 32
```
Add it in **fp-cafe → Settings → Variables and Secrets** as a **Secret** named `TRAP_SECRET`, then redeploy. The D1 tables create themselves on the first catch (they're also listed at the end of `db/schema.sql`). Check it:
```bash
curl -s https://fpcafe.albux.dev/.env | head -3        # a fake .env
curl -s https://fpcafe.albux.dev/api/trap | head -c 200   # {"on":true,...}
```
Leave **Bot Fight Mode** off: on the Free plan it can't make exceptions and would challenge the GitHub jobs. In **AI Crawl Control**, block Training and Agent and allow Search.

### Decoy subdomains (discovery clock)
Five hosts that are linked from nowhere: `vpn-test`, `grafana`, `staging-api`, `ci` and `files-backup` under `albux.dev`. A small Worker in `decoy-worker/` serves them with the same trap code and database. Each gets its own certificate, so the only way to find them is the public certificate logs.

1. **Database ID.** **Storage & Databases → D1 → fpcafe**, copy the **Database ID**. Paste it into `decoy-worker/wrangler.toml` in place of `PASTE-YOUR-D1-DATABASE-ID-HERE`, commit and push. The ID isn't a secret.
2. **Create the Worker from the repo.** **Workers & Pages → Create → Import a repository**, pick `fp-cafe`, then:
   * Project name: `albux-decoys`
   * Build command: leave empty
   * Deploy command: `npx wrangler deploy`
   * Advanced → Root directory: `decoy-worker`

   Deploy. Wrangler creates the five custom domains, their DNS records and certificates. If the build log says it can't create a custom domain, open the Worker → **Settings → Domains & Routes → Add → Custom domain** and add the five names by hand.
3. **The secret.** Worker → **Settings → Variables and Secrets → Add → Secret** `TRAP_SECRET`, with the **same value** as on the Pages project, so keys handed out on a decoy can be checked on the main site. Cloudflare can't show a saved secret, so if you didn't keep it, make a new one and set it on both (then **Retry deployment** on Pages).
4. **Check:** `curl -s https://vpn-test.albux.dev/ | head -3` shows a small "not available from the public internet" page. The Honeypot tab's **Discovery clock** fills in once each certificate reaches the logs (usually within an hour) and each host gets its first probe.

The clock reads certificate times from Cert Spotter's public API at most every 30 minutes. Set the Pages variable `DECOY_ZONE` only if your domain isn't `albux.dev`.

### Email: hello@albux.dev and the email traps
1. **albux.dev → Email → Email Routing → Get started.** Cloudflare adds MX records and its own SPF record. You only have one SPF record allowed, so first delete the old TXT record `v=spf1 -all` under **DNS → Records**, then let the wizard add its record. Keep the `_dmarc` record.
2. **Destination addresses → Add** your Gmail, then click the link in the verification email.
3. **Routing rules → Create address**:
   * `hello` → **Send to an email** → your Gmail.
   * `ops-alerts`, `it-support` and `billing` → **Send to a Worker** → `albux-decoys`. These are the traps: each address is written in one place only (the fake `.env`, the page source comment, the staging-api decoy), so mail to it shows which source was scraped.
4. Leave **Catch-all** off: mail to any other address is dropped.
5. Don't send test mail to the trap addresses yourself; it would count as a catch.

### Leave your own network out of the numbers
Find your network's AS number in the Honeypot tab's **Full activity log** (search for your provider's name, for example SingNet). Then add a **Pages variable** (not a secret) `TRAP_IGNORE_ASNS` with that number, and the same on the `albux-decoys` Worker. Several numbers are separated by commas. Your visits still get the decoy pages; they just aren't counted. Anyone else on the same provider isn't counted either, so add only your home or mobile provider.

## 5. Branch protection with data commits
The data job pushes to `main`. The `protect-main` ruleset (restrict deletions, block force pushes) allows that. If you later turn on **Require a pull request** or **Require status checks**, add **GitHub Actions** to the ruleset's bypass list, or the refresh will stop.

## 6. Limits worth knowing
* Cloudflare Pages free plan: 500 builds a month. The refresh runs at most 8 times a day (about 240 builds a month), and only commits when data changed.
* Pages Functions free plan: 100,000 requests a day. D1 free plan: 5 million reads a day.
* `live-feed` makes about 25 requests to `/api/live` and one to `/api/ingest` every 5 minutes (about 7,500 a day) and one D1 write per push.
* The honeypot writes at most 40 rows per 10 seconds per Cloudflare server and keeps 30 days, well inside D1's free 100,000 writes a day. Decoy hits count as Functions requests.
* `/api/live`: an open tab asks for the feeds of the page on screen every 1.5 to 5 minutes, and only while the tab is visible. That's about 30 to 40 requests an hour per open tab. If the site gets popular, add a Cloudflare rate-limiting rule for `/api/live` (for example 60 requests a minute per IP).
