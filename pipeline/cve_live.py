#!/usr/bin/env python3
"""Push brand-new CVEs to the live API every few minutes, then keep the live API warm.

Where new CVEs come from: the CVE Program's own list (github.com/CVEProject/cvelistV5). It is updated
about every 7 minutes, hours or days before NVD adds its analysis. Its deltaLog.json lists each update
run newest first, so the first few hundred KB (fetched with a Range request) cover the last day or two.

Each run:
  1. Asks the site which new CVEs it already holds (GET /api/live?f=cves).
  2. Reads the head of deltaLog.json and collects CVEs published in the last WINDOW_H hours.
  3. Downloads only the records it doesn't hold yet (and ones the CVE Program has updated since).
  4. Builds a short, plain item per CVE (what, which versions, fixed in, how bad, links) and POSTs the
     list to /api/ingest as source "cvenew". The server checks every field again.
  5. Calls /api/live for every feed so each source refreshes on time even with no visitors.

Environment:
  LIVE_INGEST_SECRET  required for step 4, the same value as the Cloudflare secret (32+ characters)
  SITE_URL            optional, defaults to https://fp-cafe.pages.dev
"""
import concurrent.futures as cf
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refresh as R  # noqa: E402  same HTTPS-only, size-capped client as the main pipeline

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
DELTA_BYTES = 420_000          # about 1.5 to 2 days of update runs
WINDOW_H = 30                  # keep CVEs published in the last 30 hours
MAX_ITEMS = 220
MAX_BODY = 230_000             # the server refuses more than 240 KB
MAX_FETCH = 140                # record downloads per run
CVE_ID = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
FEEDS = ["map", "events", "cves", "news", "soc", "ai", "detect"]
REF_ORDER = {"vendor-advisory": 0, "patch": 1, "release-notes": 2, "mitigation": 3, "exploit": 4, "third-party-advisory": 5}


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(s) -> str:
    d = R.parse_date(s)
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""


def record_url(cve: str) -> str:
    m = CVE_ID.match(cve)
    if not m:
        raise ValueError("bad id")
    return f"{RAW}/{m.group(1)}/{int(m.group(2)) // 1000}xxx/{cve}.json"


# ---------------------------------------------------------------- deltaLog
def parse_delta_head(text: str) -> list[dict]:
    """deltaLog.json is one big array. Decode the complete entries at its start and ignore the cut-off tail."""
    dec = json.JSONDecoder()
    i = text.find("[")
    if i < 0:
        return []
    i += 1
    out = []
    while i < len(text):
        while i < len(text) and text[i] in " \r\n\t,":
            i += 1
        try:
            obj, i = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            break
        if isinstance(obj, dict):
            out.append(obj)
    return out


def recent_changes(entries: list[dict], since: dt.datetime) -> tuple[dict, dict]:
    """-> ({id: published}, {id: updated}) for CVEs new or updated after `since`."""
    new, upd = {}, {}
    for e in entries:
        for kind, bucket in (("new", new), ("updated", upd)):
            for c in e.get(kind) or []:
                cid = str((c or {}).get("cveId") or "")
                when = R.parse_date((c or {}).get("dateUpdated"))
                if CVE_ID.match(cid) and when and when >= since:
                    bucket[cid] = max(bucket.get(cid, ""), iso(when))
    return new, upd


def fetch_delta() -> list[dict]:
    raw = R.http_get(f"{RAW}/deltaLog.json", headers={"Range": f"bytes=0-{DELTA_BYTES - 1}", "Accept-Encoding": "identity"},
                     max_bytes=DELTA_BYTES + 16, timeout=30)
    return parse_delta_head(raw.decode("utf-8", "replace"))


# ---------------------------------------------------------------- records
def _ver(v: dict) -> tuple[str, str]:
    """One versions[] entry -> (affected range, fixed version)."""
    status = str(v.get("status") or "")
    ver = R.clean(v.get("version"), 40)
    lt, lte = R.clean(v.get("lessThan"), 40), R.clean(v.get("lessThanOrEqual"), 40)
    start = "" if ver in ("", "0", "*", "n/a", "unspecified", "all", "All") else ver
    if status == "affected":
        if lt and lt != "*":
            return (f"{start} to before {lt}" if start else f"before {lt}"), lt
        if lte and lte != "*":
            return (f"{start} to {lte}" if start else f"{lte} and earlier"), ""
        if start:
            return start, ""
        return "all versions", ""
    return "", ""


def versions(affected: list) -> tuple[list, list]:
    aff, fixed = [], []
    for a in affected[:3]:
        for v in (a.get("versions") or [])[:12]:
            if not isinstance(v, dict):
                continue
            x, f = _ver(v)
            if x and x not in aff:
                aff.append(x)
            for c in (v.get("changes") or [])[:2]:
                at = R.clean((c or {}).get("at"), 40) if (c or {}).get("status") == "unaffected" else ""
                f = f or at
            if f and f not in fixed:
                fixed.append(f)
    return aff[:5], fixed[:4]


def metric(cna: dict, adps: list) -> tuple:
    for src in [cna, *adps]:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            for m in src.get("metrics") or []:
                d = (m or {}).get(key)
                if isinstance(d, dict) and isinstance(d.get("baseScore"), (int, float)):
                    sev = str(d.get("baseSeverity") or "").lower()
                    return float(d["baseScore"]), sev if sev in ("critical", "high", "medium", "low", "none") else "", R.clean(d.get("vectorString"), 160)
    return None, "", ""


def ssvc(adps: list) -> dict:
    out = {"exploit": "", "auto": None, "impact": "", "kev": False}
    for a in adps:
        for m in a.get("metrics") or []:
            o = (m or {}).get("other") or {}
            if o.get("type") == "kev":
                out["kev"] = True
            if o.get("type") != "ssvc":
                continue
            for opt in (o.get("content") or {}).get("options") or []:
                if not isinstance(opt, dict):
                    continue
                e = str(opt.get("Exploitation", "")).lower()
                if e in ("none", "poc", "active"):
                    out["exploit"] = e
                if "Automatable" in opt:
                    out["auto"] = str(opt["Automatable"]).lower() == "yes"
                t = str(opt.get("Technical Impact", "")).lower()
                if t in ("partial", "total"):
                    out["impact"] = t
    return out


def exploit_from_vector(vector: str) -> str:
    """CVSS temporal/threat metric: v4 E:A = attacked, E:P / v3 E:P,F,H = exploit code is public."""
    if re.search(r"/E:A(/|$)", vector) and vector.startswith("CVSS:4"):
        return "active"
    if re.search(r"/E:[PFH](/|$)", vector):
        return "poc"
    return ""


def refs(cna: dict) -> list:
    out = []
    for r in cna.get("references") or []:
        u = str((r or {}).get("url") or "")
        tags = [str(t) for t in (r or {}).get("tags") or []]
        if "permissions-required" in tags or "/submit/" in u:
            continue
        u = R.safe_url(u, "*")
        if not u or len(u) > 300:
            continue
        kind = next((t for t in tags if t in REF_ORDER), "other")
        out.append({"u": u, "k": kind if kind in ("vendor-advisory", "patch", "release-notes", "mitigation", "exploit") else "other"})
    out.sort(key=lambda x: REF_ORDER.get(x["k"], 9))
    seen, keep = set(), []
    for r in out:
        if r["u"] not in seen:
            seen.add(r["u"])
            keep.append(r)
    return keep[:4]


def build_item(rec: dict) -> dict | None:
    meta = rec.get("cveMetadata") or {}
    cid = str(meta.get("cveId") or "")
    if not CVE_ID.match(cid) or str(meta.get("state")) != "PUBLISHED":
        return None
    cont = rec.get("containers") or {}
    cna = cont.get("cna") or {}
    adps = [a for a in cont.get("adp") or [] if isinstance(a, dict)]
    desc = next((d.get("value") for d in cna.get("descriptions") or [] if str(d.get("lang", "")).startswith("en")), "")
    affected = [a for a in cna.get("affected") or [] if isinstance(a, dict)]
    first = affected[0] if affected else {}
    aff, fixed = versions(affected)
    score, sev, vector = metric(cna, adps)
    s = ssvc(adps)
    cwe = []
    for p in cna.get("problemTypes") or []:
        for d in (p or {}).get("descriptions") or []:
            cw = str((d or {}).get("cweId") or "")
            if re.match(r"^CWE-\d{1,5}$", cw) and cw not in [c[0] for c in cwe]:
                cwe.append([cw, R.clean(re.sub(r"^CWE-\d+:?\s*", "", str(d.get("description") or "")), 90)])
    exploit = s["exploit"] or exploit_from_vector(vector)
    if s["kev"]:
        exploit = "active"
    return {
        "id": cid, "pub": iso(meta.get("datePublished")), "upd": iso(meta.get("dateUpdated")),
        "title": R.clean(cna.get("title"), 140), "desc": R.clean(desc, 320),
        "vendor": R.clean(first.get("vendor"), 60) if first.get("vendor") not in ("n/a", None) else "",
        "product": R.clean(first.get("product"), 80) if first.get("product") not in ("n/a", None) else "",
        "more": max(0, len(affected) - 1), "affected": aff, "fixed": fixed, "cwe": cwe[:2],
        "cvss": score, "sev": sev, "vector": vector, "exploit": exploit, "auto": s["auto"], "impact": s["impact"],
        "refs": refs(cna), "cna": R.clean(meta.get("assignerShortName"), 40),
    }


def fetch_record(cid: str) -> dict | None:
    try:
        return build_item(R.get_json(record_url(cid), max_bytes=1_500_000, timeout=20, retries=1))
    except Exception as e:  # noqa: BLE001
        print(f"{cid}: {type(e).__name__}")
        return None


# ---------------------------------------------------------------- site
def site_items(site: str) -> list[dict]:
    try:
        d = R.get_json(f"{site}/api/live?f=cves", max_bytes=3_000_000, timeout=30, retries=1)
        fresh = ((d.get("feeds") or {}).get("cves") or {}).get("fresh") or []
        return [x for x in fresh if isinstance(x, dict) and CVE_ID.match(str(x.get("id", "")))]
    except Exception as e:  # noqa: BLE001
        print(f"site read: {type(e).__name__}")
        return []


def trim(items: list[dict]) -> list[dict]:
    items = sorted(items, key=lambda x: x.get("pub", ""), reverse=True)[:MAX_ITEMS]
    while items and len(json.dumps({"source": "cvenew", "data": {"items": items}})) > MAX_BODY:
        items = items[:-5]
    return items


def merge(old: list[dict], got: list[dict], since: dt.datetime) -> list[dict]:
    cut = iso(since)
    by = {x["id"]: x for x in old if x.get("pub", "") >= cut}
    for x in got:
        if x and x.get("pub", "") >= cut:
            by[x["id"]] = x
    return trim(list(by.values()))


def keep_warm(site: str) -> None:
    """Ask for every feed until the server says nothing is waiting, so sources refresh without visitors."""
    for f in FEEDS:
        for _ in range(4):
            try:
                d = R.get_json(f"{site}/api/live?f={urllib.parse.quote(f)}", max_bytes=3_000_000, timeout=30, retries=0)
            except Exception as e:  # noqa: BLE001
                print(f"warm {f}: {type(e).__name__}")
                break
            if not d.get("pending"):
                break
            time.sleep(1)


def main() -> int:
    secret = os.environ.get("LIVE_INGEST_SECRET", "")
    site = os.environ.get("SITE_URL", "").strip().rstrip("/") or "https://fp-cafe.pages.dev"
    if not site.startswith("https://"):
        raise SystemExit("SITE_URL must start with https://")
    if len(secret) >= 32:
        since = now() - dt.timedelta(hours=WINDOW_H)
        old = site_items(site)
        new, upd = recent_changes(fetch_delta(), since)
        have = {x["id"]: x for x in old}
        want = [c for c in sorted(new, key=new.get, reverse=True) if c not in have]
        want += [c for c in upd if c in have and upd[c] > have[c].get("upd", "")][:30]
        want = want[:MAX_FETCH]
        with cf.ThreadPoolExecutor(8) as pool:
            got = [x for x in pool.map(fetch_record, want) if x]
        items = merge(old, got, since)
        print(f"CVE list: {len(new)} new in {WINDOW_H} h, held {len(old)}, fetched {len(got)}/{len(want)}, sending {len(items)}")
        body = json.dumps({"source": "cvenew", "data": {"items": items}}).encode()
        resp = R.http_get(f"{site}/api/ingest", data=body, retries=1, max_bytes=4096,
                          headers={"Content-Type": "application/json", "Authorization": "Bearer " + secret})
        print("Live API:", resp.decode("utf-8", "replace")[:200])
    else:
        print("LIVE_INGEST_SECRET is not set (needs 32+ characters). Skipping new CVEs.")
    keep_warm(site)
    return 0


if __name__ == "__main__":
    sys.exit(main())
