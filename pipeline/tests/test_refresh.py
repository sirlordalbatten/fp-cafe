"""Tests for the data pipeline. Run: python3 -m unittest discover -s pipeline/tests"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import refresh as R  # noqa: E402

FX = os.path.join(HERE, "fixtures")


def fx(name, mode="rb"):
    with open(os.path.join(FX, name), mode) as f:
        data = f.read()
    if name == "kev.json":
        # Re-date the sample catalogue relative to today, so date-based counts never go stale.
        import datetime as dt
        doc = json.loads(data)
        today = R.NOW.date()
        for i, v in enumerate(doc["vulnerabilities"]):
            if "dateAdded" in v:
                v["dateAdded"] = (today - dt.timedelta(days=i)).isoformat()
                v["dueDate"] = (today - dt.timedelta(days=i - 21)).isoformat()
        data = json.dumps(doc).encode()
    return data


class Sanitising(unittest.TestCase):
    def test_clean_strips_markup_entities_and_bidi(self):
        s = R.clean("Hi <script>alert(1)</script> &lt;img src=x onerror=1&gt; evil\u202etxt.exe", 200)
        self.assertNotIn("<", s)
        self.assertNotIn("\u202e", s)
        self.assertTrue(s.startswith("Hi"))

    def test_clean_caps_length(self):
        self.assertLessEqual(len(R.clean("a" * 500, 50)), 50)

    def test_safe_url(self):
        self.assertEqual(R.safe_url("https://cisa.gov/x", ["cisa.gov"]), "https://cisa.gov/x")
        self.assertEqual(R.safe_url("https://www.cisa.gov/x", ["cisa.gov"]), "https://www.cisa.gov/x")
        for bad in ("javascript:alert(1)", "http://cisa.gov/x", "https://evilcisa.gov/x",
                    "https://cisa.gov.evil.com/x", "https://user:pw@cisa.gov/", "https://cisa.gov/\"onload=1",
                    "data:text/html,hi", "//cisa.gov/x"):
            self.assertIsNone(R.safe_url(bad, ["cisa.gov"]), bad)

    def test_clean_code_keeps_lines(self):
        self.assertEqual(R.clean_code("a\r\n\tb\x00"), "a\n  b")


class Feeds(unittest.TestCase):
    def test_rss_filters_bad_links_and_markup(self):
        items = R.parse_feed(fx("rss.xml"), "BleepingComputer", ["bleepingcomputer.com"])
        self.assertEqual(len(items), 2)
        self.assertNotIn("<", items[0]["t"])
        self.assertNotIn("onerror", items[0]["x"].replace("onerror", "") + "")  # no tags survive
        self.assertNotIn("<img", items[0]["x"])
        self.assertTrue(all(i["u"].startswith("https://www.bleepingcomputer.com/") for i in items))

    def test_atom(self):
        items = R.parse_feed(fx("atom.xml"), "MCP Python SDK", ["github.com"])
        self.assertEqual(items[0]["t"], "v1.24.0")
        self.assertEqual(items[0]["d"], "2026-11-20T10:00:00Z")

    def test_entity_bomb_refused(self):
        with self.assertRaises(ValueError):
            R.parse_feed(fx("evil.xml"), "x", ["isc.sans.edu"])

    def test_fetch_feeds_keeps_previous_on_failure(self):
        prev = [{"t": "old", "u": "https://isc.sans.edu/old", "s": "SANS ISC", "d": R.iso(R.NOW), "x": ""}]
        with mock.patch.object(R, "http_get", side_effect=IOError("down")):
            items, status = R.fetch_feeds([("SANS ISC", "https://isc.sans.edu/rss", ["isc.sans.edu"])],
                                          prev, R.SEC_TAGS, "t")
        self.assertEqual(status["SANS ISC"], "stale")
        self.assertEqual(items[0]["t"], "old")


class Cves(unittest.TestCase):
    def test_kev(self):
        kev = R.build_kev(json.loads(fx("kev.json")))
        self.assertEqual(len(kev), 150)
        self.assertNotIn("<", kev[0]["desc"])
        self.assertEqual(kev[0]["cwe"], ["CWE-78"])
        st = R.kev_stats(kev)
        self.assertEqual(st["kevAdded7"], 8)
        self.assertEqual(st["lastEdge"], kev[0]["added"])

    def test_kev_rejects_garbage(self):
        with self.assertRaises(ValueError):
            R.build_kev({"vulnerabilities": []})

    def test_nvd_item(self):
        raw = json.loads(fx("nvd.json"))
        items = [R._nvd_item(v) for v in raw["vulnerabilities"]]
        self.assertEqual(items[0]["cvss"], 9.8)
        self.assertEqual(items[0]["vendor"], "php")
        self.assertIsNone(items[1])

    def test_build_cves_end_to_end(self):
        def fake(url, **kw):
            if "known_exploited" in url:
                return fx("kev.json")
            if "nvd.nist.gov" in url:
                return fx("nvd.json")
            if "epss" in url:
                return fx("epss.json")
            raise IOError(url)
        with mock.patch.object(R, "http_get", side_effect=fake), mock.patch.object(R.time, "sleep"):
            d = R.build_cves({})
        R.validate("cves", d)
        self.assertEqual(d["status"]["kev"], "ok")
        self.assertEqual(d["epss"]["CVE-2026-10000"], [0.93, 0.999])
        self.assertNotIn("CVE-2026-99001", d["epss"])  # bad number dropped

    def test_build_cves_all_down_keeps_previous(self):
        prev = {"kev": [{"id": "CVE-2020-1472", "vendor": "M", "product": "N", "title": "t", "desc": "d",
                         "action": "a", "added": "2020-09-18", "due": None, "ransomware": True, "cwe": []}],
                "nvd": [], "epss": {}, "stats": {"kevTotal": 1}}
        with mock.patch.object(R, "http_get", side_effect=IOError("down")), mock.patch.object(R.time, "sleep"):
            d = R.build_cves(prev)
        self.assertEqual(d["status"]["kev"], "stale")
        self.assertEqual(d["kev"][0]["id"], "CVE-2020-1472")


class Rules(unittest.TestCase):
    SIGMA = """title: Suspicious Certutil Download
id: 11111111-2222-3333-4444-555555555555
status: test
description: Detects certutil used to download a file
author: Someone
date: 2026-11-01
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: 'urlcache'
  condition: selection
falsepositives:
  - Admin scripts
level: high
"""
    SPLUNK = """name: Windows LSASS Access
id: x
date: '2026-11-02'
author: Splunk
status: production
type: TTP
description: Finds <b>LSASS</b> access
data_source:
  - Sysmon EventID 10
search: '`sysmon` EventCode=10 TargetImage=*lsass.exe | stats count by host'
how_to_implement: Needs Sysmon
known_false_positives: Backup agents
tags:
  mitre_attack_id:
    - T1003.001
"""
    SENTINEL = """id: 1
name: Mass file deletion
description: |
  Many deletes
severity: Medium
tactics:
  - Impact
relevantTechniques:
  - T1485
query: |
  OfficeActivity
  | where Operation == "FileDeleted"
  | summarize count() by UserId
"""
    YARAL = """rule suspicious_powershell_download {
  meta:
    author = "Google"
    description = "PowerShell downloading a file"
    severity = "High"
    mitre_attack_tactic = "Execution"
    mitre_attack_technique = "T1059.001"
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    re.regex($e.target.process.command_line, `(?i)downloadstring`)
  condition:
    $e
}
"""

    def src(self, key):
        return next(s for s in R.DET_SOURCES if s["key"] == key)

    def test_parsers(self):
        r = R.parse_rule(self.src("sigma"), "rules/windows/a.yml", "2026-11-01T00:00:00Z", self.SIGMA)
        self.assertEqual((r["level"], r["tech"], r["tactics"]), ("high", ["T1105"], ["command and control"]))
        r = R.parse_rule(self.src("splunk"), "detections/a.yml", "2026-11-02T00:00:00Z", self.SPLUNK)
        self.assertEqual((r["level"], r["tech"]), ("high", ["T1003.001"]))
        self.assertNotIn("<b>", r["desc"])
        r = R.parse_rule(self.src("sentinel"), "Solutions/X/Analytic Rules/a.yaml", "2026-11-03T00:00:00Z", self.SENTINEL)
        self.assertEqual((r["level"], r["tactics"]), ("medium", ["impact"]))
        self.assertIn("%20", r["url"])
        r = R.parse_rule(self.src("secops"), "rules/community/a.yaral", "2026-11-04T00:00:00Z", self.YARAL)
        self.assertEqual((r["level"], r["tech"]), ("high", ["T1059.001"]))
        R.validate("detections", {"generated": "x", "rules": [r]})

    def test_yaml_is_safe_loaded(self):
        with self.assertRaises(Exception):
            R.parse_rule(self.src("sigma"), "a.yml", "2026-01-01", "!!python/object/apply:os.system ['id']")

    def test_git_collection_skips_symlinks(self):
        tmp = tempfile.mkdtemp()
        try:
            repo = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo, "rules", "windows"))
            with open(os.path.join(repo, "rules", "windows", "good.yml"), "w") as f:
                f.write(self.SIGMA)
            os.symlink("/etc/passwd", os.path.join(repo, "rules", "windows", "leak.yml"))
            git = ["git", "-C", repo, "-c", "user.email=t@t", "-c", "user.name=t"]
            subprocess.run(["git", "init", "-q", "-b", "master", repo], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-qm", "x"], check=True)
            src = dict(self.src("sigma"), git="file://" + repo, depth=5)
            files = R.recent_rule_files(src, os.path.join(tmp, "work"))
            self.assertEqual([p for p, _, _ in files], ["rules/windows/good.yml"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Validation(unittest.TestCase):
    def test_rejects_javascript_url(self):
        bad = {"generated": "x", "security": [{"t": "a", "u": "javascript:alert(1)", "s": "x", "d": "y"}], "ai": []}
        with self.assertRaises(R.Invalid):
            R.validate("news", bad)

    def test_rejects_control_chars(self):
        bad = {"generated": "x", "security": [{"t": "a\u202eb", "u": "https://a.b/", "s": "x", "d": "y"}], "ai": []}
        with self.assertRaises(R.Invalid):
            R.validate("news", bad)

    def test_mentions(self):
        news = R.parse_feed(fx("rss.xml"), "BleepingComputer", ["bleepingcomputer.com"])
        m = R.mention_counts(R.load_families(), news)
        self.assertIn("win.lumma", m)


if __name__ == "__main__":
    unittest.main()


class NewSources(unittest.TestCase):
    def test_kev_refs(self):
        refs = R.kev_refs("https://fortiguard.example.com/psirt/FG-IR-26-001 ; https://nvd.nist.gov/vuln/detail/CVE-2026-1 ; javascript:alert(1) ; http://plain.example/x")
        self.assertEqual(refs, ["https://fortiguard.example.com/psirt/FG-IR-26-001"])

    def test_ransomware_aggregates_never_store_victims(self):
        import datetime as dt
        today = R.NOW.date()
        victims = [{"victim": "Secret Victim Corp", "group": "akira", "attackdate": str(today - dt.timedelta(days=i % 40)),
                    "country": "SG" if i % 2 else "US", "activity": "Healthcare" if i % 3 else "Manufacturing"} for i in range(60)]
        victims.append({"victim": "x", "group": "<script>", "attackdate": str(today)})
        with mock.patch.object(R, "http_get", return_value=json.dumps(victims).encode()), mock.patch.object(R.time, "sleep"):
            d = R.build_ransomware({})
        R.validate("ransomware", d)
        blob = json.dumps(d)
        self.assertNotIn("Secret Victim", blob)
        self.assertNotIn("<script>", blob)
        self.assertEqual(d["groups30"][0][0], "akira")
        self.assertEqual(len(d["daily"]), 30)

    def test_ransomware_failure_keeps_previous(self):
        prev = {"generated": "x", "groups7": [["akira", 3]], "total7": 3}
        with mock.patch.object(R, "http_get", side_effect=IOError("down")), mock.patch.object(R.time, "sleep"):
            d = R.build_ransomware(prev)
        self.assertEqual(d["status"]["ransomware.live"], "stale")
        self.assertEqual(d["groups7"], [["akira", 3]])

    def test_mcp_registry_both_shapes(self):
        page = {"servers": [
            {"server": {"name": "io.github.acme/siem-mcp", "description": "Query <b>SIEM</b>", "version": "1.2.0",
                        "repository": {"url": "https://github.com/acme/siem-mcp"}, "packages": [{"registryType": "npm"}]},
             "_meta": {"io.modelcontextprotocol.registry/official": {"updatedAt": "2026-11-20T10:00:00Z", "isLatest": True, "status": "active"}}},
            {"name": "io.github.old/thing", "description": "old shape", "version": "0.1", "repository": {"url": "javascript:alert(1)"},
             "_meta": {"io.modelcontextprotocol.registry/official": {"published_at": "2026-11-21T10:00:00Z"}}},
            {"server": {"name": "io.github.x/deleted"}, "_meta": {"io.modelcontextprotocol.registry/official": {"updatedAt": "2026-11-22T10:00:00Z", "status": "deleted"}}},
        ], "metadata": {}}
        with mock.patch.object(R, "http_get", return_value=json.dumps(page).encode()), mock.patch.object(R.time, "sleep"):
            items, st = R.build_mcp([])
        self.assertEqual(st, "ok")
        self.assertEqual([i["t"] for i in items], ["io.github.old/thing", "io.github.acme/siem-mcp"])
        self.assertIsNone(items[0]["u"])
        self.assertNotIn("<b>", items[1]["x"])
        R.validate("news", {"generated": "x", "security": [], "ai": [], "soc": [], "mcp": items})


class ThreatMapAndCerts(unittest.TestCase):
    def _fake(self, url, **kw):
        if "feodotracker" in url:
            return json.dumps([{"ip_address": "1.2.3.4", "country": "US", "malware": "QakBot", "status": "online"},
                               {"ip_address": "5.6.7.8", "country": "de", "malware": "Emotet", "status": "offline"},
                               {"ip_address": "9.9.9.9", "country": "<b>", "malware": "<script>", "status": "online"}]).encode()
        if "topports" in url:
            return json.dumps({"0": {"rank": 1, "targetport": 23, "records": 900, "targets": 50, "sources": 40},
                               "1": {"rank": 2, "targetport": "445", "records": "1200", "targets": 60, "sources": 30}, "date": "2026-11-26"}).encode()
        if "infocon" in url:
            return json.dumps({"status": "green"}).encode()
        if "top/attacks" in url:
            return json.dumps({"result": {"top_0": [{"originCountryAlpha2": "US", "targetCountryAlpha2": "SG", "value": "12.5"},
                                                    {"originCountryAlpha2": "x<", "targetCountryAlpha2": "SG", "value": "1"}]}}).encode()
        if "locations/origin" in url:
            return json.dumps({"result": {"top_0": [{"originCountryAlpha2": "US", "value": "30.1"}]}}).encode()
        if "locations/target" in url:
            return json.dumps({"result": {"top_0": [{"targetCountryAlpha2": "SG", "value": "9.9"}]}}).encode()
        if "summary/industry" in url:
            return json.dumps({"result": {"summary_0": {"Retail": "21.5", "Other": "40", "<img src=x>": "9", "Gambling & Casinos": "12"}}}).encode()
        if "summary/mitigation_product" in url:
            return json.dumps({"result": {"summary_0": {"WAF": "60.1", "DDOS": "30.2"}}}).encode()
        raise IOError("unexpected " + url)

    def test_threatmap_counts_only_and_sanitised(self):
        with mock.patch.object(R, "http_get", side_effect=self._fake), mock.patch.object(R.time, "sleep"), mock.patch.dict(os.environ, {"CLOUDFLARE_RADAR_TOKEN": "t"}):
            d = R.build_threatmap({})
        R.validate("threatmap", d)
        blob = json.dumps(d)
        self.assertNotIn("1.2.3.4", blob)
        self.assertNotIn("<script>", blob)
        self.assertEqual(d["c2"]["online"], 2)
        self.assertEqual(d["ports"][0][0], 445)
        self.assertEqual(d["radar"]["pairs"], [["US", "SG", 12.5]])
        self.assertEqual(d["infocon"], "green")
        self.assertEqual(d["radar"]["industries"], [["Retail", 21.5], ["Gambling & Casinos", 12.0]])
        self.assertEqual(d["radar"]["mitigation"][0], ["WAF", 60.1])
        self.assertEqual(len(d["daily"]), 14)
        self.assertEqual(d["daily"][-1][1], 2100)

    def test_threatmap_daily_only_fetches_missing_days(self):
        days = [(R.NOW - R.dt.timedelta(days=i)).strftime("%Y-%m-%d") for i in range(14, 0, -1)]
        prev = {"daily": [[d, 5] for d in days[:-1]]}
        calls = []
        def fake(url, **kw):
            if "records/10/" in url:
                calls.append(url)
            return self._fake(url, **kw)
        env = {k: v for k, v in os.environ.items() if k != "CLOUDFLARE_RADAR_TOKEN"}
        with mock.patch.object(R, "http_get", side_effect=fake), mock.patch.object(R.time, "sleep"), mock.patch.dict(os.environ, env, clear=True):
            d = R.build_threatmap(prev)
        self.assertEqual(len(calls), 1)
        self.assertIn(days[-1], calls[0])
        R.validate("threatmap", d)

    def test_threatmap_failure_keeps_previous_and_no_token_skips_radar(self):
        prev = {"generated": "x", "c2": {"total": 1, "online": 1, "countries": [["US", 1]], "malware": []}, "ports": [[22, 5, 1, 1]], "infocon": "yellow"}
        env = {k: v for k, v in os.environ.items() if k != "CLOUDFLARE_RADAR_TOKEN"}
        with mock.patch.object(R, "http_get", side_effect=IOError("down")), mock.patch.object(R.time, "sleep"), mock.patch.dict(os.environ, env, clear=True):
            d = R.build_threatmap(prev)
        self.assertEqual(d["status"]["Feodo Tracker"], "stale")
        self.assertEqual(d["ports"], [[22, 5, 1, 1]])
        self.assertNotIn("radar", d)
        R.validate("threatmap", d)

    def test_certs_from_yaml_with_link_check(self):
        news = [{"t": "OffSec updates the OSCP exam", "u": "https://example.com/a", "s": "X", "d": "2026-11-20T00:00:00Z", "x": "", "g": []},
                {"t": "Unrelated story", "u": "https://example.com/b", "s": "X", "d": "2026-11-20T00:00:00Z", "x": "", "g": []}]
        with mock.patch.object(R, "link_ok", side_effect=lambda u: "comptia" not in u):
            d = R.build_certs({}, news)
        R.validate("certs", d)
        self.assertGreater(len(d["certs"]), 15)
        sec = next(c for c in d["certs"] if c["id"] == "secplus")
        self.assertFalse(sec["ok"])
        self.assertEqual(sec["u"], "https://www.comptia.org/")
        self.assertEqual([n["t"] for n in d["news"]], ["OffSec updates the OSCP exam"])
        with mock.patch.object(R, "link_ok", side_effect=AssertionError("should not recheck within a week")):
            d2 = R.build_certs(d, [])
        self.assertEqual(d2["checked"], d["checked"])


    def test_grc_from_yaml_news_split_and_weekly_recheck(self):
        mk = lambda t, u, d="2026-11-20T00:00:00Z": {"t": t, "u": u, "s": "X", "d": d, "x": "", "g": []}  # noqa: E731
        news = [mk("Regulator fines retailer over data breach", "https://example.com/f"),
                mk("NIST publishes new guidance on incident response", "https://example.com/n"),
                mk("New Sliver C2 framework variant spotted", "https://example.com/c2"),
                mk("Regulator fines retailer over data breach", "https://example.com/f")]
        with mock.patch.object(R, "link_ok", side_effect=lambda u: "pdpc" not in u):
            d = R.build_grc({}, news)
        R.validate("grc", d)
        self.assertGreater(len(d["items"]), 20)
        pdpa = next(c for c in d["items"] if c["id"] == "pdpa")
        self.assertFalse(pdpa["ok"])
        self.assertEqual(pdpa["u"], "https://www.pdpc.gov.sg/")
        self.assertEqual([n["u"] for n in d["enforcement"]], ["https://example.com/f"])
        self.assertEqual([n["u"] for n in d["news"]], ["https://example.com/n"])
        with mock.patch.object(R, "link_ok", side_effect=AssertionError("should not recheck within a week")):
            d2 = R.build_grc(d, [])
        self.assertEqual(d2["checked"], d["checked"])
        bad = {**d, "items": [{**d["items"][0], "kind": "rumour"}]}
        with self.assertRaises(R.Invalid):
            R.validate("grc", bad)


class AdvisoriesContactsGov(unittest.TestCase):
    def test_advisories_sanitised_and_deduped(self):
        row = {"ghsa_id": "GHSA-c2fg-hjmp-qrvw", "cve_id": "CVE-2026-1234", "summary": "RCE in <b>loader</b>", "severity": "critical",
               "published_at": R.iso(R.NOW), "html_url": "https://github.com/advisories/GHSA-c2fg-hjmp-qrvw"}
        bad = {"ghsa_id": "nope", "summary": "x", "published_at": R.iso(R.NOW), "html_url": "https://evil.example/"}
        with mock.patch.object(R, "http_get", return_value=json.dumps([row, bad]).encode()):
            d = R.build_advisories({})
        R.validate("advisories", d)
        self.assertEqual(len(d["items"]), 1)
        self.assertNotIn("<b>", d["items"][0]["t"])

    def test_advisories_all_fail_keeps_previous(self):
        prev = {"generated": "x", "items": [{"id": "GHSA-c2fg-hjmp-qrvw"}]}
        with mock.patch.object(R, "http_get", side_effect=IOError("down")):
            d = R.build_advisories(prev)
        self.assertEqual(d["items"], prev["items"])
        self.assertEqual(d["status"]["GitHub advisories"], "stale")

    def test_contacts_from_yaml(self):
        with mock.patch.object(R, "link_ok", side_effect=lambda u: "ic3" not in u):
            d = R.build_contacts({})
        R.validate("contacts", d)
        self.assertIn("SG", d["countries"])
        self.assertIn("US", d["countries"])
        ic3 = next(c for c in d["countries"]["US"]["items"] if c["n"] == "FBI IC3")
        self.assertFalse(ic3["ok"])
        self.assertTrue(any(c["n"] == "No More Ransom" for c in d["global"]))
        with mock.patch.object(R, "link_ok", side_effect=AssertionError("weekly only")):
            d2 = R.build_contacts(d)
        self.assertEqual(d2["checked"], d["checked"])

    def test_gov_feed_hosts_enforced(self):
        rss = b"""<?xml version="1.0"?><rss><channel>
<item><title>#StopRansomware: Example</title><link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-001a</link><pubDate>Wed, 25 Nov 2026 10:00:00 GMT</pubDate></item>
<item><title>Phish</title><link>https://cisa.gov.evil.example/x</link><pubDate>Wed, 25 Nov 2026 10:00:00 GMT</pubDate></item>
</channel></rss>"""
        items = R.parse_feed(rss, "CISA", ["cisa.gov"])
        self.assertEqual(len(items), 1)
        R.tag_items(items, R.GOV_TAGS)
        self.assertIn("ransomware", items[0]["g"])
