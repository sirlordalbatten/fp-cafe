import datetime as dt
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cve_live as C  # noqa: E402

NOW = dt.datetime(2026, 11, 28, 17, 0, tzinfo=dt.timezone.utc)


def record(**over):
    rec = {
        "cveMetadata": {"cveId": "CVE-2024-3400", "state": "PUBLISHED", "assignerShortName": "palo_alto",
                        "datePublished": "2026-11-28T07:20:00.000Z", "dateUpdated": "2026-11-28T08:00:00Z"},
        "containers": {
            "cna": {
                "title": "PAN-OS: <b>command injection</b> in GlobalProtect",
                "descriptions": [{"lang": "en", "value": "A command injection  lets an unauthenticated attacker run code."}],
                "affected": [{"vendor": "Palo Alto Networks", "product": "PAN-OS", "versions": [
                    {"status": "unaffected", "version": "9.1.0"},
                    {"status": "affected", "version": "10.2.0", "lessThan": "10.2.9-h1", "changes": [{"at": "10.2.9-h1", "status": "unaffected"}]},
                    {"status": "affected", "version": "11.1.0", "lessThanOrEqual": "11.1.2"}]},
                    {"vendor": "Palo Alto Networks", "product": "Cloud NGFW", "versions": [{"status": "unaffected", "version": "All"}]}],
                "metrics": [{"cvssV3_1": {"baseScore": 10, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-77", "description": "CWE-77 Command Injection"}, {"cweId": "nope"}]}],
                "references": [{"url": "https://unit42.example/blog", "tags": []}, {"url": "https://security.paloaltonetworks.com/CVE-2024-3400", "tags": ["vendor-advisory"]},
                               {"url": "javascript:alert(1)", "tags": ["patch"]}, {"url": "https://vuldb.com/submit/1", "tags": []},
                               {"url": "https://vuldb.com/x", "tags": ["permissions-required"]}],
            },
            "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}}]}],
        },
    }
    rec["cveMetadata"].update(over)
    return rec


class CveLive(unittest.TestCase):
    def test_build_item(self):
        x = C.build_item(record())
        self.assertEqual(x["id"], "CVE-2024-3400")
        self.assertEqual(x["pub"], "2026-11-28T07:20:00Z")
        self.assertEqual(x["title"], "PAN-OS: command injection in GlobalProtect")
        self.assertNotIn(" ", x["desc"])
        self.assertEqual(x["affected"], ["10.2.0 to before 10.2.9-h1", "11.1.0 to 11.1.2"])
        self.assertEqual(x["fixed"], ["10.2.9-h1"], "unaffected old branches are not 'fixed in'")
        self.assertEqual(x["more"], 1)
        self.assertEqual(x["cwe"], [["CWE-77", "Command Injection"]])
        self.assertEqual((x["cvss"], x["sev"]), (10.0, "critical"))
        self.assertEqual((x["exploit"], x["auto"], x["impact"]), ("active", True, "total"))
        self.assertEqual([r["u"] for r in x["refs"]], ["https://security.paloaltonetworks.com/CVE-2024-3400", "https://unit42.example/blog"])

    def test_rejected_and_bad_records_are_skipped(self):
        self.assertIsNone(C.build_item(record(state="REJECTED")))
        self.assertIsNone(C.build_item(record(cveId="CVE-x")))

    def test_exploit_from_vector(self):
        self.assertEqual(C.exploit_from_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A"), "active")
        self.assertEqual(C.exploit_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L/E:P/RL:X/RC:C"), "poc")
        self.assertEqual(C.exploit_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"), "")

    def test_delta_head_survives_a_cut_off_tail(self):
        full = json.dumps([
            {"fetchTime": "2026-11-28T16:31:35Z", "new": [{"cveId": "CVE-2026-1001", "dateUpdated": "2026-11-28T16:30:00Z"}],
             "updated": [{"cveId": "CVE-2026-1000", "dateUpdated": "2026-11-28T16:20:00Z"}]},
            {"fetchTime": "2026-11-26T01:00:00Z", "new": [{"cveId": "CVE-2026-0999", "dateUpdated": "2026-11-26T00:00:00Z"}]},
            {"fetchTime": "2026-11-25T01:00:00Z", "new": [{"cveId": "CVE-2026-0998", "dateUpdated": "2026-11-25T00:00:00Z"}]},
        ], indent=2)
        entries = C.parse_delta_head(full[: len(full) - 40])
        self.assertEqual(len(entries), 2)
        new, upd = C.recent_changes(entries, NOW - dt.timedelta(hours=30))
        self.assertEqual(list(new), ["CVE-2026-1001"])
        self.assertEqual(list(upd), ["CVE-2026-1000"])

    def test_record_url_is_built_not_trusted(self):
        self.assertEqual(C.record_url("CVE-2026-138074"), "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/138xxx/CVE-2026-138074.json")
        self.assertEqual(C.record_url("CVE-2026-1001"), "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/CVE-2026-1001.json")
        with self.assertRaises(ValueError):
            C.record_url("../../etc/passwd")

    def test_merge_drops_old_and_fits_the_size_limit(self):
        since = NOW - dt.timedelta(hours=30)
        old = [{"id": "CVE-2026-1", "pub": "2026-11-20T00:00:00Z"}, {"id": "CVE-2026-2", "pub": "2026-11-28T10:00:00Z", "desc": "old"}]
        got = [{"id": "CVE-2026-2", "pub": "2026-11-28T10:00:00Z", "desc": "new"}, {"id": "CVE-2026-3", "pub": "2026-11-28T12:00:00Z"}]
        out = C.merge(old, got, since)
        self.assertEqual([x["id"] for x in out], ["CVE-2026-3", "CVE-2026-2"])
        self.assertEqual(out[1]["desc"], "new")
        many = [{"id": f"CVE-2026-{i:05d}", "pub": "2026-11-28T12:00:00Z", "desc": "x" * 2000} for i in range(400)]
        out = C.merge([], many, since)
        self.assertLessEqual(len(json.dumps({"source": "cvenew", "data": {"items": out}})), C.MAX_BODY)

    def test_main_skips_the_push_without_a_secret(self):
        with mock.patch.dict(os.environ, {"LIVE_INGEST_SECRET": "", "SITE_URL": ""}), \
                mock.patch.object(C, "keep_warm") as warm, mock.patch.object(C, "fetch_delta") as delta:
            self.assertEqual(C.main(), 0)
        delta.assert_not_called()
        warm.assert_called_once_with("https://fp-cafe.pages.dev")


if __name__ == "__main__":
    unittest.main()
