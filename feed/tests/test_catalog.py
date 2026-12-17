import unittest
from feed.sources.catalog import applications, SLACK, DRIVE, ACROBAT
from feed.build import enrich_security


class CatalogTests(unittest.TestCase):
    def setUp(self):
        def fixtures(url):
            return {SLACK: "Slack 4.53.304 December 7, 2026",
                    DRIVE: "December 1, 2026 - Bug fixes Windows and macOS: Version 135.0",
                    ACROBAT: "26.003.22210 Planned update, Dec 08, 2026"}.get(url, '{"version":"1.219.1.1"}')
        self.apps = {a["Name"]: a for a in applications(fixtures)}

    def test_versions(self):
        self.assertEqual(len(self.apps), 7)
        drive = self.apps["Google Drive"]
        self.assertEqual(drive["LatestVersion"], "135.0.1")
        self.assertEqual(drive["SecurityReleases"][0]["MacVersions"], ["135.0"])
        self.assertFalse(self.apps["Grammarly Desktop"]["SecurityReleases"])
        self.assertEqual(self.apps["Slack"]["SecurityReleases"][0]["ReleaseDate"], "2026-12-07")

    def test_adobe(self):
        for app, count in (("Adobe InDesign 2026", 5), ("Adobe Illustrator 2025", 0),
                           ("Adobe Dreamweaver 2021", 12), ("Adobe Acrobat DC Continuous", 36)):
            rows = self.apps[app]["SecurityReleases"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(len({c["CVE"] for c in rows[0]["CVEs"]}), count)
        indesign = self.apps["Adobe InDesign 2026"]["SecurityReleases"][0]
        self.assertEqual(indesign["MacVersions"], ["21.6.1", "21.6.1.79"])
        self.assertEqual(indesign["ReleaseDate"], "2026-12-08")
        dw = self.apps["Adobe Dreamweaver 2021"]["SecurityReleases"][0]
        self.assertIn("21.8.3.16011", dw["MacVersions"])
        self.assertEqual(enrich_security(dw, {"CVE-2026-141165"})["CISAKEVCount"], 1)

    def test_source_outage(self):
        def offline(url):
            raise OSError("offline")
        with self.assertLogs(level="WARNING"):
            apps = applications(offline)
        self.assertEqual(len(apps), 7)
        self.assertTrue(all(a["MinimumSecureVersion"] is None for a in apps))


class KevTests(unittest.TestCase):
    def test_missing_catalog(self):
        import io
        from unittest.mock import patch
        from feed.sources.cisa_kev import fetch_kev_ids
        empty = b'{"count":0,"vulnerabilities":[]}'
        valid = b'{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1234"}]}'
        with patch("urllib.request.urlopen", side_effect=[io.BytesIO(empty), io.BytesIO(valid)]):
            self.assertEqual(fetch_kev_ids(), {"CVE-2026-1234"})
        with patch("urllib.request.urlopen", side_effect=[OSError(), io.BytesIO(empty)]):
            with self.assertRaises(ValueError):
                fetch_kev_ids()
