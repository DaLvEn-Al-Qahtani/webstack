import unittest

from webstack.cves import cve_affects, select_cves, version_tuple


def cpe_match(criteria, vulnerable=True, **bounds):
    m = {"vulnerable": vulnerable, "criteria": criteria}
    m.update(bounds)
    return m


def cve(id_, matches, score=9.0, published="2024-01-01"):
    return {"cve": {
        "id": id_,
        "published": published + "T00:00:00",
        "descriptions": [{"lang": "en", "value": f"desc {id_}"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }}


class VersionTupleTest(unittest.TestCase):
    def test_numeric_ordering(self):
        self.assertLess(version_tuple("1.20.1"), version_tuple("1.21.0"))
        self.assertLess(version_tuple("8.4.9"), version_tuple("8.4.29"))

    def test_prerelease_sorts_below_release(self):
        self.assertLess(version_tuple("7.3-alpha"), version_tuple("7.3"))


class CveAffectsTest(unittest.TestCase):
    PROD = "nginx:nginx"

    def test_bounded_range_includes_version(self):
        c = cve("CVE-1", [cpe_match("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                    versionStartIncluding="1.0.0", versionEndExcluding="1.21.0")])
        self.assertTrue(cve_affects(c["cve"], self.PROD, "1.20.1"))
        self.assertFalse(cve_affects(c["cve"], self.PROD, "1.21.0"))
        self.assertFalse(cve_affects(c["cve"], self.PROD, "0.9.0"))

    def test_unbounded_wildcard_is_rejected(self):
        # This is the false-positive case: a CVE filed as "all versions".
        c = cve("CVE-2", [cpe_match("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*")])
        self.assertFalse(cve_affects(c["cve"], self.PROD, "1.20.1"))

    def test_exact_pinned_version_matches(self):
        c = cve("CVE-3", [cpe_match("cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*")])
        self.assertTrue(cve_affects(c["cve"], self.PROD, "1.20.1"))
        self.assertFalse(cve_affects(c["cve"], self.PROD, "1.20.2"))

    def test_other_product_ignored(self):
        c = cve("CVE-4", [cpe_match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                    versionEndIncluding="2.4.59")])
        self.assertFalse(cve_affects(c["cve"], self.PROD, "1.20.1"))

    def test_non_vulnerable_match_ignored(self):
        c = cve("CVE-5", [cpe_match("cpe:2.3:a:nginx:nginx:*", vulnerable=False,
                                    versionEndIncluding="2.0.0")])
        self.assertFalse(cve_affects(c["cve"], self.PROD, "1.20.1"))


class SelectCvesTest(unittest.TestCase):
    def test_filters_and_sorts_newest_first(self):
        vulns = [
            cve("CVE-OLD", [cpe_match("cpe:2.3:a:nginx:nginx:*",
                                      versionEndIncluding="1.99")], published="2005-01-01"),
            cve("CVE-NEW", [cpe_match("cpe:2.3:a:nginx:nginx:*",
                                      versionEndIncluding="1.99")], published="2024-06-01"),
            cve("CVE-WILD", [cpe_match("cpe:2.3:a:nginx:nginx:*")], published="2026-01-01"),
        ]
        refs = select_cves(vulns, "nginx:nginx", "1.20.1", 8)
        ids = [r.id for r in refs]
        self.assertEqual(ids, ["CVE-NEW", "CVE-OLD"])  # wildcard-only dropped
        self.assertNotIn("CVE-WILD", ids)


if __name__ == "__main__":
    unittest.main()
