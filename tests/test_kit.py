"""Tests for siem-onboarding-kit. Run: python -m unittest discover -s tests -v"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import kit  # noqa: E402

SOURCES = kit.load_sources()
BY_ID = {s.id: s for s in SOURCES}


class ProfileTests(unittest.TestCase):
    def test_all_profiles_valid(self):
        self.assertEqual(kit.validate(SOURCES), [])

    def test_every_profile_covers_four_siems(self):
        for s in SOURCES:
            for key, _ in kit.SIEMS:
                with self.subTest(source=s.id, siem=key):
                    self.assertTrue(s.ingest[key].strip())
                    self.assertTrue(s.health[key].strip())

    def test_sample_logs_use_reserved_or_private_addresses(self):
        # Samples must be synthetic: documentation (RFC 5737), private ranges or example domains only
        import re
        for s in SOURCES:
            for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", s.sample["log"]):
                with self.subTest(source=s.id, ip=ip):
                    self.assertTrue(ip.startswith(("10.", "192.0.2.", "198.51.100.", "203.0.113.", "172.", "192.168.", "185.199.", "93.184.216.")), ip)


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.kql = [
            kit.Detection("needs signin", "kql", ["T1110"], {"SigninLogs"}),
            kit.Detection("needs signin + audit", "kql", ["T1098"], {"SigninLogs", "AuditLogs"}),
            kit.Detection("needs aws", "kql", ["T1562.008"], {"AWSCloudTrail"}),
            kit.Detection("signin + TI", "kql", ["T1071"], {"SigninLogs"}, {"ThreatIntelIndicators"}),
        ]
        self.yaral = [
            kit.Detection("win_rule", "yaral", ["T1059.001"], {"windows"}),
            kit.Detection("aws_rule", "yaral", ["T1078.004"], {"cloud/aws"}),
            kit.Detection("fortigate_rule", "yaral", ["T1110"], {"network/fortigate"}),
        ]

    def test_sizing_math(self):
        p = kit.plan(SOURCES, [{"source_id": "linux", "unit": "auth only", "count": "10"}], [], [])
        row = p["sizing"][0]
        lo, hi = BY_ID["linux"].units[0][1:]
        self.assertAlmostEqual(row["eps_lo"], lo * 10)
        self.assertAlmostEqual(row["gb_hi"], hi * 10 * BY_ID["linux"].sizing["event_bytes"] * 86400 / 1e9)

    def test_entra_enables_identity_rules_only(self):
        p = kit.plan(SOURCES, [{"source_id": "entra-id", "count": "1"}], self.kql, self.yaral)
        names = {d.name for d in p["kql"]}
        self.assertEqual(names, {"needs signin", "needs signin + audit", "signin + TI"})
        self.assertEqual(p["enrichment"], {"ThreatIntelIndicators": 1})
        self.assertEqual([d.name for d in p["yaral"]], [])

    def test_yaral_area_prefix_matching(self):
        p = kit.plan(SOURCES, [{"source_id": "fortigate", "count": "1"}, {"source_id": "aws-cloudtrail", "count": "1"}], self.kql, self.yaral)
        self.assertEqual({d.name for d in p["yaral"]}, {"aws_rule", "fortigate_rule"})
        self.assertIn("needs aws", {d.name for d in p["kql"]})

    def test_recommendations_rank_by_new_techniques(self):
        p = kit.plan(SOURCES, [{"source_id": "entra-id", "count": "1"}], self.kql, self.yaral)
        top = p["recommendations"][0]
        self.assertGreaterEqual(top["new_techniques"], p["recommendations"][-1]["new_techniques"])

    def test_unknown_source_rejected(self):
        with self.assertRaises(SystemExit):
            kit.plan(SOURCES, [{"source_id": "does-not-exist", "count": "1"}], [], [])


class LibraryIntegrationTests(unittest.TestCase):
    """Run when the detection libraries are checked out next to this repo (or inside it, in CI)."""

    def _find(self, *parts):
        for base in (ROOT, ROOT.parent):
            p = base.joinpath(*parts)
            if p.exists():
                return p
        self.skipTest("/".join(parts) + " not found")

    def test_every_kql_rule_maps_to_a_source(self):
        kql_dir = self._find("sentinel-kql-detections", "detections")
        known = {t for s in SOURCES for t in s.detections.get("kql", [])}
        rules = kit.load_kql(kql_dir, known)
        unmapped = [d.name for d in rules if not d.requires]
        self.assertEqual(unmapped, [], "rules whose data tables no source profile provides")

    def test_every_yaral_area_maps_to_a_source(self):
        rules_json = self._find("open-yaral-detections", "docs", "rules.json")
        areas = {a for s in SOURCES for a in s.detections.get("yaral", [])}
        rules = kit.load_yaral(rules_json)
        orphan = sorted({next(iter(d.requires)) for d in rules
                         if not any(next(iter(d.requires)) == a or next(iter(d.requires)).startswith(a + "/") for a in areas)})
        self.assertEqual(orphan, [], "YARA-L areas with no source profile")


if __name__ == "__main__":
    unittest.main()
