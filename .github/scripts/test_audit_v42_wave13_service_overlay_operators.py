"""Offline Wave 13 diagnostics: synthetic inputs only."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

import audit_v42_wave13_service_overlay_operators as a
from v42_rpki_rov import load_snapshot


NOW = datetime(2026, 12, 11, 18, tzinfo=timezone.utc)
PREFIX = "192.0.2.0/24"
ASN = "AS64496"


def proof(prefix=PREFIX, **changes):
    item = {
        "schema": "wave13-service-evidence-v1",
        "claim_type": "SERVICE_BINDING",
        "method": "OFFICIAL_SERVICE_PREFIX",
        "subject": prefix,
        "service": "Example",
        "scope": "PREFIX",
        "source_url": "https://example.com/network",
        "issuer": "Example",
        "lineage_id": "provider-publication",
        "observed_at": "2026-12-10T00:00:00Z",
        "expires_at": "2026-12-12T00:00:00Z",
    }
    item.update(changes)
    return item


def observation(day, origins=(ASN,), *, complete=True, overlap=True):
    return {
        "observed_at": f"2026-12-{day:02d}T00:00:00Z",
        "expires_at": "2026-12-12T00:00:00Z",
        "complete": complete,
        "covering_origins": list(origins),
        "overlapping_origins": list(origins),
        "overlap": overlap,
    }


def operator_metadata(n=2, **changes):
    item = {
        "verified_at": "2026-12-10T00:00:00Z",
        "expires_at": "2026-12-12T00:00:00Z",
        "sources": [
            {"lineage_id": f"source-{i}", "source_url": f"https://example.com/source/{i}",
             "claim_type": "OPERATOR_PREFIX", "subject": PREFIX}
            for i in range(n)
        ],
    }
    item.update(changes)
    return item


class IntervalTests(unittest.TestCase):
    def test_partial_v4_v6_and_duplicate(self):
        own = a.ranges(["192.0.2.0/24", "192.0.2.0/25", "2001:db8::/48"])
        direct = a.ranges(["192.0.2.0/24", "2001:db8::/48"])
        other = a.ranges(["192.0.2.128/25", "2001:db8:0:8000::/49"])
        result = a.coverage(own, direct, other)
        self.assertEqual(result["published"]["ipv4"], 256)
        self.assertEqual(result["exclusive"]["ipv4"], 128)
        self.assertEqual(result["exclusive"]["ipv6"], 1 << 79)
        self.assertEqual(result["exclusive"]["ipv6_48_equivalent"], "1/2")

    def test_host_and_adjacent_boundaries(self):
        own = a.ranges(["192.0.2.255/32", "2001:db8::1/128"])
        result = a.coverage(own, own, a.ranges(["192.0.2.254/32", "2001:db8::/128"]))
        self.assertEqual(result["exclusive"]["ipv4"], 1)
        self.assertEqual(result["exclusive"]["ipv6"], 1)
        self.assertEqual(a.coverage(own, a.ranges([]), own)["exclusive"]["ipv4"], 0)

    def test_malformed_network(self):
        with self.assertRaises(ValueError):
            a.ranges(["192.0.2.1/24"])


class ServiceTests(unittest.TestCase):
    def test_binding_and_shared(self):
        self.assertEqual(a.service_status(PREFIX, "Example", [proof()], NOW, False, True),
                         "SERVICE_BOUND_PROVEN")
        self.assertEqual(a.service_status(PREFIX, "Example", [], NOW, True, True),
                         "OVERLAPS_CDN_OR_SHARED_INFRA")
        self.assertEqual(a.service_status(PREFIX, "Example", [], NOW, False, True),
                         "PARTIALLY_BOUND_BROAD_ASN")
        self.assertEqual(a.service_status(PREFIX, "Example", [], NOW, False, False),
                         "UNPROVEN_SERVICE_LINK")

    def test_activity_is_not_renewal_and_rf_stays_pending(self):
        result = a.renewal("Example", [PREFIX], [], NOW, True)
        self.assertEqual(result["status"], "ACTIVITY_ONLY_INSUFFICIENT")
        self.assertFalse(result["typed_evidence_gate_pass"])
        self.assertFalse(result["allows_auto_renewal"])
        self.assertEqual(result["rf_status"], "NEEDS_P1_P7_RF_VERIFICATION")

    def test_expired_scope_and_service_mismatch(self):
        self.assertEqual(a.renewal("Example", [PREFIX], [proof(expires_at=NOW.isoformat())],
                                   NOW, True)["status"], "EXPIRED_OR_MISSING_TTL")
        self.assertEqual(a.renewal("Example", [PREFIX], [proof(scope="HOST")], NOW, True)["status"],
                         "SCOPE_AMBIGUOUS")
        self.assertFalse(a.renewal("Other", [PREFIX], [proof()], NOW, True)["typed_evidence_gate_pass"])
        self.assertFalse(a.renewal("Example", [PREFIX], [proof(subject="192.0.2.0/25")],
                                   NOW, True)["typed_evidence_gate_pass"])
        result = a.renewal("Example", [PREFIX], [proof()], NOW, True)
        self.assertEqual(result["status"], "VALID_TYPED_SERVICE_EVIDENCE")
        self.assertTrue(result["typed_evidence_gate_pass"])
        self.assertFalse(result["allows_auto_renewal"])

    def test_future_and_host_not_prefix(self):
        self.assertFalse(a.valid_binding(proof(observed_at="2026-12-12T00:00:00Z"),
                                         PREFIX, "Example", NOW))
        self.assertFalse(a.valid_binding(proof(method="MATCHED_DNS_SNI_ENDPOINT"),
                                         PREFIX, "Example", NOW))


class OperatorTests(unittest.TestCase):
    def test_all_six_statuses(self):
        stable = [observation(9), observation(11)]
        self.assertEqual(a.operator_status(PREFIX, ASN, operator_metadata(), stable, NOW),
                         "CORROBORATED_STABLE")
        self.assertEqual(a.operator_status(PREFIX, ASN, operator_metadata(1), stable, NOW),
                         "VALID_BUT_SINGLE_SOURCE")
        self.assertEqual(a.operator_status(PREFIX, ASN, operator_metadata(expires_at=NOW.isoformat()),
                                           stable, NOW), "EXPIRED_OR_STALE_NEEDS_RENEWAL")
        self.assertEqual(a.operator_status(PREFIX, ASN, {}, [observation(11, ("AS64497",))], NOW),
                         "ORIGIN_DRIFT_OR_BGP_MISMATCH")
        absent = [observation(9, (), overlap=False), observation(11, (), overlap=False)]
        self.assertEqual(a.operator_status(PREFIX, ASN, {}, absent, NOW),
                         "UNANNOUNCED_OR_ABSENT_IN_BGP")
        self.assertEqual(a.operator_status(PREFIX, ASN, {}, stable, NOW),
                         "INSUFFICIENT_METADATA_OR_HISTORY")

    def test_selected_absence_and_same_window_are_not_proof(self):
        partial = [observation(9, (), complete=False, overlap=False),
                   observation(11, (), complete=False, overlap=False)]
        self.assertEqual(a.operator_status(PREFIX, ASN, {}, partial, NOW),
                         "INSUFFICIENT_METADATA_OR_HISTORY")
        self.assertEqual(a.operator_status(PREFIX, ASN, operator_metadata(),
                                           [observation(11), observation(11)], NOW),
                         "INSUFFICIENT_METADATA_OR_HISTORY")
        duplicate = operator_metadata()
        duplicate["sources"][1]["lineage_id"] = duplicate["sources"][0]["lineage_id"]
        self.assertEqual(a.operator_status(PREFIX, ASN, duplicate,
                                           [observation(9), observation(11)], NOW),
                         "VALID_BUT_SINGLE_SOURCE")
        duplicate_url = operator_metadata()
        duplicate_url["sources"][1]["source_url"] = duplicate_url["sources"][0]["source_url"]
        self.assertEqual(a.operator_status(PREFIX, ASN, duplicate_url,
                                           [observation(9), observation(11)], NOW),
                         "VALID_BUT_SINGLE_SOURCE")


    def test_mixed_history_and_missing_metadata_fail_closed(self):
        mixed = [observation(9), observation(10), observation(11, (), overlap=False)]
        self.assertEqual(a.operator_status(PREFIX, ASN, operator_metadata(), mixed, NOW),
                         "INSUFFICIENT_METADATA_OR_HISTORY")
        self.assertEqual(a.operator_status(PREFIX, ASN, None, [], NOW),
                         "INSUFFICIENT_METADATA_OR_HISTORY")
        self.assertIsNone(a.metadata_age({}, NOW))
        self.assertEqual(a.metadata_age(operator_metadata(), NOW), 151200)


class CliTests(unittest.TestCase):
    def test_offline_cli_and_input_immutability(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def write(name, text):
                path = root / name
                path.write_text(text, encoding="utf-8")
                return path

            direct = write("direct.txt", "192.0.2.0/24\n198.51.100.0/24\n")
            private = write("private.txt", "10.0.0.0/8\n")
            hard = write("hard.txt", "")
            provenance = write("provenance.tsv",
                               "source_id\tcategory\tservice\tasn_list\tprefix\n"
                               "verified-service-overlay\tNL\tExample\tAS64496\t192.0.2.0/24\n"
                               "verified-service-resolver-protected\t\t\t\t192.0.2.0/24\n"
                               "rir-resource-RU\tRU\t\t\t192.0.2.128/25\n"
                               "reviewed-operator-prefixes\tRU\t\tAS64497\t198.51.100.0/24\n")
            overlay = write("overlay.tsv", "asn\tservice\tcountry\treviewed_at\texcluded_prefixes\n"
                            "AS64496\tExample\tNL\t2026-12-10\t-\n")
            operators = write("operators.tsv", "country\tprefix\torigin_asn\n"
                              "RU\t198.51.100.0/24\tAS64497\n")
            panel = write("panel.tsv",
                          "entry_id\ttarget_cidr\taf\tstratum\texpected_route\tscope\tentity_name\t"
                          "provenance_source\tverified_at\trationale\n"
                          "test1\t198.51.100.1/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tExample\t"
                          "https://example.com/network\t2026-12-10T00:00:00Z\tSynthetic\n")
            inputs = [direct, private, hard, provenance, overlay, operators, panel]
            original = [p.read_bytes() for p in inputs]
            common = ["--as-of", NOW.isoformat(), "--production-direct", str(direct),
                      "--private", str(private), "--provenance", str(provenance),
                      "--overlay-registry", str(overlay), "--operator-registry", str(operators),
                      "--panel", str(panel), "--hard-exclusions", str(hard)]
            for n in (1, 2):
                self.assertEqual(a.main(common + ["--json-out", str(root / f"report{n}.json"),
                                                  "--md-out", str(root / f"report{n}.md")]), 0)
            self.assertEqual((root / "report1.json").read_bytes(), (root / "report2.json").read_bytes())
            self.assertEqual((root / "report1.md").read_bytes(), (root / "report2.md").read_bytes())
            self.assertEqual([p.read_bytes() for p in inputs], original)
            report = json.loads((root / "report1.json").read_text(encoding="utf-8"))
            self.assertTrue(report["exclusive_basis_complete"])
            self.assertEqual(report["overlay"][0]["coverage"]["exclusive"]["ipv4"], 128)
            self.assertEqual(report["operators"][0]["coverage"]["panel_ids"], ["test1"])
            self.assertEqual(report["operators"][0]["status"], "INSUFFICIENT_METADATA_OR_HISTORY")
            self.assertEqual(report["overlay"][0]["targets"][0]["rov"]["status"], "UNKNOWN")
            self.assertFalse(report["allows_auto_admission"])


class ROVAndOutputTests(unittest.TestCase):
    def test_actual_rov_module_and_stale_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            vrp = Path(tmp) / "vrp.json"
            vrp.write_text(json.dumps({
                "metadata": {"generatedTime": "2026-12-11T17:00:00Z"},
                "roas": [{"prefix": PREFIX, "asn": ASN, "maxLength": 24}],
            }), encoding="utf-8")
            good = load_snapshot(vrp, as_of=NOW)
            self.assertEqual(a.rov(good, PREFIX, ASN, True)["status"], "VALID")
            self.assertEqual(a.rov(good, PREFIX, ASN, False)["status"], "UNKNOWN")
            missing = load_snapshot(None, as_of=NOW)
            self.assertEqual(a.rov(missing, PREFIX, ASN, True)["status"], "UNKNOWN")
            stale = load_snapshot(vrp, as_of=NOW, ttl_seconds=1)
            result = a.rov(stale, PREFIX, ASN, True)
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertFalse(result["proves_geolocation"])
            self.assertFalse(result["allows_auto_admission"])

    def test_deterministic_formats(self):
        report = {"as_of": NOW.isoformat(), "overlay": [], "operators": [],
                  "renewal": [], "exclusions": [], "summary": {"x": 1}}
        self.assertEqual(a.format_json(report), a.format_json(dict(reversed(list(report.items())))))
        self.assertEqual(a.format_markdown(report), a.format_markdown(report))
        self.assertIn("advisory", a.format_markdown(report).lower())


if __name__ == "__main__":
    unittest.main()
