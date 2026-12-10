import copy
import csv
from datetime import date, datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from build_v41_overlay import reviewed_unreachable_mask
from v41_reviewed_unreachable import EVIDENCE_SCHEMA, HEADER, read_reviewed
import validate_v41_overlay as validation

NOW = datetime(2026, 11, 16, 12, tzinfo=timezone.utc)
KIND = "IP_LAYER_BLOCK"


def nets(*rows):
    return {ipaddress.ip_network(row) for row in rows}


def provenance(i, now=NOW):
    return {"issuer": f"issuer-{i}", "evidence_url": f"https://example.test/evidence/{i}",
            "sha256": str(i) * 64, "checked_at": now.isoformat()}


def observation(ip, i=1, now=NOW):
    af = ipaddress.ip_address(ip).version
    return {**provenance(i, now), "ip": ip, "af": af, "port": 443,
            "collector": f"collector-{i}", "ru_asn": 65000 + i, "egress_country": "RU",
            "egress_ip": f"8.8.8.{i}" if af == 4 else f"2001:4860:4860::{i}",
            "egress_verified": True, "control_ok": True, "reachable": False,
            "outcome": "IP_LAYER_DENIED", "tcp": "IP_LAYER_DENIED", "http_status": None}


def host_proof(cidr, now=NOW):
    ip = str(ipaddress.ip_network(cidr).network_address)
    return {"schema": EVIDENCE_SCHEMA, "scope": "HOST", "cidr": cidr, "kind": KIND,
            "observations": [observation(ip, 1, now), observation(ip, 2, now)]}


def prefix_proof(cidr, now=NOW):
    policy = {**provenance(3, now), "cidr": cidr, "kind": KIND,
              "dedicated_network": True, "network_wide_ip_policy": True}
    return {"schema": EVIDENCE_SCHEMA, "scope": "PREFIX", "cidr": cidr, "kind": KIND,
            "policy": policy, "reviews": [
                {**provenance(i, now), "cidr": cidr, "policy_sha256": policy["sha256"],
                 "approved": True, "impact_reviewed": True} for i in (4, 5)]}


def record(cidr, proof=None):
    if proof is None:
        net = ipaddress.ip_network(cidr)
        proof = host_proof(cidr) if net.prefixlen == net.max_prefixlen else prefix_proof(cidr)
    return {"cidr": cidr, "kind": KIND, "evidence": json.dumps({"reviewed_at": NOW.isoformat(), **proof}),
            "verified_on": "2026-11-16", "review_after": "2026-12-01"}


def write_records(path, *rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=HEADER, delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)


class ReviewedUnreachableTests(unittest.TestCase):
    def test_evidence_must_be_current_and_ip_specific(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "records.tsv"
            write_records(path)
            self.assertEqual(read_reviewed(path, as_of=NOW.date()), {})
            for cidr in ("192.0.2.1/32", "2001:db8::1/128", "192.0.2.0/24", "2001:db8::/48"):
                row = record(cidr)
                write_records(path, row)
                self.assertEqual(read_reviewed(path, as_of=NOW.date()), {cidr: row})
                self.assertEqual(read_reviewed(path, as_of=date(2026, 12, 1)), {cidr: row})
                for bad in ({**row, "kind": "SNI_BLOCK"}, {**row, "evidence": "https://example.test/evidence"},
                            {**row, "review_after": "2026-11-15"}, {**row, "verified_on": "2026-11-17"}):
                    write_records(path, bad)
                    with self.subTest(cidr=cidr, bad=bad), self.assertRaises(ValueError):
                        read_reviewed(path, as_of=NOW.date())
                write_records(path, row)
                with self.assertRaises(ValueError):
                    read_reviewed(path, as_of=date(2026, 12, 2))

    def test_host_cannot_authorize_prefix_at_reader_or_carve(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "records.tsv"
            for host, prefix in (("192.0.2.1/32", "192.0.2.0/24"), ("2001:db8::1/128", "2001:db8::/48")):
                proof = host_proof(host)
                for scope in ("HOST", "PREFIX"):
                    invalid = record(prefix, {**proof, "scope": scope, "cidr": prefix})
                    write_records(path, invalid)
                    with self.subTest(prefix=prefix, scope=scope), self.assertRaises(ValueError):
                        read_reviewed(path, as_of=NOW.date())
                    with self.assertRaises(ValueError):
                        reviewed_unreachable_mask({prefix: invalid}, set())
                self.assertEqual(reviewed_unreachable_mask({host: record(host)}, set()), nets(host))
                self.assertEqual(reviewed_unreachable_mask({prefix: record(prefix)}, set()), nets(prefix))
                with self.assertRaises(ValueError):
                    reviewed_unreachable_mask({prefix: {}}, set())

    def test_prefix_proof_requires_independent_issuer_and_review_impact(self):
        cidr = "2001:db8::/48"
        good = prefix_proof(cidr)
        for field, value in (("dedicated_network", "false"), ("network_wide_ip_policy", "true"),
                             ("cidr", "2001:db8::1/128"), ("evidence_url", "https://example.test"),
                             ("sha256", "bad"), ("evidence_url", "https://example.test:bad/evidence"),
                             ("evidence_url", "https://bad|host.test/evidence"),
                             ("evidence_url", "https://user@example.test/evidence")):
            proof = copy.deepcopy(good)
            proof["policy"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                reviewed_unreachable_mask({cidr: record(cidr, proof)}, set())
        for field, value in (("approved", "false"), ("impact_reviewed", 1),
                             ("issuer", good["reviews"][0]["issuer"]), ("policy_sha256", "a" * 64)):
            proof = copy.deepcopy(good)
            proof["reviews"][1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                reviewed_unreachable_mask({cidr: record(cidr, proof)}, set())

    def test_unreachable_subtraction_preserves_protected_core_in_both_families(self):
        records = {cidr: record(cidr) for cidr in ("192.0.2.0/24", "2001:db8::/120")}
        protected = nets("192.0.2.0/25", "2001:db8::/121")
        self.assertEqual(reviewed_unreachable_mask(records, protected),
                         nets("192.0.2.128/25", "2001:db8::80/121"))
        self.assertFalse(reviewed_unreachable_mask(records, nets(*records)))

    def test_manifest_binds_input_and_core_mask(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "records.tsv"
            cidr = "192.0.2.0/24"
            records = {cidr: record(cidr)}
            write_records(path, *records.values())
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            manifest = {"input_sha256": {"reviewed_unreachable": digest},
                        "reviewed_unreachable": {"records": list(records.values()), "effective_cidrs": 1}}
            with patch.object(validation, "UNREACHABLE_PATH", path), patch.object(validation, "read_reviewed", return_value=records):
                self.assertEqual(validation.verify_unreachable_manifest(manifest, nets("192.0.2.0/25"), set(), set(), set()),
                                 nets("192.0.2.128/25"))
                path.write_text("tampered", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "provenance"):
                    validation.verify_unreachable_manifest(manifest, set(), set(), set(), set())
