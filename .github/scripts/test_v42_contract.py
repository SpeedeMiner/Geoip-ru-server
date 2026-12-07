import ipaddress
import tempfile
import unittest
from pathlib import Path

from v42_legacy_compat import check_contract, contract, reconstruct_policy_inputs


class PipelineContractTests(unittest.TestCase):
    def test_legacy_and_normalized_are_exclusive(self):
        old = {"base_v37_sha256": "a" * 64}
        legacy = dict(old, input_sha256={"base_v37_geoip": "a" * 64})
        check_contract(legacy, old)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_bytes(b"{}")
            base = {"RU": set(), "PRIVATE": set()}
            new = contract(tmp, base)
            manifest = dict(new, input_sha256={})
            check_contract(manifest, new)
            path.write_bytes(b"{ }")
            with self.assertRaises(ValueError):
                check_contract(manifest, contract(tmp, base))
            for mixed, expected in [(dict(legacy, **new), old), (dict(legacy, **new), new),
                                    (dict(manifest, **old), new), (dict(manifest, input_sha256=legacy["input_sha256"]), new)]:
                with self.assertRaises(ValueError):
                    check_contract(mixed, expected)

    def test_gate_reconstructs_before_guard_without_output(self):
        net = ipaddress.ip_network
        raw = {("private", "PRIVATE"): {net("10.0.0.0/8")},
               ("v2fly", "RU"): {net("10.0.0.0/8"), net("192.0.2.0/24")}}
        sidecars = dict(asn=set(), rir=set(), blocked={net("192.0.2.0/24")}, advisory=True,
                        additions={net("198.51.100.0/24")}, exclusions={net("192.0.2.0/25")})
        base, geo, candidate, _ = reconstruct_policy_inputs(raw, sidecars)
        # v42 Authoritative Core: v2fly is advisory evidence, never admission.
        self.assertEqual(base["RU"], set())
        self.assertIn("base-input:v2fly-geoip.dat:RU", geo)
        self.assertEqual(candidate, {net("198.51.100.0/24")})
        old = reconstruct_policy_inputs(raw, dict(sidecars, single_pass=False))[0]
        self.assertFalse(old["RU"])
