import ipaddress
import unittest
from v41_global_infrastructure_shadow import classify, conflict_kind, conflict_parts, ris_conflicts
import build_v41_overlay as b


def nets(*values):
    return {ipaddress.ip_network(s) for s in values}


class ShadowTest(unittest.TestCase):
    def test_exact_host_and_ambiguity(self):
        final = nets("192.0.2.0/24")
        rows = list(classify(final, {"geo": final}, {"hydra": nets("192.0.2.10/32")},
                             final, {"moas": nets("192.0.2.128/25")}, 4))
        counts = {}
        for lo, hi, labels, decision in rows:
            counts[decision] = counts.get(decision, 0) + hi - lo + 1
        self.assertEqual(counts, {"GEOIP_ONLY": 127, "PRESERVE": 129})

    def test_weak_ipv6_covering_route_not_protected(self):
        global_net = ipaddress.ip_network("2606:4700::/32")
        broad = ipaddress.ip_network("2000::/3")
        more_specific = ipaddress.ip_network("2606:4700:1::/48")
        index = {6: {32: {global_net}}}
        self.assertEqual(conflict_kind(broad, index), "covering-or-disjoint")
        self.assertEqual(conflict_kind(global_net, index), "exact-moas")
        self.assertEqual(conflict_kind(more_specific, index), "more-specific-local-origin")
        rows = list(ris_conflicts({broad: {24785: 1}, global_net: {13335: 10, 1234: 4},
                                   more_specific: {1234: 5}}, {13335}))
        self.assertIn((broad, 24785, 1, False), rows)
        self.assertIn((global_net, 1234, 4, False), rows)
        self.assertIn((more_specific, 1234, 5, True), rows)

    def test_nested_global_more_specific_is_not_protected_by_local_aggregate(self):
        global_nets = nets("2606:4700::/32", "2606:4700:100::/48")
        local = ipaddress.ip_network("2606:4700:100::/40", strict=False)
        inner = ipaddress.ip_network("2606:4700:100::/48")
        lengths = {6: {32: nets("2606:4700::/32"), 48: {inner}}}
        kind, protected = conflict_parts(local, lengths, b.intervals(global_nets, 6), {})
        self.assertEqual(kind, "more-specific-local-origin")
        self.assertEqual(b.interval_size(protected), local.num_addresses - inner.num_addresses)
        self.assertFalse(b.intersect(protected, b.intervals({inner}, 6)))

    def test_hydra_direct_global_only_removed_but_independent_and_whitelist_survive(self):
        from v41_global_infrastructure_guard import mask_from_evidence
        direct = nets("192.0.2.0/24", "2001:db8::/120", "198.51.100.0/24")
        global_routes = nets("192.0.2.0/24", "2001:db8::/120")
        whitelist = nets("192.0.2.0/26", "2001:db8::/124")
        independent = whitelist | nets("192.0.2.64/26", "2001:db8::10/124")
        ambiguity = {"exact-moas": nets("192.0.2.128/27")}
        mask = mask_from_evidence(direct, {"hydra-direct": direct}, independent, global_routes, ambiguity)
        self.assertEqual(mask, nets("192.0.2.160/27", "192.0.2.192/26", "2001:db8::20/123",
                                    "2001:db8::40/122", "2001:db8::80/121"))
        remaining = b.subtract_networks(direct, mask)
        for v in (4, 6):
            self.assertFalse(b.subtract(b.intervals(independent, v), b.intervals(remaining, v)))
        self.assertIn(ipaddress.ip_network("198.51.100.0/24"), remaining)

    def test_pinned_ris_policy_binding_survives_checkout_policy_update(self):
        import json
        import tarfile
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        import v41_global_infrastructure_guard as guard
        from v41_riswhois import MIN_PEERS, URLS, digest, verify_bundle

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            historical = root / "historical"
            historical.mkdir()
            policy = historical / "geoip_RU_company_asn_policy.tsv"
            policy.write_text("historical policy\n")
            current = root / policy.name
            current.write_bytes(policy.read_bytes())
            registry = historical / "v41-global-infrastructure-asns.tsv"
            registry.write_text("fixture registry\n")
            (historical / "v41-routing-fixtures.tsv").write_text("address\texpected\tevidence_type\n")
            archive = root / "as-ip-blocks.tar.gz"
            archive.write_bytes(b"pinned ipverse")
            hydra = root / "hydra-geoip.dat"
            hydra.write_bytes(b"pinned Hydra")
            (root / "geoip_RU_input_provenance.tsv").write_text(
                "LOCAL_FILE\tSTATUS\tSHA256\n"
                f"{hydra.name}\tdownloaded\t{digest(hydra)}\n")
            meta = {
                "schema": 1, "min_peers_seeing": MIN_PEERS,
                "sources": {str(v): {"status": "unknown", "url": URLS[v]} for v in (4, 6)},
                "ipverse_sha256": digest(archive), "policy_sha256": digest(policy),
            }
            manifest = root / "riswhois-manifest.json"
            manifest.write_text(json.dumps(meta))
            bundle = root / guard.BUNDLE
            with tarfile.open(bundle, "w:gz") as tar:
                tar.add(manifest, arcname=manifest.name)
            ris = root / "ris"
            verify_bundle(bundle, ris)
            with patch.object(guard, "POLICY", current), \
                    patch.object(guard, "geographic_sources", return_value={}), \
                    patch.object(guard.b, "parse_hydra_direct_whitelist",
                                 return_value={"hydra-direct": set(), "hydra-whitelist": set()}), \
                    patch.object(guard, "origin_evidence",
                                 return_value=({"fixture": set()}, {}, {}, {}, meta)):
                args = (set(), set(), root, ris)
                expected = guard.compute(*args, registry=registry)
                current.write_text("updated checkout policy\n")
                with self.assertRaisesRegex(ValueError, "different corporate policy"):
                    guard.compute(*args, registry=registry)
                self.assertEqual(guard.compute(*args, registry=registry, policy_path=policy), expected)
                policy.write_text("tampered historical policy\n")
                with self.assertRaisesRegex(ValueError, "different corporate policy"):
                    guard.compute(*args, registry=registry, policy_path=policy)

    def test_ipv6_host_and_unattributed(self):
        final = nets("2001:db8::/126")
        rows = list(classify(final, {"geo": nets("2001:db8::/127")},
                             {"service": nets("2001:db8::1/128")}, final, {}, 6))
        counts = {}
        for lo, hi, labels, decision in rows:
            counts[decision] = counts.get(decision, 0) + hi - lo + 1
        self.assertEqual(counts, {"GEOIP_ONLY": 1, "PRESERVE": 1, "UNATTRIBUTED_REVIEW": 2})


if __name__ == "__main__":
    unittest.main()
