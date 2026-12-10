"""Exercise the candidate builder and independent validator on synthetic inputs."""
import csv
import ipaddress
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_v41_overlay as builder
import validate_v41_overlay as validator
from test_v41_reviewed_unreachable import prefix_proof
from v41_reviewed_ipv6_admission import HEADER as IPV6_HEADER
from v41_reviewed_unreachable import HEADER as UNREACHABLE_HEADER, read_reviewed
import v41_direct_admission as admission
import v42_hold as hold
from v42_legacy_compat import contract
from validate_v41_telegram import PINNED_FEED


def write_unreachable_fixtures(path, rows, *, append=False):
    """Synthetic network-wide policy and independent reviews, not host probes."""
    reviewed_at = datetime(2026, 11, 16, tzinfo=timezone.utc)
    with path.open("a" if append else "w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=UNREACHABLE_HEADER, delimiter="\t")
        if not append:
            writer.writeheader()
        for cidr, kind in rows:
            proof = prefix_proof(cidr, now=reviewed_at)
            proof.update(kind=kind, reviewed_at=reviewed_at.isoformat())
            proof["policy"]["kind"] = kind
            writer.writerow({"cidr": cidr, "kind": kind, "evidence": json.dumps(proof),
                             "verified_on": "2026-11-16", "review_after": "2026-11-30"})


class ReachabilityIntegrationTests(unittest.TestCase):
    @patch.dict(os.environ, {"V41_REVIEW_AS_OF": "2026-11-16"})
    def test_builder_and_validator_require_exact_review_for_foreign_and_cdn(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            def write(name, content):
                path = root / name
                path.write_text(content, encoding="utf-8")
                return path
            def dat(name, categories):
                path = root / name
                path.write_bytes(builder.encode_geoip({
                    name: {ipaddress.ip_network(x) for x in entries}
                    for name, entries in categories.items()
                }))
                return path
            base = dat("base.dat", {"RU": ["11.0.0.0/24", "12.0.0.0/24", "13.0.0.0/24",
                                            "2001:4860:1234::/48", "2001:4860:5678::/48", "2001:4860:aa::/48"],
                                    "PRIVATE": ["10.0.0.0/8", "fc00::/7"]})
            hydra = dat("hydra.dat", {
                "DIRECT": ["12.0.0.0/24", "11.0.0.0/26"],
                "WHITELIST": ["25.0.0.1/32", "11.0.0.64/27", "10.0.0.1/32",
                              "13.0.0.129/32", "22.0.0.1/32", "91.108.4.1/32",
                              "2001:4860:1234::/49", "2001:4860:5678::1/128"],
                "DE": ["26.0.0.0/24"],
            })
            rir = write("rir.tsv", "country\tprefix\tregistry\tstatus\nRU\t11.0.0.0/24\tripencc\tallocated\nBY\t16.0.0.0/24\tripencc\tallocated\nKZ\t17.0.0.0/24\tripencc\tallocated\n")
            geo = write("geo.tsv", "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n11.0.0.0/25\tRU\tUS\tAS123\t2026-11-13\n13.0.0.0/25\tRU\tUS\tAS123\t2026-11-13\n27.0.0.0/24\tRU\tUS\tAS123\t2026-11-13\n")
            geo6 = write("geo6.tsv", "\t".join(IPV6_HEADER) + "\n"
                         "2001:4860:1234::/48\tAS123\tDE\tselected_origin_ASN\t2026-11-15\t"
                         "https://rdap.db.ripe.net/ip/2001:4860:1234::/48\thttps://example.test/geofeed.csv\n")
            operator = write("operator.tsv", "country\tprefix\torigin_asn\nRU\t23.0.0.0/24\tAS123\n")
            cdn_path = write("cdn.tsv", "\t".join(admission.HEADER) + "\n"
                             "11.0.0.99\tCDN example\thttps://example.test/provider\tAS321\t"
                             "https://example.test/measurement\t2020-01-01\t2026-11-30\n"
                             "13.0.0.129\tCDN example\thttps://example.test/provider\tAS321\t"
                             "https://example.test/hard-block-check\t2020-01-01\t2026-11-30\n")
            unreachable = root / "unreachable.tsv"
            write_unreachable_fixtures(unreachable, (
                ("12.0.0.0/25", "IP_LAYER_BLOCK"),
                ("13.0.0.0/25", "INBOUND_GEO_IP_BLOCK"),
                ("2001:4860:5678::/48", "IP_LAYER_BLOCK"),
                ("2001:4860:aa::/48", "IP_LAYER_BLOCK"),
            ))
            byoip = write("byoip.tsv", "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n"
                          "27.0.0.0/24\tExample\thttps://example.test/evidence\t2026-01-01\t2027-01-01\n")
            for name in ("geoip_RU_company_asn_policy.tsv", "v41-routing-fixtures.tsv"):
                write(name, (Path(__file__).resolve().parent.parent / "data" / name).read_text(encoding="utf-8"))
            services = [{"name": str(i), "tier": "standard", "ipv4": ["18.0.0.1/32"], "ipv6": [], "domains": 0} for i in range(50)]
            service_json = write("services.json", json.dumps({"categories": [{"id": "test", "services": services}]}))
            files = {
                "base": base, "hydra": hydra, "rir": rir, "corporate-byoip": byoip,
                "kyoresuas-v4": write("ky4", "18.0.0.1/32\n"),
                "kyoresuas-v6": write("ky6", "2001:4860:4860::8888/128\n"),
                "kyoresuas-services": service_json,
                "w1zardz": write("w1", "19.0.0.1/32\n"),
                "hxehex-ip": write("hxe", "24.0.0.1/32\n"),
                "escapingworm": write("escape", "20.0.0.1/32\n13.0.0.129/32\n"),
                "blocked-base": write("blocked", "13.0.0.128/25\n13.0.0.129/32\n13.0.0.40/32\n22.0.0.1/32\n27.0.0.0/24\n"),
                "blocked-exact": write("exact", "13.0.0.128/25 # sources=antifilter-subnet.lst\n13.0.0.129/32 # sources=reviewed-rkn-ip-record\n27.0.0.0/24 # sources=antifilter-subnet.lst\n"),
                "blocked-resolved": write("resolved", "13.0.0.40/32\n22.0.0.1/32\n"),
                "company-prefixes": write("company", "13.0.0.0/24\n14.0.0.0/24\n2001:4860:aa::/48\n"),
                "core-company-prefixes": write("core", "13.0.0.0/24\n2001:4860:aa::/48\n"),
                "shared-infrastructure-prefixes": write("shared", "14.0.0.0/24\n"),
                "regional-origin-prefixes": write("origins", "15.0.0.0/24 # AS123\n"),
                "reviewed-operator-prefixes": operator, "regional-admission-exclusions": geo,
                "reviewed-ipv6-admission-exclusions": geo6, "ipsum": write("ipsum", "# diagnostic empty\n"),
                "telegram-feed": PINNED_FEED,
            }
            outputs = {name: root / name for name in ("output", "categories", "quality", "metrics", "prefix-provenance", "blocked-provenance", "blocked-output", "manifest")}
            argv = ["build_v41_overlay.py"]
            for key, value in (files | outputs).items():
                argv.extend(("--" + key, str(value)))
            with (patch.object(builder, "UNREACHABLE_PATH", unreachable),
                  patch.object(builder, "read_unreachable", side_effect=lambda *, as_of: read_reviewed(unreachable, as_of=as_of)),
                  patch.object(builder, "CDN_PATH", cdn_path),
                  patch.object(builder, "read_cdn", side_effect=lambda *, as_of: admission.read_cdn(cdn_path, as_of=as_of)),
                  patch.object(sys, "argv", argv), patch.object(admission, "datetime") as clock):
                clock.now.return_value = datetime(2026, 11, 16, tzinfo=timezone.utc)
                self.assertEqual(builder.main(), 0)
                before = outputs["output"].read_bytes()
                categories_before = builder.parse_geoip_dat(outputs["output"])
                clock.now.return_value = datetime(2027, 1, 1, tzinfo=timezone.utc)
                self.assertEqual(builder.main(), 0)
                self.assertEqual(outputs["output"].read_bytes(), before)
                self.assertEqual(builder.parse_geoip_dat(outputs["output"]), categories_before)
                self.assertEqual(json.loads(outputs["manifest"].read_text())["review_as_of"], "2026-11-16")
            conflict = json.loads(outputs["manifest"].read_text())["corporate_priority_conflicts"]["ipv4"]["external"]["cidrs"]
            self.assertIn("13.0.0.40/32", conflict, "DNS-derived conflict must remain visible in manifest")
            result = builder.parse_geoip_dat(outputs["output"])["RU"]
            contains = lambda addr: any(ipaddress.ip_address(addr) in net for net in result)
            self.assertTrue(contains("11.0.0.1"), "explicit Hydra DIRECT must survive a geographic conflict")
            self.assertTrue(contains("11.0.0.70"), "explicit Hydra WHITELIST survives the geographic conflict")
            self.assertTrue(contains("11.0.0.99"), "measured CDN host may override only geographic admission")
            self.assertFalse(contains("11.0.0.100"), "do not promote adjacent CDN IPs")
            self.assertTrue(contains("11.0.0.130"), "preserve regional neighbor")
            self.assertTrue(contains("13.0.0.1"), "CORE must survive a geographic admission mask")
            self.assertTrue(contains("13.0.0.130"), "CORE must survive an external subnet mask")
            self.assertTrue(contains("27.0.0.1"), "BYOIP must survive geographic and external masks")
            self.assertTrue(contains("25.0.0.1"), "Hydra WHITELIST is eligible independently")
            self.assertTrue(contains("20.0.0.1"), "the explicit operator WHITELIST is eligible")
            self.assertFalse(contains("26.0.0.1"), "a foreign country category is never routed")
            self.assertFalse(contains("10.0.0.1"), "PRIVATE still wins")
            self.assertFalse(contains("22.0.0.1"), "Hydra WHITELIST grants no resolver block exemption")
            self.assertFalse(contains("91.108.4.1"), "Telegram remains excluded")
            self.assertFalse(contains("12.0.0.1"), "reviewed IP-layer exclusion applies outside core")
            self.assertTrue(contains("12.0.0.200"), "neighboring addresses must remain")
            self.assertTrue(contains("13.0.0.1"), "core company is protected from the new exclusion")
            self.assertFalse(contains("13.0.0.129"), "existing hard evidence must still win")
            self.assertTrue(contains("2001:4860:1234::1"), "explicit IPv6 WHITELIST is eligible")
            self.assertFalse(contains("2001:4860:1234:8000::1"), "do not restore an unlisted half of a foreign IPv6 prefix")
            self.assertFalse(contains("2001:4860:5678::1"), "unprotected IPv6 is subject to reviewed exclusions")
            self.assertTrue(contains("2001:4860:aa::1"), "IPv6 core company is protected")
            args = SimpleNamespace(
                geoip=outputs["output"], base=base, hydra=hydra, blocked_union=files["blocked-base"],
                blocked_exact=files["blocked-exact"], blocked_resolved=files["blocked-resolved"],
                company_all=files["company-prefixes"], company_core=files["core-company-prefixes"],
                company_shared=files["shared-infrastructure-prefixes"], regional_origin_prefixes=files["regional-origin-prefixes"],
                kyoresuas_v4=files["kyoresuas-v4"], kyoresuas_v6=files["kyoresuas-v6"], kyoresuas_services=service_json,
                w1zardz=files["w1zardz"], hxehex_ip=files["hxehex-ip"], escapingworm=files["escapingworm"],
                effective_blocked=outputs["blocked-output"], ipsum=files["ipsum"], manifest=outputs["manifest"],
                quality=outputs["quality"], rir=rir, regional_admission_exclusions=geo,
                reviewed_operator_prefixes=operator, reviewed_ipv6_admission_exclusions=geo6, telegram_feed=PINNED_FEED,
            )
            with patch.object(validator, "BYOIP_PATH", byoip), patch.object(validator, "UNREACHABLE_PATH", unreachable), patch.object(validator, "read_reviewed", side_effect=lambda: read_reviewed(unreachable)), patch.object(validator, "verify_cdn_manifest", side_effect=lambda m: admission.verify_cdn_manifest(m, cdn_path)):
                self.assertEqual(validator.validate(args)["status"], "VALID")
                original = outputs["output"].read_bytes()
                original_manifest = outputs["manifest"].read_text(encoding="utf-8")
                categories = builder.parse_geoip_dat(outputs["output"])
                categories["RU"].add(ipaddress.ip_network("12.0.0.0/25"))
                tampered = builder.encode_geoip(categories)
                outputs["output"].write_bytes(tampered)
                manifest = json.loads(original_manifest)
                manifest["output_sha256"] = hashlib.sha256(tampered).hexdigest()
                outputs["manifest"].write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "DIRECT intersects"):
                    validator.validate(args)
                outputs["output"].write_bytes(original)
                outputs["manifest"].write_text(original_manifest, encoding="utf-8")
                categories = builder.parse_geoip_dat(outputs["output"])
                categories["RU"] = builder.subtract_networks(
                    categories["RU"], {ipaddress.ip_network("25.0.0.1/32")})
                tampered = builder.encode_geoip(categories)
                outputs["output"].write_bytes(tampered)
                manifest = json.loads(original_manifest)
                manifest["output_sha256"] = hashlib.sha256(tampered).hexdigest()
                outputs["manifest"].write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "Hydra DIRECT/WHITELIST.*coverage missing"):
                    validator.validate(args)

            # Exercise the actual reduced builder and independent overlay
            # validator on a positive HOLD with three different current carves.
            # Only unrelated normalized/origin/overlay extraction is stubbed;
            # the HOLD evaluator, prior DAT parsing and interval policy are real.
            scope = "28.0.0.0/24"
            net = ipaddress.ip_network(scope)
            release = "a" * 40
            first = datetime(2026, 11, 16, tzinfo=timezone.utc)
            instant = first + timedelta(seconds=1)
            context = root / "hold-inputs"
            release_root = context / release
            release_root.mkdir(parents=True)
            previous_payload = builder.encode_geoip({
                "RU": {net}, "PRIVATE": {ipaddress.ip_network("10.0.0.0/8")},
            })
            (release_root / hold.DAT).write_bytes(previous_payload)
            previous_manifest = json.dumps({"assets": {
                hold.DAT: {"bytes": len(previous_payload), "sha256": hold.sha256(previous_payload)},
            }}).encode()
            (release_root / hold.RELEASE_MANIFEST).write_bytes(previous_manifest)
            state = json.dumps({"schema": "v42-review-state-v1", "entries": {
                "v41-temporary-release-retention.tsv:" + scope: {
                    "prefix": scope, "status": "SOURCE_UNAVAILABLE", "decision": "EVIDENCE_INSUFFICIENT",
                    "first_failed_at": first.isoformat(), "checked_at": first.isoformat(),
                },
            }}).encode()
            (context / hold.STATE_FILE).write_bytes(state)
            (context / "context.json").write_text(json.dumps({
                "effective_as_of": instant.isoformat(), "previous_release": release,
                "state_commit": "b" * 40, "state_sha256": hold.sha256(state),
                "release_manifests": {release: hold.sha256(previous_manifest)},
                "published_at": {release: (first - timedelta(hours=1)).isoformat()},
            }), encoding="utf-8")
            hold_policy = write("hold-policy.json", json.dumps({"schema": 1, "entries": {
                scope: {"previous_release": release, "snapshot_tag": "geoip-v41-snapshot-123.1",
                        "previous_manifest_sha256": hold.sha256(previous_manifest),
                        "first_failed_at": first.isoformat(), "mandatory_evidence": {
                            kind: {"scope": scope, "verified_at": first.isoformat(),
                                   "valid_until": (first + ttl).isoformat(),
                                   "reference": "https://example.test/evidence/" + kind}
                            for kind, ttl in hold.EVIDENCE_TTL.items()
                        }},
            }}))
            retention = write("retention.tsv", "prefix\tprevious_release\treview_on\n"
                              + f"{scope}\t{release}\t2026-11-16\n")
            files["blocked-base"].write_text(files["blocked-base"].read_text() + "28.0.0.5/32\n")
            files["blocked-exact"].write_text(files["blocked-exact"].read_text()
                                             + "28.0.0.5/32 # sources=reviewed-rkn-ip-record\n")
            geo.write_text(geo.read_text() + "28.0.0.128/25\tRU\tUS\tAS123\t2026-11-13\n")
            write_unreachable_fixtures(unreachable, (("28.0.0.64/26", "IP_LAYER_BLOCK"),), append=True)
            normalized = root / "normalized"
            normalized.mkdir()
            (normalized / "manifest.json").write_text("{}")
            virtual_base = builder.parse_geoip_dat(base)
            normalized_contract = contract(normalized, virtual_base)
            origin_evidence = {"regional": {ipaddress.ip_network("15.0.0.0/24")},
                               "cloud": set(), "binding": {"test": True},
                               "ordinary_shared": {}, "policy": {}}
            args.normalized = normalized
            args.temporary_retention = retention
            with (
                patch.object(hold, "POLICY", hold_policy),
                patch.dict(os.environ, {"V42_HOLD_INPUTS": str(context)}),
                patch("v42_shared_infra.read_inputs", return_value=origin_evidence),
                patch("v42_legacy_compat.load_inputs", return_value=(virtual_base, None, None, {})),
                patch("v42_service_overlay.read_overlay_registry", return_value={}),
                patch.object(builder, "UNREACHABLE_PATH", unreachable),
                patch.object(builder, "read_unreachable", side_effect=lambda *, as_of: read_reviewed(unreachable, as_of=as_of)),
                patch.object(builder, "CDN_PATH", cdn_path),
                patch.object(builder, "read_cdn", side_effect=lambda *, as_of: admission.read_cdn(cdn_path, as_of=as_of)),
                patch.object(validator, "BYOIP_PATH", byoip),
                patch.object(validator, "UNREACHABLE_PATH", unreachable),
                patch.object(validator, "read_reviewed", side_effect=lambda: read_reviewed(unreachable)),
                patch.object(validator, "verify_cdn_manifest", side_effect=lambda m: admission.verify_cdn_manifest(m, cdn_path)),
                patch.object(sys, "argv", argv + ["--temporary-retention", str(retention)]),
            ):
                self.assertEqual(builder.main(virtual_base=virtual_base, normalized_contract=normalized_contract), 0)
                actual = builder.parse_geoip_dat(outputs["output"])["RU"]
                held = builder.intersect(builder.intervals(actual, 4), builder.intervals({net}, 4))
                self.assertEqual(builder.interval_size(held), 63)
                self.assertFalse(any(ipaddress.ip_address("28.0.0.5") in n for n in actual if n.version == 4))
                manifest = json.loads(outputs["manifest"].read_text())
                self.assertEqual(manifest["temporary_hold"]["authorized"], [scope])
                self.assertEqual(validator.validate(args)["status"], "VALID")
