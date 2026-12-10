"""Synthetic RF inbox fixtures; never contact a probe or production registry."""
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import unittest

from v42_review_schedule import _validate_cdn_probe
from v42_rf_evidence_inbox import canonical_bytes, review_inbox

NOW = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
SNAPSHOT = {"release_sha": "a" * 40, "manifest_sha256": "b" * 64}
TARGET = {"id": "service", "ip": "8.8.4.4", "prefix": "8.8.4.0/24",
          "domain": "test.example", "port": 443}


def fixtures(*, negative=False, same_asn=False, same_provider=False, gap=6, now=NOW):
    target = {**TARGET, "domain": ""} if negative else TARGET.copy()
    keys, envelopes = {}, []
    for i, (asn, country, ip) in enumerate(((12345, "RU", "8.8.8.8"),
                                             (12346, "RU", "9.9.9.9"),
                                             (12347, "DE", "1.1.1.1"))):
        signer = f"probe-{i}"
        if same_asn and i == 1:
            asn = 12345
        key = {"key": f"{i + 1:064x}", "issuer": signer, "collector": signer,
               "access_asn": asn, "provider_id": "net-0" if same_provider and i == 1 else f"net-{i}",
               "egress_id": f"egress-{i}", "egress_ip": ip, "egress_country": country,
               "access_class": "DIRECT_ACCESS"}
        keys[signer] = key
        for window in (0, 1):
            stamp = now - timedelta(hours=1 + gap * window)
            digest = hashlib.sha256(f"{signer}-{window}".encode()).hexdigest()
            payload = {k: v for k, v in key.items() if k != "key"}
            payload.update(SNAPSHOT, target_id=target["id"], ip=target["ip"], af=4,
                           domain=target["domain"], port=443, checked_at=stamp.isoformat(),
                           sha256=digest, evidence_url=f"https://proof.example/{signer}/{window}",
                           route_verified=True, egress_verified=True, control_ok=True,
                           reachable=True, tcp="TCP_OK", tls="TLS_OK", http="HTTP_OK", http_status=200,
                           dns_answers=[target["ip"]], dns_matches_target=True)
            if country == "RU":
                payload.update(ru_asn=asn, schema="v42-cdn-review-v1", outcome="SERVICE_REACHABLE",
                               provider="Example", provider_evidence="https://provider.example/service",
                               provider_issuer="provider", provider_sha256="f" * 64,
                               provider_ip=target["ip"])
                if negative:
                    payload.update(schema="v42-ip-layer-observation-v1", outcome="IP_LAYER_DENIED",
                                   reachable=False, tcp="IP_LAYER_DENIED", http_status=None,
                                   tls="NOT_TESTED", http="NOT_TESTED")
            else:
                payload.update(schema="v42-rf-control-v1", outcome="FOREIGN_CONTROL")
            envelope = {"signer": signer, "payload": payload}
            sign(envelope, keys)
            envelopes.append(envelope)
    return keys, envelopes, [target]


def sign(envelope, keys):
    signed = canonical_bytes({"schema": "v42-rf-inbox-v1", "signer": envelope["signer"],
                              "payload": envelope["payload"]})
    envelope["hmac_sha256"] = hmac.new(bytes.fromhex(keys[envelope["signer"]]["key"]),
                                       signed, hashlib.sha256).hexdigest()


def review(keys, envelopes, inventory, *, now=NOW, snapshot=SNAPSHOT):
    return review_inbox(json.dumps(envelopes), json.dumps(keys), json.dumps(inventory),
                        snapshot, now=now, validate_cdn=_validate_cdn_probe)


class Inbox(unittest.TestCase):
    def test_typed_positive_and_negative_only_recommend_review(self):
        for negative in (False, True):
            with self.subTest(negative=negative):
                result = review(*fixtures(negative=negative))
                self.assertEqual(result["status"], "REVIEW_RECOMMENDED")
                row = result["recommendations"][0]
                self.assertTrue(row["review_only"])
                self.assertEqual(row["af"], 4)
                self.assertEqual(row["outcome"], "IP_LAYER_DENIED" if negative else "SERVICE_REACHABLE")
                self.assertEqual(len(row["measurements"]), 6)
                self.assertNotIn("proposed_maintenance_actions", result)

    def test_fail_closed_without_independent_networks_or_windows(self):
        for kwargs in ({"same_asn": True}, {"same_provider": True}, {"gap": 5}):
            self.assertEqual(review(*fixtures(**kwargs))["status"], "UNKNOWN")
        keys, rows, inventory = fixtures()
        self.assertEqual(review(keys, rows[:-2], inventory)["status"], "UNKNOWN")
        self.assertEqual(review(keys, rows, inventory, now=NOW + timedelta(hours=49))["status"], "UNKNOWN")
        self.assertEqual(review(keys, rows, inventory, now=NOW + timedelta(hours=41))["status"],
                         "REVIEW_RECOMMENDED")  # oldest exactly 48h

    def test_missing_keys_and_corrupt_or_tampered_data(self):
        keys, rows, inventory = fixtures()
        self.assertEqual(review_inbox(None, None, None, SNAPSHOT,
                                      validate_cdn=_validate_cdn_probe)["status"], "SKIPPED")
        self.assertEqual(review_inbox("{", json.dumps(keys), json.dumps(inventory), SNAPSHOT,
                                      validate_cdn=_validate_cdn_probe)["status"], "UNKNOWN")
        rows[0]["payload"]["reachable"] = False
        self.assertEqual(review(keys, rows, inventory)["status"], "UNKNOWN")
        keys, rows, inventory = fixtures()
        rows[0]["hmac_sha256"] = "0" * 64
        self.assertEqual(review(keys, rows, inventory)["status"], "UNKNOWN")

    def test_even_valid_signatures_cannot_bypass_target_route_af_or_snapshot(self):
        for change in ({"ip": "9.9.9.9"}, {"af": 6}, {"port": 22},
                       {"route_verified": False}, {"access_asn": 666},
                       {"release_sha": "c" * 40}, {"domain": "other.example"},
                       {"checked_at": (NOW + timedelta(seconds=1)).isoformat()}):
            with self.subTest(change=change):
                keys, rows, inventory = fixtures()
                rows[0]["payload"].update(change)
                sign(rows[0], keys)
                self.assertEqual(review(keys, rows, inventory)["status"], "UNKNOWN")

    def test_replayed_or_oversized_inbox_never_votes(self):
        keys, rows, inventory = fixtures()
        self.assertEqual(review(keys, rows + rows[:1], inventory)["status"], "UNKNOWN")
        self.assertEqual(review(keys, rows * 5, inventory)["status"], "UNKNOWN")

    def test_foreign_control_must_match_target_time_and_transport(self):
        for change in ({"tcp": "TCP_TIMEOUT"}, {"ip": "8.8.8.8"},
                       {"checked_at": (NOW - timedelta(hours=20)).isoformat()}):
            keys, rows, inventory = fixtures()
            rows[-1]["payload"].update(change)
            sign(rows[-1], keys)
            self.assertEqual(review(keys, rows, inventory)["status"], "UNKNOWN")
