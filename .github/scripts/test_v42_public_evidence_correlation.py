"""Offline P6 regression fixtures in the actual P1–P5 artifact shapes."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone

import v42_public_evidence_correlation as p6

NOW = datetime(2026, 12, 12, 12, tzinfo=timezone.utc)
TARGET = {"id": "service", "ip": "8.8.8.8", "prefix": "8.8.8.0/24",
          "domain": "example.org", "port": 443}
SAFETY = {"attested": False, "eligible_for_signed_quorum": False,
          "routing_verdict": "UNKNOWN"}
LICENSE = {"OONI": "Open Observatory of Network Interference",
           "license": "CC-BY-NC-SA-4.0",
           "license_url": "https://github.com/ooni/license/blob/master/data/LICENSE.md"}


def stamp(hours=0, minutes=0):
    return (NOW - timedelta(hours=hours, minutes=minutes)).isoformat()


def gp(mid="m1", hours=1, minutes=0, *, control=True, outcome="TCP_REPLY_OBSERVED"):
    rows = [{"country": "RU", "reported_asn": asn, "network": f"network {asn}",
             "outcome": outcome} for asn in (12389, 8359)]
    if control:
        rows.append({"country": "DE", "reported_asn": 3320, "network": "control",
                     "outcome": "TCP_REPLY_OBSERVED"})
    return {"schema": "v42-public-globalping-v1", "source": "globalping",
            "classification": "PUBLIC_DIAGNOSTIC_ONLY", "status": "OBSERVED",
            "target": TARGET.copy(), "measurement_id": mid,
            "measurement_created_at_utc": stamp(hours, minutes),
            "measurement_updated_at_utc": stamp(hours, minutes),
            "observations": rows, **SAFETY}


def extended(kind="HTTPS"):
    report = gp()
    report.update(schema="v42-public-globalping-v2", tcp_status="OBSERVED",
                  tcp_scope="EXACT_IP", service_measurements=[])
    if kind == "HTTPS":
        details = {"outcome": "HTTP_RESPONSE_OBSERVED", "complete": True,
                   "http_status": 200, "certificate_hostname_and_trust_reported": True,
                   "destination_ip": TARGET["ip"], "requested_hostname": TARGET["domain"],
                   "tcp_connected": True, "tls_handshake_observed": True,
                   "redirect_response": False}
    else:
        details = {"outcome": "DNS_ANSWER", "complete": True, "dns_status": 0,
                   "record_type": kind[4:], "answer_count": 1,
                   "approved_ipv4_present": True if kind == "DNS_A" else None,
                   "ipv6_transport": "NOT_TESTED"}
    report["service_measurements"] = [
        {"kind": kind, "scope": "EXACT_IP" if kind == "HTTPS" else "DOMAIN_LEVEL",
         "measurement_id": "service-mid", "created_at": stamp(1), "updated_at": stamp(1),
         "status": "OBSERVED", "observations": [
             {**row, **details} for row in report["observations"]]}]
    return report


def vpn(catalog="vpngate", exit_ip="9.9.9.9", asn=12389):
    identity = {"ipv4": exit_ip, "asn": asn, "country": "RU", "https_status": 200,
                "agreeing_sources": 2, "metadata_sources": ["a", "b"],
                "metadata_lineage": "UNVERIFIED", "access_class": "VPN_RELAY",
                "access_asn": None, "checked_at": stamp(1)}
    row = {**TARGET, "tcp": "TCP_OK", "dns": "DNS_ANSWER", "tls": "TLS_OK",
           "http": "HTTP_OK", "http_status": 200, "errors": {},
           "ipv6_transport": "NOT_TESTED"}
    attempt = {"status": "VERIFIED", "exit_ip": exit_ip, "reported_asn": asn,
               "preflight": identity.copy(), "postflight": identity.copy(),
               "provenance": {"catalog": catalog, "lineage": "VPN_GATE_VOLUNTEER",
                              "access_class": "VPN_RELAY", "attested": False,
                              "classification": "PUBLIC_DIAGNOSTIC_ONLY", "access_asn": None},
               "targets": [row]}
    return {"schema": 2, "classification": "PUBLIC_DIAGNOSTIC_ONLY", "status": "UNKNOWN",
            "targets": [TARGET.copy()], "attempts": [attempt], **SAFETY}


def ooni():
    rows = []
    for country, asn in [("RU", 12389), ("RU", 8359), ("DE", 3320)]:
        rows.append({"source": "OONI_API", "upstream_source": "OONI_PROBE",
                     "provenance": "OONI_MEASUREMENT_METADATA", "measurement_id": f"uid-{asn}",
                     "observed_at": stamp(1), "reported_asn": asn, "reported_country": country,
                     "access_class": "UNVERIFIED", "target_id": "service",
                     "target_type": "DOMAIN_LEVEL", "domain": "example.org",
                     "target_url": "https://example.org/", "destination_ip": None,
                     "test_name": "web_connectivity", "outcome": "NO_ANOMALY_REPORTED"})
    return {"schema": "v42-external-public-reachability-v1", "mode": "PUBLIC_DIAGNOSTIC_ONLY",
            "status": "OBSERVED", "reason": "REPORTED_METADATA_ONLY", "target_id": "service",
            "observations": rows, "data_attribution": LICENSE,
            "queries": [{"country": row["reported_country"], "asn": row["reported_asn"],
                         "status": "OBSERVED"} for row in rows], **SAFETY}


def auxiliary(schema):
    if schema == "chebur":
        row = {"source": "CHEBURCHECK", "upstream_source": "CHEBURCHECK_AGGREGATED_LISTS",
               "provenance": "PUBLIC_LIST_LOOKUP", "evidence_type": "LIST_LOOKUP",
               "target_type": "EXACT_IP_LIST_LOOKUP", "target": TARGET["ip"],
               "destination_ip": TARGET["ip"], "blocked_list_match": True,
               "measurement_time": None, "measurement_id": None}
        schema = "v42-cheburcheck-advisory-v1"
    else:
        row = {"source": "RKN_TEST", "upstream_source": "RKN_TEST_SINGLE_OPERATOR_PROXY",
               "evidence_type": "REPORTED_DOMAIN_DIAGNOSTIC", "target_type": "DOMAIN_LEVEL",
               "target": TARGET["domain"], "reported_status": "blocked",
               "reported_ip": TARGET["ip"], "destination_ip": None,
               "reported_checked_at": "2026-12-12T11:00:00", "measurement_time": None,
               "measurement_id": None, "reported_country": "RU", "cached": False}
        schema = "v42-rkn-test-advisory-v1"
    # Even unexpected optimistic fields must never promote these adapters.
    row.update(reported_asn=12389, access_asn=12389)
    return {"schema": schema, "mode": "PUBLIC_DIAGNOSTIC_ONLY", "status": "UNKNOWN",
            "observation": row, **SAFETY}


def result(*reports, kind="TCP_PING"):
    report = p6.correlate(list(reports), NOW)
    return next(group for group in report["groups"] if group["measurement_type"] == kind)


class CorrelationTests(unittest.TestCase):
    def test_l2_l3_and_one_mechanism_never_l4(self):
        self.assertEqual(result(gp())["level"], "L2")
        self.assertEqual(result(gp())["status"], "CORROBORATED_PUBLIC_EVIDENCE")
        group = result(gp("early", 7), gp("late", 1))
        self.assertEqual(group["level"], "L3")
        self.assertEqual(group["independent_mechanisms"], 1)
        self.assertEqual(group["unique_reported_asns"], 2)

    def test_window_boundary(self):
        self.assertEqual(result(gp("early", 6, 59), gp("late", 1))["level"], "L2")
        self.assertEqual(result(gp("early", 7), gp("late", 1))["level"], "L3")

    def test_control_boundary_and_missing(self):
        no_control = gp(control=False)
        self.assertEqual(result(no_control)["status"], "UNKNOWN")
        foreign = gp("foreign", 1, 30)
        foreign["observations"] = foreign["observations"][-1:]
        self.assertEqual(result(no_control, foreign)["status"], "CORROBORATED_PUBLIC_EVIDENCE")
        foreign["measurement_created_at_utc"] = foreign["measurement_updated_at_utc"] = stamp(1, 31)
        self.assertEqual(result(no_control, foreign)["status"], "UNKNOWN")

    def test_freshness_inclusive_and_future(self):
        self.assertEqual(result(gp(hours=48))["level"], "L2")
        self.assertEqual(result(gp(hours=48, minutes=1))["level"], "L0")
        self.assertEqual(result(gp(hours=-1))["level"], "L0")

    def test_conflict_is_not_hidden_by_duplicate(self):
        report = gp()
        other = copy.deepcopy(report)
        other["observations"][0]["outcome"] = "NO_TCP_REPLY_OBSERVED"
        group = result(report, other)
        self.assertEqual(group["status"], "UNKNOWN")
        self.assertIn("CONFLICTING_RU_OUTCOMES", group["reasons"])

    def test_repeat_asn_and_replayed_artifact(self):
        report = gp()
        report["observations"].pop(1)
        group = result(report, copy.deepcopy(report), gp("later", 2, control=False))
        self.assertLessEqual(group["unique_reported_asns"], 2)
        only_one = result(report, copy.deepcopy(report))
        self.assertEqual(only_one["unique_reported_asns"], 1)
        self.assertEqual(only_one["status"], "UNKNOWN")
        self.assertTrue(only_one["deduplicated"])

    def test_vpn_shared_lineage_and_exit(self):
        a, b = vpn(), vpn("vpnobratno")
        group = result(a, b, kind="HTTPS_HEAD")
        self.assertEqual(group["level"], "L1")
        self.assertEqual(group["unique_reported_asns"], 1)
        self.assertEqual(group["independent_mechanisms"], 1)
        self.assertEqual(group["status"], "UNKNOWN")
        self.assertTrue(group["deduplicated"])
        rows = p6.normalize(a)
        self.assertTrue(all(row["upstream_source"] == "VPN_GATE_VOLUNTEER" for row in rows))
        self.assertTrue(all(row["access_asn"] is None for row in rows))

    def test_same_egress_subnet_cannot_make_two_public_networks(self):
        group = result(vpn(), vpn("vpnobratno", "9.9.9.10", 8359), kind="HTTPS_HEAD")
        self.assertEqual(group["raw_observation_count"], 2)
        self.assertEqual(group["effective_independent_count"]["reported_network_classes"], 1)
        self.assertEqual(group["effective_independent_count"]["access_asns"], 0)
        self.assertEqual(group["subscriber_quorum_status"], "UNKNOWN")
        self.assertEqual(group["level"], "L1")
        self.assertIn("SAME_EGRESS_SUBNET",
                      {d["collapsed_reason"] for d in group["collapsed_observations"]})

    def test_public_diagnostic_never_subscriber_quorum(self):
        group = result(gp("early", 7), gp("late", 1))
        self.assertEqual(group["level"], "L3")
        self.assertEqual(group["effective_independent_count"]["reported_time_windows"], 2)
        self.assertEqual(group["effective_independent_count"]["access_asns"], 0)
        self.assertEqual(group["subscriber_quorum_status"], "UNKNOWN")

    def test_vpn_route_or_exit_unverified(self):
        report = vpn()
        report["attempts"][0]["targets"][0]["errors"] = {"route": "ROUTE_NOT_TUNNEL"}
        self.assertEqual(result(report, kind="HTTPS_HEAD")["level"], "L0")
        report = vpn()
        report["attempts"][0]["postflight"]["asn"] = 8359
        self.assertEqual(result(report, kind="HTTPS_HEAD")["level"], "L0")

    def test_auxiliary_is_inert_even_with_spurious_asn(self):
        a, b = auxiliary("chebur"), auxiliary("rkn")
        baseline = result(gp())
        self.assertEqual(baseline, result(gp(), a, b))
        report = p6.correlate([a, b], NOW)
        self.assertEqual(report["groups"], [])
        self.assertEqual(len(report["auxiliary"]), 2)
        self.assertEqual({row["measurement_type"] for row in report["auxiliary"]},
                         {"AGGREGATED_LIST_LOOKUP", "REPORTED_DOMAIN_DIAGNOSTIC"})
        self.assertTrue(all(row["observed_at"] is None for row in report["auxiliary"]))
        self.assertTrue(all(row["level"] == "L0" for row in report["auxiliary"]))

    def test_certificate_error_over_http_response(self):
        report = extended()
        row = report["service_measurements"][0]["observations"][0]
        row["outcome"] = "CERTIFICATE_ERROR"
        row["certificate_hostname_and_trust_reported"] = False
        row["complete"] = False
        rows = p6.normalize(report)
        cert = next(row for row in rows if row["result"] == "CERTIFICATE_ERROR")
        self.assertEqual(cert["measurement_type"], "HTTPS_HEAD")
        self.assertEqual(result(report, kind="HTTPS_HEAD")["status"], "UNKNOWN")

    def test_dns_domain_and_ooni_are_separate_from_exact(self):
        report = p6.correlate([extended("DNS_AAAA"), ooni(), vpn()], NOW)
        groups = {(g["target_scope"], g["measurement_type"]) for g in report["groups"]}
        self.assertIn(("DOMAIN_LEVEL", "DNS_AAAA"), groups)
        self.assertIn(("DOMAIN_LEVEL", "WEB_CONNECTIVITY"), groups)
        self.assertIn(("EXACT_IP", "TCP_CONNECT"), groups)
        self.assertIn(("EXACT_IP", "TCP_PING"), groups)
        dns = next(row for row in report["observations"] if row["measurement_type"] == "DNS_AAAA")
        self.assertIsNone(dns["target_ip"])
        self.assertEqual(dns["ipv6_transport"], "NOT_TESTED")

    def test_unknown_lineage_and_no_ip_in_ooni(self):
        report = ooni()
        report["observations"][0]["upstream_source"] = "unknown"
        group = result(report, kind="WEB_CONNECTIVITY")
        self.assertEqual(group["status"], "UNKNOWN")
        self.assertEqual(group["unique_reported_asns"], 1)
        self.assertTrue(group["rejected"])
        self.assertTrue(all(row["target_ip"] is None for row in p6.normalize(report)))

    def test_distinct_endpoint_same_target_id(self):
        report = gp("different")
        report["target"]["ip"] = "8.8.4.4"
        groups = p6.correlate([gp(), report], NOW)["groups"]
        self.assertEqual(len(groups), 2)

    def test_http_restriction_not_ip_denial(self):
        report = extended()
        for row in report["service_measurements"][0]["observations"][:2]:
            row["http_status"] = 451
        group = result(report, kind="HTTPS_HEAD")
        self.assertEqual(group["status"], "CORROBORATED_PUBLIC_EVIDENCE")
        self.assertEqual(group["ru_result"], "HTTP_451_OBSERVED")
        self.assertEqual(group["routing_verdict"], "UNKNOWN")

    def test_dns_a_divergence_stays_domain_only(self):
        report = extended("DNS_A")
        report["service_measurements"][0]["observations"][0]["approved_ipv4_present"] = False
        group = result(report, kind="DNS_A")
        self.assertEqual(group["target_scope"], "DOMAIN_LEVEL")
        self.assertIsNone(group["target_ip"])
        self.assertEqual(group["status"], "UNKNOWN")
        self.assertIn("DNS_APPROVED_IP_DIVERGENCE_DOMAIN_ONLY", group["reasons"])
        self.assertEqual(result(report)["status"], "CORROBORATED_PUBLIC_EVIDENCE")

    def test_ooni_domain_control_and_repeat(self):
        early, late = ooni(), ooni()
        for row in early["observations"]:
            row["observed_at"] = stamp(7)
            row["measurement_id"] += "-early"
        for report in (early, late):
            report.update(status="UNKNOWN", reason="MIXED_NETWORK_OUTCOMES")
            for row in report["observations"][:2]:
                row["outcome"] = "ANOMALY_REPORTED"
        group = result(early, late, kind="WEB_CONNECTIVITY")
        self.assertEqual(group["target_scope"], "DOMAIN_LEVEL")
        self.assertEqual(group["level"], "L3")
        self.assertEqual(group["independent_mechanisms"], 1)
        self.assertEqual(len(group["windows"]), 2)

    def test_vpn_two_asns_without_target_control(self):
        group = result(vpn(), vpn("vpnobratno", "1.1.1.1", 8359), kind="HTTPS_HEAD")
        self.assertEqual(group["level"], "L2")
        self.assertEqual(group["unique_reported_asns"], 2)
        self.assertEqual(group["independent_mechanisms"], 1)
        self.assertEqual(group["status"], "UNKNOWN")

    def test_two_mechanisms_without_independent_repeat_never_l4(self):
        early, late = extended(), extended()
        early["measurement_id"] = "early-tcp"
        early["service_measurements"][0].update(measurement_id="early-https",
                                               created_at=stamp(7), updated_at=stamp(7))
        group = result(early, late, vpn(), kind="HTTPS_HEAD")
        self.assertEqual(group["level"], "L3")
        self.assertEqual(group["independent_mechanisms"], 2)
        self.assertEqual(group["unique_reported_asns"], 2)
        self.assertIn("NO_TWO_INDEPENDENT_L3_MECHANISMS", group["reasons"])

    def test_ooni_uid_cannot_represent_two_asns(self):
        report = ooni()
        report["observations"][1]["measurement_id"] = report["observations"][0]["measurement_id"]
        group = result(report, kind="WEB_CONNECTIVITY")
        self.assertEqual(group["unique_reported_asns"], 0)
        self.assertEqual(group["status"], "UNKNOWN")
        self.assertIn("CONFLICTING_MEASUREMENT_IDENTITY", group["reasons"])

    def test_globalping_batch_id_cannot_be_reassigned(self):
        report = gp()
        other = copy.deepcopy(report)
        other["target"]["ip"] = "8.8.4.4"
        groups = p6.correlate([report, other], NOW)["groups"]
        self.assertTrue(all(g["status"] == "UNKNOWN" for g in groups))
        self.assertTrue(all(g["unique_reported_asns"] == 0 for g in groups))

    def test_signed_rf_envelope_rejected_and_input_immutable(self):
        signed = {"schema": 2, "classification": "PUBLIC_DIAGNOSTIC_ONLY",
                  "attested": True, "eligible_for_signed_quorum": True,
                  "routing_verdict": "UNKNOWN"}
        original = gp()
        frozen = copy.deepcopy(original)
        report = p6.correlate([signed, original], NOW)
        self.assertEqual(original, frozen)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertTrue(report["rejected_artifacts"])
        self.assertFalse(report["eligible_for_signed_quorum"])

    def test_cli_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            path.write_text('{"schema": 2, "schema": 1}', encoding="utf-8")
            with self.assertRaises(ValueError):
                p6.read_artifact(path)
            path.write_text(json.dumps(gp()), encoding="utf-8")
            self.assertEqual(p6.read_artifact(path), gp())

    def test_report_safety_and_reproducibility(self):
        a, b = gp("early", 7), gp("late", 1)
        report = p6.correlate([a, b], NOW)
        self.assertEqual(report, p6.correlate([b, a], NOW))
        self.assertFalse(report["attested"])
        self.assertFalse(report["eligible_for_signed_quorum"])
        self.assertFalse(report["production_mutation"])
        self.assertEqual(report["routing_verdict"], "UNKNOWN")
        self.assertIn("L3", p6.markdown(report))
        self.assertEqual(p6.correlate([], NOW)["status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
