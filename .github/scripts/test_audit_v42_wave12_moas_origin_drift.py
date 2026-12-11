"""Offline Wave 12 regression and negative fixtures; no network or real feeds."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

import audit_v42_wave12_moas_origin_drift as audit
from v42_rpki_rov import load_snapshot

NOW = "2026-12-11T12:00:00Z"
META = {
    1: {"country": "RU", "group": "A", "kind": "NETWORK"},
    2: {"country": "RU", "group": "A", "kind": "NETWORK"},
    3: {"country": "US", "group": "CDN", "kind": "GLOBAL_CDN"},
    4: {"country": "RU", "group": "IX", "kind": "SHARED"},
    5: {"country": "DE", "group": "B", "kind": "NETWORK"},
    6: {"country": "RU", "group": "C", "kind": "NETWORK"},
}
NETS = (audit.network("192.0.2.0/24"), audit.network("2001:db8::/48"))


def window(net, days, origins, *, scope="COMPLETE_RIB", token=None, width=0):
    end = audit.utc(NOW) - timedelta(days=days)
    return {
        "start": end - timedelta(days=width), "end": end, "scope": scope,
        "source": "fixture", "source_sha256": str(days if token is None else token).zfill(64),
        "complete_af": {4, 6},
        "routes": {net: set(origins)} if origins else {},
    }


class Wave12Tests(unittest.TestCase):
    def test_all_moas_categories_dual_stack(self):
        cases = [
            ({1, 2}, audit.MOAS[0]), ({1, 3}, audit.MOAS[1]),
            ({1, 4}, audit.MOAS[2]), ({1, 5}, audit.MOAS[3]),
            ({1, 99}, audit.MOAS[4]),
        ]
        for net in NETS:
            for origins, expected in cases:
                with self.subTest(prefix=str(net), expected=expected):
                    rows = audit.read_routes([{"prefix": str(net), "origins": list(origins)}])
                    self.assertEqual(audit.classify_moas(rows[net], META, complete=True), expected)
                    self.assertEqual(audit.classify_moas(rows[net], META, complete=False), audit.UNKNOWN)

    def test_group_does_not_imply_geography(self):
        meta = {1: META[1], 5: dict(META[5], group="A")}
        self.assertEqual(audit.classify_moas({1, 5}, meta, complete=True), audit.MOAS[0])
        self.assertEqual(audit.classify_moas({1, 5}, meta, complete=True, shared_prefix=True), audit.MOAS[2])

    def test_rov_real_module_dual_stack(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vrp.json"
            for net in NETS:
                roas = [{"prefix": str(n), "asn": a, "maxLength": n.prefixlen}
                        for n in NETS for a in (1, 2)]
                path.write_text(json.dumps({"metadata": {"generated": NOW}, "roas": roas}))
                snap = load_snapshot(path, as_of=NOW)
                self.assertEqual(snap.validate_moas(str(net), [1, 2])["status"], "ALL_VALID")
                mixed = snap.validate_moas(str(net), [1, 5])
                self.assertEqual(mixed["status"], "MIXED_VALID_INVALID")
                self.assertFalse(mixed["proves_geolocation"])
                self.assertFalse(mixed["allows_auto_admission"])
                self.assertEqual(snap.validate_moas(str(net), [4, 5])["status"], "ALL_INVALID")
                other = "198.51.100.0/24" if net.version == 4 else "2001:db8:1::/48"
                self.assertEqual(snap.validate_moas(other, [1, 2])["status"], "NO_ROA")
                stale = load_snapshot(path, as_of="2026-12-13T12:00:00Z")
                missing = load_snapshot(None, as_of=NOW)
                for unavailable in (stale, missing):
                    result = unavailable.validate_moas(str(net), [1, 2])
                    self.assertEqual(result["status"], "UNKNOWN")
                    self.assertEqual({r["status"] for r in result["origins"]}, {"UNKNOWN"})

    def test_all_drift_categories_dual_stack(self):
        for net in NETS:
            for origins, expected in [
                ([(40, [1]), (20, [1])], audit.DRIFT[0]),
                ([(40, [1]), (20, [2]), (0, [2])], audit.DRIFT[1]),
                ([(40, [1]), (20, [5]), (0, [5])], audit.DRIFT[2]),
                ([(40, [1]), (20, []), (0, [1])], audit.DRIFT[3]),
                ([(40, []), (20, []), (0, [])], audit.DRIFT[4]),
                ([(40, [1])], audit.DRIFT[5]),
            ]:
                with self.subTest(prefix=str(net), status=expected):
                    windows = [window(net, d, a) for d, a in origins]
                    self.assertEqual(audit.classify_drift(net, windows, META), expected)

    def test_single_change_and_overlap_are_not_confirmation(self):
        net = NETS[0]
        for windows in [
            [window(net, 40, [1]), window(net, 0, [5])],
            [window(net, 40, [1]), window(net, 20, [1]), window(net, 0, [5])],
            [window(net, 40, [1], token=1), window(net, 20, [1], token=1)],
            [window(net, 40, [1], width=20), window(net, 30, [1], width=20)],
            [window(net, 40, [1], scope="ROLLING_AGGREGATE"),
             window(net, 0, [], scope="SELECTED_ONLY")],
        ]:
            self.assertEqual(audit.classify_drift(net, windows, META), audit.INSUFFICIENT)
        self.assertEqual(audit.classify_drift(net, [window(net, 20, []), window(net, 0, [])], META),
                         audit.DRIFT[3])
        self.assertEqual(audit.classify_drift(net, [window(net, 20, []), window(net, 10, []),
                                                     window(net, 0, [])], META), audit.DRIFT[3])

    def test_covering_route_not_absent(self):
        net = NETS[0]
        broad = window(net, 0, [])
        broad["routes"] = {audit.network("192.0.0.0/16"): {1}}
        self.assertEqual(audit.observation(net, broad), ("NON_EXACT", ()))
        partial = window(net, 0, [], scope="SELECTED_ONLY")
        self.assertEqual(audit.observation(net, partial), ("UNKNOWN", ()))

    def test_static_pin_not_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            path.write_text("192.0.2.0/24 # AS1[RIR-RU],AS2[Yandex][STATIC-DIRECT]\n")
            selected, pins, _ = audit.read_selected(path)
            self.assertEqual(selected[NETS[0]], {1})
            self.assertEqual(pins[NETS[0]], {2})

    def test_report_determinism_no_removal_and_interval_union(self):
        for net in NETS:
            selected = {net: {1, 2}}
            exclusions = {net: {"registry_origin": 1, "assignment_country": "DE", "checked_on": "2026-11-13"}}
            masks = {"direct": {4: [], 6: []}, "private": {4: [], 6: []}, "hard": {4: [], 6: []}}
            masks["direct"][net.version] = [audit.interval(net)]
            panel = [{"entry_id": "sentinel", "net": net, "ranges": [audit.interval(net)]}]
            snap = load_snapshot(None, as_of=NOW)
            for windows in (
                [window(net, 40, [1]), window(net, 20, []), window(net, 0, [1])],
                [window(net, 40, [1]), window(net, 0, [5])],
            ):
                a = audit.build_report(selected, {}, selected, False, META, exclusions, windows, snap, masks, panel)
                b = audit.build_report(selected, {}, selected, False, META, exclusions, list(reversed(windows)),
                                       snap, masks, panel)
                self.assertEqual(audit.render_json(a), audit.render_json(b))
                self.assertEqual(audit.render_markdown(a), audit.render_markdown(b))
                self.assertFalse(a["proves_geolocation"])
                self.assertFalse(a["allows_auto_admission"])
                self.assertFalse(a["allows_auto_removal"])
                row = a["drift"][0]
                self.assertEqual(row["recommendation"], "KEEP_EXCLUSION")
                self.assertFalse(row["allows_auto_removal"])
                self.assertFalse(row["manual_review"])
                self.assertEqual(a["moas"][0]["category"], audit.UNKNOWN)
                self.assertEqual(a["moas"][0]["panel_ids"], ["sentinel"])
                self.assertEqual(a["moas"][0]["direct_addresses"], str(net.num_addresses))
                self.assertIn("allows_auto_admission: false", audit.render_markdown(a))
            full = audit.build_report({net: {1}}, {}, {net: {1, 5}}, True, META, exclusions, [],
                                      snap, masks, panel)
            self.assertEqual(full["moas"][0]["category"], audit.MOAS[3])
            self.assertEqual(full["moas"][0]["rpki"]["status"], "UNKNOWN")
        self.assertEqual(audit.union([(0, 3), (1, 4), (5, 8)]), [(0, 8)])

    def test_report_rov_integration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vrp.json"
            for net in NETS:
                payload = {"metadata": {"generated": NOW}, "roas": [
                    {"prefix": str(net), "asn": 1, "maxLength": net.prefixlen}
                ]}
                path.write_text(json.dumps(payload), encoding="utf-8")
                for origins, expected in [({1, 2}, "MIXED_VALID_INVALID"),
                                          ({1}, "UNKNOWN")]:
                    if len(origins) < 2:
                        continue
                    snap = load_snapshot(path, as_of=NOW)
                    result = audit.build_report({net: origins}, {}, {net: origins}, True,
                                                META, {}, [], snap, {}, [])
                    self.assertEqual(result["moas"][0]["rpki"]["status"], expected)
                    self.assertEqual(result["moas_summary"][str(net.version)]["rpki"][expected], 1)
                    self.assertFalse(result["moas"][0]["rpki"]["allows_auto_admission"])
                payload["roas"].append({"prefix": str(net), "asn": 2, "maxLength": net.prefixlen})
                path.write_text(json.dumps(payload), encoding="utf-8")
                origins = {1, 2}
                for snap, expected in [(load_snapshot(path, as_of=NOW), "ALL_VALID"),
                                       (load_snapshot(None, as_of=NOW), "UNKNOWN"),
                                       (load_snapshot(path, as_of="2026-12-13T12:00:00Z"), "UNKNOWN")]:
                    result = audit.build_report({net: origins}, {}, {net: origins}, True,
                                                META, {}, [], snap, {}, [])
                    self.assertEqual(result["moas"][0]["rpki"]["status"], expected)
                for value in (1, "192.0.2.1", "fe80::1%eth0/128"):
                    with self.assertRaises(ValueError):
                        audit.network(value)

    def test_invalid_inputs(self):
        for value in ("AS0", True, -1, 4294967296):
            with self.assertRaises(ValueError):
                audit.asn(value)
        for value in ("2026-12-11", "2026-12-11T12:00:00+05:00"):
            with self.assertRaises(ValueError):
                audit.utc(value)
        with self.assertRaises(ValueError):
            audit.read_routes([{"prefix": "192.0.2.1/24", "origins": [1]}])
        with self.assertRaises(ValueError):
            audit.read_routes([{"prefix": "192.0.2.0/24", "origins": []}])


if __name__ == "__main__":
    unittest.main()
