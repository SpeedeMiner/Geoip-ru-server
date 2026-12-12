"""Wave 7A offline failure clock and normalized freshness regressions."""
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

import v42_public_evidence_correlation as p6
import v42_review_schedule as schedule
from test_v42_public_evidence_correlation import gp, extended, vpn, ooni, auxiliary, NOW


class HoldFailureClockTests(unittest.TestCase):
    def test_first_failure_and_repeat_boundary(self):
        first = schedule.retention_failure_diagnostics({}, now=NOW, confirmed_failure=True)
        self.assertEqual(first["first_failed_at"], NOW.isoformat())
        self.assertEqual(first["hold_age_hours"], 0)
        self.assertEqual(first["hold_remaining_hours"], 48)
        previous = {**first, "checked_at": NOW.isoformat()}
        for seconds in (43200, 86400, 129600, 172799, 172800, 172801):
            for failed in (True, False):
                with self.subTest(seconds=seconds, failed=failed):
                    reference = NOW + timedelta(seconds=seconds)
                    # A wall-clock call would fail the test, regardless of the system date.
                    with patch.object(schedule, "datetime", wraps=datetime) as clock:
                        clock.now.side_effect = AssertionError("wall clock")
                        result = schedule.retention_failure_diagnostics(
                            previous, now=reference, confirmed_failure=failed)
                    self.assertEqual(result["first_failed_at"], NOW.isoformat())
                    self.assertEqual(result["hold_age_hours"], seconds / 3600)
                    self.assertEqual(result["hold_remaining_hours"], max(0, (172800 - seconds) / 3600))
                    self.assertEqual(result["hold_failure_state"],
                                     "FAILURE_WINDOW_OPEN" if seconds <= 172800 else "FAILURE_WINDOW_EXPIRED")

    def test_malformed_future_and_missing_anchor_do_not_restart(self):
        future = (NOW + timedelta(seconds=1)).isoformat()
        for raw, expected in ((None, "INVALID_HOLD_STATE"), ("bad", "INVALID_HOLD_STATE"),
                              ("2026-12-12T12:00:00", "INVALID_HOLD_STATE"),
                              (future, "CLOCK_SKEW_FUTURE_TIMESTAMP")):
            with self.subTest(raw=raw):
                result = schedule.retention_failure_diagnostics(
                    {"first_failed_at": raw, "checked_at": NOW.isoformat()},
                    now=NOW, confirmed_failure=True)
                self.assertEqual(result["first_failed_at"], raw)
                self.assertEqual(result["hold_failure_state"], expected)
                self.assertIsNone(result["hold_age_hours"])
        result = schedule.retention_failure_diagnostics(
            {"retention_state": "HOLD"}, now=NOW, confirmed_failure=True)
        self.assertEqual(result["hold_failure_state"], "INVALID_HOLD_STATE")
        self.assertIsNone(result["first_failed_at"])

    def test_no_failure_is_not_authorization_and_scope_is_independent(self):
        host = schedule.retention_failure_diagnostics({}, now=NOW, confirmed_failure=True)
        self.assertIn("first_failed_at", host)
        prefix = schedule.retention_failure_diagnostics({}, now=NOW, confirmed_failure=False)
        self.assertNotIn("first_failed_at", prefix)
        self.assertEqual(prefix["hold_failure_state"], "NO_FAILURE")
        self.assertFalse(schedule.retention_review_window(NOW.date(), now=NOW)["hold_authorized"])
        with self.assertRaises(ValueError):
            schedule.retention_failure_diagnostics({}, now=NOW.replace(tzinfo=None))


class PublicFreshnessTests(unittest.TestCase):
    def test_normalized_source_matrix_and_exact_boundary(self):
        artifacts = [gp(), extended("HTTPS"), extended("DNS_A"), extended("DNS_AAAA"),
                     vpn("vpngate"), vpn("vpnobratno"), ooni()]
        for artifact in artifacts:
            for row in p6.normalize(artifact):
                with self.subTest(source=row["source"], kind=row["measurement_type"]):
                    self.assertEqual(p6.FRESHNESS_TTL_HOURS[row["source"]], 48)
                    row["observed_at"] = (NOW - timedelta(hours=48)).isoformat()
                    row["observation_end"] = NOW.isoformat()
                    self.assertIsNone(p6.freshness_reason(row, NOW))
                    row["observed_at"] = (NOW - timedelta(hours=48, seconds=1)).isoformat()
                    self.assertEqual(p6.rejection(row, NOW), "STALE_EVIDENCE")
                    for bad in (None, "", "invalid", "2026-12-12T12:00:00",
                                (NOW + timedelta(seconds=1)).isoformat()):
                        row["observed_at"] = bad
                        self.assertEqual(p6.rejection(row, NOW), "INVALID_TIMESTAMP")
                    row["observed_at"] = NOW.isoformat()
                    row["observation_end"] = (NOW + timedelta(seconds=1)).isoformat()
                    self.assertEqual(p6.rejection(row, NOW), "INVALID_TIMESTAMP")

    def test_stale_positive_and_negative_have_no_quorum(self):
        for outcome in ("TCP_REPLY_OBSERVED", "NO_TCP_REPLY_OBSERVED"):
            with self.subTest(outcome=outcome):
                result = p6.correlate([gp(hours=49, outcome=outcome)], NOW)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["routing_verdict"], "UNKNOWN")
                self.assertEqual(result["fresh_observation_count"], 0)
                self.assertEqual(result["stale_observation_count"], 3)
                self.assertEqual(result["groups"][0]["level"], "L0")
                self.assertEqual(result["freshness_rejection_reasons"], {"STALE_EVIDENCE": 3})
        result = p6.correlate([gp(hours=48), gp("future", hours=-1)], NOW)
        self.assertEqual(result["effective_as_of"], NOW.isoformat())
        self.assertEqual(result["fresh_observation_count"], 3)
        self.assertEqual(result["invalid_timestamp_count"], 3)

    def test_auxiliary_and_unadmitted_sources_cannot_invent_freshness(self):
        result = p6.correlate([auxiliary("chebur"), auxiliary("rkn")], NOW)
        self.assertEqual(result["fresh_observation_count"], 0)
        self.assertEqual(result["invalid_timestamp_count"], 2)
        self.assertEqual(result["groups"], [])
        self.assertEqual(result["routing_verdict"], "UNKNOWN")
        for source in ("CHEBURCHECK", "RKN_TEST", "RED_ATLAS", "RIPE_ATLAS"):
            self.assertIsNone(p6.FRESHNESS_TTL_HOURS[source])
        row = {**p6.normalize(gp())[0], "source": "RED_ATLAS"}
        self.assertEqual(p6.rejection(row, NOW), "UNSUPPORTED_FRESHNESS_SOURCE")


if __name__ == "__main__":
    unittest.main()
