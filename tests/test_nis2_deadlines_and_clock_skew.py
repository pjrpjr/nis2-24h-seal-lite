"""UTC 24h/72h/1-month NIS2 Art. 23 deadline, DST, leap-year & clock-skew tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import tempfile
import unittest
from pathlib import Path

from adapters.eu_nis2_incident_seal import (
    build_sample_nis2_package,
    compute_nis2_deadlines,
    evaluate_nis2_package,
    seal_nis2_attestation,
    verify_nis2_bundle,
)


def _pkg_with_timeline(
    aware: str,
    early_warning: str,
    notification: str,
    final_report: str | None = None,
) -> dict:
    pkg = build_sample_nis2_package()
    pkg["art23_timeline"] = {
        "entity_aware_utc": aware,
        "early_warning_sent_utc": early_warning,
        "early_warning_includes_cross_border_check": True,
        "incident_notification_sent_utc": notification,
        "final_report_sent_utc": final_report,
    }
    return pkg


class TestNIS2DeadlineCalculation(unittest.TestCase):
    """Verify exact UTC 24h / 72h / 1-month deadline calculation."""

    def test_standard_utc_and_offset_normalization(self) -> None:
        dl = compute_nis2_deadlines(
            "2026-11-18T07:00:00+01:00",
            incident_notification_sent_utc="2026-11-20T09:00:00-05:00",
        )
        self.assertEqual(dl["entity_aware_utc"], "2026-11-18T06:00:00Z")
        self.assertEqual(dl["early_warning_24h_deadline_utc"], "2026-11-19T06:00:00Z")
        self.assertEqual(dl["incident_notification_72h_deadline_utc"], "2026-11-21T06:00:00Z")
        self.assertEqual(dl["final_report_1m_reference_utc"], "2026-11-20T14:00:00Z")
        self.assertEqual(dl["final_report_1m_deadline_utc"], "2026-12-20T14:00:00Z")

    def test_lowercase_z_minus_zero_and_datetime_objects(self) -> None:
        dl_str = compute_nis2_deadlines(
            "2026-06-10T12:30:45.125000z",
            incident_notification_sent_utc="2026-06-12T12:30:45.125000-00:00",
        )
        dt_aware = datetime(2026, 6, 10, 12, 30, 45, 125000, tzinfo=timezone.utc)
        dt_72 = datetime(2026, 6, 12, 12, 30, 45, 125000, tzinfo=timezone.utc)
        dl_dt = compute_nis2_deadlines(dt_aware, incident_notification_sent_utc=dt_72)
        self.assertEqual(dl_str, dl_dt)
        self.assertEqual(dl_str["early_warning_24h_deadline_utc"], "2026-06-11T12:30:45.125000Z")
        self.assertEqual(dl_str["incident_notification_72h_deadline_utc"], "2026-06-13T12:30:45.125000Z")
        self.assertEqual(dl_str["final_report_1m_deadline_utc"], "2026-07-12T12:30:45.125000Z")

    def test_pending_notification_anchors_1m_to_awareness(self) -> None:
        dl = compute_nis2_deadlines("2026-07-15T08:00:00Z")
        self.assertEqual(dl["final_report_1m_reference_utc"], "2026-07-15T08:00:00Z")
        self.assertEqual(dl["final_report_1m_deadline_utc"], "2026-08-15T08:00:00Z")

    def test_invalid_inputs_raise_value_error(self) -> None:
        for bad in ("", "   ", "2026-11-18", "not-a-timestamp", "2025-02-29T12:00:00Z"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    compute_nis2_deadlines(bad)
        with self.assertRaises(ValueError):
            compute_nis2_deadlines("2026-11-18T06:00:00Z", incident_notification_sent_utc="2025-02-29T12:00:00Z")


class TestNIS2DSTEdgeCases(unittest.TestCase):
    """Verify DST spring-forward, fall-back, and repeated-hour handling in UTC."""

    def test_eu_spring_forward_24h_and_72h_exact_utc(self) -> None:
        # EU DST spring-forward: 2026-03-29 02:00 CET (+01:00) -> 03:00 CEST (+02:00).
        # Aware: 2026-03-28T23:00:00+01:00 == 2026-03-28T22:00:00Z.
        # Exact 24h UTC: 2026-03-29T22:00:00Z == 2026-03-30T00:00:00+02:00 (25h local wall clock).
        # Exact 72h UTC: 2026-03-31T22:00:00Z == 2026-04-01T00:00:00+02:00.
        dl = compute_nis2_deadlines("2026-03-28T23:00:00+01:00")
        self.assertEqual(dl["entity_aware_utc"], "2026-03-28T22:00:00Z")
        self.assertEqual(dl["early_warning_24h_deadline_utc"], "2026-03-29T22:00:00Z")
        self.assertEqual(dl["incident_notification_72h_deadline_utc"], "2026-03-31T22:00:00Z")

        # Same local wall-clock next day (23:00+02:00) is only 23.0 UTC hours -> PASS.
        ev_23h = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-03-28T23:00:00+01:00",
                "2026-03-29T23:00:00+02:00",
                "2026-04-01T00:00:00+02:00",
                "2026-05-01T00:00:00+02:00",
            )
        )
        self.assertTrue(ev_23h["nis2_pass"], ev_23h["blockers"])
        self.assertEqual(ev_23h["payload"]["early_warning_hours"], 23.0)
        self.assertEqual(ev_23h["payload"]["incident_notification_hours"], 72.0)

        # Exact 24.0h UTC boundary across spring-forward -> PASS.
        ev_exact = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-03-28T23:00:00+01:00",
                "2026-03-30T00:00:00+02:00",
                "2026-04-01T00:00:00+02:00",
            )
        )
        self.assertTrue(ev_exact["nis2_pass"], ev_exact["blockers"])
        self.assertEqual(ev_exact["payload"]["early_warning_hours"], 24.0)

        # 1 second past exact 24h UTC across spring-forward -> FAIL.
        ev_late_24 = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-03-28T23:00:00+01:00",
                "2026-03-30T00:00:01+02:00",
                "2026-04-01T00:00:00+02:00",
            )
        )
        self.assertFalse(ev_late_24["nis2_pass"])
        self.assertTrue(any(b.startswith("ART23_4A_24H_SLA_BREACH:") for b in ev_late_24["blockers"]))

        # 1 second past exact 72h UTC across spring-forward -> FAIL.
        ev_late_72 = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-03-28T23:00:00+01:00",
                "2026-03-30T00:00:00+02:00",
                "2026-04-01T00:00:01+02:00",
            )
        )
        self.assertFalse(ev_late_72["nis2_pass"])
        self.assertTrue(any(b.startswith("ART23_4B_72H_SLA_BREACH:") for b in ev_late_72["blockers"]))

    def test_eu_fall_back_wall_clock_trap_and_repeated_hour(self) -> None:
        # EU DST fall-back: 2026-10-25 03:00 CEST (+02:00) -> 02:00 CET (+01:00).
        # Aware: 2026-10-24T23:00:00+02:00 == 2026-10-24T21:00:00Z.
        # Exact 24h UTC: 2026-10-25T21:00:00Z == 2026-10-25T22:00:00+01:00.
        ev_exact = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-10-24T23:00:00+02:00",
                "2026-10-25T22:00:00+01:00",
                "2026-10-27T22:00:00+01:00",
            )
        )
        self.assertTrue(ev_exact["nis2_pass"], ev_exact["blockers"])
        self.assertEqual(ev_exact["payload"]["early_warning_hours"], 24.0)
        self.assertEqual(ev_exact["payload"]["incident_notification_hours"], 72.0)

        # Same local wall-clock next day (23:00+01:00) is 25.0 UTC hours -> 24h BREACH!
        ev_trap = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-10-24T23:00:00+02:00",
                "2026-10-25T23:00:00+01:00",
                "2026-10-27T22:00:00+01:00",
            )
        )
        self.assertFalse(ev_trap["nis2_pass"])
        self.assertIn("ART23_4A_24H_SLA_BREACH:25.0h>24.0h", ev_trap["blockers"])

        # Repeated 02:30 local hour in valid chronological UTC order (+02:00 -> +01:00 = +1h).
        ev_repeat_ok = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-10-25T02:30:00+02:00",
                "2026-10-25T02:30:00+01:00",
                "2026-10-26T02:30:00+01:00",
            )
        )
        self.assertTrue(ev_repeat_ok["nis2_pass"], ev_repeat_ok["blockers"])
        self.assertEqual(ev_repeat_ok["payload"]["early_warning_hours"], 1.0)

        # Repeated 02:30 local hour inverted (+01:00 aware, +02:00 early warning = -1h UTC skew!).
        ev_repeat_skew = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-10-25T02:30:00+01:00",
                "2026-10-25T02:30:00+02:00",
                "2026-10-26T02:30:00+01:00",
            )
        )
        self.assertFalse(ev_repeat_skew["nis2_pass"])
        self.assertIn("ART23_4A_CLOCK_SKEW_NEGATIVE:-3600.000s", ev_repeat_skew["blockers"])

    def test_1month_final_report_across_dst_transitions(self) -> None:
        # Spring-forward: notif 2026-03-15T10:00:00+01:00 (09:00Z) -> 1m deadline 2026-04-15T09:00:00Z (11:00+02:00)
        ev_spring_ok = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-03-14T10:00:00+01:00",
                "2026-03-14T20:00:00+01:00",
                "2026-03-15T10:00:00+01:00",
                "2026-04-15T11:00:00+02:00",
            )
        )
        self.assertTrue(ev_spring_ok["nis2_pass"], ev_spring_ok["blockers"])

        ev_spring_late = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-03-14T10:00:00+01:00",
                "2026-03-14T20:00:00+01:00",
                "2026-03-15T10:00:00+01:00",
                "2026-04-15T11:00:01+02:00",
            )
        )
        self.assertFalse(ev_spring_late["nis2_pass"])
        self.assertTrue(any(b.startswith("ART23_4D_1MONTH_FINAL_REPORT_BREACH:") for b in ev_spring_late["blockers"]))

        # Fall-back: notif 2026-10-15T10:00:00+02:00 (08:00Z) -> 1m deadline 2026-11-15T08:00:00Z (09:00+01:00)
        ev_fall_ok = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-10-14T10:00:00+02:00",
                "2026-10-14T20:00:00+02:00",
                "2026-10-15T10:00:00+02:00",
                "2026-11-15T09:00:00+01:00",
            )
        )
        self.assertTrue(ev_fall_ok["nis2_pass"], ev_fall_ok["blockers"])

        # Same local time 10:00+01:00 is 1h late in UTC -> BREACH!
        ev_fall_late = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-10-14T10:00:00+02:00",
                "2026-10-14T20:00:00+02:00",
                "2026-10-15T10:00:00+02:00",
                "2026-11-15T10:00:00+01:00",
            )
        )
        self.assertFalse(ev_fall_late["nis2_pass"])
        self.assertTrue(any(b.startswith("ART23_4D_1MONTH_FINAL_REPORT_BREACH:") for b in ev_fall_late["blockers"]))

    def test_mixed_global_offsets_including_half_hour_zones(self) -> None:
        # All normalize to exact UTC instants:
        # aware: 2026-05-01T00:00:00Z (2026-05-01T05:30:00+05:30)
        # ew:    2026-05-02T00:00:00Z (2026-05-01T20:00:00-04:00) -> exactly 24h
        # notif: 2026-05-04T00:00:00Z (2026-05-04T09:00:00+09:00) -> exactly 72h
        # final: 2026-06-04T00:00:00Z (2026-06-03T20:30:00-03:30) -> exactly 1m
        ev = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-05-01T05:30:00+05:30",
                "2026-05-01T20:00:00-04:00",
                "2026-05-04T09:00:00+09:00",
                "2026-06-03T20:30:00-03:30",
            )
        )
        self.assertTrue(ev["nis2_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["early_warning_hours"], 24.0)
        self.assertEqual(ev["payload"]["incident_notification_hours"], 72.0)
        self.assertEqual(ev["payload"]["final_report_days"], 31.0)


class TestNIS2LeapYearAndCalendarEdgeCases(unittest.TestCase):
    """Verify leap-year Feb 29, non-leap Feb 28, century rules, and month-end clamping."""

    def test_leap_year_2024_24h_and_72h_across_feb29(self) -> None:
        dl = compute_nis2_deadlines("2024-02-28T12:00:00Z")
        self.assertEqual(dl["early_warning_24h_deadline_utc"], "2024-02-29T12:00:00Z")
        self.assertEqual(dl["incident_notification_72h_deadline_utc"], "2024-03-02T12:00:00Z")

        ev_ok = evaluate_nis2_package(
            _pkg_with_timeline(
                "2024-02-28T12:00:00Z",
                "2024-02-29T12:00:00Z",
                "2024-03-02T12:00:00Z",
                "2024-04-02T12:00:00Z",
            )
        )
        self.assertTrue(ev_ok["nis2_pass"], ev_ok["blockers"])

        # Mar 1 at 12:00 in leap year 2024 is 48h after Feb 28 12:00 -> BREACH!
        ev_skip_feb29 = evaluate_nis2_package(
            _pkg_with_timeline(
                "2024-02-28T12:00:00Z",
                "2024-03-01T12:00:00Z",
                "2024-03-02T12:00:00Z",
            )
        )
        self.assertFalse(ev_skip_feb29["nis2_pass"])
        self.assertIn("ART23_4A_24H_SLA_BREACH:48.0h>24.0h", ev_skip_feb29["blockers"])

    def test_non_leap_year_2025_24h_and_72h_across_feb28(self) -> None:
        dl = compute_nis2_deadlines("2025-02-28T12:00:00Z")
        self.assertEqual(dl["early_warning_24h_deadline_utc"], "2025-03-01T12:00:00Z")
        self.assertEqual(dl["incident_notification_72h_deadline_utc"], "2025-03-03T12:00:00Z")

        ev_ok = evaluate_nis2_package(
            _pkg_with_timeline(
                "2025-02-28T12:00:00Z",
                "2025-03-01T12:00:00Z",
                "2025-03-03T12:00:00Z",
                "2025-04-03T12:00:00Z",
            )
        )
        self.assertTrue(ev_ok["nis2_pass"], ev_ok["blockers"])

    def test_jan31_1month_clamping_leap_vs_non_leap_and_century_rules(self) -> None:
        cases = [
            ("2024-01-31T12:00:00Z", "2024-02-29T12:00:00Z"),  # leap year
            ("2025-01-31T12:00:00Z", "2025-02-28T12:00:00Z"),  # non-leap year
            ("2024-02-29T12:00:00Z", "2024-03-29T12:00:00Z"),  # leap day + 1m
            ("2000-01-31T00:00:00Z", "2000-02-29T00:00:00Z"),  # quad-century leap year
            ("2100-01-31T00:00:00Z", "2100-02-28T00:00:00Z"),  # century non-leap year
            ("2026-03-31T10:00:00Z", "2026-04-30T10:00:00Z"),  # 31->30 clamp
            ("2026-07-31T10:00:00Z", "2026-08-31T10:00:00Z"),  # 31->31 preserved
            ("2026-12-31T23:59:59Z", "2027-01-31T23:59:59Z"),  # year rollover
        ]
        for ref_iso, expected_1m in cases:
            with self.subTest(ref_iso=ref_iso):
                dl = compute_nis2_deadlines(ref_iso, incident_notification_sent_utc=ref_iso)
                self.assertEqual(dl["final_report_1m_deadline_utc"], expected_1m)

                # Exact 1-month deadline PASSES.
                ev_ok = evaluate_nis2_package(_pkg_with_timeline(ref_iso, ref_iso, ref_iso, expected_1m))
                self.assertTrue(ev_ok["nis2_pass"], f"{ref_iso}: {ev_ok['blockers']}")

                # 1 second past 1-month deadline FAILS.
                over_dt = datetime.fromisoformat(expected_1m.replace("Z", "+00:00")) + timedelta(seconds=1)
                over_iso = over_dt.isoformat().replace("+00:00", "Z")
                ev_late = evaluate_nis2_package(_pkg_with_timeline(ref_iso, ref_iso, ref_iso, over_iso))
                self.assertFalse(ev_late["nis2_pass"])
                self.assertTrue(
                    any(b.startswith("ART23_4D_1MONTH_FINAL_REPORT_BREACH:") for b in ev_late["blockers"])
                )

    def test_feb1_non_leap_28d_vs_jul15_31d_calendar_month(self) -> None:
        # Non-leap Feb 1 + 1m = Mar 1 (28 days). Filing on Mar 2 (29 days) breaches 1-month even though 29 < 30!
        ev_feb_late = evaluate_nis2_package(
            _pkg_with_timeline(
                "2025-01-31T12:00:00Z",
                "2025-02-01T00:00:00Z",
                "2025-02-01T00:00:00Z",
                "2025-03-02T00:00:00Z",
            )
        )
        self.assertFalse(ev_feb_late["nis2_pass"])
        self.assertIn("ART23_4D_1MONTH_FINAL_REPORT_BREACH:29.0d>28.0d", ev_feb_late["blockers"])

        # July 15 + 1m = Aug 15 (31 days). Filing on Aug 15 is compliant under Art. 23(4)(d)!
        ev_jul_ok = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-07-14T10:00:00Z",
                "2026-07-14T20:00:00Z",
                "2026-07-15T10:00:00Z",
                "2026-08-15T10:00:00Z",
            )
        )
        self.assertTrue(ev_jul_ok["nis2_pass"], ev_jul_ok["blockers"])
        self.assertEqual(ev_jul_ok["payload"]["final_report_days"], 31.0)

    def test_impossible_non_leap_feb29_rejected_fail_closed_in_every_stage(self) -> None:
        bad = "2025-02-29T12:00:00Z"
        stage_cases = [
            (bad, "2025-03-01T12:00:00Z", "2025-03-02T12:00:00Z", None, "ART23_INVALID_AWARENESS_TIMESTAMP"),
            ("2025-02-28T12:00:00Z", bad, "2025-03-02T12:00:00Z", None, "ART23_4A_INVALID_EARLY_WARNING_TIMESTAMP"),
            ("2025-02-28T12:00:00Z", "2025-03-01T00:00:00Z", bad, None, "ART23_4B_INVALID_NOTIFICATION_TIMESTAMP"),
            ("2025-01-31T12:00:00Z", "2025-02-01T00:00:00Z", "2025-02-02T00:00:00Z", bad, "ART23_4D_INVALID_FINAL_REPORT_TIMESTAMP"),
        ]
        for aware, ew, notif, final, expected_blocker in stage_cases:
            with self.subTest(expected_blocker=expected_blocker):
                ev = evaluate_nis2_package(_pkg_with_timeline(aware, ew, notif, final))
                self.assertFalse(ev["nis2_pass"])
                self.assertIn(expected_blocker, ev["blockers"])


class TestNIS2ClockSkewEdgeCases(unittest.TestCase):
    """Verify strict detection of sub-rounding breaches, negative skew, and causal inversion."""

    def test_sub_rounding_positive_breaches_fail_closed(self) -> None:
        # Previously, round(delta/3600, 2) masked +1us, +1s, +15s breaches as 24.0 / 72.0 / 30.0!
        base = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        for over in (timedelta(microseconds=1), timedelta(seconds=1), timedelta(seconds=15)):
            with self.subTest(stage="24h", over=over):
                ev = evaluate_nis2_package(
                    _pkg_with_timeline(
                        base.isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=24) + over).isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=48)).isoformat().replace("+00:00", "Z"),
                    )
                )
                self.assertFalse(ev["nis2_pass"])
                self.assertTrue(any(b.startswith("ART23_4A_24H_SLA_BREACH:") for b in ev["blockers"]))

            with self.subTest(stage="72h", over=over):
                ev = evaluate_nis2_package(
                    _pkg_with_timeline(
                        base.isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=12)).isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=72) + over).isoformat().replace("+00:00", "Z"),
                    )
                )
                self.assertFalse(ev["nis2_pass"])
                self.assertTrue(any(b.startswith("ART23_4B_72H_SLA_BREACH:") for b in ev["blockers"]))

        # Final report +1us, +1s, +5m (previously masked up to +7.2m by round(..., 2) == 30.0!)
        notif = datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc)
        deadline_1m = datetime(2026, 7, 2, 12, 0, 0, tzinfo=timezone.utc)
        for over in (timedelta(microseconds=1), timedelta(seconds=1), timedelta(minutes=5)):
            with self.subTest(stage="1m", over=over):
                ev = evaluate_nis2_package(
                    _pkg_with_timeline(
                        base.isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=6)).isoformat().replace("+00:00", "Z"),
                        notif.isoformat().replace("+00:00", "Z"),
                        (deadline_1m + over).isoformat().replace("+00:00", "Z"),
                    )
                )
                self.assertFalse(ev["nis2_pass"])
                self.assertTrue(any(b.startswith("ART23_4D_1MONTH_FINAL_REPORT_BREACH:") for b in ev["blockers"]))

    def test_negative_clock_skew_sub_rounding_and_large(self) -> None:
        base = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        # Early warning before awareness (-1us, -1s, -15s, -2h)
        for skew in (timedelta(microseconds=1), timedelta(seconds=1), timedelta(seconds=15), timedelta(hours=2)):
            with self.subTest(stage="24h_neg", skew=skew):
                ev = evaluate_nis2_package(
                    _pkg_with_timeline(
                        base.isoformat().replace("+00:00", "Z"),
                        (base - skew).isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=10)).isoformat().replace("+00:00", "Z"),
                    )
                )
                self.assertFalse(ev["nis2_pass"])
                self.assertTrue(any(b.startswith("ART23_4A_CLOCK_SKEW_NEGATIVE:") for b in ev["blockers"]))
                # Ensure no negative zero (-0.0) leaks into payload
                if ev["payload"]["early_warning_hours"] == 0.0:
                    self.assertEqual(str(ev["payload"]["early_warning_hours"]), "0.0")

        # Notification before awareness (-15s)
        ev_72_neg = evaluate_nis2_package(
            _pkg_with_timeline(
                base.isoformat().replace("+00:00", "Z"),
                (base + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                (base - timedelta(seconds=15)).isoformat().replace("+00:00", "Z"),
            )
        )
        self.assertFalse(ev_72_neg["nis2_pass"])
        self.assertTrue(any(b.startswith("ART23_4B_CLOCK_SKEW_NEGATIVE:") for b in ev_72_neg["blockers"]))

        # Final report before notification (-1s and -5m, previously masked by round(..., 2)!)
        for skew in (timedelta(seconds=1), timedelta(minutes=5)):
            with self.subTest(stage="1m_neg", skew=skew):
                notif = base + timedelta(hours=10)
                ev = evaluate_nis2_package(
                    _pkg_with_timeline(
                        base.isoformat().replace("+00:00", "Z"),
                        (base + timedelta(hours=4)).isoformat().replace("+00:00", "Z"),
                        notif.isoformat().replace("+00:00", "Z"),
                        (notif - skew).isoformat().replace("+00:00", "Z"),
                    )
                )
                self.assertFalse(ev["nis2_pass"])
                self.assertTrue(any(b.startswith("ART23_4D_CLOCK_SKEW_NEGATIVE:") for b in ev["blockers"]))

    def test_inter_stage_clock_skew_notification_before_early_warning(self) -> None:
        # Notification at 11:59:59Z precedes Early Warning at 12:00:00Z -> causal inversion!
        ev = evaluate_nis2_package(
            _pkg_with_timeline(
                "2026-06-01T06:00:00Z",
                "2026-06-01T12:00:00Z",
                "2026-06-01T11:59:59Z",
                "2026-06-15T12:00:00Z",
            )
        )
        self.assertFalse(ev["nis2_pass"])
        self.assertIn("ART23_4B_CLOCK_SKEW_BEFORE_EARLY_WARNING:-1.000s", ev["blockers"])

    def test_simultaneous_zero_elapsed_submission_passes(self) -> None:
        ts = "2026-06-01T06:00:00Z"
        ev = evaluate_nis2_package(_pkg_with_timeline(ts, ts, ts, ts))
        self.assertTrue(ev["nis2_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["early_warning_hours"], 0.0)
        self.assertEqual(ev["payload"]["incident_notification_hours"], 0.0)
        self.assertEqual(ev["payload"]["final_report_days"], 0.0)

    def test_bare_date_without_time_rejected(self) -> None:
        ev = evaluate_nis2_package(
            _pkg_with_timeline("2026-06-01", "2026-06-01T10:00:00Z", "2026-06-02T10:00:00Z")
        )
        self.assertFalse(ev["nis2_pass"])
        self.assertIn("ART23_INVALID_AWARENESS_TIMESTAMP", ev["blockers"])

    def test_seal_binds_exact_utc_deadlines_and_blocks_clock_skew(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            # DST spring-forward compliant package seals and verifies offline.
            ok_pkg = _pkg_with_timeline(
                "2026-03-28T23:00:00+01:00",
                "2026-03-30T00:00:00+02:00",
                "2026-04-01T00:00:00+02:00",
                "2026-05-01T00:00:00+02:00",
            )
            sealed = seal_nis2_attestation(
                ok_pkg,
                ciso_key_dir=tp / "ciso",
                responder_key_dir=tp / "resp",
                deterministic_tsq=True,
            )
            self.assertTrue(sealed["nis2_pass"])
            self.assertIsNotNone(sealed["certificate"])
            self.assertEqual(
                sealed["certificate"]["payload"]["art23_deadlines_utc"]["early_warning_24h_deadline_utc"],
                "2026-03-29T22:00:00Z",
            )
            verified, reason = verify_nis2_bundle(sealed["certificate"])
            self.assertTrue(verified, reason)

            # Negative clock-skew package fails closed (no certificate minted).
            skew_pkg = _pkg_with_timeline(
                "2026-03-28T23:00:00+01:00",
                "2026-03-28T22:59:59+01:00",
                "2026-03-29T10:00:00+02:00",
            )
            blocked = seal_nis2_attestation(
                skew_pkg,
                ciso_key_dir=tp / "ciso",
                responder_key_dir=tp / "resp",
                deterministic_tsq=True,
            )
            self.assertFalse(blocked["nis2_pass"])
            self.assertIsNone(blocked["certificate"])
            self.assertEqual(blocked["exit_code"], 2)


if __name__ == "__main__":
    unittest.main()
