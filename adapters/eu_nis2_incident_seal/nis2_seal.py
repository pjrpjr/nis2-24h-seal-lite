"""Adapter #16 (Gen-9): EU NIS2 Directive (EU) 2022/2555 Art. 23 & (EU) 2024/2690 Incident Sealer.

Zero external Python dependencies: Python 3 stdlib + OpenSSL Ed25519 / RFC 3161 TSA.
Covers:
  - Article 23(4) 3-stage mandatory CSIRT/NCA SLA clock:
    * 24h Early Warning (malicious suspicion + cross-border impact assessment)
    * 72h Incident Notification (severity, impact & IoCs)
    * 1-month (30 days) Final Report (root cause, mitigation, cross-border impact)
  - Commission Implementing Regulation (EU) 2024/2690 significant-incident quantitative trigger
    (financial loss >= EUR 500,000 or >= 5% annual turnover, or critical service outage)
  - Article 21 all 10 mandatory cybersecurity risk-management controls baseline
  - Article 20 management-body approval & personal accountability binding
  - Article 34 Entity-Tier fine exposure (Essential: EUR 10M/2%, Important: EUR 7M/1.4%)
  - IoC Merkle root + CISO/Management Body & Independent Incident Responder bilateral Ed25519 seal.
"""

from __future__ import annotations

import argparse
import calendar
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "eu_nis2_incident_seal"
SCHEMA_VERSION = "eu.nis2.2022_2555.art23_incident.v1"
PRIMARY_ROLE = "ciso_management_body"
COUNTERPARTY_ROLE = "independent_incident_responder"

ART23_EARLY_WARNING_HOURS = 24.0
ART23_NOTIFICATION_HOURS = 72.0
ART23_FINAL_REPORT_DAYS = 30.0
ART23_FINAL_REPORT_MONTHS = 1
IMPL_REG_2024_2690_LOSS_EUR = 500_000.0

ART21_REQUIRED_CONTROLS = (
    "risk_analysis_and_security_policies",
    "incident_handling",
    "business_continuity_and_backup",
    "supply_chain_security",
    "secure_acquisition_and_vuln_handling",
    "cybersecurity_effectiveness_assessment",
    "cyber_hygiene_and_training",
    "cryptography_and_encryption",
    "hr_security_and_access_control",
    "mfa_and_secured_communications",
)


def _has_timestamp_input(raw: Any) -> bool:
    if isinstance(raw, datetime):
        return True
    if raw is None:
        return False
    return bool(str(raw).strip())


def _parse_utc(raw: str | datetime | None) -> datetime | None:
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc) if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    if raw is None or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if "T" not in s and "t" not in s and " " not in s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _format_skew_seconds(seconds: float) -> str:
    if abs(seconds) < 0.001 and seconds != 0.0:
        return f"{seconds:.6f}s"
    return f"{seconds:.3f}s"


def _clean_zero(val: float) -> float:
    return 0.0 if val == 0.0 else val


def _add_calendar_months_utc(dt_utc: datetime, months: int = 1) -> datetime:
    """Add calendar months in UTC, clamping day to the target month's last day."""
    dt_utc = dt_utc.astimezone(timezone.utc)
    total_months = (dt_utc.year * 12 + (dt_utc.month - 1)) + months
    target_year, zero_based_month = divmod(total_months, 12)
    target_month = zero_based_month + 1
    max_day = calendar.monthrange(target_year, target_month)[1]
    target_day = min(dt_utc.day, max_day)
    return dt_utc.replace(year=target_year, month=target_month, day=target_day)


def compute_nis2_deadlines(
    entity_aware_utc: str | datetime,
    *,
    incident_notification_sent_utc: str | datetime | None = None,
) -> dict[str, str]:
    """Compute exact UTC ISO-8601 NIS2 Art. 23(4) 24h / 72h / 1-month deadlines.

    All timestamps are normalized to UTC before arithmetic so DST transitions never
    distort elapsed-time enforcement:
      - 24h Early Warning (Art. 23(4)(a)): entity_aware_utc + 24 hours UTC
      - 72h Incident Notification (Art. 23(4)(b)): entity_aware_utc + 72 hours UTC
      - 1-Month Final Report (Art. 23(4)(d)): +1 calendar month UTC from
        incident_notification_sent_utc (or entity_aware_utc when pending), clamping
        month-end days to the target month's last day (leap-year aware).
    """
    t_aware = _parse_utc(entity_aware_utc)
    if t_aware is None:
        raise ValueError("Invalid entity_aware_utc timestamp")

    t_72: datetime | None = None
    if _has_timestamp_input(incident_notification_sent_utc):
        t_72 = _parse_utc(incident_notification_sent_utc)
        if t_72 is None:
            raise ValueError("Invalid incident_notification_sent_utc timestamp")

    deadline_24h = t_aware + timedelta(hours=ART23_EARLY_WARNING_HOURS)
    deadline_72h = t_aware + timedelta(hours=ART23_NOTIFICATION_HOURS)
    ref_final = t_72 if t_72 is not None else t_aware
    deadline_1m = _add_calendar_months_utc(ref_final, ART23_FINAL_REPORT_MONTHS)
    return {
        "entity_aware_utc": _format_utc(t_aware),
        "early_warning_24h_deadline_utc": _format_utc(deadline_24h),
        "incident_notification_72h_deadline_utc": _format_utc(deadline_72h),
        "final_report_1m_reference_utc": _format_utc(ref_final),
        "final_report_1m_deadline_utc": _format_utc(deadline_1m),
    }


def evaluate_nis2_package(package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate EU NIS2 Art. 20/21/23 & Impl. Reg. (EU) 2024/2690 compliance."""
    blockers: list[str] = []
    warnings: list[str] = []

    incident_id = str(package.get("incident_id") or "NIS2-INC").strip()
    entity_name = str(package.get("entity_name") or "").strip()
    member_state = str(package.get("member_state_iso") or "DE").strip().upper()[:2]
    entity_tier = str(package.get("entity_tier") or "ESSENTIAL").strip().upper()
    if entity_tier not in ("ESSENTIAL", "IMPORTANT"):
        blockers.append(f"INVALID_NIS2_ENTITY_TIER:{entity_tier!r}")
    max_fine_eur = 10_000_000 if entity_tier == "ESSENTIAL" else 7_000_000
    max_turnover_pct = 2.0 if entity_tier == "ESSENTIAL" else 1.4

    # Article 20 management body sign-off
    mgmt = package.get("art20_management_body") or {}
    if not bool(mgmt.get("trained_and_approved")) or not str(mgmt.get("signatory_name") or "").strip():
        blockers.append("ART20_MANAGEMENT_BODY_SIGN_OFF_MISSING")

    # Implementing Regulation (EU) 2024/2690 significant incident criteria
    impact = package.get("impact_assessment") or {}
    est_loss_eur = float(impact.get("estimated_financial_loss_eur", 0.0) or 0.0)
    turnover_pct_loss = float(impact.get("estimated_turnover_loss_pct", 0.0) or 0.0)
    outage_hours = float(impact.get("service_unavailable_hours", 0.0) or 0.0)
    data_exfil = bool(impact.get("data_exfiltration_suspected", False))
    is_significant = (
        est_loss_eur >= IMPL_REG_2024_2690_LOSS_EUR
        or turnover_pct_loss >= 5.0
        or outage_hours >= 1.0
        or data_exfil
        or bool(impact.get("declared_significant", False))
    )

    # Article 23(4) 24h / 72h / 1-month CSIRT/NCA SLA verification
    tl = package.get("art23_timeline") or {}
    raw_aware = tl.get("entity_aware_utc")
    raw_24 = tl.get("early_warning_sent_utc")
    raw_72 = tl.get("incident_notification_sent_utc")
    raw_final = tl.get("final_report_sent_utc")

    has_aware = _has_timestamp_input(raw_aware)
    has_24 = _has_timestamp_input(raw_24)
    has_72 = _has_timestamp_input(raw_72)
    has_final = _has_timestamp_input(raw_final)

    t_aware = _parse_utc(raw_aware)
    t_24 = _parse_utc(raw_24)
    t_72 = _parse_utc(raw_72)
    t_final = _parse_utc(raw_final)

    ew_hours = None
    notif_hours = None
    final_days = None
    deadlines_utc = (
        compute_nis2_deadlines(t_aware, incident_notification_sent_utc=t_72)
        if t_aware is not None
        else None
    )

    if is_significant:
        if t_aware is None:
            blockers.append(
                "ART23_INVALID_AWARENESS_TIMESTAMP" if has_aware else "ART23_MISSING_AWARENESS_TIMESTAMP"
            )
        else:
            deadline_24h = t_aware + timedelta(hours=ART23_EARLY_WARNING_HOURS)
            deadline_72h = t_aware + timedelta(hours=ART23_NOTIFICATION_HOURS)

            if t_24 is None:
                blockers.append(
                    "ART23_4A_INVALID_EARLY_WARNING_TIMESTAMP"
                    if has_24
                    else "ART23_4A_MISSING_24H_EARLY_WARNING"
                )
            else:
                ew_seconds = (t_24 - t_aware).total_seconds()
                ew_hours = _clean_zero(round(ew_seconds / 3600.0, 2))
                if t_24 < t_aware:
                    blockers.append(f"ART23_4A_CLOCK_SKEW_NEGATIVE:{_format_skew_seconds(ew_seconds)}")
                elif t_24 > deadline_24h:
                    disp = f"{ew_hours}" if ew_hours > ART23_EARLY_WARNING_HOURS else f"{ew_seconds / 3600.0:.6f}"
                    blockers.append(f"ART23_4A_24H_SLA_BREACH:{disp}h>24.0h")
            if not bool(tl.get("early_warning_includes_cross_border_check")):
                blockers.append("ART23_4A_MISSING_CROSS_BORDER_ASSESSMENT")

            if t_72 is None:
                blockers.append(
                    "ART23_4B_INVALID_NOTIFICATION_TIMESTAMP"
                    if has_72
                    else "ART23_4B_MISSING_72H_NOTIFICATION"
                )
            else:
                notif_seconds = (t_72 - t_aware).total_seconds()
                notif_hours = _clean_zero(round(notif_seconds / 3600.0, 2))
                if t_72 < t_aware:
                    blockers.append(f"ART23_4B_CLOCK_SKEW_NEGATIVE:{_format_skew_seconds(notif_seconds)}")
                else:
                    if t_24 is not None and t_72 < t_24:
                        skew_sec = (t_72 - t_24).total_seconds()
                        blockers.append(
                            f"ART23_4B_CLOCK_SKEW_BEFORE_EARLY_WARNING:{_format_skew_seconds(skew_sec)}"
                        )
                    if t_72 > deadline_72h:
                        disp = (
                            f"{notif_hours}"
                            if notif_hours > ART23_NOTIFICATION_HOURS
                            else f"{notif_seconds / 3600.0:.6f}"
                        )
                        blockers.append(f"ART23_4B_72H_SLA_BREACH:{disp}h>72.0h")

            if has_final and t_final is None:
                blockers.append("ART23_4D_INVALID_FINAL_REPORT_TIMESTAMP")
            elif t_final is not None:
                ref_start = t_72 or t_aware
                deadline_1m = _add_calendar_months_utc(ref_start, ART23_FINAL_REPORT_MONTHS)
                final_seconds = (t_final - ref_start).total_seconds()
                final_days = _clean_zero(round(final_seconds / 86400.0, 2))
                if t_final < ref_start:
                    blockers.append(f"ART23_4D_CLOCK_SKEW_NEGATIVE:{_format_skew_seconds(final_seconds)}")
                elif t_final > deadline_1m:
                    limit_days = round((deadline_1m - ref_start).total_seconds() / 86400.0, 2)
                    disp = f"{final_days}" if final_days > limit_days else f"{final_seconds / 86400.0:.6f}"
                    blockers.append(f"ART23_4D_1MONTH_FINAL_REPORT_BREACH:{disp}d>{limit_days}d")
            else:
                warnings.append("ART23_4D_FINAL_REPORT_PENDING_WITHIN_1_MONTH")

    # Article 21 10 mandatory cybersecurity risk-management controls
    controls = package.get("art21_controls") or {}
    verified_controls = 0
    for ctrl in ART21_REQUIRED_CONTROLS:
        if bool(controls.get(ctrl)):
            verified_controls += 1
        else:
            blockers.append(f"ART21_2_MISSING_CONTROL:{ctrl}")

    # Indicators of Compromise (IoCs) Merkle root
    iocs: Sequence[Mapping[str, Any]] = package.get("indicators_of_compromise") or []
    ioc_leaves = [
        (f"ioc:{i}:{ioc.get('type', 'raw')}", sha256_hex(canonical_json(dict(ioc))))
        for i, ioc in enumerate(iocs)
    ]
    if is_significant and not iocs:
        warnings.append("ART23_4B_NO_IOCS_ATTACHED")
    ioc_merkle_root = merkle_root_hex(ioc_leaves)

    nis2_pass = len(blockers) == 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "Directive (EU) 2022/2555 (NIS2) & Implementing Regulation (EU) 2024/2690",
        "incident_id": incident_id,
        "entity_name": entity_name,
        "member_state_iso": member_state,
        "entity_tier": entity_tier,
        "is_significant_incident": is_significant,
        "early_warning_hours": ew_hours,
        "incident_notification_hours": notif_hours,
        "final_report_days": final_days,
        "art23_deadlines_utc": deadlines_utc,
        "art21_controls_verified_cnt": verified_controls,
        "art21_controls_required_cnt": len(ART21_REQUIRED_CONTROLS),
        "ioc_count": len(iocs),
        "ioc_merkle_root": ioc_merkle_root,
        "art34_max_fine_eur": max_fine_eur,
        "art34_max_turnover_pct": max_turnover_pct,
        "retention_years": 5,
        "nis2_pass": nis2_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"nis2:{incident_id}|ms:{member_state}|tier:{entity_tier}",
        "nis2_pass": nis2_pass,
        "verdict": "PASS_EU_NIS2_ART23_SEALED" if nis2_pass else "BLOCK_EU_NIS2_NONCOMPLIANT",
        "exit_code": 0 if nis2_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "payload": payload,
    }


def seal_nis2_attestation(
    package: Mapping[str, Any],
    *,
    ciso_key_dir: Path = DEFAULT_KEY_DIR / "nis2_ciso",
    responder_key_dir: Path = DEFAULT_KEY_DIR / "nis2_responder",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate EU NIS2 incident package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_nis2_package(package)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None
    if ev["nis2_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=ciso_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=responder_key_dir,
            nonce=nonce or f"NIS2-{ev['payload']['incident_id']}",
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "ioc_merkle_root": ev["payload"]["ioc_merkle_root"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="EU NIS2 (EU) 2022/2555 Art. 23 Incident & Art. 21 Readiness Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Entity Tier", p["entity_tier"]),
            ("24h Warning", f"{p['early_warning_hours']}h"),
            ("72h Notif", f"{p['incident_notification_hours']}h"),
            ("Art. 21 Controls", f"{p['art21_controls_verified_cnt']}/10"),
        ],
        sections=[
            (
                "Cryptographic & Statutory Bindings",
                f"- IoC Merkle Root (`{p['ioc_count']}` IoCs): `{p['ioc_merkle_root']}`\n"
                f"- Art. 34 Fine Exposure Shielded: Up to EUR {p['art34_max_fine_eur']:,} or {p['art34_max_turnover_pct']}% global turnover",
            ),
            (
                "Blockers",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — Art. 20, Art. 21 & Art. 23 CSIRT/NCA SLA gates satisfied.",
            ),
        ],
        badge_text="EU NIS2 (EU) 2022/2555 · ART. 23 24H/72H · DUAL-KEY ED25519",
        status_tone="ok" if ev["nis2_pass"] else "fail",
    )
    return {
        "nis2_pass": ev["nis2_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def _loads_strict_json(text: str) -> Any:
    """Parse strict RFC 8259 JSON, rejecting duplicate object keys and NaN/Infinity."""

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate_json_key:{k}")
            obj[k] = v
        return obj

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"invalid_json_constant:{token}")

    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_constant,
    )


def verify_nis2_bundle(cert: Mapping[str, Any], *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify bilateral CISO/Management Body + Independent Incident Responder bundle."""
    if not isinstance(cert, Mapping):
        return False, "invalid_nis2_bundle_type"
    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason
    if cert.get("adapter") != ADAPTER_NAME:
        return False, "invalid_nis2_adapter"
    payload = cert.get("payload")
    if not isinstance(payload, Mapping):
        return False, "invalid_nis2_payload_state"
    if payload.get("schema_version") != SCHEMA_VERSION or payload.get("nis2_pass") is not True:
        return False, "invalid_nis2_payload_state"
    return True, reason


def verify_nis2_bundle_bytes(
    raw_bytes: bytes | bytearray,
    *,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Verify a serialized UTF-8 JSON NIS2 forensic bundle from raw bytes."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        return False, "invalid_bundle_bytes_type"
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError:
        return False, "invalid_utf8_bundle"
    try:
        parsed = _loads_strict_json(text)
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith(("duplicate_json_key:", "invalid_json_constant:")):
            return False, msg
        return False, "invalid_json_bundle"
    if not isinstance(parsed, Mapping):
        return False, "invalid_nis2_bundle_type"
    return verify_nis2_bundle(parsed, ca_file=ca_file)


def verify_nis2_bundle_file(
    bundle_path: Path | str,
    *,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Verify a serialized NIS2 forensic bundle JSON file from disk."""
    path = Path(bundle_path)
    if not path.is_file():
        return False, "bundle_file_not_found"
    return verify_nis2_bundle_bytes(path.read_bytes(), ca_file=ca_file)


def build_sample_nis2_package(*, fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic EU NIS2 Essential Entity significant incident filing package."""
    pkg: dict[str, Any] = {
        "incident_id": "BSI-DE-2026-4418",
        "entity_name": "EuroCloud Infrastructure AG",
        "member_state_iso": "DE",
        "entity_tier": "ESSENTIAL",
        "art20_management_body": {
            "trained_and_approved": True,
            "signatory_name": "Markus Richter, Chief Information Security Officer & Managing Director",
        },
        "impact_assessment": {
            "estimated_financial_loss_eur": 780000.0,
            "estimated_turnover_loss_pct": 1.2,
            "service_unavailable_hours": 2.5,
            "data_exfiltration_suspected": True,
            "declared_significant": True,
        },
        "art23_timeline": {
            "entity_aware_utc": "2026-11-18T06:00:00Z",
            "early_warning_sent_utc": "2026-11-18T19:30:00Z",
            "early_warning_includes_cross_border_check": True,
            "incident_notification_sent_utc": "2026-11-20T14:00:00Z",
            "final_report_sent_utc": "2026-12-04T12:00:00Z",
        },
        "art21_controls": {c: True for c in ART21_REQUIRED_CONTROLS},
        "indicators_of_compromise": [
            {"type": "sha256", "value": sha256_hex(b"sample-webshell-payload")},
            {"type": "ipv4", "value": "198.51.100.42"},
        ],
    }
    if fail_mode == "early_warning_24h_breach":
        pkg["art23_timeline"]["early_warning_sent_utc"] = "2026-11-19T12:00:00Z"  # 30h > 24h!
    elif fail_mode == "missing_art21_mfa":
        pkg["art21_controls"]["mfa_and_secured_communications"] = False
    elif fail_mode == "missing_art20_mgmt":
        pkg["art20_management_body"]["trained_and_approved"] = False
    elif fail_mode == "final_report_overdue":
        pkg["art23_timeline"]["final_report_sent_utc"] = "2027-01-10T12:00:00Z"
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EU NIS2 Art. 23 Incident & Art. 21 Sealer")
    parser.add_argument("--input", type=Path, help="Path to NIS2 JSON package (omit for built-in demo)")
    parser.add_argument("--fail-mode", default=None)
    parser.add_argument("--out-cert", type=Path, default=None, help="Write canonical sealed certificate JSON to path")
    parser.add_argument("--verify", type=Path, default=None, help="Verify a sealed NIS2 bundle JSON file offline")
    parser.add_argument("--ciso-key-dir", type=Path, default=None, help="Override CISO Ed25519 key directory")
    parser.add_argument("--responder-key-dir", type=Path, default=None, help="Override responder Ed25519 key directory")
    args = parser.parse_args(argv)

    if args.verify is not None:
        ok, reason = verify_nis2_bundle_file(args.verify)
        print(json.dumps({"verified": ok, "reason": reason}, indent=2))
        return 0 if ok else 2

    pkg = json.loads(args.input.read_text(encoding="utf-8")) if args.input else build_sample_nis2_package(fail_mode=args.fail_mode)
    seal_kwargs: dict[str, Any] = {"deterministic_tsq": True}
    if args.ciso_key_dir is not None:
        seal_kwargs["ciso_key_dir"] = args.ciso_key_dir
    if args.responder_key_dir is not None:
        seal_kwargs["responder_key_dir"] = args.responder_key_dir
    res = seal_nis2_attestation(pkg, **seal_kwargs)
    if args.out_cert is not None and res["certificate"] is not None:
        args.out_cert.parent.mkdir(parents=True, exist_ok=True)
        args.out_cert.write_bytes(canonical_json(res["certificate"]))
    print(json.dumps({"verdict": res["verdict"], "nis2_pass": res["nis2_pass"], "payload": res["evaluation"]["payload"]}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
