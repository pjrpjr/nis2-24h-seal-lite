# HANDOFF — MAINLINE-M17-NIS2-24H-SEAL

- **Branch**: `cloud/mainline-m17-nis2-24h-seal`
- **Foreman Domain**: `ambition-wilder` | **Verdict**: `PASS_VERIFIED`
- **External Receipts SHA-256**: `7b63b19d3044effd361f93b536c391253d566968d682a5ae6c4cf5f9bfb9db3b`

## Files Changed
- `adapters/eu_nis2_incident_seal/nis2_seal.py` — Added `compute_nis2_deadlines()` (exact UTC 24h/72h/+1 calendar-month with leap-year & month-end clamping), replaced rounded-float SLA checks with exact `datetime`/`timedelta` comparisons (closing sub-18s/sub-7m rounding bypasses, negative & inter-stage clock-skew, and invalid timestamp silent-pass bugs), sealed `art23_deadlines_utc` into payload, added `verify_nis2_bundle_bytes()` / `verify_nis2_bundle_file()` with duplicate-key & strict RFC 8259 JSON rejection, and added `--out-cert` / `--verify` CLI flags.
- `adapters/eu_nis2_incident_seal/__init__.py` — Exported `ART23_FINAL_REPORT_MONTHS`, `compute_nis2_deadlines`, `verify_nis2_bundle_bytes`, `verify_nis2_bundle_file`.
- `sovereign_core/cosign.py` & `sovereign_core/attest.py` — Closed 9 empirically found 1-byte tamper bypasses without altering `sovereign.cosign.v1` wire format: canonical Base64 round-trip (blocks Ed25519/TSQ padding-bit malleability), strict key allowlists, `primary.signed_at` & `rfc3161_tsa.created_at` binding to `issued_at`, `hash_algorithm`/`cert_req`/`nonce_hex`/`tsr_der_b64`/`tsa_url` verification against DER TSQ, exact lowercase hex digest checks, and counterparty backdating clock-skew rejection.
- `tests/__init__.py`, `tests/test_nis2_deadlines_and_clock_skew.py`, `tests/test_nis2_tamper_rejection.py` — Added 28 new unit/integration tests covering UTC 24h/72h/1m deadlines, DST spring-forward/fall-back/repeated-hour traps, leap years (2024/2025/2000/2100), sub-second clock skew, exhaustive 100% 1-byte bundle sweep, raw Ed25519/DER TSQ flips, Merkle/ledger tamper, and CLI `--out-cert`/`--verify`.
- `.github/workflows/ci.yml` — Added `python3 -W error::ResourceWarning -m unittest discover -s tests -v`.
- `SOTA_SCOREBOARD.json`, `HANDOFF.md` — Mission scoreboard and handoff.

## Passing Test Command
```bash
python3 -W error::ResourceWarning test_standalone.py -v && python3 -W error::ResourceWarning -m unittest discover -v
```

## Measured Results
- **Tests**: `29 / 29` PASS (`0` skipped, `0` `ResourceWarning`s) — `test_standalone.py` in `0.116s`, full suite in `18.836s`.
- **1-Byte Canonical Bundle Sweep**: `2766 / 2766` byte offsets (`XOR 0x01`) rejected (`100.0%`, `0` bypasses; `9` pre-fix bypasses closed).
- **Raw Crypto Byte Sweeps**: `128 / 128` Ed25519 signature bytes (`64` primary + `64` counterparty) and `59 / 59` RFC 3161 DER TSQ bytes (both stale and recomputed `tsq_sha256`) rejected (`0` bypasses).
- **Live CLI Verification**: `--out-cert` sealed `2766`-byte bundle in `272.61ms` (`rc=0`), `--verify` passed in `138.6ms` (`rc=0`), 1-byte disk tamper rejected (`rc=2`, `payload_sha256_mismatch`), `--fail-mode early_warning_24h_breach` blocked (`rc=2`).

## Wave+1 Follow-Up (`ambition-wilder`)
1. Add an offline RFC 3161 TSR (`TimeStampResp`) verification test fixture using an ephemeral OpenSSL TSA CA/cert chain (`ca_file=...`) to exercise the full `VERIFIED_RFC3161_TSR` codepath in CI.
2. Wire `nis2-seal --verify` into `pjrpjr/sovereign-verify-action` and sync `verify_nis2_bundle` checks into `docs/index.html` browser verifier.
