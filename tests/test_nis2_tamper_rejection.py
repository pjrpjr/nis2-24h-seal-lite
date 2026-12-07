"""1-byte forensic bundle tamper-rejection tests for EU NIS2 bilateral Ed25519 + RFC 3161 seals."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from adapters.eu_nis2_incident_seal import (
    ADAPTER_NAME,
    build_sample_nis2_package,
    seal_nis2_attestation,
    verify_nis2_bundle,
    verify_nis2_bundle_bytes,
    verify_nis2_bundle_file,
)
from sovereign_core.attest import canonical_json, sha256_hex, sign_attestation, verify_attestation
from sovereign_core.cosign import (
    _counterparty_envelope_bytes,
    cosign_attestation,
    ensure_named_ed25519_keypair,
    sign_bytes_ed25519,
    verify_ledger_chain,
)

_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _flip_b64_padding_bit(b64_str: str) -> str:
    """Mutate an unused trailing base64 padding bit (1-byte string tamper that decodes identically)."""
    pad = len(b64_str) - len(b64_str.rstrip("="))
    if pad == 0:
        raise ValueError("Base64 string has no padding bits")
    pos = len(b64_str) - pad - 1
    idx = _B64_ALPHABET.index(b64_str[pos])
    return b64_str[:pos] + _B64_ALPHABET[idx ^ 1] + b64_str[pos + 1 :]


class TestNIS2OneByteForensicTamperRejection(unittest.TestCase):
    """Verify fail-closed rejection of any 1-byte tamper across the entire forensic bundle."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tp = Path(self._td.name)
        self.ciso_dir = self.tp / "ciso"
        self.resp_dir = self.tp / "resp"
        self.ledger_path = self.tp / "forensic_ledger.jsonl"
        self.sample_pkg = build_sample_nis2_package()
        self.res = seal_nis2_attestation(
            self.sample_pkg,
            ciso_key_dir=self.ciso_dir,
            responder_key_dir=self.resp_dir,
            ledger_path=self.ledger_path,
            deterministic_tsq=True,
        )
        self.assertTrue(self.res["nis2_pass"])
        self.cert = self.res["certificate"]
        self.raw_bundle = canonical_json(self.cert)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_exhaustive_every_single_byte_flip_in_canonical_bundle_rejected(self) -> None:
        """Flip 1 bit (XOR 0x01) at EVERY byte offset 0..N-1 of the canonical serialized bundle."""
        ok_baseline, reason_baseline = verify_nis2_bundle_bytes(self.raw_bundle)
        self.assertTrue(ok_baseline, reason_baseline)

        bypasses: list[tuple[int, bytes]] = []
        for offset in range(len(self.raw_bundle)):
            mutated = bytearray(self.raw_bundle)
            mutated[offset] ^= 0x01
            ok, _ = verify_nis2_bundle_bytes(bytes(mutated))
            if ok:
                bypasses.append((offset, self.raw_bundle[max(0, offset - 16) : offset + 16]))

        self.assertEqual(
            bypasses,
            [],
            f"1-byte bundle tamper bypass detected at {len(bypasses)} offset(s): {bypasses[:5]}",
        )

    def test_raw_bytes_high_bit_truncation_and_trailing_byte_rejected(self) -> None:
        # Non-UTF-8 high-bit flip at start, middle, and end.
        for offset in (0, len(self.raw_bundle) // 2, len(self.raw_bundle) - 1):
            mutated = bytearray(self.raw_bundle)
            mutated[offset] ^= 0x80
            ok, reason = verify_nis2_bundle_bytes(bytes(mutated))
            self.assertFalse(ok)
            self.assertEqual(reason, "invalid_utf8_bundle")

        # Drop 1 byte from end / beginning.
        ok_trunc_end, _ = verify_nis2_bundle_bytes(self.raw_bundle[:-1])
        ok_trunc_start, _ = verify_nis2_bundle_bytes(self.raw_bundle[1:])
        self.assertFalse(ok_trunc_end)
        self.assertFalse(ok_trunc_start)

        # Append 1 trailing non-whitespace byte.
        ok_append, reason_append = verify_nis2_bundle_bytes(self.raw_bundle + b"!")
        self.assertFalse(ok_append)
        self.assertEqual(reason_append, "invalid_json_bundle")

    def test_every_byte_of_raw_ed25519_signatures_rejected(self) -> None:
        """Flip 1 bit in EVERY byte (0..63) of both raw 64-byte Ed25519 signatures."""
        for role_key, expected_reason in (
            ("primary", "primary_ed25519_signature_invalid"),
            ("counterparty", "counterparty_ed25519_signature_invalid"),
        ):
            sig_bytes = base64.b64decode(self.cert[role_key]["signature_b64"])
            self.assertEqual(len(sig_bytes), 64)
            for idx in range(64):
                tampered_sig = bytearray(sig_bytes)
                tampered_sig[idx] ^= 0x01
                mutated = copy.deepcopy(self.cert)
                mutated[role_key]["signature_b64"] = base64.b64encode(bytes(tampered_sig)).decode("ascii")
                ok, reason = verify_nis2_bundle(mutated)
                self.assertFalse(ok, f"{role_key} signature byte {idx} was not rejected")
                self.assertEqual(reason, expected_reason)

    def test_every_byte_of_raw_rfc3161_tsq_der_rejected(self) -> None:
        """Flip 1 bit in EVERY byte of the raw ASN.1 DER RFC 3161 TimeStampReq."""
        tsq_bytes = base64.b64decode(self.cert["rfc3161_tsa"]["tsq_der_b64"])
        self.assertGreater(len(tsq_bytes), 32)
        for idx in range(len(tsq_bytes)):
            tampered_tsq = bytearray(tsq_bytes)
            tampered_tsq[idx] ^= 0x01
            mutated = copy.deepcopy(self.cert)
            mutated["rfc3161_tsa"]["tsq_der_b64"] = base64.b64encode(bytes(tampered_tsq)).decode("ascii")
            ok, reason = verify_nis2_bundle(mutated)
            self.assertFalse(ok, f"TSQ DER byte {idx} was not rejected")
            self.assertEqual(reason, "rfc3161_tsq_sha256_mismatch")

            # Even if attacker recomputes tsq_sha256 to match mutated DER,
            # OpenSSL TSQ / imprint check OR primary envelope binding rejects it.
            mutated["rfc3161_tsa"]["tsq_sha256"] = sha256_hex(bytes(tampered_tsq))
            ok2, _ = verify_nis2_bundle(mutated)
            self.assertFalse(ok2, f"TSQ DER byte {idx} with recomputed tsq_sha256 was not rejected")

    def test_non_canonical_base64_padding_bit_malleability_rejected(self) -> None:
        # Counterparty Ed25519 signature trailing padding bit flip
        m_cp = copy.deepcopy(self.cert)
        m_cp["counterparty"]["signature_b64"] = _flip_b64_padding_bit(m_cp["counterparty"]["signature_b64"])
        ok_cp, reason_cp = verify_nis2_bundle(m_cp)
        self.assertFalse(ok_cp)
        self.assertEqual(reason_cp, "counterparty_non_canonical_signature_base64")

        # Primary Ed25519 signature trailing padding bit flip
        m_p = copy.deepcopy(self.cert)
        m_p["primary"]["signature_b64"] = _flip_b64_padding_bit(m_p["primary"]["signature_b64"])
        ok_p, reason_p = verify_nis2_bundle(m_p)
        self.assertFalse(ok_p)
        self.assertEqual(reason_p, "primary_non_canonical_signature_base64")

        # RFC 3161 TSQ base64 trailing padding bit flip
        m_tsq = copy.deepcopy(self.cert)
        m_tsq["rfc3161_tsa"]["tsq_der_b64"] = _flip_b64_padding_bit(m_tsq["rfc3161_tsa"]["tsq_der_b64"])
        ok_tsq, reason_tsq = verify_nis2_bundle(m_tsq)
        self.assertFalse(ok_tsq)
        self.assertEqual(reason_tsq, "rfc3161_non_canonical_tsq_base64")

        # Single-key sovereign.attest.v1 padding bit flip
        single_cert = sign_attestation(ADAPTER_NAME, "subj", {"ok": True}, key_dir=self.tp / "single")
        self.assertTrue(verify_attestation(single_cert)[0])
        single_mut = copy.deepcopy(single_cert)
        single_mut["signature_b64"] = _flip_b64_padding_bit(single_mut["signature_b64"])
        ok_s, reason_s = verify_attestation(single_mut)
        self.assertFalse(ok_s)
        self.assertEqual(reason_s, "non_canonical_signature_base64")

    def test_targeted_rfc3161_metadata_and_nonce_tamper_rejected(self) -> None:
        # Seal a non-deterministic TSQ (includes random 64-bit nonce_hex) to verify nonce binding too.
        nd_res = seal_nis2_attestation(
            self.sample_pkg,
            ciso_key_dir=self.ciso_dir,
            responder_key_dir=self.resp_dir,
            deterministic_tsq=False,
        )
        nd_cert = nd_res["certificate"]
        self.assertTrue(verify_nis2_bundle(nd_cert)[0])
        self.assertIsNotNone(nd_cert["rfc3161_tsa"]["nonce_hex"])

        # Flip 1 byte in nonce_hex
        m_nonce = copy.deepcopy(nd_cert)
        nh = m_nonce["rfc3161_tsa"]["nonce_hex"]
        m_nonce["rfc3161_tsa"]["nonce_hex"] = nh[:-1] + ("0" if nh[-1] != "0" else "1")
        ok_n, reason_n = verify_nis2_bundle(m_nonce)
        self.assertFalse(ok_n)
        self.assertEqual(reason_n, "rfc3161_nonce_mismatch")

        # Flip cert_req bool
        m_cr = copy.deepcopy(self.cert)
        m_cr["rfc3161_tsa"]["cert_req"] = False
        self.assertEqual(verify_nis2_bundle(m_cr), (False, "rfc3161_cert_req_mismatch"))

        # Mutate hash_algorithm
        m_alg = copy.deepcopy(self.cert)
        m_alg["rfc3161_tsa"]["hash_algorithm"] = "SHA256"
        self.assertEqual(verify_nis2_bundle(m_alg), (False, "rfc3161_hash_algorithm_mismatch"))

        # 1-byte hex case flip on message_imprint_sha256
        m_hex = copy.deepcopy(self.cert)
        imp = m_hex["rfc3161_tsa"]["message_imprint_sha256"]
        for i, ch in enumerate(imp):
            if ch.isalpha():
                m_hex["rfc3161_tsa"]["message_imprint_sha256"] = imp[:i] + ch.upper() + imp[i + 1 :]
                break
        self.assertEqual(verify_nis2_bundle(m_hex), (False, "rfc3161_digest_mismatch"))

        # Inject bogus tsr_der_b64 or tsa_url without TSR
        m_tsr = copy.deepcopy(self.cert)
        m_tsr["rfc3161_tsa"]["tsr_der_b64"] = base64.b64encode(b"not-a-valid-der-tsr").decode("ascii")
        self.assertEqual(verify_nis2_bundle(m_tsr), (False, "rfc3161_openssl_tsr_invalid"))

        m_url = copy.deepcopy(self.cert)
        m_url["rfc3161_tsa"]["tsa_url"] = "https://attacker.example/tsa"
        self.assertEqual(verify_nis2_bundle(m_url), (False, "rfc3161_unexpected_tsa_url_without_tsr"))

        # Mutate created_at by 1 second
        m_cat = copy.deepcopy(self.cert)
        m_cat["rfc3161_tsa"]["created_at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(verify_nis2_bundle(m_cat), (False, "rfc3161_created_at_mismatch"))

    def test_structural_smuggling_role_swap_and_backdated_countersign_rejected(self) -> None:
        # Duplicate JSON key smuggling
        dup_bytes = self.raw_bundle[:-1] + b',"status":"BILATERAL_COSIGNED"}'
        ok_dup, reason_dup = verify_nis2_bundle_bytes(dup_bytes)
        self.assertFalse(ok_dup)
        self.assertEqual(reason_dup, "duplicate_json_key:status")

        # Unexpected injected metadata field
        m_extra = copy.deepcopy(self.cert)
        m_extra["unsigned_note"] = "injected"
        self.assertEqual(verify_nis2_bundle(m_extra), (False, "unexpected_field:unsigned_note"))

        # Primary signed_at tamper
        m_psa = copy.deepcopy(self.cert)
        m_psa["primary"]["signed_at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(verify_nis2_bundle(m_psa), (False, "primary_signed_at_mismatch"))

        # Downgrade status to PENDING_COUNTERSIGN
        m_stat = copy.deepcopy(self.cert)
        m_stat["status"] = "PENDING_COUNTERSIGN"
        self.assertEqual(verify_nis2_bundle(m_stat), (False, "not_bilateral_cosigned"))

        # Same-key self-cosign forgery (even if attacker holds primary key and signs counterparty)
        m_self = copy.deepcopy(self.cert)
        p_priv, p_pub, p_fp = ensure_named_ed25519_keypair(self.ciso_dir, "ciso_management_body")
        m_self["counterparty"]["key_fingerprint"] = p_fp
        m_self["counterparty"]["pub_key_pem"] = p_pub.read_text(encoding="utf-8")
        cp_env = _counterparty_envelope_bytes(m_self)
        m_self["counterparty"]["envelope_sha256"] = sha256_hex(cp_env)
        m_self["counterparty"]["signature_b64"] = sign_bytes_ed25519(cp_env, p_priv)
        self.assertEqual(verify_nis2_bundle(m_self), (False, "same_key_self_cosign_forbidden"))

        # Backdated counterparty signed_at (< primary.signed_at) even with valid counterparty key!
        m_back = copy.deepcopy(self.cert)
        cp_priv, _, _ = ensure_named_ed25519_keypair(self.resp_dir, "independent_incident_responder")
        m_back["counterparty"]["signed_at"] = "2020-01-01T00:00:00Z"
        cp_env_back = _counterparty_envelope_bytes(m_back)
        m_back["counterparty"]["envelope_sha256"] = sha256_hex(cp_env_back)
        m_back["counterparty"]["signature_b64"] = sign_bytes_ed25519(cp_env_back, cp_priv)
        self.assertEqual(verify_nis2_bundle(m_back), (False, "counterparty_signed_at_clock_skew"))

        # Cross-adapter replay (valid bilateral cert for a different adapter name)
        other_cert = cosign_attestation(
            "other_adapter",
            "subj",
            self.cert["payload"],
            primary_role="ciso_management_body",
            primary_key_dir=self.ciso_dir,
            counterparty_role="independent_incident_responder",
            counterparty_key_dir=self.resp_dir,
            deterministic_tsq=True,
        )
        self.assertEqual(verify_nis2_bundle(other_cert), (False, "invalid_nis2_adapter"))

    def test_ioc_merkle_root_and_chained_ledger_one_byte_tamper_rejected(self) -> None:
        # 1-byte mutation in an IoC alters the Merkle root and fails verification against sealed cert.
        pkg_mut = copy.deepcopy(self.sample_pkg)
        pkg_mut["indicators_of_compromise"][1]["value"] = "198.51.100.43"  # last digit .42 -> .43
        res_mut = seal_nis2_attestation(
            pkg_mut,
            ciso_key_dir=self.ciso_dir,
            responder_key_dir=self.resp_dir,
            ledger_path=self.ledger_path,
            deterministic_tsq=True,
        )
        self.assertNotEqual(
            self.cert["payload"]["ioc_merkle_root"],
            res_mut["certificate"]["payload"]["ioc_merkle_root"],
        )

        # Ledger currently has 2 valid hash-chained entries.
        ok_chain, reason_chain, count = verify_ledger_chain(self.ledger_path)
        self.assertTrue(ok_chain, reason_chain)
        self.assertEqual(count, 2)

        # Flip 1 byte in genesis ledger line (payload_sha256 hex char) -> chain rejected!
        orig_lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        line0 = bytearray(orig_lines[0].encode("utf-8"))
        target_pos = orig_lines[0].index(self.cert["payload_sha256"])
        line0[target_pos] = ord("f") if line0[target_pos] != ord("f") else ord("0")
        tampered_ledger = self.tp / "tampered_ledger.jsonl"
        tampered_ledger.write_text(line0.decode("utf-8") + "\n" + orig_lines[1] + "\n", encoding="utf-8")
        ok_bad, reason_bad, _ = verify_ledger_chain(tampered_ledger)
        self.assertFalse(ok_bad)
        self.assertEqual(reason_bad, "entry_hash_mismatch_line:1")

    def test_cli_seal_out_cert_and_verify_one_byte_tamper(self) -> None:
        cert_file = self.tp / "nis2_bundle.json"
        seal_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "adapters.eu_nis2_incident_seal.nis2_seal",
                "--out-cert",
                str(cert_file),
                "--ciso-key-dir",
                str(self.ciso_dir),
                "--responder-key-dir",
                str(self.resp_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(seal_proc.returncode, 0, seal_proc.stderr)
        self.assertTrue(cert_file.is_file())
        self.assertTrue(verify_nis2_bundle_file(cert_file)[0])

        verify_ok = subprocess.run(
            [
                sys.executable,
                "-m",
                "adapters.eu_nis2_incident_seal.nis2_seal",
                "--verify",
                str(cert_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(verify_ok.returncode, 0, verify_ok.stderr)
        self.assertTrue(json.loads(verify_ok.stdout)["verified"])

        # Flip 1 byte inside the sealed certificate payload on disk -> CLI --verify MUST exit 2!
        orig_bytes = cert_file.read_bytes()
        disk_bytes = bytearray(orig_bytes)
        idx = disk_bytes.index(b"EuroCloud Infrastructure AG")
        disk_bytes[idx] ^= 0x01
        cert_file.write_bytes(bytes(disk_bytes))

        verify_bad = subprocess.run(
            [
                sys.executable,
                "-m",
                "adapters.eu_nis2_incident_seal.nis2_seal",
                "--verify",
                str(cert_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(verify_bad.returncode, 2)
        out = json.loads(verify_bad.stdout)
        self.assertFalse(out["verified"])
        self.assertEqual(out["reason"], "payload_sha256_mismatch")

        # Flip 1 byte inside the envelope nonce on disk -> CLI --verify MUST exit 2!
        env_bytes = bytearray(orig_bytes)
        nonce_idx = env_bytes.index(b"NIS2-BSI-DE-2026-4418") + len(b"NIS2-BSI-DE-2026-441")
        env_bytes[nonce_idx] ^= 0x01
        cert_file.write_bytes(bytes(env_bytes))

        verify_env_bad = subprocess.run(
            [
                sys.executable,
                "-m",
                "adapters.eu_nis2_incident_seal.nis2_seal",
                "--verify",
                str(cert_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(verify_env_bad.returncode, 2)
        env_out = json.loads(verify_env_bad.stdout)
        self.assertFalse(env_out["verified"])
        self.assertEqual(env_out["reason"], "primary_envelope_sha256_mismatch")


if __name__ == "__main__":
    unittest.main()
