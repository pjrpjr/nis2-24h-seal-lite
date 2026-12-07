import tempfile, unittest
from pathlib import Path
from adapters.eu_nis2_incident_seal import build_sample_nis2_package, seal_nis2_attestation, verify_nis2_bundle
class T(unittest.TestCase):
    def test_ok(self):
        with tempfile.TemporaryDirectory() as td:
            tp=Path(td)
            r=seal_nis2_attestation(build_sample_nis2_package(),ciso_key_dir=tp/"c",responder_key_dir=tp/"r",deterministic_tsq=True)
            self.assertTrue(r["nis2_pass"] and verify_nis2_bundle(r["certificate"])[0])
            b=seal_nis2_attestation(build_sample_nis2_package(fail_mode="early_warning_24h_breach"),ciso_key_dir=tp/"c",responder_key_dir=tp/"r",deterministic_tsq=True)
            self.assertFalse(b["nis2_pass"])
if __name__=="__main__": unittest.main()
