"""Functional owner-recovery and disclosure tests. All fixtures and keys here are disposable."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import seal_source_scan_evidence as seal


class SealedEvidence(unittest.TestCase):
    def test_no_path_or_file_outside_enumerated_scan_artifacts(self):
        for unsafe in ("../secret.json",".local/stage-scan/../api.json",".local/stage-scan/.env",
                       ".local/stage-scan/arbitrary.key",".local/integration-secrets/report.json","/etc/report.json"):
            self.assertFalse(seal.allowed("build", unsafe))
        self.assertTrue(seal.allowed("build",".local/stage-scan/raw-layer.trivy.json"))
        self.assertFalse(seal.allowed("test",".local/stage-scan/raw-layer.trivy.json"))
        self.assertTrue(seal.allowed("test","load/results/test-images-at-create.jsonl"))

    def test_owner_roundtrip_preserves_exact_reports_and_rejects_wrong_candidate(self):
        # On a hosted Linux test runner, no owner's Windows key is present. Use
        # an in-memory disposable passphrase store to test packaging, not DPAPI.
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            private=root/".local/integration-secrets"
            private.mkdir(parents=True)
            cert=root/"new-public-recipient.pem"
            captured={}
            def synthetic_dpapi(data, *, protect):
                if protect:
                    captured["data"]=data
                    return b"temporary-test-key-reference"
                self.assertEqual(data,b"temporary-test-key-reference")
                return captured["data"]
            with patch.multiple(seal,ROOT=root,CERT=cert,PRIVATE=private/"recipient.dpapi",
                                ENCRYPTED_KEY=private/"encrypted.pem",dpapi=synthetic_dpapi):
                seal.init_recipient()
                with self.assertRaisesRegex(ValueError,"do not replace"):
                    seal.init_recipient()
                raw=root/".local/test-stage-scan"
                raw.mkdir()
                report=raw/"test-maven.trivy.json"
                report.write_bytes(b'{"synthetic":"proof bytes, not public"}\r\n')
                out=root/".local/sealed-audit/test"
                receipt=seal.seal("test","a"*40,"12","1")
                self.assertEqual(set(x.name for x in out.iterdir()),{"receipt.json","reports.cms"})
                self.assertNotIn(b"proof bytes", (out/"receipt.json").read_bytes())
                self.assertNotIn("test-maven",json.dumps(receipt))
                dest=root/".local/verified"
                with self.assertRaisesRegex(ValueError,"incorrect sealed"):
                    seal.verify_private(out,"test","b"*40,"12","1",dest)
                self.assertFalse(dest.exists())
                info=seal.verify_private(out,"test","a"*40,"12","1",dest)
                self.assertTrue(info["allOriginalHashesVerified"])
                self.assertEqual((dest/report.relative_to(root)).read_bytes(),report.read_bytes())
                self.assertEqual((dest/"manifest.json").is_file(),True)
                with self.assertRaisesRegex(ValueError,"new isolated"):
                    seal.verify_private(out,"test","a"*40,"12","1",dest)
