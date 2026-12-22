import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "mysql_source", ROOT / "scripts/verify-mysql-gnutls-source.py"
)
SOURCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE)


class MysqlSourceVerificationTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(SOURCE.LOCK.read_text(encoding="utf-8"))
        self.source = SOURCE.validate_manifest(self.manifest)

    def test_manifest_matches_the_pinned_runtime_and_source_identity(self):
        binary = self.manifest["binary"]
        dockerfile = (ROOT / "deploy/docker/mysql/Dockerfile").read_text(encoding="utf-8")
        self.assertIn(
            f"ADD --checksum=sha256:{binary['sha256']} {binary['sourceURL']} ",
            dockerfile,
        )
        self.assertEqual(binary["sourceRPM"], self.source["localPath"])
        self.assertIn("rpm --checksig --verbose /runtime-rpms/*.rpm", dockerfile)
        self.assertIn("rpm -Uvh --test /runtime-rpms/*.rpm", dockerfile)

    def test_manifest_cannot_change_to_an_unrelated_download_or_mismatched_source(self):
        other = copy.deepcopy(self.manifest)
        other["materials"][0]["sourceURL"] = "https://example.invalid/not-corresponding.rpm"
        with self.assertRaises(ValueError):
            SOURCE.validate_manifest(other)
        other = copy.deepcopy(self.manifest)
        other["binary"]["sourceRPM"] = "different.src.rpm"
        with self.assertRaises(ValueError):
            SOURCE.validate_manifest(other)

    def test_full_file_digest_and_receipt_size_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / self.source["localPath"]
            body = b"synthetic source download fixture"
            path.write_bytes(body)
            digest = hashlib.sha256(body).hexdigest()
            source = dict(self.source, sha256=digest)
            record = {"path": path.name, "sha256": digest, "bytes": len(body)}
            self.assertEqual(len(body), SOURCE.verify_download(path, source, record)["bytes"])
            with self.assertRaisesRegex(ValueError, "receipt mismatch"):
                SOURCE.verify_download(path, source, dict(record, bytes=1))
            path.write_bytes(b"incomplete")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                SOURCE.verify_download(path, source, record)

    def test_rpm_output_requires_signed_matching_source_and_installed_binary(self):
        # Textual fixture for the parser only; real RPM signature verification is mandatory in CI.
        output = (
            "    Header V4 RSA/SHA256 Signature, key ID 8d8b756f: OK\n"
            "binary=gnutls-3.8.10-10.el9_9.x86_64\n"
            "source_rpm=gnutls-3.8.10-10.el9_9.src.rpm\n"
            "source=gnutls-3.8.10-10.el9_9\n"
            "source_package=1\n"
        )
        self.assertEqual("1", SOURCE.verify_rpm_output(output, self.manifest)["identities"]["source_package"])
        for changed in (
            output.replace("Signature, key ID 8d8b756f: OK", "digest: OK"),
            output.replace("source_package=1", "source_package=(none)"),
            output.replace("source_rpm=gnutls-3.8.10-10.el9_9.src.rpm", "source_rpm=other.src.rpm"),
            output.replace("binary=gnutls-3.8.10-10.el9_9.x86_64", "binary=gnutls-3.8.10-9.el9_8.x86_64"),
        ):
            with self.subTest(output=changed), self.assertRaises(ValueError):
                SOURCE.verify_rpm_output(changed, self.manifest)
