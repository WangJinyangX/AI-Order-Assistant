import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "mysql_source", ROOT / "scripts/verify-mysql-runtime-source.py"
)
SOURCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE)


def signed_output(manifest, source_package):
    # Synthetic parser fixture; actual signatures are checked in CI against downloaded source RPMs.
    return (
        "    Header V4 RSA/SHA256 Signature, key ID 8d8b756f: OK\n"
        f"binary={manifest['binary']['filename'].removesuffix('.rpm')}\n"
        f"source_rpm={manifest['binary']['sourceRPM']}\n"
        f"source={source_package}-{manifest['version']}\n"
        "source_package=1\n"
        + (f"binary_epoch={manifest['binary']['epoch']}\nsource_epoch={manifest['binary']['epoch']}\n"
           if "epoch" in manifest["binary"] else "")
    )


class MysqlSourceVerificationTest(unittest.TestCase):
    def setUp(self):
        self.reviewed = [
            (binary, source, json.loads(lock.read_text(encoding="utf-8")))
            for binary, source, lock in SOURCE.PACKAGES
        ]

    def test_manifests_match_each_pinned_runtime_and_source_identity(self):
        self.assertEqual({(b, s) for b, s, _ in self.reviewed}, {("gnutls", "gnutls"), ("sqlite-libs", "sqlite"), ("shadow-utils", "shadow-utils")})
        dockerfile = (ROOT / "deploy/docker/mysql/Dockerfile").read_text(encoding="utf-8")
        for binary_package, source_package, manifest in self.reviewed:
            with self.subTest(package=binary_package):
                source = SOURCE.validate_manifest(manifest, binary_package, source_package)
                binary = manifest["binary"]
                self.assertIn(f"ADD --checksum=sha256:{binary['sha256']} {binary['sourceURL']} ", dockerfile)
                self.assertEqual(binary["sourceRPM"], source["localPath"])
                fmt = "%{EPOCHNUM}:" if "epoch" in binary else ""
                self.assertIn(f"rpm -q --queryformat '{fmt}%{{VERSION}}-%{{RELEASE}}.%{{ARCH}}' {binary_package}", dockerfile)
        self.assertIn("rpm --checksig --verbose /runtime-rpms/*.rpm", dockerfile)
        self.assertIn("rpm -Uvh --test /runtime-rpms/*.rpm", dockerfile)

    def test_repository_distribution_lock_binds_runtime_source_inputs(self):
        spec = importlib.util.spec_from_file_location(
            "container_distribution", ROOT / "scripts/verify-container-distribution.py"
        )
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        lock = json.loads((ROOT / "licenses/container-distribution.lock.json").read_text(encoding="utf-8"))
        reviewed_paths = {item["path"] for item in verifier.verify_build_inputs(lock, ROOT)}
        self.assertIn("deploy/docker/mysql/Dockerfile", reviewed_paths)
        self.assertIn("scripts/verify-mysql-runtime-source.py", reviewed_paths)
        for _, _, source_lock in SOURCE.PACKAGES:
            self.assertIn(source_lock.relative_to(ROOT).as_posix(), reviewed_paths)

    def test_manifest_cannot_change_to_an_unrelated_download_or_mismatched_source(self):
        for binary_package, source_package, manifest in self.reviewed:
            with self.subTest(package=binary_package):
                other = copy.deepcopy(manifest)
                other["materials"][0]["sourceURL"] = "https://example.invalid/not-corresponding.rpm"
                with self.assertRaises(ValueError):
                    SOURCE.validate_manifest(other, binary_package, source_package)
                other = copy.deepcopy(manifest)
                other["binary"]["sourceRPM"] = "different.src.rpm"
                with self.assertRaises(ValueError):
                    SOURCE.validate_manifest(other, binary_package, source_package)

    def test_full_file_digest_and_receipt_size_must_match(self):
        for binary_package, source_package, manifest in self.reviewed:
            source = SOURCE.validate_manifest(manifest, binary_package, source_package)
            with self.subTest(package=binary_package), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / source["localPath"]
                body = b"synthetic source download fixture"
                path.write_bytes(body)
                digest = hashlib.sha256(body).hexdigest()
                source = dict(source, sha256=digest, bytes=len(body))
                record = {"path": path.name, "sha256": digest, "bytes": len(body)}
                self.assertEqual(len(body), SOURCE.verify_download(path, source, record)["bytes"])
                with self.assertRaisesRegex(ValueError, "receipt mismatch"):
                    SOURCE.verify_download(path, source, dict(record, bytes=1))
                with self.assertRaisesRegex(ValueError, "receipt mismatch"):
                    SOURCE.verify_download(path, dict(source, bytes=1), record)
                path.write_bytes(b"incomplete")
                with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                    SOURCE.verify_download(path, source, record)

    def test_rpm_output_requires_signed_matching_source_and_installed_binary(self):
        for binary_package, source_package, manifest in self.reviewed:
            output = signed_output(manifest, source_package)
            with self.subTest(package=binary_package):
                self.assertEqual("1", SOURCE.verify_rpm_output(output, manifest, source_package)["identities"]["source_package"])
                for changed in (
                    output.replace("Signature, key ID 8d8b756f: OK", "digest: OK"),
                    output.replace("source_package=1", "source_package=(none)"),
                    output.replace(f"source_rpm={manifest['binary']['sourceRPM']}", "source_rpm=other.src.rpm"),
                    output.replace(f"binary={manifest['binary']['filename'].removesuffix('.rpm')}", "binary=other.x86_64"),
                ):
                    with self.subTest(output=changed), self.assertRaises(ValueError):
                        SOURCE.verify_rpm_output(changed, manifest, source_package)

    def test_all_packages_are_required_before_writing_success_receipt(self):
        for invalid_package in (None, "gnutls", "sqlite-libs", "shadow-utils"):
            with self.subTest(invalid_package=invalid_package), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                output = root / "output"
                packages = []
                fixtures = {}
                replies = []
                for binary, source, manifest in self.reviewed:
                    manifest = copy.deepcopy(manifest)
                    body = ("fixture " + binary).encode()
                    manifest["materials"][0].update(sha256=hashlib.sha256(body).hexdigest(), bytes=len(body))
                    lock = root / (binary + ".json")
                    lock.write_text(json.dumps(manifest), encoding="utf-8")
                    packages.append((binary, source, lock))
                    fixtures[manifest["materials"][0]["localPath"]] = body
                    reply = signed_output(manifest, source)
                    if binary == invalid_package:
                        reply = reply.replace("source_package=1", "source_package=(none)")
                    replies.append(subprocess.CompletedProcess([], 0, reply, ""))

                def fake_downloads(lock, target):
                    receipts = []
                    for item in lock["materials"]:
                        body = fixtures[item["localPath"]]
                        (target / item["localPath"]).write_bytes(body)
                        receipts.append({"path": item["localPath"], "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()})
                    return receipts

                with patch.object(SOURCE, "PACKAGES", tuple(packages)), patch.object(SOURCE, "OUTPUT", output), \
                        patch.object(SOURCE.MATERIALS, "fetch_all", side_effect=fake_downloads), \
                        patch.object(SOURCE.subprocess, "run", side_effect=replies) as run:
                    if invalid_package is None:
                        SOURCE.run("sha256:" + "a" * 64)
                        receipt = json.loads((output / "verification.json").read_bytes())
                        self.assertTrue(receipt["sourceVerified"])
                        self.assertEqual([x["package"] for x in receipt["packages"]], ["gnutls", "sqlite-libs", "shadow-utils"])
                    else:
                        with self.assertRaisesRegex(ValueError, "Unexpected source_package"):
                            SOURCE.run("sha256:" + "a" * 64)
                        self.assertFalse((output / "verification.json").exists())
                    expected_calls = len(packages) if invalid_package is None else [x[0] for x in packages].index(invalid_package) + 1
                    self.assertEqual(run.call_count, expected_calls)

    def test_shadow_utils_epoch_must_match_in_lock_installed_binary_and_source(self):
        binary, source, manifest = next(item for item in self.reviewed if item[0] == "shadow-utils")
        wrong = copy.deepcopy(manifest)
        wrong["binary"]["epoch"] = 1
        with self.assertRaisesRegex(ValueError, "epoch"):
            SOURCE.validate_manifest(wrong, binary, source)
        output = signed_output(manifest, source)
        for identity in ("binary_epoch", "source_epoch"):
            for changed in (output.replace(f"{identity}=2", f"{identity}=1"),
                            output.replace(f"{identity}=2\n", "")):
                with self.subTest(identity=identity), self.assertRaisesRegex(ValueError, identity):
                    SOURCE.verify_rpm_output(changed, manifest, source)
