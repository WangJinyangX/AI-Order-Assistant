import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("runtime_archive", Path(__file__).resolve().parents[1] / "reproduce-runtime-source.py")
ARCHIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARCHIVE)


class RuntimeSourceArchiveTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.materials = self.repo / "materials"
        self.materials.mkdir()
        self.notice = self.materials / "LICENSE"
        self.notice.write_bytes(b"Original fixture license.\n")
        self.lock = self.repo / "source.json"
        self.lock.write_bytes(json.dumps({"scope": "fixture", "materials": [{
            "localPath": "LICENSE", "role": "original-notice", "bytes": self.notice.stat().st_size,
            "sha256": ARCHIVE.digest(self.notice), "sha512": ARCHIVE.digest(self.notice, "sha512"),
        }]}).encode())
        self.filename = "AI-Order-Assistant-0.4.0-alpine-runtime-sources.tar.gz"
        expected_archive = self.repo / self.filename
        with expected_archive.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                for name, source in [("LICENSE", self.notice), ("source-inputs.json", self.lock)]:
                    member = tarfile.TarInfo(name)
                    member.mode = 0o644
                    member.size = source.stat().st_size
                    with source.open("rb") as stream:
                        archive.addfile(member, stream)
        self.spec = self.repo / "candidate.json"
        self.reviewed = {
            "version": "0.4.0", "sourceRevision": "a" * 40,
            "lock": {"path": self.lock.name, "sha256": ARCHIVE.digest(self.lock)},
            "asset": {"name": self.filename, "bytes": expected_archive.stat().st_size, "sha256": ARCHIVE.digest(expected_archive)},
        }
        fixture_manifest = {
            "version": self.reviewed["version"], "sourceRevision": self.reviewed["sourceRevision"],
            "asset": self.reviewed["asset"],
            "members": [
                {"path": "LICENSE", "bytes": self.notice.stat().st_size, "sha256": ARCHIVE.digest(self.notice)},
                {"path": "source-inputs.json", "bytes": self.lock.stat().st_size, "sha256": ARCHIVE.digest(self.lock)},
            ],
            "scope": "fixture", "readbackVerified": True,
        }
        body = (json.dumps(fixture_manifest, indent=2) + "\n").replace("\n", "\r\n").encode()
        self.reviewed["manifest"] = {"name": self.filename + ".manifest.json", "bytes": len(body),
                                     "sha256": hashlib.sha256(body).hexdigest(), "lineEndings": "CRLF"}
        self.write_spec()

    def write_spec(self):
        self.spec.write_text(json.dumps(self.reviewed), encoding="utf-8")

    def reproduce(self):
        return ARCHIVE.reproduce(self.spec, self.materials, self.repo / "output", self.repo)

    def test_exact_candidate_archive_is_reproduced_and_read_back(self):
        result = self.reproduce()
        self.assertTrue(result["readbackVerified"])
        self.assertEqual(result["asset"], self.reviewed["asset"])
        self.assertEqual([item["path"] for item in result["members"]], ["LICENSE", "source-inputs.json"])

    def test_corrupt_locked_source_is_rejected_before_output(self):
        self.notice.write_bytes(b"Changed material.\n")
        with self.assertRaisesRegex(ValueError, "Material (digest|size) mismatch"):
            self.reproduce()
        self.assertFalse((self.repo / "output").exists())

    def test_changed_lock_or_expected_asset_is_rejected(self):
        original = self.lock.read_bytes()
        self.lock.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "source lock has changed"):
            self.reproduce()
        self.lock.write_bytes(original)
        self.reviewed["asset"]["sha256"] = "f" * 64
        self.write_spec()
        with self.assertRaisesRegex(ValueError, "archive differs"):
            self.reproduce()
        self.assertFalse((self.repo / "output" / (self.filename + ".manifest.json")).exists())

    def test_manifest_identity_must_match(self):
        self.reviewed["manifest"]["sha256"] = "f" * 64
        self.write_spec()
        with self.assertRaisesRegex(ValueError, "source manifest differs"):
            self.reproduce()
        self.assertFalse((self.repo / "output" / (self.filename + ".manifest.json")).exists())

    def test_duplicate_or_private_member_is_not_archived(self):
        lock = json.loads(self.lock.read_bytes())
        lock["materials"].append(dict(lock["materials"][0]))
        self.lock.write_text(json.dumps(lock), encoding="utf-8")
        self.reviewed["lock"]["sha256"] = ARCHIVE.digest(self.lock)
        self.write_spec()
        with self.assertRaisesRegex(ValueError, "Duplicate or private"):
            self.reproduce()


if __name__ == "__main__":
    unittest.main()
