import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile


SPEC = importlib.util.spec_from_file_location("distribution_materials", Path(__file__).resolve().parents[1] / "fetch-distribution-materials.py")
MATERIALS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATERIALS)


class DistributionMaterialTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.body = b"Copyright Example Author\nPermission to use this software.\n"
        self.archive = self.root / "component.tar.gz"
        with tarfile.open(self.archive, "w:gz") as archive:
            item = tarfile.TarInfo("component/LICENSE")
            item.size = len(self.body)
            archive.addfile(item, io.BytesIO(self.body))
        self.source = {"localPath": "component.tar.gz", "sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest()}
        self.notice = {
            "localPath": "notices/LICENSE", "archivePath": "component.tar.gz", "archiveMember": "component/LICENSE",
            "sha256": hashlib.sha256(self.body).hexdigest(), "bytes": len(self.body),
        }

    def test_complete_source_and_exact_notice_are_verified(self):
        records = MATERIALS.fetch_all({"materials": [self.source, self.notice]}, self.root)
        self.assertEqual(len(records), 2)
        self.assertEqual((self.root / "notices/LICENSE").read_bytes(), self.body)

    def test_wrong_source_digest_blocks_notice_generation(self):
        source = dict(self.source, sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            MATERIALS.fetch_all({"materials": [source, self.notice]}, self.root)
        self.assertFalse((self.root / "notices/LICENSE").exists())

    def test_go_module_hash_matches_official_dirhash_fixture(self):
        target = self.root / "module.zip"
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr("example.org/module@v1.0.0/LICENSE", self.body)
        # Cross-checked with golang.org/x/mod/sumdb/dirhash.HashZip(Hash1).
        expected = "h1:hMs8cM38fOLySl+6o47XtzF/5kSs3Olk4ebWezcDCzc="
        item = {"localPath": "module.zip", "goH1": expected}
        self.assertEqual(MATERIALS.verify_file(target, item)["digest"], expected)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            MATERIALS.verify_file(target, dict(item, goH1="h1:" + "0" * 44))

    def test_nested_captured_archive_is_verified_before_notice_extraction(self):
        capture = self.root / "capture.tar"
        inner = self.archive.read_bytes()
        with tarfile.open(capture, "w") as archive:
            member = tarfile.TarInfo("captured/component.tar.gz")
            member.size = len(inner)
            archive.addfile(member, io.BytesIO(inner))
        source = dict(self.source, localPath="inner/component.tar.gz", archivePath="capture.tar", archiveMember="captured/component.tar.gz")
        notice = dict(self.notice, archivePath="inner/component.tar.gz")
        top = {"localPath": "capture.tar", "sha256": hashlib.sha256(capture.read_bytes()).hexdigest()}
        records = MATERIALS.fetch_all({"materials": [notice, source, top]}, self.root)
        self.assertEqual([record["path"] for record in records], ["capture.tar", "inner/component.tar.gz", "notices/LICENSE"])

    def test_missing_derived_archive_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "source archive dependencies"):
            MATERIALS.fetch_all({"materials": [self.notice]}, self.root)

    def test_conflicting_inventory_entries_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            MATERIALS.fetch_all({"materials": [self.source, dict(self.source, sha256="0" * 64)]}, self.root)

    def test_missing_source_has_no_implicit_fallback(self):
        with self.assertRaisesRegex(ValueError, "fixed HTTPS source URL"):
            MATERIALS.acquire({"localPath": "missing.tar", "sha256": "0" * 64}, self.root)

    def test_relocated_ubuntu_packaging_uses_fixed_launchpad_sources(self):
        for host, package, version in (
            ("archive.ubuntu.com", "curl", "8.18.0-1ubuntu2.8"),
            ("archive.ubuntu.com", "perl", "5.40.1-7ubuntu0.3"),
            ("security.ubuntu.com", "glibc", "2.43-2ubuntu2.4"),
            ("archive.ubuntu.com", "rust-coreutils", "0.10.0-1ubuntu2~26.04.1"),
            ("archive.ubuntu.com", "tar", "1.35+dfsg-4ubuntu0.4"),
        ):
            for suffix in ("debian.tar.xz", "dsc"):
                filename = f"{package}_{version}.{suffix}"
                original = f"https://{host}/ubuntu/pool/main/{package[0]}/{package}/{filename}"
                expected = f"https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/{package}/{version}/{filename}"
                with self.subTest(filename=filename):
                    item = {"localPath": filename, "sourceURL": original, "sha256": hashlib.sha256(self.body).hexdigest(), "bytes": len(self.body)}
                    response = io.BytesIO(self.body)
                    response.url, response.status, response.headers = expected, 200, {"Content-Length": str(len(self.body))}
                    with patch.object(MATERIALS.urllib.request, "urlopen", return_value=response) as request:
                        result = MATERIALS.acquire(item, self.root)
                    self.assertEqual(request.call_args.args[0].full_url, expected)
                    self.assertEqual(result["sha256"], item["sha256"])
                    self.assertEqual(item["sourceURL"], original)

    def test_unmapped_source_keeps_its_original_url(self):
        original = "https://archive.ubuntu.com/ubuntu/pool/main/p/perl/perl_5.40.1.orig.tar.xz"
        item = {"localPath": "original-source.tar.xz", "sourceURL": original, "sha256": hashlib.sha256(self.body).hexdigest(), "bytes": len(self.body)}
        response = io.BytesIO(self.body)
        response.url, response.status, response.headers = original, 200, {"Content-Length": str(len(self.body))}
        with patch.object(MATERIALS.urllib.request, "urlopen", return_value=response) as request:
            MATERIALS.acquire(item, self.root)
        self.assertEqual(request.call_args.args[0].full_url, original)

    def test_relocated_source_with_different_content_is_rejected(self):
        item = {"localPath": "wrong-source.tar.xz", "sourceURL": "https://archive.ubuntu.com/ubuntu/pool/main/p/perl/perl_5.40.1-7ubuntu0.3.debian.tar.xz", "sha256": "0" * 64, "bytes": len(self.body)}
        response = io.BytesIO(self.body)
        response.url, response.status, response.headers = "https://launchpadlibrarian.net/fixture", 200, {"Content-Length": str(len(self.body))}
        with patch.object(MATERIALS.urllib.request, "urlopen", return_value=response) as request:
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                MATERIALS.acquire(item, self.root)
        self.assertEqual(request.call_count, 1)
        self.assertFalse((self.root / item["localPath"]).exists())

    def test_busy_raw_backend_uses_same_commit_and_verifies_bytes(self):
        commit = "1fe9ee6d2144c377da1028757fafc44e4746bff5"
        raw = f"https://raw.githubusercontent.com/alpinelinux/aports/{commit}/main/busybox/fix.patch"
        api = f"https://api.github.com/repos/alpinelinux/aports/contents/main/busybox/fix.patch?ref={commit}"
        for good in (True, False):
            with self.subTest(good=good):
                item = dict(self.source, localPath=f"{good}.patch", sourceURL=raw,
                            sha256=hashlib.sha256(self.body).hexdigest(), bytes=len(self.body))
                response = io.BytesIO(self.body if good else b"x" * len(self.body))
                response.url, response.status, response.headers = api, 200, {}
                busy = urllib.error.HTTPError(raw, 503, "Backend.max_conn reached", {}, None)
                with patch.object(MATERIALS.urllib.request, "urlopen", side_effect=[busy, response]) as request:
                    if good:
                        MATERIALS.acquire(item, self.root)
                        self.assertEqual((self.root / item["localPath"]).read_bytes(), self.body)
                    else:
                        with self.assertRaises(ValueError):
                            MATERIALS.acquire(item, self.root)
                        self.assertFalse((self.root / item["localPath"]).exists())
                self.assertEqual([c.args[0].full_url for c in request.call_args_list], [raw, api])
                self.assertEqual(request.call_args.args[0].get_header("Accept"), "application/vnd.github.raw+json")

    def test_short_contents_response_does_not_seed_raw_resume(self):
        commit = "1fe9ee6d2144c377da1028757fafc44e4746bff5"
        url = f"https://raw.githubusercontent.com/alpinelinux/aports/{commit}/main/busybox/fix.patch"
        item = dict(self.source, localPath="fix.patch", sourceURL=url, sha256=hashlib.sha256(self.body).hexdigest())
        (self.root / "fix.patch.download").write_bytes(self.body[:5])
        busy = urllib.error.HTTPError(url, 503, "busy", {}, io.BytesIO(b"busy"))
        short = io.BytesIO(self.body[:3])
        short.url = f"https://api.github.com/repos/alpinelinux/aports/contents/main/busybox/fix.patch?ref={commit}"
        short.status, short.headers = 200, {"Content-Length": str(len(self.body))}
        complete = io.BytesIO(self.body)
        complete.url, complete.status, complete.headers = url, 200, {}
        with patch.object(MATERIALS.urllib.request, "urlopen", side_effect=[busy, short, complete]) as request:
            MATERIALS.acquire(item, self.root)
        requests = [c.args[0] for c in request.call_args_list]
        self.assertEqual([r.full_url for r in requests], [url, short.url, url])
        self.assertEqual([r.get_header("Range") for r in requests], ["bytes=5-", None, None])
        self.assertTrue(busy.closed)
        self.assertEqual((self.root / item["localPath"]).read_bytes(), self.body)

    def test_contents_request_stays_within_retry_bound_and_requires_pinned_raw_503(self):
        for ref, code, expected_api_calls in (("a" * 40, 503, 1), ("master", 503, 0), ("b" * 40, 404, 0)):
            url = f"https://raw.githubusercontent.com/alpinelinux/aports/{ref}/main/busybox/fix.patch"
            error = urllib.error.HTTPError(url, code, "unavailable", {}, None)
            item = dict(self.source, sourceURL=url, localPath="unavailable.patch")
            with self.subTest(ref=ref, code=code), patch.object(
                MATERIALS.urllib.request, "urlopen", side_effect=error
            ) as request:
                with self.assertRaisesRegex(RuntimeError, f"HTTP {code}"):
                    MATERIALS.acquire(item, self.root)
                urls = [c.args[0].full_url for c in request.call_args_list]
                self.assertEqual(len(urls), 4)
                self.assertEqual(urls.count(url), 4 - expected_api_calls)
                self.assertEqual(urls[-1], url)

    def test_traversal_path_is_rejected(self):
        for path in ("../outside", "/outside", "C:/outside", "notice\\outside"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                MATERIALS.material_path(self.root, path)

    def test_notice_symlink_is_rejected_without_following_it(self):
        linked = self.root / "linked.tar"
        with tarfile.open(linked, "w") as archive:
            item = tarfile.TarInfo("component/LICENSE")
            item.type = tarfile.SYMTYPE
            item.linkname = "../../outside"
            archive.addfile(item)
        notice = dict(self.notice, archivePath="linked.tar")
        with self.assertRaisesRegex(ValueError, "non-file TAR"):
            MATERIALS.acquire(notice, self.root)
        self.assertFalse((self.root / "notices/LICENSE").exists())


if __name__ == "__main__":
    unittest.main()
