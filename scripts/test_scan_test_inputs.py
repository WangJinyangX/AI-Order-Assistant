"""Fail-closed contract tests for actual test-input collection without Docker."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scan_build_stages import diagnostic, read_bytes_hash, scan_target
from scan_test_inputs import copy_resolved_maven_poms, locked_files, TEST_SCAN_MODES
from stage_local_image import LEGACY_INSPECTION, bind_reference, bound_reference, selected_image


def digest(c):
    return "sha256:" + c * 64


class TestInputScope(unittest.TestCase):
    def test_actual_installation_modes_preserve_source_and_node_lock_analyzers(self):
        self.assertEqual(TEST_SCAN_MODES, {
            "source":"fs", "test-maven":"rootfs", "test-maven-tool":"rootfs", "test-node":"fs",
            "test-python":"rootfs", "test-python-tools":"rootfs",
        })
        with tempfile.TemporaryDirectory() as tmp:
            folder, out, cache = (Path(tmp)/x for x in ("inputs", "reports", "poms"))
            for p in (folder, out, cache):p.mkdir()
            (cache/"parent.pom").write_bytes(b"official-pom")
            calls=[]
            def scanner(args, **kw):
                calls.append(args)
                name=Path(args[args.index("--output")+1]).name
                if name.endswith(".trivy.json"):
                    raw={"SchemaVersion":2,"ArtifactName":"/inputs","Results":[{"Target":"synthetic", "Packages":[{"Name":"example"}]}]}
                else:
                    raw={"bomFormat":"CycloneDX","components":[{"name":"example","version":"1"}]}
                (out/name).write_text(json.dumps(raw))
                return ""
            with patch("scan_build_stages.run", side_effect=scanner):
                for label,kind in TEST_SCAN_MODES.items():
                    result=scan_target(out,"scope-cache",label,kind,"/inputs",extra_mounts=[(folder,"/inputs")],
                                       maven_poms=cache if label=="source" else None)
                    self.assertEqual(result["packages"],1)
            for (label,kind), pair in zip(TEST_SCAN_MODES.items(),zip(calls[::2],calls[1::2])):
                for args in pair:
                    self.assertIn(kind,args);self.assertEqual(("--include-dev-deps" in args),kind=="fs")
                    self.assertEqual(any(x.endswith(":/scan-home/.m2/repository:ro") for x in args),label=="source")
                    self.assertIn("--list-all-pkgs",pair[0]);self.assertIn("--severity",pair[0])
                    self.assertIn("--ignorefile",args);self.assertIn("/dev/null",args)

    def test_source_cache_copies_only_exact_resolved_poms(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); src=root/"maven";dst=root/"poms";src.mkdir();dst.mkdir()
            coord=src/"g"/"a"/"1";coord.mkdir(parents=True)
            pom=coord/"a-1.pom";pom.write_bytes(b"actual pom")
            (coord/"a-1.jar").write_bytes(b"actual jar")
            (src/"settings.xml").write_bytes(b"synthetic private settings")
            inventory=locked_files(src,["*.pom","*.jar"])
            rows=copy_resolved_maven_poms(src,inventory,dst)
            self.assertEqual(rows,{str(pom.relative_to(src)):read_bytes_hash(pom)})
            self.assertEqual(locked_files(dst,["*"]),rows)
            other=root/"bad";other.mkdir();pom.write_bytes(b"changed")
            with self.assertRaises(ValueError):copy_resolved_maven_poms(src,inventory,other)
            (dst/"settings.xml").write_bytes(b"unexpected")
            with patch("scan_build_stages.run") as run:
                with self.assertRaises(ValueError):scan_target(root,"cache","source","fs","/inputs",maven_poms=dst)
                run.assert_not_called()

    def test_empty_package_scan_remains_failed_and_preserves_both_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def no_packages(args, **kw):
                name=Path(args[args.index("--output")+1]).name
                contents={"SchemaVersion":2,"ArtifactName":"/inputs","Results":[{"Target":"synthetic","Packages":[]}]}
                if name.endswith(".cdx.json"):contents={"bomFormat":"CycloneDX","components":[]}
                (root/name).write_text(json.dumps(contents))
                return ""
            with patch("scan_build_stages.run",side_effect=no_packages):
                with self.assertRaisesRegex(ValueError,"no packages detected"):
                    scan_target(root,"cache","maven","rootfs","/inputs",extra_mounts=[(root,"/inputs")])
            self.assertTrue((root/"maven.trivy.json").is_file())
            self.assertTrue((root/"maven.cdx.json").is_file())

    def test_error_diagnostic_never_echoes_untrusted_text(self):
        message="failed to resolve private-synthetic-data"
        result=diagnostic(message)
        self.assertIn("dependency-resolution",result)
        self.assertIn(hashlib.sha256(message.encode()).hexdigest(),result)
        self.assertNotIn("private-synthetic-data",result)
        self.assertIn("unclassified",diagnostic("private-synthetic-data"))


class HelperIdentity(unittest.TestCase):
    def setUp(self):
        self.cfg,self.man,self.root,self.l1,self.l2 = [digest(c) for c in "abcde"]
        self.ref="public/helper@"+self.root
        self.actual={"Id":self.cfg,"Os":"linux","Architecture":"amd64","RootFS":{"Layers":[self.l1,self.l2]},"RepoDigests":[self.ref]}
        self.identity={"imageId":self.cfg,"configDigest":self.cfg,"manifestDigest":self.man,"diffIds":[self.l1,self.l2],
                       "inspectionMode":LEGACY_INSPECTION,"observedCreateId":self.cfg,
                       "rawPlatform":{"platform":"linux/amd64","indexOrManifestDigest":self.root,"configDigest":self.cfg,
                                      "manifestDigest":self.man,"compressedLayers":[digest("1"),digest("2")]}}
        self.api="1.48/1.48";self.calls=[];self.root_id=self.cfg

    def daemon(self,args):
        self.calls.append(args)
        if args[1]=="version":return self.api
        if args[:3]==["docker","image","inspect"]:
            if "--format" in args:return self.root_id
            return json.dumps([self.actual])
        raise AssertionError(args)

    def test_legacy_requires_actual_config_and_rechecks_before_after(self):
        bound=bind_reference(self.daemon,self.ref,self.identity)
        self.assertEqual(bound["localRootId"],self.cfg)
        self.assertFalse(any("--platform" in a for a in self.calls))
        with self.assertRaises(ValueError):
            with bound_reference(self.daemon,bound):self.actual["RootFS"]["Layers"]=[self.l2,self.l1]

    def test_legacy_rejects_wrong_api_root_create_or_unproven_registry(self):
        bads=[self.identity|{"observedCreateId":self.man},
              self.identity|{"rawPlatform":{}}, self.identity|{"buildOutputDigest":self.root},
              self.identity|{"diffIds":[self.l2,self.l1]}]
        for bad in bads:
            with self.subTest(bad=set(bad)),self.assertRaises(ValueError):bind_reference(self.daemon,self.ref,bad)
        self.api="1.47/1.48"
        with self.assertRaises(ValueError):bind_reference(self.daemon,self.ref,self.identity)
        self.api="1.48/1.48";self.root_id=self.root
        with self.assertRaises(ValueError):bind_reference(self.daemon,self.ref,self.identity)

    def test_newer_platform_inspect_never_retries_legacy_when_failed(self):
        self.api="1.49/1.49";self.calls.clear()
        self.assertEqual(selected_image(self.daemon,self.ref),self.actual)
        self.assertEqual(self.calls,[["docker","image","inspect","--platform","linux/amd64",self.ref]])
        with patch.object(self,"daemon",side_effect=ValueError("failed selected inspect")) as run:
            with self.assertRaises(ValueError):selected_image(run,self.ref)
            self.assertEqual(run.call_count,1)


if __name__ == "__main__":unittest.main()
