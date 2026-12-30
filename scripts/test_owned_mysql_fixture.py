"""Synthetic tests for the owned fixture proof/guards; never start real Docker."""
import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import owned_mysql_fixture as fixture
from stage_local_image import bind_reference, bound_reference, OWNED_TEST_INSPECTION


def dig(c):
    return "sha256:"+c*64


class SameBuildProof(unittest.TestCase):
    def setUp(self):
        self.cfg,self.mani,self.l1,self.l2=[dig(c) for c in "abcd"]
        self.metadata={"containerimage.config.digest":self.cfg,"containerimage.digest":self.mani,
                       "containerimage.descriptor":{"digest":self.mani}}
        self.local={"Os":"linux","Architecture":"amd64","Id":self.cfg,"RootFS":{"Layers":[self.l1,self.l2]}}
        raw=b'[{"Config":"official-local-config","Layers":["one","two"]}]'
        self.proof={"configDigest":self.cfg,"selectedManifest":None,"savedAncestry":[],
                    "orderedDiffIDs":[self.l1,self.l2],"actualDockerSaveManifest":json.loads(raw),
                    "actualDockerSaveManifestSHA256":fixture.data_hash(raw),
                    "actualDockerSaveManifestBase64":base64.b64encode(raw).decode()}

    def test_classic_same_build_config_and_original_saved_bytes(self):
        result=fixture.validate_metadata(self.metadata,self.local,self.cfg,self.proof)
        self.assertTrue(result["ownerClassicArchive"])
        self.assertEqual(result["configDigest"],self.cfg)
        self.assertEqual(result["ownerBuildOutputDigest"],self.mani)
        for bad in (dict(self.proof,configDigest=dig("e")),dict(self.proof,orderedDiffIDs=[self.l2,self.l1]),
                    dict(self.proof,actualDockerSaveManifestSHA256=dig("e"))):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                fixture.validate_metadata(self.metadata,self.local,self.cfg,bad)
        with self.assertRaises(ValueError):
            fixture.validate_metadata(self.metadata,dict(self.local,Architecture="arm64"),self.cfg,self.proof)
        with self.assertRaises(ValueError):
            fixture.validate_metadata(self.metadata,self.local,dig("e"),self.proof)

    def test_index_selected_proof_needs_exact_root_ancestry(self):
        proof=dict(self.proof,selectedManifest=self.mani,savedAncestry=[self.mani])
        result=fixture.validate_metadata(self.metadata,dict(self.local,Id=self.mani),self.mani,proof)
        self.assertFalse(result["ownerClassicArchive"])
        with self.assertRaises(ValueError):
            fixture.validate_metadata(self.metadata,self.local,self.mani,dict(proof,savedAncestry=[]))

    def test_owner_mode_checks_actual_reference_and_old_legacy_is_not_fallback(self):
        identity=fixture.validate_metadata(self.metadata,self.local,self.cfg,self.proof)|{
           "inspectionMode":OWNED_TEST_INSPECTION,"ownedFixtureScope":"ai-order-junit-"+"a"*32,
           "ownedFixtureSource":"b"*40,"ownerBuildMetadataSHA256":dig("e"),"ownerArchiveSHA256":dig("f"),
           "ownerApi":["1.48","1.48"]}
        def daemon(args):
            if args[1]=="version":return "1.48/1.48"
            if args[:3]==["docker","image","inspect"]:
                if "--format" in args:return self.cfg
                return json.dumps([self.local])
            raise AssertionError(args)
        bound=bind_reference(daemon,"owned-image:test",identity)
        for bad in (identity|{"ownedFixtureScope":"wrong"},identity|{"ownerArchiveSHA256":""},
                    identity|{"localRootId":self.mani}, identity|{"ownerApi":["1.47","1.48"]},
                    identity|{"inspectionMode":"api-1.48-single-platform-config"}):
            with self.assertRaises(ValueError):bind_reference(daemon,"owned-image:test",bad)
        with self.assertRaises(ValueError):
            with bound_reference(daemon,bound):self.local["RootFS"]["Layers"]=[self.l2,self.l1]


class LifecycleProof(unittest.TestCase):
    def setUp(self):
        self.r={"scope":"ai-order-junit-"+"a"*32,"tag":"owned-image:test","daemon":"daemon-id",
                "identity":{"imageId":dig("a"),"configDigest":dig("a"),"localRootId":dig("a"),"manifestDigest":dig("b")}}
        self.nonce="c"*32

    def test_actual_create_evidence_not_synthetic_count_only(self):
        row={"container":"1"*64,"class":"DatabaseMigrationTest","nonce":self.nonce,"imageIdAtCreate":dig("a"),"reference":self.r["tag"]}
        event={"container":row["container"],"fixtureClass":row["class"],"fixtureNonce":row["nonce"],
               "imageIdAtCreate":row["imageIdAtCreate"],"reference":row["reference"],"scope":self.r["scope"]}
        fixture.verify_events([event],[row],self.r)
        for bad in ([],[event,event],[event|{"scope":"other"}],[event|{"fixtureNonce":"unknown"}],
                    [event|{"imageIdAtCreate":dig("b")}],[event|{"unexpectedOldFixture":True}]):
            with self.assertRaises(ValueError):fixture.verify_events(bad,[row],self.r)

    def test_reject_foreign_container_before_any_removal(self):
        with tempfile.TemporaryDirectory() as temporary:
            state=Path(temporary);(state/"instances").mkdir()
            fixture.write_json(state/fixture.STATE,self.r)
            fixture.write_json(fixture.fixture_file(state,self.nonce),{"nonce":self.nonce,"name":self.r["scope"]+"-"+self.nonce})
            with patch.object(fixture,"engine",return_value=self.r["daemon"]),\
                 patch.object(fixture,"named_containers",return_value=["a"*64]),\
                 patch.object(fixture,"check_owned_container",side_effect=ValueError("different owner")),\
                 patch.object(fixture,"docker") as docker:
                with self.assertRaises(ValueError):fixture.retire(state,self.nonce)
                docker.assert_not_called()

    def test_retirement_never_removes_a_volume_with_another_consumer(self):
        with tempfile.TemporaryDirectory() as temporary:
            state=Path(temporary);(state/"instances").mkdir()
            fixture.write_json(state/fixture.STATE,self.r)
            fixture.write_json(fixture.fixture_file(state,self.nonce),{"nonce":self.nonce,"name":self.r["scope"]+"-"+self.nonce})
            with patch.object(fixture,"engine",return_value=self.r["daemon"]),\
                 patch.object(fixture,"named_containers",return_value=[]),\
                 patch.object(fixture,"named_volume",return_value=True),\
                 patch.object(fixture,"check_owned_volume"),\
                 patch.object(fixture,"docker",return_value="other consumer") as docker:
                with self.assertRaises(ValueError):fixture.retire(state,self.nonce)
                self.assertEqual(docker.call_count,1)
                self.assertEqual(docker.call_args.args[:3],("container","ls","-aq"))

    def test_scope_sweep_fails_closed_on_unknown_unrecorded_resource(self):
        with tempfile.TemporaryDirectory() as temporary:
            state=Path(temporary);(state/"instances").mkdir()
            fixture.write_json(state/fixture.STATE,self.r)
            with patch.object(fixture,"engine",return_value=self.r["daemon"]),\
                 patch.object(fixture,"docker",return_value="unknown container") as docker:
                with self.assertRaises(ValueError):fixture.sweep(state)
                self.assertEqual(docker.call_args.args[:3],("container","ls","-aq"))

    def test_partial_start_failure_calls_only_exact_retirement(self):
        with tempfile.TemporaryDirectory() as temporary:
            state=Path(temporary);(state/"instances").mkdir()
            with patch.object(fixture,"verify_candidate",return_value=self.r),\
                 patch.object(fixture,"named_containers",return_value=[]),\
                 patch.object(fixture,"named_volume",return_value=False),\
                 patch.object(fixture,"docker",side_effect=ValueError("synthetic create failed")),\
                 patch.object(fixture,"retire") as retire:
                with self.assertRaises(ValueError):fixture.start(state,self.nonce,"DatabaseMigrationTest","rotation_test")
                retire.assert_called_once_with(state,self.nonce)
                self.assertTrue(fixture.fixture_file(state,self.nonce).is_file())

    def test_actual_original_suite_counts_skip_and_parameter_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports=Path(tmp)
            for clazz,count in fixture.EXPECTED_INVOCATIONS.items():
                (reports/("TEST-a."+clazz+".xml")).write_text(
                    f'<testsuite tests="{count}" skipped="0" errors="0" failures="0"/>',encoding="utf-8")
            actual=fixture.verify_suites(reports)
            self.assertEqual(sum(x["tests"] for x in actual.values()),167)
            p=reports/"TEST-a.CampusCommerceMySqlIntegrationTest.xml"
            p.write_text('<testsuite tests="62" skipped="0" errors="0" failures="0"/>',encoding="utf-8")
            with self.assertRaises(ValueError):fixture.verify_suites(reports)
            p.write_text('<testsuite tests="68" skipped="1" errors="0" failures="0"/>',encoding="utf-8")
            with self.assertRaises(ValueError):fixture.verify_suites(reports)

    def test_all_classes_are_required_and_unknown_class_is_rejected(self):
        self.assertEqual(len(fixture.CLASSES),12)
        with patch.object(fixture,"verify_candidate") as prepare:
            with self.assertRaises(ValueError):fixture.start(Path("/unused"),self.nonce,"UnreviewedClass","rotation_test")
            prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
