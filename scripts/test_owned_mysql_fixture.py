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
from record_test_image_identities import canonical_action, owned_projection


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

    def test_classic_docker_save_regenerates_manifest_but_not_config_or_layers(self):
        packed=[dig("e"),dig("f")]
        config=json.dumps({"os":"linux","architecture":"amd64",
                           "rootfs":{"type":"layers","diff_ids":[self.l1,self.l2]}}).encode()
        cfg=fixture.data_hash(config)
        manifest=json.dumps({"schemaVersion":2,
                     "config":{"digest":cfg,"size":len(config),"mediaType":"application/vnd.oci.image.config.v1+json"},
                     "layers":[{"digest":d,"size":100} for d in packed]}).encode()
        saved=fixture.data_hash(manifest)
        save_manifest=[{"Config":"blobs/sha256/"+cfg[7:],"Layers":["blobs/sha256/"+d[7:] for d in packed]}]
        save_bytes=json.dumps(save_manifest).encode()
        proof=dict(self.proof,configDigest=cfg,selectedManifest=saved,savedAncestry=[saved],
                   actualDockerSaveManifest=save_manifest,
                   actualDockerSaveManifestSHA256=fixture.data_hash(save_bytes),
                   actualDockerSaveManifestBase64=base64.b64encode(save_bytes).decode(),
                   orderedPackedLayers=packed,
                   sealedDocuments={cfg:base64.b64encode(config).decode(),saved:base64.b64encode(manifest).decode()})
        local=dict(self.local,Id=cfg)
        build={"containerimage.config.digest":cfg,"containerimage.digest":self.mani,
               "containerimage.descriptor":{"digest":self.mani,"mediaType":"application/vnd.oci.image.manifest.v1+json","size":623}}
        result=fixture.validate_metadata(build,local,cfg,proof)
        self.assertTrue(result["ownerClassicArchive"])
        self.assertEqual(result["ownerOutputBinding"],"classic-config-and-ordered-layer-content")
        self.assertEqual(result["manifestDigest"],saved)
        self.assertEqual(result["ownerBuildOutputDigest"],self.mani)
        # Genuine classic Moby exporter result is config itself, not a manifest.
        output={"containerimage.config.digest":cfg,"containerimage.digest":cfg,
                "containerimage.descriptor":{"digest":cfg,"size":len(config),
                    "mediaType":"application/vnd.docker.container.image.v1+json"}}
        self.assertEqual(fixture.build_projection(output,dig("a"))["outputDigest"],cfg)
        self.assertEqual(fixture.validate_metadata(output,local,cfg,proof)["manifestDigest"],saved)
        for bad in (proof|{"sealedDocuments":{}},proof|{"orderedPackedLayers":packed[::-1]},
                    proof|{"savedAncestry":[self.mani]},proof|{"selectedManifest":self.mani}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                fixture.validate_metadata(build,local,cfg,bad)
        for bad in (output|{"containerimage.descriptor":output["containerimage.descriptor"]|{"size":999}},
                    output|{"containerimage.descriptor":output["containerimage.descriptor"]|{"mediaType":"application/vnd.oci.image.manifest.v1+json"}},
                    build|{"containerimage.config.digest":None},
                    build|{"containerimage.descriptor":build["containerimage.descriptor"]|{"mediaType":"unknown"}}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                fixture.validate_metadata(bad,local,cfg,proof)
        with self.assertRaises(ValueError):
            fixture.validate_metadata(build,local,self.mani,proof)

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


class EvidencePrivacy(unittest.TestCase):
    def test_build_projection_excludes_provenance_annotations_and_arbitrary_fields(self):
        raw={"containerimage.digest":dig("a"),"containerimage.config.digest":dig("b"),
             "containerimage.descriptor":{"digest":dig("a"),"size":777,"mediaType":"application/vnd.oci.image.manifest.v1+json",
                                          "annotations":{"unapproved":"disallowed-marker"}},
             "buildx.build.provenance":{"invocation":{"parameters":{"args":"disallowed-marker"}}},"buildx.build.ref":"disallowed-marker"}
        result=fixture.build_projection(raw,dig("c"))
        self.assertEqual(set(result),{"schema","originalSHA256","originalPublished","originalRetention","outputDigest","configDigest","descriptor"})
        self.assertFalse(result["originalPublished"]);self.assertEqual(set(result["descriptor"]),{"digest","size","mediaType"})
        self.assertNotIn("disallowed-marker",json.dumps(result))
        for desc in ({"digest":dig("d")},{"digest":dig("a"),"size":"disallowed-marker"},
                     {"digest":dig("a"),"size":True},{"digest":dig("a"),"mediaType":"disallowed-marker"}):
            with self.assertRaises(ValueError):fixture.build_projection(raw|{"containerimage.descriptor":desc},dig("c"))

    def test_archive_projection_binds_content_without_publishing_config_or_descriptors(self):
        document=b'{"privateOriginalMarker":"not-published"}';cfg=fixture.data_hash(document)
        proof={"configDigest":cfg,"selectedManifest":None,"orderedDiffIDs":[dig("b")],"orderedPackedLayers":[dig("c")],
               "savedAncestry":[],"absentOtherPlatformOrAttestation":[],"actualDockerSaveManifestSHA256":dig("d"),
               "sealedDocuments":{cfg:base64.b64encode(document).decode()},"actualDockerSaveManifest":{"extra":"not-published"}}
        projection=fixture.archive_projection(proof,dig("e"))
        self.assertEqual(projection["verifiedDocumentDigests"],[cfg]);self.assertFalse(projection["originalPublished"])
        self.assertNotIn("not-published",json.dumps(projection));self.assertNotIn("sealedDocuments",projection)
        bad=proof|{"sealedDocuments":{cfg:base64.b64encode(b"different").decode()}}
        with self.assertRaises(ValueError):fixture.archive_projection(bad,dig("e"))

    def test_failed_prepare_diagnostic_does_not_copy_unknown_raw_or_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)/"state";state.mkdir();out=Path(tmp)/"out"
            fixture.write_json(state/fixture.INTENT,{"phase":"load-observed","cleanupStatus":"identity-or-cleanup-blocked",
                         "buildExitCodeZero":True,"unknown":"disallowed-marker"})
            (state/"build-metadata.json").write_text('unknown-original-disallowed-marker',encoding="utf-8")
            (state/"archive-proof.json").write_text('unknown-original-disallowed-marker',encoding="utf-8")
            fixture.copy_build_receipts(state,out)
            self.assertEqual([p.name for p in out.iterdir()],["mysql-fixture-prepare-status.json"])
            body=(out/"mysql-fixture-prepare-status.json").read_text("utf-8")
            self.assertNotIn("disallowed-marker",body);self.assertFalse(json.loads(body)["originalsPublished"])
            self.assertTrue((state/"build-metadata.json").is_file())

    def test_event_commands_stripped_and_unknown_or_legacy_never_copied(self):
        scope="ai-order-junit-"+"a"*32
        attr={"io.ai-order.test-scope":scope,"io.ai-order.test-class":"DatabaseMigrationTest",
              "io.ai-order.test-instance":"b"*32,"image":"ai-order-fixture-mysql:"+scope,"other":"disallowed-marker"}
        event={"Type":"container","Action":"exec_create: disallowed-marker","timeNano":123,
               "Actor":{"ID":"1"*64,"Attributes":attr}}
        for action,expected in (("exec_create: disallowed-marker","exec_create"),("exec_start: disallowed-marker","exec_start"),
                                ("health_status: healthy","health_status_healthy"),("create","create")):
            value=owned_projection(event|{"Action":action},scope,True)
            self.assertEqual(value["Action"],expected);self.assertNotIn("disallowed-marker",json.dumps(value));self.assertNotIn("error",value)
        self.assertIsNone(canonical_action("exec_create: "));self.assertIsNone(canonical_action("exec_start: x\ny"))
        for bad in (event|{"Action":"unknown-disallowed-marker"},event|{"timeNano":"disallowed-marker"},
                    event|{"Actor":{"ID":"disallowed-marker","Attributes":attr}},
                    event|{"Actor":{"ID":"1"*64,"Attributes":attr|{"image":"disallowed-marker"}}},
                    event|{"Actor":{"ID":"1"*64,"Attributes":attr|{"io.ai-order.test-class":"disallowed-marker"}}}):
            result=owned_projection(bad,scope,True);self.assertIn("error",result);self.assertNotIn("disallowed-marker",json.dumps(result))
        legacy=event|{"Actor":{"ID":"1"*64,"Attributes":{"org.testcontainers":"true","image":"disallowed-marker"}}}
        result=owned_projection(legacy,scope,True)
        self.assertTrue(result["unexpectedOldFixture"]);self.assertNotIn("disallowed-marker",json.dumps(result))
        self.assertIsNone(owned_projection(legacy,scope,False))


class PartialBuildCleanup(unittest.TestCase):
    def setUp(self):
        self.scope="ai-order-junit-"+"a"*32;self.tag="ai-order-fixture-mysql:"+self.scope
        self.intent={"schema":1,"project":"AI-Order-Assistant","scope":self.scope,"tag":self.tag,"source":"b"*40,
                     "daemon":"synthetic-daemon","api":["1.48","1.48"],"tagAbsentBeforeBuild":True,
                     "preexistingImageIds":[],"buildExitCodeZero":True,"phase":"load-observed","cleanupStatus":"not-requested"}
        self.observed={"rootId":dig("a"),"platformId":dig("a"),"orderedDiffIDs":[dig("c")]}
        self.raw={"containerimage.digest":dig("b"),"containerimage.config.digest":dig("a"),"containerimage.descriptor":{"digest":dig("b")}}

    def state(self,root,**changes):
        path=Path(root);fixture.write_json(path/"build-metadata.json",self.raw)
        state=self.intent|{"actualLoaded":self.observed,"metadataLinkVerified":True,"metadataSHA256":fixture.sha(path/"build-metadata.json")}|changes
        fixture.write_json(path/fixture.INTENT,state);return path

    def docker_fake(self,*,present=True,other_tags=None):
        calls=[]
        def run(*args,**kwargs):
            nonlocal present
            calls.append(args)
            if args[:4]==("image","ls","--no-trunc","-q"):return dig("a") if present else ""
            if args[:3]==("container","ls","-aq"):return ""
            if args[:2]==("image","inspect"):return json.dumps(other_tags or [])
            if args==("image","rm","--no-prune",self.tag):present=False;return ""
            raise AssertionError(args)
        return run,calls

    def test_proven_load_before_archive_failure_has_exact_tag_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=self.state(tmp);run,calls=self.docker_fake()
            with patch.object(fixture,"intent_binding"),patch.object(fixture,"observe_loaded",return_value=(self.observed,{})),patch.object(fixture,"docker",side_effect=run):
                self.assertFalse((state/fixture.STATE).exists())
                self.assertEqual(fixture.cleanup_owned_loaded_tag(state),"tag-retired")
            self.assertEqual([c for c in calls if c[:2]==("image","rm")],[("image","rm","--no-prune",self.tag)])

    def test_partial_unknown_load_or_changed_id_is_never_deleted(self):
        for changes,observed in (({"buildExitCodeZero":False},self.observed),({"metadataLinkVerified":False},self.observed),
                                 ({},self.observed|{"rootId":dig("d")})):
            with self.subTest(changes=changes),tempfile.TemporaryDirectory() as tmp:
                state=self.state(tmp,**changes);run,calls=self.docker_fake()
                with patch.object(fixture,"intent_binding"),patch.object(fixture,"observe_loaded",return_value=(observed,{})),patch.object(fixture,"docker",side_effect=run):
                    with self.assertRaises(ValueError):fixture.cleanup_owned_loaded_tag(state)
                self.assertFalse(any(c[:2]==("image","rm") for c in calls))

    def test_preexisting_image_only_reference_and_absent_tag_do_not_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=self.state(tmp,preexistingImageIds=[dig("a")]);run,calls=self.docker_fake(other_tags=[self.tag])
            with patch.object(fixture,"intent_binding"),patch.object(fixture,"observe_loaded",return_value=(self.observed,{})),patch.object(fixture,"docker",side_effect=run):
                with self.assertRaises(ValueError):fixture.cleanup_owned_loaded_tag(state)
            self.assertFalse(any(c[:2]==("image","rm") for c in calls))
        with tempfile.TemporaryDirectory() as tmp:
            state=self.state(tmp,buildExitCodeZero=False);run,calls=self.docker_fake(present=False)
            with patch.object(fixture,"intent_binding"),patch.object(fixture,"docker",side_effect=run):
                self.assertEqual(fixture.cleanup_owned_loaded_tag(state),"tag-absent")
            self.assertFalse(any(c[:2]==("image","rm") for c in calls))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(fixture.cleanup_owned_loaded_tag(Path(tmp)),"creation-not-started")

    def test_prepare_writes_intent_before_build_and_retires_on_actual_archive_rejection(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);present=False;removed=[]
            def build(command,**kwargs):
                nonlocal present
                intent=json.loads((state/fixture.INTENT).read_bytes())
                self.assertTrue(intent["tagAbsentBeforeBuild"]);self.assertEqual(intent["phase"],"building")
                self.assertEqual(command[command.index("--tag")+1],intent["tag"])
                fixture.write_json(state/"build-metadata.json",self.raw);present=True
                return SimpleNamespace(returncode=0)
            def docker(*args,**kwargs):
                nonlocal present
                if args[:4]==("image","ls","--no-trunc","-q"):return dig("a") if present else ""
                if args[:2]==("image","save"):return ""
                if args[:3]==("container","ls","-aq"):return ""
                if args[:2]==("image","rm"):
                    self.assertEqual(args,("image","rm","--no-prune",json.loads((state/fixture.INTENT).read_bytes())["tag"]))
                    self.assertTrue(present);present=False;removed.append(args[3]);return ""
                raise AssertionError(args)
            local={"Id":dig("a"),"RootFS":{"Layers":[dig("c")]}}
            with patch.object(fixture,"source_context",return_value={"source":"b"*40}),patch.object(fixture,"engine",return_value="synthetic-daemon"),\
                 patch.object(fixture,"docker_api_versions",return_value=("1.48","1.48")),patch.object(fixture,"image_roots",return_value=[]),\
                 patch.object(fixture,"docker",side_effect=docker),patch.object(fixture,"observe_loaded",return_value=(self.observed,local)),\
                 patch.object(fixture.subprocess,"run",side_effect=build),patch.object(fixture,"bind_archive",side_effect=ValueError("actual archive rejected")):
                with self.assertRaisesRegex(ValueError,"actual archive rejected"):fixture.prepare(state)
            self.assertFalse(present);self.assertEqual(len(removed),1);self.assertFalse((state/fixture.STATE).exists())
            intent=json.loads((state/fixture.INTENT).read_bytes());self.assertEqual(intent["cleanupStatus"],"tag-retired")
            self.assertTrue(intent["metadataLinkVerified"]);self.assertEqual(intent["actualLoaded"],self.observed)

    def test_prepare_preexisting_unique_tag_fails_before_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            with patch.object(fixture,"source_context",return_value={"source":"b"*40}),patch.object(fixture,"engine",return_value="synthetic-daemon"),\
                 patch.object(fixture,"docker_api_versions",return_value=("1.48","1.48")),patch.object(fixture,"docker",return_value=dig("a")),\
                 patch.object(fixture.subprocess,"run") as build:
                with self.assertRaises(ValueError):fixture.prepare(state)
                build.assert_not_called();self.assertFalse((state/fixture.INTENT).exists())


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
