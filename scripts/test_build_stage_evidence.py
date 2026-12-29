"""Small deterministic tests for release build lineage (no Docker or network)."""
import copy
import unittest

from build_stage_evidence import ALIASES, RECIPES, ROOT, create_plan, describe, verify_export


def compose_spec():
    specs = {
        k: {"context": str((ROOT / v).parent), "dockerfile": str(ROOT / v),
            "labels": {"com.docker.compose.service": k}, "tags": [f"demo-{k}:test"]}
        for k, v in RECIPES.items()
    }
    for alias, canonical in ALIASES.items():
        specs[alias] = copy.deepcopy(specs[canonical])
        specs[alias]["labels"]["com.docker.compose.service"] = alias
    return {"target": specs}


class StagePlanTests(unittest.TestCase):
    def test_four_independent_go_targets_and_no_os_scratch_receipt(self):
        original = compose_spec()
        bake, proof = create_plan(original, "test")
        self.assertEqual(len(bake["target"]), 17)
        self.assertNotEqual(bake["target"]["gateway"]["tags"], original["target"]["gateway"]["tags"])
        self.assertEqual(create_plan(original, "test", ci_runtime_tags=True)[0]["target"]["gateway"]["tags"],
                         original["target"]["gateway"]["tags"])
        go = ["mysql--gosu-build", "proxy--build", "prometheus--build", "alertmanager--build"]
        self.assertEqual(len({bake["target"][key]["tags"][0] for key in go}), 4)
        self.assertNotIn("target", original["target"]["mysql"])
        self.assertEqual([x["target"] for x in proof["mysql"]["stages"] if x["base"] == "scratch"],
                         ["mysql--runtime-rpms"])
        rpms = [m for m in proof["mysql"]["materials"] if m["stage"] == "runtime-rpms"]
        self.assertEqual(len({m["path"] for m in rpms}), 15)
        self.assertTrue(all(m["path"].endswith(".rpm") for m in rpms))


    def test_raw_index_binds_platform_manifest_config_and_ordered_layers(self):
        from stage_registry import platform_receipt
        root, man, cfg, a, b = ("sha256:"+digit*64 for digit in "12345")
        index = {"manifests": [{"digest": man, "platform": {"os": "linux", "architecture": "amd64"}},
                               {"digest": b, "platform": {"os": "linux", "architecture": "arm64"}}]}
        manifest = {"schemaVersion": 2, "config": {"digest": cfg}, "layers": [{"digest": b}, {"digest": a}]}
        docs = {"official@"+root: index, "official@"+man: manifest}
        proof = platform_receipt("official@"+root, docs.__getitem__)
        self.assertEqual((proof["configDigest"], proof["compressedLayers"]), (cfg, [b, a]))
        index["manifests"].append(index["manifests"][0].copy())
        with self.assertRaises(ValueError):
            platform_receipt("official@"+root, docs.__getitem__)

    def test_scanned_scratch_bytes_must_be_the_complete_recipe_set(self):
        from pathlib import Path
        import tempfile
        from scan_build_stages import read_bytes_hash, verify_staged_rpms
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            pkg = d/"fixture.rpm"
            pkg.write_bytes(b"synthetic input")
            rows = [{"path": "/runtime-rpms/fixture.rpm", "digest": read_bytes_hash(pkg)}]
            self.assertIn(pkg.name, verify_staged_rpms(rows, d))
            (d/"surplus.txt").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                verify_staged_rpms(rows, d)
            (d/"surplus.txt").unlink()
            pkg.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify_staged_rpms(rows, d)

    def test_reject_different_alias_inputs_or_new_target(self):
        for mutate in (lambda d: d["migrate"].update(args={"VCS_REF": "other"}),
                       lambda d: d.update(unreviewed=d["agent"])):
            current = compose_spec()
            mutate(current["target"])
            with self.assertRaises(ValueError):
                create_plan(current, "test")

    def test_do_not_accept_mutable_or_unidentified_intermediates(self):
        first = (ROOT / RECIPES["agent"]).read_text(encoding="utf-8").splitlines()[0]
        for lines in ((first, "FROM maven:latest"), (first, "FROM scratch", "FROM scratch AS runtime"),
                      ("# syntax=docker/dockerfile:1", "FROM scratch"),
                      (first, "FROM scratch AS keep", "ADD https://example.invalid/a /a")):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                describe("test", "\n".join(lines))

    def test_actual_index_only_receipt_seals_selected_raw_documents_and_rejects_mismatch(self):
        import base64,hashlib,json,tarfile,tempfile
        from pathlib import Path
        from unittest.mock import patch
        from test_stage_export_archive import image as make_image
        from scan_build_stages import image_info
        with tempfile.TemporaryDirectory() as folder:
            d=Path(folder);archive=d/"single.tar"
            old,root,cfg=make_image(archive)
            with tarfile.open(archive) as tar:
                desc=json.load(tar.extractfile("index.json"))["manifests"][0]
            image={"Id":old["platformId"],"Os":"linux","Architecture":"amd64","RootFS":{"Layers":old["orderedDiffIDs"]}}
            meta={"app":{"containerimage.digest":root,"containerimage.descriptor":desc}}
            path=d/"app-0-oci.json"
            receipt=verify_export(meta,"app",image,archive=archive,default_id=root,proof_path=path)
            self.assertEqual((receipt["buildOutputDigest"],receipt["manifestDigest"],receipt["configDigest"]),
                             (root,old["platformId"],cfg))
            proof=json.loads(path.read_bytes())
            self.assertEqual(len(proof["absentOtherPlatformOrAttestation"]),1)
            self.assertEqual(proof["orderedDiffIDs"],old["orderedDiffIDs"])
            self.assertEqual(receipt["archiveProofSHA256"],hashlib.sha256(path.read_bytes()).hexdigest())
            for sha in (root,old["platformId"],cfg):
                self.assertEqual("sha256:"+hashlib.sha256(base64.b64decode(proof["sealedDocuments"][sha])).hexdigest(),sha)
            with patch("scan_build_stages.run",return_value=json.dumps([image])):
                self.assertEqual(image_info(receipt["imageId"],expected=receipt),receipt)
            # Some stores return both root index and config; neither may contradict the actual selected bytes.
            both={"app":dict(meta["app"],**{"containerimage.config.digest":cfg})}
            agreed=verify_export(both,"app",image,archive=archive,default_id=root,proof_path=d/"both.json")
            self.assertEqual(agreed["configDigest"],cfg)
            both["app"]["containerimage.config.digest"]="sha256:"+"9"*64
            with self.assertRaises(ValueError):
                verify_export(both,"app",image,archive=archive,default_id=root,proof_path=d/"both-mismatch.json")
            for desc_change, image_change, handle in (
                    ({"size":desc["size"]+1},{},root), ({"digest":cfg},{},root),
                    ({"mediaType":"other"},{},root), ({},{"Architecture":"arm64"},root),
                    ({},{"RootFS":{"Layers":[root]}},root), ({},{},old["platformId"])):
                changed={"app":dict(meta["app"],**{"containerimage.descriptor":desc|desc_change})}
                with self.subTest(change=(desc_change,image_change,handle)), self.assertRaises(ValueError):
                    verify_export(changed,"app",image|image_change,archive=archive,default_id=handle,proof_path=d/"must-not-exist.json")

    def test_metadata_must_match_actual_export_and_platform(self):
        d = "sha256:" + "a"*64
        image = {"Id": d, "Os": "linux", "Architecture": "amd64", "RootFS": {"Layers": [d]}}
        self.assertEqual(verify_export({"a": {"containerimage.config.digest": d}}, "a", image)["imageId"], d)
        manifest = "sha256:" + "c"*64
        data = {"a": {"containerimage.config.digest": d, "containerimage.digest": manifest}}
        desc = {"digest": manifest, "mediaType": "application/vnd.oci.image.manifest.v1+json"}
        receipt = verify_export(data, "a", image | {"Id": manifest, "Descriptor": desc})
        self.assertEqual((receipt["imageId"], receipt["configDigest"]), (manifest, d))
        with self.assertRaises(ValueError):
            verify_export(data, "a", image | {"Id": manifest, "Descriptor": desc | {"mediaType": "index"}})
        for change in ({"Id": "sha256:"+"b"*64}, {"Architecture": "arm64"}, {"RootFS": {"Layers": []}}):
            with self.assertRaises(ValueError):
                verify_export({"a": {"containerimage.config.digest": d}}, "a", image | change)


    def test_local_index_content_id_is_not_a_daemon_handle(self):
        import json,tempfile
        from pathlib import Path
        from unittest.mock import patch
        from scan_build_stages import copy_from, check_scan_identity
        from stage_local_image import bind_reference, bound_reference
        def digest(c): return "sha256:"+c*64
        root,manifest,cfg,layer=(digest(c) for c in "abcd")
        tag="ai-order-review-gateway--build:sabc123"
        cid="9"*64
        expected={"imageId":manifest,"configDigest":cfg,"manifestDigest":manifest,
                  "buildOutputDigest":root,"diffIds":[layer],"platform":"linux/amd64"}
        actual={"Id":manifest,"Os":"linux","Architecture":"amd64","RootFS":{"Layers":[layer]}}
        calls=[]
        def daemon(args, capture=True):
            calls.append(args)
            if args[:3]==["docker","image","inspect"]:
                if args[-1]!=tag:
                    raise ValueError("No such image: selected manifest is not a local handle")
                return root if "--format" in args else json.dumps([actual])
            if args[:2]==["docker","create"]:
                self.assertEqual(args[-1],tag); self.assertIn("--platform",args)
                self.assertIn("--pull",args); return cid
            if args[:2]==["docker","inspect"]:return root
            if args[:2]==["docker","cp"]:return ""
            if args[:2]==["docker","rm"]:return cid
            raise AssertionError(args)
        with self.assertRaises(ValueError):
            bind_reference(daemon,manifest,expected)
        bound=bind_reference(daemon,tag,expected)
        with patch("scan_build_stages.run",side_effect=daemon):
            copy_from(bound,"/verified-input",Path("safe-test-output"))
        self.assertEqual([x[-1] for x in calls if x[:2]==["docker","create"]],[tag])
        self.assertTrue(any(x[:2]==["docker","rm"] for x in calls))
        wrong=bound|{"localRootId":digest("e")}
        with self.assertRaises(ValueError):
            copy_from_checked=False
            with bound_reference(daemon,wrong):copy_from_checked=True
        self.assertFalse(copy_from_checked)
        actual["RootFS"]["Layers"]=[digest("e")]
        with self.assertRaises(ValueError):
            with bound_reference(daemon,bound):pass
        actual["RootFS"]["Layers"]=[layer]
        raw={"Metadata":{"ImageID":cfg,"DiffIDs":[layer]}}
        sbom={"metadata":{"component":{"properties":[
             {"name":"aquasecurity:trivy:ImageID","value":cfg},
             {"name":"aquasecurity:trivy:DiffID","value":layer}]}}}
        check_scan_identity(raw,sbom,bound)
        # Real containerd scanners report the verified root descriptor ID.
        raw_root={"Metadata":{"ImageID":root,"DiffIDs":[layer],"ImageConfig":{
            "architecture":"amd64","os":"linux","rootfs":{"diff_ids":[layer]}}}}
        cdx_root={"metadata":{"component":{"properties":[
            {"name":"aquasecurity:trivy:ImageID","value":root},
            {"name":"aquasecurity:trivy:DiffID","value":layer}]}}}
        check_scan_identity(raw_root,cdx_root,bound)
        with self.assertRaises(ValueError):
            check_scan_identity(raw_root,cdx_root,bound | {"localRootId":digest("e")})
        raw_root["Metadata"]["ImageConfig"]["architecture"]="arm64"
        with self.assertRaises(ValueError):
            check_scan_identity(raw_root,cdx_root,bound)
        with self.assertRaises(ValueError):
            check_scan_identity({"Metadata":{"ImageID":cfg,"DiffIDs":[root]}},sbom,bound)
        wrong_sbom={"metadata":{"component":{"properties":[
            {"name":"aquasecurity:trivy:ImageID","value":cfg}]}}}
        with self.assertRaises(ValueError):
            check_scan_identity(raw,wrong_sbom,bound)

    def test_local_reference_is_rechecked_after_copy_or_scan(self):
        from stage_local_image import bind_reference,bound_reference
        import json
        root="sha256:"+"a"*64;cfg="sha256:"+"b"*64;man="sha256:"+"c"*64;l="sha256:"+"d"*64
        actual={"Id":man,"Os":"linux","Architecture":"amd64","RootFS":{"Layers":[l]}}
        current=[root]
        def daemon(args):
            return current[0] if "--format" in args else json.dumps([actual])
        obj=bind_reference(daemon,"reviewed:runtime",{"imageId":man,"configDigest":cfg,
                "manifestDigest":man,"buildOutputDigest":root,"diffIds":[l]})
        with self.assertRaises(ValueError):
            with bound_reference(daemon,obj) as r:
                self.assertEqual(r,"reviewed:runtime");current[0]=cfg
