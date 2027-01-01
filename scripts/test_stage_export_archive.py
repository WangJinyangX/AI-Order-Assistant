from pathlib import Path
import gzip, hashlib, io, json, tarfile, tempfile, unittest
from stage_export_archive import bind, digest, path_for


def image(p, *, bad_root=False, missing_selected=False, wrong_layer=False):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:") as a:
        info = tarfile.TarInfo("demo.txt")
        info.size = 4
        a.addfile(info, io.BytesIO(b"demo"))
    payload = raw.getvalue()
    packed = gzip.compress(payload, mtime=0)
    files = {}

    def add(data, media, platform=None):
        if isinstance(data, dict):
            data = json.dumps(data, separators=(",", ":")).encode()
        desc = {"digest": digest(data), "size": len(data), "mediaType": media}
        files[path_for(desc["digest"])] = data
        if platform:
            desc["platform"] = platform
        return desc

    cfg = add(
        {
            "os": "linux",
            "architecture": "amd64",
            "rootfs": {"type": "layers", "diff_ids": [digest(payload)]},
        },
        "application/vnd.oci.image.config.v1+json",
    )
    layer = add(packed, "application/vnd.oci.image.layer.v1.tar+gzip")
    selected = add(
        {"schemaVersion": 2, "config": cfg, "layers": [layer]},
        "application/vnd.oci.image.manifest.v1+json",
        {"os": "linux", "architecture": "amd64"},
    )
    other = {
        "digest": "sha256:" + "5" * 64,
        "size": 100,
        "mediaType": selected["mediaType"],
        "platform": {"os": "linux", "architecture": "arm64"},
    }
    root = add(
        {"schemaVersion": 2, "manifests": [selected, other]},
        "application/vnd.oci.image.index.v1+json",
    )
    files["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [root]}).encode()
    files["manifest.json"] = json.dumps(
        [{"Config": path_for(cfg["digest"]), "Layers": [path_for(layer["digest"])]}]
    ).encode()
    if missing_selected:
        del files[path_for(selected["digest"])]
    if wrong_layer:
        files[path_for(layer["digest"])] = b"bad"
    with tarfile.open(p, "w:") as out:
        for k, v in files.items():
            m = tarfile.TarInfo(k)
            m.size = len(v)
            out.addfile(m, io.BytesIO(v))
    return (
        {
            "id": root["digest"],
            "platformId": selected["digest"],
            "orderedDiffIDs": [digest(payload)],
        },
        ("sha256:" + "1" * 64 if bad_root else root["digest"]),
        cfg["digest"],
    )


class Proof(unittest.TestCase):
    def test_two_matching_platform_manifests_cannot_be_accepted(self):
        import json,tarfile
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"original.tar";local,root,_=image(p)
            with tarfile.open(p) as tar:
                members={m.name:tar.extractfile(m).read() for m in tar if m.isfile()}
            top=json.loads(members["index.json"]);target=top["manifests"][0];key=path_for(root)
            inner=json.loads(members.pop(key));inner["manifests"].append(inner["manifests"][0])
            data=json.dumps(inner).encode();newroot=digest(data);target.update(digest=newroot,size=len(data))
            members[path_for(newroot)]=data;members["index.json"]=json.dumps(top).encode()
            with tarfile.open(p,"w:") as out:
                for name,data in members.items():
                    ent=tarfile.TarInfo(name);ent.size=len(data);out.addfile(ent,io.BytesIO(data))
            with self.assertRaisesRegex(ValueError,"Ambiguous"):
                bind(p,local|{"id":newroot},newroot)

    def test_exact(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p)
            r = bind(p, local, root)
            self.assertEqual(r["configDigest"], cfg)
            self.assertEqual(len(r["absentOtherPlatformOrAttestation"]), 1)

    def test_root(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p, bad_root=True)
            with self.assertRaises(ValueError):
                bind(p, local, root)

    def test_selected_missing(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p, missing_selected=True)
            with self.assertRaises(KeyError):
                bind(p, local, root)

    def test_content(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p, wrong_layer=True)
            with self.assertRaises(ValueError):
                bind(p, local, root)

    def test_wrong_platform(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p)
            local["platformId"] = "sha256:" + "9" * 64
            with self.assertRaises(ValueError):
                bind(p, local, root)

    def test_classic_explicit_config(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p)
            local["id"] = local["platformId"] = cfg
            r = bind(p, local, root, cfg)
            self.assertEqual(r["configDigest"], cfg)

    def test_wrong_config(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p)
            with self.assertRaises(ValueError):
                bind(p, local, root, "sha256:" + "8" * 64)

    def test_wrong_diff_ids(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.tar"
            local, root, cfg = image(p)
            local["orderedDiffIDs"] = ["sha256:" + "1" * 64]
            with self.assertRaises(ValueError):
                bind(p, local, root)


if __name__ == "__main__":
    unittest.main()
