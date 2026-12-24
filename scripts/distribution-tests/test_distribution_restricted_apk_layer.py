"""Defensive regression coverage for one narrowly reviewed Caddy APK layer."""
import copy
import datetime as dt
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from test_container_distribution import recycle_temporary

SPEC = importlib.util.spec_from_file_location(
    "container_distribution", Path(__file__).resolve().parents[1] / "verify-container-distribution.py",
)
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
UTC = dt.timezone.utc
START = dt.datetime(2026, 12, 24, 1, 41, 26, tzinfo=UTC)
DB = b"synthetic reviewed package database\n"
NATIVE = b"\x7fELFsynthetic reviewed native bytes"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def layer_bytes(start=START, normal=DB, native=NATIVE, *, fixed_time=1, variable_time=None, extra=False):
    data = io.BytesIO()
    date = int(start.timestamp()) // 86400
    lines = [b"synthetic unchanged record\n"] * 48
    lines[23] = (start.strftime("Running `apk upgrade --no-cache` at %Y-%m-%d %H:%M:%S") + "\n").encode()
    lines[31] = ((start + dt.timedelta(seconds=3)).strftime(
        "Running `apk upgrade --no-cache --no-self-upgrade` at %Y-%m-%d %H:%M:%S") + "\n").encode()
    entries = [
        ("lib/apk/db/installed", normal, fixed_time),
        ("sbin/apk", native, fixed_time),
        ("etc/shadow", ("klogd:!:{}:0:99999:7:::\n".format(date)).encode(),
         int(start.timestamp()) if variable_time is None else variable_time),
        ("var/log/apk.log", b"".join(lines), int(start.timestamp())),
    ]
    if extra:
        entries.append(("unexpected", b"unexpected", fixed_time))
    with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, contents, mtime in entries:
            i = tarfile.TarInfo(name)
            i.size = len(contents)
            i.mtime = mtime
            archive.addfile(i, io.BytesIO(contents))
    return data.getvalue()


def history(start=START):
    return {"created_by": gate.apk_upgrade.COMMAND,
            "created": (start+dt.timedelta(seconds=11)).isoformat()}


class RestrictedLayerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ai-order-distribution-gate-")
        self.root = Path(self.temp.name)
        self.data = layer_bytes()
        self.blob = self.root / "sample.tar"
        self.blob.write_bytes(self.data)
        self.policy = {"kind": "caddy-alpine-apk-upgrade-v1", "memberCount": 4,
                       "transactionMtimePaths": ["etc/shadow", "var/log/apk.log"]}
        self.expected_proof = gate.apk_upgrade.prove_layer(self.blob, history(), self.policy)
        self.policy.update(self.expected_proof)
        self.lock = {"approvedOsDatabases":[
            {"path":"lib/apk/db/installed", "sha256":sha(DB), "bundles":["new"],
             "requiredLayerProof":self.policy, "restrictedNative":{"sbin/apk":sha(NATIVE)}},
            {"path":"lib/apk/db/installed", "sha256":sha(b"old DB"), "bundles":["old"]},
        ], "approvedNativeElfSHA256":[], "approvedLayers":[], "compiledGoPaths":[]}
        self.bundles = {"new": {}, "old": {}}
        self.inventory = {"diffId":"sha256:"+sha(self.data), "errors":[], "goBinaries":[],
                          "files":[{"path":"lib/apk/db/installed","sha256":sha(DB)},
                                   {"path":"sbin/apk","sha256":sha(NATIVE),"elf":True}]}

    def tearDown(self):
        recycle_temporary(self.temp)

    def proof(self, data, h=None):
        self.blob.write_bytes(data)
        return gate.apk_upgrade.prove_layer(self.blob, h or history(), self.policy)

    def test_reviewed_proof_and_ordinary_next_day(self):
        self.assertEqual(self.proof(self.data), self.expected_proof)
        later=START+dt.timedelta(days=1)
        # Same content, same approved metadata, only reviewed date fields changed.
        self.assertEqual(self.proof(layer_bytes(later), history(later)), self.expected_proof)

    def test_unknown_payload_and_fixed_metadata_change_do_not_match(self):
        self.assertNotEqual(self.proof(layer_bytes(normal=b"different")), self.expected_proof)
        self.assertNotEqual(self.proof(layer_bytes(native=b"\x7fELFdifferent")), self.expected_proof)
        self.assertNotEqual(self.proof(layer_bytes(fixed_time=2)), self.expected_proof)

    def test_outside_transaction_and_wrong_history_rejected(self):
        with self.assertRaises(ValueError):
            self.proof(layer_bytes(variable_time=1))
        with self.assertRaises(ValueError):
            self.proof(self.data, {"created_by":"unreviewed","created":history()["created"]})

    def test_extra_member_and_hidden_nonzero_trailer_rejected(self):
        with self.assertRaises(ValueError):
            self.proof(layer_bytes(extra=True))
        with self.assertRaises(ValueError):
            self.proof(self.data[:-1]+b"X")

    def test_new_native_is_scoped_to_restricted_layer(self):
        with self.assertRaisesRegex(ValueError,"exact whole-layer proof"):
            gate.verify_layer(self.inventory, self.lock, self.bundles)
        good=gate.verify_layer(self.inventory,self.lock,self.bundles,self.expected_proof)
        self.assertEqual(good["restrictedLayerProof"],self.expected_proof)
        invalid=dict(self.expected_proof, canonicalSHA256="0"*64)
        with self.assertRaisesRegex(ValueError,"exact whole-layer proof"):
            gate.verify_layer(self.inventory,self.lock,self.bundles,invalid)
        old=copy.deepcopy(self.inventory)
        old["files"][0]["sha256"]=sha(b"old DB")
        with self.assertRaisesRegex(ValueError,"Unreviewed native"):
            gate.verify_layer(old,self.lock,self.bundles,self.expected_proof)

    def _archive(self, data, h):
        config=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":["sha256:"+sha(data)]},
                           "history":[h]}).encode()
        name=sha(config)+".json"
        manifest=json.dumps([{"Config":name,"RepoTags":["fixture:local"],"Layers":["layer.tar"]}]).encode()
        p=self.root/"archive.tar"
        with tarfile.open(p,"w") as f:
            for n,b in [(name,config),("manifest.json",manifest),("layer.tar",data)]:
                i=tarfile.TarInfo(n);i.size=len(b);f.addfile(i,io.BytesIO(b))
        return p

    def test_full_archive_path_computes_proof_and_rejects_unknown_layer(self):
        self.lock.update(buildInputs={},buildInputDirectories={},bundles=[{"id":"new"},{"id":"old"}])
        lock_path=self.root/"lock.json";lock_path.write_text(json.dumps(self.lock),encoding="utf-8")
        # Source-bundle verification itself is covered by the pre-existing suite.
        # This test isolates the actual archive→inventory→history→whole-layer glue.
        with patch.object(gate,"verify_build_inputs",return_value=[]), patch.object(
            gate,"verify_bundle",side_effect=lambda item, *_: {"id":item["id"]},
        ):
            good=gate.verify_archive(self._archive(self.data,history()),lock_path,self.root/"good",self.root)
            self.assertTrue(good["verified"])
            self.assertEqual(good["layers"][0]["restrictedLayerProof"],self.expected_proof)
            with self.assertRaisesRegex(ValueError,"exact whole-layer proof"):
                gate.verify_archive(self._archive(layer_bytes(native=b"\x7fELFdifferent"),history()),
                                    lock_path,self.root/"bad",self.root)


if __name__ == "__main__":
    unittest.main()
