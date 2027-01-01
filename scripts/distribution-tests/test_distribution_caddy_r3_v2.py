"""Pure regression tests for the newly restricted real R3 V2 gate."""
import copy
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from test_distribution_restricted_apk_layer import gate, START, sha, history
from test_container_distribution import recycle_temporary

BASE = ["sha256:" + str(i) * 64 for i in range(1, 6)]
DB = b"synthetic exact reviewed V2 DB\n"
ELFS = {f"usr/lib/synthetic-{i:02}.so": b"\x7fELFsynthetic native " + str(i).encode()
        for i in range(22)}
PATHS = ["etc/shadow", "var/log/apk.log"]


def layer(start=START, *, line_count=50, unknown_time=False, bad_link=False):
    date = int(start.timestamp()) // 86400
    lines = [b"synthetic unchanged record\n"] * line_count
    lines[23] = (start.strftime("Running `apk upgrade --no-cache` at %Y-%m-%d %H:%M:%S") + "\n").encode()
    lines[31] = ((start + dt.timedelta(seconds=3)).strftime(
        "Running `apk upgrade --no-cache --no-self-upgrade` at %Y-%m-%d %H:%M:%S") + "\n").encode()
    items = {
        "lib/apk/db/installed": (DB, 1),
        "etc/shadow": (f"klogd:!:{date}:0:99999:7:::\n".encode(), int(start.timestamp())),
        "var/log/apk.log": (b"".join(lines), int(start.timestamp())),
        **{p:(v, int(start.timestamp()) if unknown_time and i == 0 else 1)
           for i,(p,v) in enumerate(ELFS.items())},
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as ar:
        for name,(content,mtime) in items.items():
            entry=tarfile.TarInfo(name)
            entry.mtime=mtime;entry.size=len(content)
            if bad_link and name=="usr/lib/synthetic-00.so":
                # The raw-header checker rejects a non-link carrying target text.
                entry.linkname="not-a-link"
            ar.addfile(entry,io.BytesIO(content))
    return buf.getvalue()


class CaddyR3V2Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="ai-order-distribution-gate-")
        self.root=Path(self.temp.name);self.blob=self.root/"layer.tar"
        self.policy={"kind":"caddy-alpine-apk-upgrade-v2","memberCount":25,
                     "transactionMtimePaths":PATHS,"transactionMtimeCount":2,
                     "canonicalSHA256":"0"*64,"logLineCount":50,
                     "logHeaderIndices":[23,31],"baseDiffIDs":BASE}
        self.data=layer()
        initial=self.prove(self.data)
        self.policy["canonicalSHA256"]=initial["canonicalSHA256"]
        self.proof={**initial,"baseDiffIDs":BASE}
        self.elf_rows=[{"path":p,"bytes":len(b),"sha256":sha(b)} for p,b in sorted(ELFS.items())]
        self.restricted={"path":"lib/apk/db/installed","sha256":sha(DB),"bundles":["r25"],
                         "requiredLayerProof":self.policy,"databaseBytes":len(DB),
                         "expectedElfFiles":self.elf_rows,
                         "restrictedNative":{x["path"]:x["sha256"] for x in self.elf_rows[:3]}}
        self.lock={"approvedOsDatabases":[self.restricted],"approvedLayers":[],
                   "approvedNativeElfSHA256":[x["sha256"] for x in self.elf_rows[3:]],
                   "compiledGoPaths":[]}
        self.inventory={"diffId":initial["layerDiffID"],"errors":[],"goBinaries":[],
                        "files":[{"path":"lib/apk/db/installed","bytes":len(DB),"sha256":sha(DB)},
                                 *[{**x,"elf":True} for x in self.elf_rows]]}

    def tearDown(self):
        recycle_temporary(self.temp)

    def prove(self, data, start=START):
        self.blob.write_bytes(data)
        return gate.apk_upgrade.prove_layer(self.blob,history(start),self.policy)

    def test_exact_dual_v2_and_next_day(self):
        self.assertTrue(self.proof["independentCanonicalAgreement"])
        self.assertEqual(self.proof["logLineCount"],50)
        self.assertEqual(self.proof["logHeaderIndices"],[23,31])
        later=START+dt.timedelta(days=1)
        p=self.prove(layer(later),later)
        self.assertEqual(p["canonicalSHA256"],self.proof["canonicalSHA256"])
        self.assertNotEqual(p["layerDiffID"],self.proof["layerDiffID"])
        self.assertEqual(p["layerDiffID"],"sha256:"+sha(layer(later)))

    def test_transaction_unknown_and_log_or_raw_link_variants_fail(self):
        for bad in (layer(unknown_time=True),layer(line_count=48),layer(line_count=49),layer(bad_link=True)):
            with self.subTest(kind=sha(bad)),self.assertRaises(ValueError):
                self.prove(bad)
        with patch.object(gate.apk_upgrade,"_independent_layer_proof",return_value={
                "canonicalSHA256":"0"*64,"memberCount":25,"transactionMtimeCount":2,
                "transactionMtimeFlags":[True,True],"logLineCount":50,"logHeaderIndices":[23,31],
                "layerDiffID":"sha256:"+sha(self.data)}):
            with self.assertRaises(ValueError):self.prove(self.data)

    def test_exact_five_base_ancestry_and_bound_diffid(self):
        d=self.proof["layerDiffID"]
        image={"platform":"linux/amd64","rootfsDiffIds":BASE+[d,"sha256:"+"f"*64]}
        item={"index":5,"diffId":d}
        self.assertEqual(gate.v2_base_ancestry(image,item,self.policy),BASE)
        for bad in ({**image,"platform":"linux/arm64"},
                    {**image,"rootfsDiffIds":BASE[::-1]+[d]},
                    {**image,"rootfsDiffIds":BASE+["sha256:"+"0"*64]}):
            with self.assertRaisesRegex(ValueError,"five base"):
                gate.v2_base_ancestry(bad,item,self.policy)
        with self.assertRaises(ValueError):gate.v2_base_ancestry(image,{"index":4,"diffId":d},self.policy)

    def test_actual_db_and_elf_inventory_22_and_restricted_scope(self):
        good=gate.verify_layer(self.inventory,self.lock,{"r25":{}},self.proof)
        self.assertEqual(good["restrictedLayerProof"],self.proof)
        for key,value in (("layerDiffID","sha256:"+"e"*64),("independentCanonicalAgreement",False),
                          ("baseDiffIDs",BASE[::-1]),("logLineCount",48)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                gate.verify_layer(self.inventory,self.lock,{"r25":{}},{**self.proof,key:value})
        for what in ("db-size","missing-elf","extra-elf","wrong-native","bool-size"):
            altered=copy.deepcopy(self.inventory)
            if what=="db-size":altered["files"][0]["bytes"]+=1
            elif what=="missing-elf":altered["files"].pop()
            elif what=="extra-elf":altered["files"].append({**altered["files"][-1],"path":"usr/lib/extra.so"})
            elif what=="wrong-native":altered["files"][1]["sha256"]="f"*64
            else:altered["files"][1]["bytes"]=True
            with self.subTest(what=what),self.assertRaises(ValueError):
                gate.verify_layer(altered,self.lock,{"r25":{}},self.proof)

    def test_real_lock_restricted_new_evidence_is_not_global(self):
        root=Path(__file__).resolve().parents[2]
        l=json.loads((root/"licenses/container-distribution.lock.json").read_text())
        e=l["reviewEvidence"]["caddyMusl20261230WholeLayerR3"]
        rows=[p for p in l["approvedOsDatabases"] if p["sha256"]==e["osDatabaseSHA256"]]
        self.assertEqual(len(rows),1)
        p=rows[0];q=p["requiredLayerProof"]
        self.assertEqual((q["kind"],q["memberCount"],q["transactionMtimeCount"],q["logLineCount"]),("caddy-alpine-apk-upgrade-v2",89,37,50))
        self.assertEqual(q["logHeaderIndices"],[23,31])
        self.assertEqual(q["canonicalSHA256"],"80b1f79ad1b28ddb7655e473b7102e7110a38ee64889bb71e3cbee0798e4ac73")
        self.assertEqual(len(q["transactionMtimePaths"]),37)
        self.assertEqual(len(q["baseDiffIDs"]),5)
        self.assertEqual(len(p["expectedElfFiles"]),22)
        self.assertEqual(len(p["restrictedNative"]),3)
        self.assertTrue(set(p["restrictedNative"].values()).isdisjoint(l["approvedNativeElfSHA256"]))
        self.assertNotIn(e["actualDiagnosticLayerDiffId"],[x["diffId"] for x in l["approvedLayers"]])
        self.assertEqual(len(e["originSourceGroups"]),20)
        self.assertEqual(sha((root/"scripts/caddy_short_layer_secondary.py").read_bytes()),l["buildInputs"]["scripts/caddy_short_layer_secondary.py"])


if __name__=="__main__":
    unittest.main()
