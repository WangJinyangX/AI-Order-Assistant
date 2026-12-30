"""Pure replaced old product binary scope; no real Docker, images or network."""
import copy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import raw_replaced_binary_scope as scope
import public_ci_diagnostics as diagnostic

ROOT=Path(__file__).resolve().parents[1]
PURL="pkg:golang/example.org/example@v1.0.0"
CURRENT_PURL="pkg:golang/example.org/example@v1.1.0"
LINKED={("example.org/example","1.1.0"),("stdlib","1.27.5")}
DEST="/bin/prometheus"
MARKER="PRIVATE-NEVER-PUBLISH"
RAW="sha256:"+"1"*64
FINAL="sha256:"+"2"*64
BUILD="sha256:"+"3"*64
BASE_LAYER="sha256:"+"4"*64
FINAL_LAYER="sha256:"+"5"*64
OLD_BINARY="sha256:"+"6"*64
NEW_BINARY="sha256:"+"7"*64
ACTUAL={"source":"a"*40,"run":1,"attempt":1}


def scanner(raw=True):
    packages=[{"ID":"id1","Name":"example.org/example","Version":"v1.0.0" if raw else "v1.1.0","Identifier":{"PURL":PURL if raw else CURRENT_PURL}}]
    vulns=[{"PkgID":"id1","PkgName":"example.org/example","InstalledVersion":"v1.0.0",
            "PkgIdentifier":{"PURL":PURL},"VulnerabilityID":"GO-TEST-1","Severity":"MEDIUM"},
           {"PkgID":"wrong-id","PkgName":"example.org/example","InstalledVersion":"v1.0.0",
            "PkgIdentifier":{"PURL":PURL},"VulnerabilityID":"GO-TEST-2","Severity":"HIGH"}] if raw else []
    return {"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Type":"gobinary","Target":DEST[1:],
                                          "Packages":packages,"Vulnerabilities":vulns}]}


def cdx(raw=True):
    return {"bomFormat":"CycloneDX","components":[{"purl":PURL if raw else CURRENT_PURL}]}


def image(i,layers):
    return {"imageId":i,"configDigest":i,"manifestDigest":i,"localRootId":i,"platform":"linux/amd64","diffIds":layers}


def write(out,name,q):
    b=json.dumps(q).encode();(out/name).write_bytes(b);return scope.digest_bytes(b)


def fixture(out):
    rule=scope.RULES["prometheus"]
    old=image(RAW,[BASE_LAYER]);current=image(FINAL,[BASE_LAYER,FINAL_LAYER]);build=image(BUILD,[FINAL_LAYER])
    report={"source":ACTUAL["source"],"scanner":diagnostic.SCANNER,"status":"review-required",
            "images":{},"rawRefs":{rule["ref"]:RAW},"stages":{"prometheus":{"imageId":FINAL},
                "prometheus--build":{"imageId":BUILD}},"buildInputs":{},"errors":{},"verifiedFileCopies":1,"findings":2}
    for obj,vulns in ((old,2),(current,0),(build,0)):
        i=obj["imageId"];stem="image-"+i.split(":")[1]
        raw,cdxname=stem+".trivy.json",stem+".cdx.json"
        report["images"][i]=obj|{"report":raw,"reportSha256":write(out,raw,scanner(vulns>0)),
                                "sbom":cdxname,"sbomSha256":write(out,cdxname,cdx(vulns>0)),"findings":vulns,"fixable":0,"packages":1}
    write(out,"copied-inputs.json",[{"service":"prometheus","stage":"build","source":"/out/prometheus",
             "sourceImageId":BUILD,"destination":DEST,"destinationImageId":FINAL,"bytes":22,
             "sha256":NEW_BINARY,"goBuildInfo":"go-modules-prometheus.txt"}])
    (out/"go-modules-prometheus.txt").write_text("/out/prometheus: go1.27.5\n\tpath\tgithub.com/prometheus/prometheus/cmd/prometheus\n\tmod\tgithub.com/prometheus/prometheus\t(devel)\n\tdep\texample.org/example\tv1.1.0\th1:example\n",encoding="utf-8")
    proof={"recipes":{"prometheus":{"recipe":rule["recipe"],"recipeSha256":rule["recipeSHA256"],
                              "stages":[{"base":rule["ref"],"origin":"registry","target":"prometheus"}]}}}
    return report,proof,{rule["ref"]:old},{"prometheus":current,"prometheus--build":build}


class RawReplacementScopeTest(unittest.TestCase):
    def test_exact_raw_package_coordinate_only(self):
        i,count,rows=scope.qualifying_rows(scanner(),cdx(),scanner(False),cdx(False),DEST,LINKED)
        self.assertEqual((i,count,rows),(0,2,[0]))
        raw=scanner();raw["Results"][0]["Vulnerabilities"][0].pop("PkgID")
        self.assertEqual(scope.qualifying_rows(raw,cdx(),scanner(False),cdx(False),DEST,LINKED)[2],[0])
        raw=scanner();raw["Results"][0]["Vulnerabilities"][0].pop("PkgIdentifier")
        self.assertEqual(scope.qualifying_rows(raw,cdx(),scanner(False),cdx(False),DEST,LINKED)[2],[0])
        raw["Results"][0]["Vulnerabilities"][0].pop("PkgID")
        self.assertEqual(scope.qualifying_rows(raw,cdx(),scanner(False),cdx(False),DEST,LINKED)[2],[])
        raw=scanner();raw["Results"][0]["Vulnerabilities"][0]["InstalledVersion"]="v0.1.0"
        self.assertEqual(scope.qualifying_rows(raw,cdx(),scanner(False),cdx(False),DEST,LINKED)[2],[])
        current=scanner(False);current["Results"][0]["Packages"]=scanner()["Results"][0]["Packages"]
        self.assertEqual(scope.qualifying_rows(scanner(),cdx(),current,cdx(),DEST,LINKED)[2],[])
        self.assertEqual(scope.qualifying_rows(scanner(),cdx(),scanner(False),cdx(False),DEST,{("example.org/example","1.0.0")})[2],[])


    def test_current_package_without_purl_still_blocks_same_version(self):
        current=scanner(False)
        current["Results"][0]["Packages"].append({"Name":"example.org/example","Version":"v1.0.0"})
        self.assertEqual(scope.qualifying_rows(scanner(),cdx(),current,cdx(False),DEST,LINKED)[2],[])
        for malformed in ({"Class":"other","Packages":["not-an-actual-package"]}, "not-an-actual-result"):
            invalid=copy.deepcopy(current);invalid["Results"].append(malformed)
            with self.assertRaises(ValueError):
                scope.qualifying_rows(scanner(),cdx(),invalid,cdx(False),DEST,LINKED)

    def test_linked_main_path_and_actual_dependencies_not_synthetic_stdlib(self):
        head=b"/out/prometheus: go1.27.5\n"
        path=b"\tpath\tgithub.com/prometheus/prometheus/cmd/prometheus\n"
        mod=b"\tmod\tgithub.com/prometheus/prometheus\t(devel)\n"
        dep=b"\tdep\texample.org/example\tv1.1.0\th1:example\n"
        replacement=b"\t=>\texample.org/alternate\tv1.2.0\th1:example\n"
        linked=scope.current_linked(head+path+mod+dep+replacement,"/out/prometheus")
        self.assertIn(("example.org/example","1.1.0"),linked)
        self.assertIn(("example.org/alternate","1.2.0"),linked)
        for raw in (head,head+path+mod,head+path+dep,head+mod+dep,head+path+path+mod+dep,head+path+mod+mod+dep):
            with self.subTest(rows=len(raw.splitlines())),self.assertRaises(ValueError):
                scope.current_linked(raw,"/out/prometheus")

    def test_current_scope_unknown_or_incomplete_never_resolves(self):
        for case in ("duplicate","empty","current-finding","wrong-target","missing-cdx"):
            raw,current,old_cdx,new_cdx=scanner(),scanner(False),cdx(),cdx(False)
            if case=="duplicate":current["Results"].append(copy.deepcopy(current["Results"][0]))
            if case=="empty":current["Results"][0]["Packages"]=[]
            if case=="current-finding":current=scanner()
            if case=="wrong-target":current["Results"][0]["Target"]=MARKER
            if case=="missing-cdx":new_cdx={"bomFormat":"CycloneDX","components":[{"purl":"pkg:golang/other@1"}]}
            with self.subTest(case=case),self.assertRaises(ValueError):
                scope.qualifying_rows(raw,old_cdx,current,new_cdx,DEST,LINKED)

    def test_same_actual_copy_ancestry_and_original_row_counts(self):
        with TemporaryDirectory() as d:
            out=Path(d).resolve(); report,proof,old,new=fixture(out)
            def old_hash(obj,path):
                self.assertEqual((obj["imageId"],path),(RAW,DEST))
                return 17,OLD_BINARY
            evidence=scope.collect(report,proof,old,new,out,ROOT,old_hash)
            n,rows,failures=scope.summarize(evidence,report)
            self.assertEqual(n,1);self.assertEqual(rows,[{"role":"raw:prometheus-base","binary":"prometheus","rawTargetFindings":2,"reviewedReplacedFindings":1}])
            report["rawReplacedGoBinaryScope"]=evidence;report["reviewedReplacedRawFindings"]=1;report["unresolvedFindings"]=1
            result=json.loads(diagnostic.stage_line(report,ACTUAL))
            self.assertEqual((result["findingCount"],result["reviewedReplacedRawFindings"],result["unresolvedFindingCount"]),(2,1,1))
            self.assertEqual(result["gate"],"review-required")
            self.assertNotIn(MARKER,json.dumps(result))
            bad=copy.deepcopy(evidence);bad["proofs"].append(copy.deepcopy(bad["proofs"][0]))
            with self.assertRaises(ValueError):scope.summarize(bad,report)

    def test_same_old_file_or_changed_ancestry_never_disposes(self):
        with TemporaryDirectory() as d:
            out=Path(d).resolve();r,p,o,n=fixture(out)
            evidence=scope.collect(r,p,o,n,out,ROOT,lambda *_:(22,NEW_BINARY))
            self.assertEqual(scope.summarize(evidence,r)[0],0)
            n["prometheus"]["diffIds"]=[FINAL_LAYER]
            evidence=scope.collect(r,p,o,n,out,ROOT,lambda *_:(17,OLD_BINARY))
            self.assertEqual(scope.summarize(evidence,r)[0],0)
