from pathlib import Path
import copy
import hashlib
import tempfile
import unittest

from reviewed_supplement_metadata import policies,maven_metadata,go_metadata,review,verify_supplement,POLICY_SHA256
from dependency_scan_coverage import coordinate

MAVEN="pkg:maven/example.synthetic/component@1.2.3"
GO="pkg:golang/example.invalid/mod@v1.2.3"
POM=b"<project/>"
POMSHA=hashlib.sha256(POM).hexdigest()
SHA="a"*64
AD={"id":"GHSA-abcd-efgh-ijkl","aliases":["CVE-2001-12345"]}
DOC={"roles":{"test-maven":[{"name":"example.synthetic:component","version":"1.2.3","pomSHA256":POMSHA,"advisories":[AD]}],
              "proxy--build-go":[{"name":"example.invalid/mod","version":"v1.2.3","modSHA256":SHA,"infoSHA256":SHA,"advisories":[AD]}]}}


def raw(purl=MAVEN,name="example.synthetic:component",version="1.2.3"):
    return {"SchemaVersion":2,"ArtifactType":"cyclonedx","Results":[{"Packages":[{"Name":name,"Version":version,"ID":"one","Identifier":{"PURL":purl}}],
        "Vulnerabilities":[{"PkgName":name,"InstalledVersion":version,"PkgID":"one","VulnerabilityID":"CVE-2001-12345","PkgIdentifier":{"PURL":purl}}]}]}


class ReviewedMetadataTests(unittest.TestCase):
    def test_lexical_child_boundary_before_open(self):
        from reviewed_supplement_metadata import ordinary_child
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for parts in (("..","not-opened"),("C:","not-opened"),("/not-opened",),("a\\b",),(".",),()):
                with self.assertRaises(ValueError):ordinary_child(root,parts)
    def test_maven_exact_pom_and_real_role_not_an_implementation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); d=root/"example/synthetic/component/1.2.3";d.mkdir(parents=True)
            p=d/"component-1.2.3.pom";p.write_bytes(POM)
            name="example/synthetic/component/1.2.3/component-1.2.3.pom"
            active="other/role/1/role-1.jar"
            import zipfile
            jar=root/active;jar.parent.mkdir(parents=True)
            def write_jar(version):
                with zipfile.ZipFile(jar,"w") as z:
                    if version is not None:z.writestr("META-INF/maven/example.synthetic/component/pom.properties",
                        "groupId=example.synthetic\nartifactId=component\nversion="+version+"\n")
                return "sha256:"+hashlib.sha256(jar.read_bytes()).hexdigest()
            files={name:"sha256:"+POMSHA,active:write_jar(None)}
            binding={"phase":"test","realms":{"active":{"plugin":{"file":active},"included":{}}},"testResolverInputs":{"one":{"file":active}}}
            self.assertEqual(set(maven_metadata(DOC,root,files,binding)),{MAVEN})
            files[active]=write_jar("1.2.3")
            self.assertEqual(maven_metadata(DOC,root,files,binding),{})
            files[active]=write_jar("2.0.0")
            self.assertEqual(set(maven_metadata(DOC,root,files,binding)),{MAVEN})
            for bad in (d/"component-1.2.3.jar", d/"unexpected.bin"):
                bad.write_bytes(b"payload")
                self.assertEqual(maven_metadata(DOC,root,files,binding),{})
                bad.unlink()
            wrong=dict(files);wrong[name]="sha256:"+SHA
            self.assertEqual(maven_metadata(DOC,root,wrong,binding),{})
            p.write_bytes(b"different")
            self.assertEqual(maven_metadata(DOC,root,files,binding),{})
            p.write_bytes(POM)
            bad=copy.deepcopy(binding);bad["realms"]["active"]["included"]["bad"]={"file":name}
            self.assertEqual(maven_metadata(DOC,root,files,bad),{})
    def test_go_exact_same_metadata_no_actual_code_role(self):
        line=f"example.invalid/mod v1.2.3 metadata-only {SHA} {SHA}"
        another="pkg:golang/example.invalid/other@v1.2.3";selected={GO,another}; linked={("example.invalid/other","1.2.3")}
        self.assertEqual(set(go_metadata(DOC,line,selected,{another},{another},linked)),{GO})
        self.assertEqual(go_metadata(DOC,line,selected,selected,{another},linked),{})
        self.assertEqual(go_metadata(DOC,line,selected,{another},selected,linked),{})
        self.assertEqual(go_metadata(DOC,line,selected,{another},{another},linked|{("example.invalid/mod","1.2.3")}),{})
        self.assertEqual(go_metadata(DOC,"example.invalid/mod v1.2.3 unproved - -",selected,{another},{another},linked),{})
        with self.assertRaises(ValueError):go_metadata(DOC,line+"\n"+line,selected,{another},{another},linked)
    def test_actual_raw_rows_exact_advisory_coordinate_and_inventory(self):
        candidate=policies(DOC,"test-maven");proven={MAVEN:{"kind":"actual-maven-resolver-pom-only"}};self.assertEqual(review(raw(),candidate,proven,{MAVEN})["reviewedFindings"],1)
        for field,value in (("VulnerabilityID","CVE-2001-99999"),("InstalledVersion","2.3"),("PkgID","wrong"),("PkgIdentifier",{"PURL":"bad"})):
            bad=raw();bad["Results"][0]["Vulnerabilities"][0][field]=value
            result=review(bad,candidate,proven,{MAVEN});self.assertEqual((result["rawFindings"],result["reviewedFindings"]),(1,0))
        bad=raw();bad["Results"][0]["Packages"]*=2
        self.assertEqual(review(bad,candidate,proven,{MAVEN})["reviewedFindings"],0)
        self.assertEqual(review(raw(),candidate,{}, {MAVEN})["reviewedFindings"],0)
        self.assertEqual(review(raw(),candidate,proven,set())["reviewedFindings"],0)

    def test_actual_supplement_same_coverage_and_original_raw_bytes(self):
        import json
        label="test-maven"
        with tempfile.TemporaryDirectory() as td:
            out=Path(td);orig=out/(label+"-exact-inputs.trivy.json");doc=raw()
            doc["ArtifactName"]="/reports/"+label+"-exact-inputs.cdx.json";orig.write_text(json.dumps(doc),encoding="utf8")
            sha=lambda p:"sha256:"+hashlib.sha256(p.read_bytes()).hexdigest()
            recv=out/(label+"-coverage.json");recv.write_text(json.dumps({"supplementalReportSha256":sha(orig),"stillMissing":[],
                "missingPrimary":[MAVEN],"matchedSupplement":[MAVEN],"supplementFindings":1}),encoding="utf8")
            cov={"coverage":recv.name,"coverageSha256":sha(recv),"matchedSupplement":1,"findings":1}
            proof={MAVEN:{"kind":"actual-maven-resolver-pom-only"}}
            self.assertEqual(verify_supplement(out,label,cov,policies(DOC,label),proof)["reviewedFindings"],1)
            orig.write_text(json.dumps(doc)+" ",encoding="utf8")
            with self.assertRaises(ValueError):verify_supplement(out,label,cov,policies(DOC,label),proof)

    def test_public_summary_valid_scope_only_keeps_original_raw_total(self):
        import json
        from reviewed_supplement_metadata import POLICY
        from public_ci_diagnostics import test_input_line
        from test_public_test_input_diagnostics import ACTUAL,OWNED,instance,primary
        policy=json.loads(POLICY.read_bytes());candidate=policies(policy,"test-maven")
        key,row=next(iter(candidate.items()))
        proof={"kind":"actual-maven-resolver-pom-only","pomSHA256":row["pomSHA256"]}
        scope={"policySHA256":POLICY_SHA256,"rawFindings":1,"reviewedFindings":1,
               "reviewedRows":[{"resultOrdinal":0,"vulnerabilityOrdinal":0,"coordinate":key,
                                 "matchedPublicAdvisoryIDs":[row["advisories"][0]["id"]],"actualProof":proof}]}
        report,owned=instance();report.update(errors={},vulnerabilityFindings=1,reviewedMetadataOnlyFindings=1,
              unresolvedFindings=0,status="scanned-no-unresolved-vulnerabilities",reviewedTestMavenMetadataScope=scope)
        for role in report["targets"]:
            report["targets"][role]=primary()
            if role!="source":report["targets"][role]["coordinateCoverage"]={"findings":int(role=="test-maven")}
        report["images"]={OWNED:{**primary(),"observedCreateId":OWNED}}
        q=json.loads(test_input_line(report,ACTUAL,owned,True));self.assertEqual((q["findingCount"],q["reviewedMetadataOnlyFindings"],q["unresolvedFindingCount"]),(1,1,0))
        bad=copy.deepcopy(report);bad["reviewedTestMavenMetadataScope"]["reviewedRows"][0]["matchedPublicAdvisoryIDs"]=["UNKNOWN"]
        with self.assertRaises(ValueError):test_input_line(bad,ACTUAL,owned,True)
        bad=copy.deepcopy(report);bad["reviewedTestMavenMetadataScope"]["reviewedRows"][0]["actualProof"]["pomSHA256"]="wrong"
        with self.assertRaises(ValueError):test_input_line(bad,ACTUAL,owned,True)
        bad=copy.deepcopy(report);bad["status"]="scanned-no-known-vulnerabilities"
        with self.assertRaises(ValueError):test_input_line(bad,ACTUAL,owned,True)

if __name__=="__main__":unittest.main()
