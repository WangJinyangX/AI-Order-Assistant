import contextlib
import io
import json
import unittest
import public_ci_diagnostics as diag
from dependency_scan_coverage import coordinate, public_go_coordinates, public_supplement_projection


def fixture():
    images={}; refs={}; stages={}; i=1
    def image(n):
        nonlocal i
        key="sha256:"+format(i,"064x");i+=1
        images[key]={"imageId":key,"findings":n,"fixable":n,"packages":1}
        return key
    for ref in sorted(diag.RAW_ROLES):
        refs[ref]=image(3)
    for name in sorted(diag.STAGES):
        stages[name]={"findings":0,"fixable":0} if name=="mysql--runtime-rpms" else {"imageId":image(1 if name=="gateway" else 0)}
    inputs={name:{"findings":0,"fixable":0,"coordinateCoverage":{"findings":2 if name=="proxy--build" else 0}} for name in diag.GO_STAGES}
    return {"scanner":diag.SCANNER,"source":"a"*40,"images":images,"rawRefs":refs,"stages":stages,"buildInputs":inputs,"errors":{},"verifiedFileCopies":8,"productionPython":{"coordinateCoverage":{"findings":0}},"productionMaven":{"coordinateCoverage":{"findings":4}},"productionMavenTool":{"coordinateCoverage":{"findings":0}},"findings":40,"reviewedReplacedRawFindings":0,"reviewedMetadataOnlyFindings":0,"unresolvedFindings":7,"unresolvedBeforeReferenceDisposition":40,"status":"review-required"}


def raw_row(purl,name,version,advisory="CVE-2026-12345",fix="3.0.1"):
    return {"Packages":[{"ID":"ident","Name":name,"Version":version,"Identifier":{"PURL":purl}}],"Vulnerabilities":[{"PkgID":"ident","PkgName":name,"InstalledVersion":version,"PkgIdentifier":{"PURL":purl},"VulnerabilityID":advisory,"FixedVersion":fix,"Severity":"HIGH","Description":"NEVER_PUBLISH_SECRET_FIXTURE"}]}


class PublicRoleTests(unittest.TestCase):
    def test_known_only_raw_reference_preserved_not_actual_stage_or_inputs(self):
        data=fixture();disposition=diag.raw_reference_disposition(data,0)
        self.assertTrue(disposition["actualCompleteKnownScope"])
        self.assertEqual(disposition["retainedRawReferenceFindings"],33)
        self.assertEqual(len(disposition["roles"]),11)
        data["retainedRawReferenceScope"]=disposition
        result=json.loads(diag.stage_line(data,{"source":"a"*40,"run":1,"attempt":1}))
        self.assertEqual((result["findingCount"],result["unresolvedBeforeReferenceDisposition"],result["retainedRawReferenceFindings"],result["unresolvedFindingCount"]),(40,40,33,7))
        self.assertEqual(result["gate"],"review-required")
        # Replacement rows are accounted once, never twice.
        self.assertEqual(diag.raw_reference_disposition(data,5)["retainedRawReferenceFindings"],28)

    def test_shared_stage_unknown_incomplete_and_errors_never_disposed(self):
        data=fixture();r=next(iter(data["rawRefs"].values()));old=data["stages"]["gateway"]["imageId"]
        data["stages"]["gateway"]["imageId"]=r;data["images"].pop(old)
        self.assertEqual(diag.raw_reference_disposition(data,0)["retainedRawReferenceFindings"],30)
        self.assertNotIn(r,[v["imageId"] for v in diag.raw_reference_disposition(data,0)["roles"]])
        for change in (lambda x:x["stages"].pop("agent"),lambda x:x.pop("verifiedFileCopies"),lambda x:x["errors"].update({"raw:unknown":"private"}),lambda x:x["rawRefs"].update({"unknown":r}),lambda x:x["images"].update({"unknown":{}})):
            x=fixture();change(x);self.assertEqual(diag.raw_reference_disposition(x,0)["retainedRawReferenceFindings"],0)

    def test_exact_public_package_and_unknown_rows(self):
        key=coordinate("maven","org.apache.maven:maven-core","3.0.0");private=coordinate("maven","example.private:internal","1.0.0")
        known=raw_row(key,"org.apache.maven:maven-core","3.0.0");unknown=raw_row(private,"example.private:internal","1.0.0");bad=raw_row(key,"org.apache.maven:maven-core","3.0.0",advisory="NEVER_PUBLISH_SECRET_FIXTURE")
        f=raw_row(key,"org.apache.maven:maven-core","3.0.0",fix="/private/NEVER_PUBLISH_SECRET_FIXTURE")
        result=public_supplement_projection({"Results":[known,unknown,bad,f]}, {key,private}, {key}, "production-maven",4)
        self.assertEqual(len(result["publicRows"]),2);self.assertEqual(result["unknownOrUnpublishedRows"],2)
        self.assertEqual(result["publicRows"][0]["scannerListedFixedVersions"],["3.0.1"])
        self.assertFalse(result["publicRows"][1]["fixedVersionFieldRecognized"])
        self.assertNotIn("NEVER_PUBLISH_SECRET_FIXTURE",json.dumps(result));self.assertNotIn("example.private",json.dumps(result))
        known["Packages"].append(dict(known["Packages"][0]));self.assertEqual(public_supplement_projection({"Results":[known]},{key},{key},"production-maven",1)["unknownOrUnpublishedRows"],1)

    def test_go_declared_public_lock_only(self):
        text="github.com/public/go-module v1.2.3/go.mod h1:abc=\nprivate.invalid/hidden/dependency v2.0.0 h1:abc=\n"
        self.assertEqual(public_go_coordinates(text,{"github.com/public/go-module"}),{coordinate("golang","github.com/public/go-module","v1.2.3")})

    def test_safe_emission_existing_review_does_not_waive_unknown(self):
        key=coordinate("maven","org.apache.maven:maven-core","3.0.0")
        p=public_supplement_projection({"Results":[raw_row(key,"org.apache.maven:maven-core","3.0.0")]},{key},{key},"production-maven",2)
        p["publicRows"][0]["roleEvidence"]={"actualResolverJARPresent":True,"actualPackagingPluginRealmSelected":False}
        report={"productionMaven":{"coordinateCoverage":{"findings":2,"publicAdvisoryProjection":p}},"reviewedProductionMavenMetadataScope":{"reviewedFindings":1,"reviewedRows":[{"resultOrdinal":0,"vulnerabilityOrdinal":0,"coordinate":key}]}}
        out=io.StringIO()
        with contextlib.redirect_stdout(out):diag.emit_public_supplements(report,{"run":1,"attempt":1,"source":"a"*40})
        x=json.loads(out.getvalue());self.assertEqual(x["actualUnresolvedUnpublishedRows"],1);self.assertEqual(x["actualUnresolvedPublicRows"],0)
        self.assertTrue(x["publicRows"][0]["actualPreviouslyReviewedMetadataOnly"])
        self.assertNotIn("NEVER_PUBLISH_SECRET_FIXTURE",out.getvalue())
        p["unexpected"]= "NEVER_PUBLISH_SECRET_FIXTURE";out=io.StringIO()
        with contextlib.redirect_stdout(out):diag.emit_public_supplements(report,{"run":1,"attempt":1,"source":"a"*40})
        self.assertFalse(json.loads(out.getvalue())["projectionAvailable"]);self.assertNotIn("NEVER_PUBLISH_SECRET_FIXTURE",out.getvalue())

if __name__=="__main__":unittest.main()
