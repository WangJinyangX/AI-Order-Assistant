import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from dependency_scan_coverage import coordinate
from product_release_risk_scope import (FINAL_ROLES, BOOT_TOOLS, LIMITED_STATUS, classify_supplement,
    gateway_actual_gavs, linked_go_coords, public_scope, set_digest, row_coordinate, auxiliary_disposition, bind_product_identified_coverage, agent_inherited_installed_ancestry)


def package(name,ver):
    return {"Name":name,"Version":ver,"Identifier":{"PURL":coordinate("golang",name,ver)}}


def vuln(name,ver,**extra):
    return {"PkgName":name,"InstalledVersion":ver,"Severity":"HIGH","VulnerabilityID":"CVE-2026-12345",**extra}


def raw(packages,vulns):
    return {"Results":[{"Packages":packages,"Vulnerabilities":vulns}]}


A=coordinate("golang","public.example/a","v1.2.3")
B=coordinate("golang","public.example/b","v1.2.3")
C=coordinate("golang","public.example/c","v1.2.3")


class SupplementalScopeTest(unittest.TestCase):
    def test_whole_exact_disjoint_input_can_disclose_unknown(self):
        data=raw([package("public.example/a","v1.2.3")],[vuln("unrecognized","v1.2.3")])
        result=classify_supplement(data,{A},{B},set())
        self.assertEqual(result["retainedUnclassifiedDisjointInput"],1)
        self.assertEqual(result["unclassifiedPossibleProduct"],0)
        self.assertTrue(result["wholeMeasuredInputDisjointFromProduct"])

    def test_mixed_input_keeps_unknown_potential_product_blocking(self):
        data=raw([package("public.example/a","v1.2.3"),package("public.example/b","v1.2.3")],[vuln("unrecognized","v1.2.3")])
        result=classify_supplement(data,{A,B},{B},set())
        self.assertEqual(result["retainedUnclassifiedDisjointInput"],0)
        self.assertEqual(result["unclassifiedPossibleProduct"],1)

    def test_known_overlap_hard_even_when_final_scan_zero(self):
        data=raw([package("public.example/a","v1.2.3"),package("public.example/b","v1.2.3")], [vuln("public.example/a","v1.2.3"),vuln("public.example/b","v1.2.3")])
        result=classify_supplement(data,{A,B},{B},set())
        self.assertEqual(result["retainedKnownOutsideProduct"],1)
        self.assertEqual(result["knownProductOverlap"],1)

    def test_prior_review_ordinal_not_double_counted(self):
        data=raw([package("public.example/a","v1.2.3")],[vuln("public.example/a","v1.2.3"),vuln("public.example/a","v1.2.3")])
        result=classify_supplement(data,{A},{B},{(0,0)})
        self.assertEqual(result["previousReviewed"],1)
        self.assertEqual(result["retainedKnownOutsideProduct"],1)
        with self.assertRaises(ValueError): classify_supplement(data,{A},{B},{(0,2)})

    def test_unknown_extra_inventory_prevents_whole_disjoint_claim(self):
        data=raw([package("public.example/a","v1.2.3"),{"Name":"unidentified","Version":"unknown"}],[vuln("unrecognized","v1.2.3")])
        result=classify_supplement(data,{A},{B},set())
        self.assertFalse(result["wholeMeasuredInputDisjointFromProduct"])
        self.assertEqual(result["unclassifiedPossibleProduct"],1)

    def test_optional_missing_id_not_false_mismatch_and_conflicting_id_hard(self):
        p=package("public.example/a","v1.2.3")
        self.assertEqual(row_coordinate({"Packages":[p]},vuln("public.example/a","v1.2.3",PkgID="optional"),{A}),(A,False))
        p["ID"]="other"
        self.assertEqual(row_coordinate({"Packages":[p]},vuln("public.example/a","v1.2.3",PkgID="expected"),{A})[0],None)
        # Same name/version ambiguous inventory cannot identify a row.
        p1=package("public.example/a","v1.2.3")
        self.assertEqual(row_coordinate({"Packages":[p1,p1]},vuln("public.example/a","v1.2.3"),{A})[0],None)

    def test_valid_in_scope_purl_with_conflicting_name_version_or_id_blocks(self):
        p=package("public.example/a","v1.2.3");p["ID"]="actual-id"
        for observation in (vuln("other-name","v1.2.3",PkgIdentifier={"PURL":A}),
                            vuln("public.example/a","v9.9.9",PkgIdentifier={"PURL":A}),
                            vuln("public.example/a","v1.2.3",PkgIdentifier={"PURL":A},PkgID="other-id"),
                            vuln("public.example/a","v1.2.3",PkgID="other-id")):
            with self.subTest(observation=observation):
                result=classify_supplement(raw([p],[observation]),{A},{B},set())
                self.assertTrue(result["wholeMeasuredInputDisjointFromProduct"])
                self.assertEqual(result["retainedUnclassifiedDisjointInput"],0)
                self.assertEqual(result["unclassifiedPossibleProduct"],1)

    def test_explicit_conflicting_purl_never_whole_disjoint(self):
        data=raw([package("public.example/a","v1.2.3")],[vuln("public.example/a","v1.2.3",PkgIdentifier={"PURL":B})])
        result=classify_supplement(data,{A},{B},set())
        self.assertEqual(result["unclassifiedPossibleProduct"],1)


class PhysicalScopeTest(unittest.TestCase):
    def test_agent_deleted_builder_receipt_inherits_exact_actual_installed_layers(self):
        h=lambda n: "sha256:"+f"{n:064x}"
        old=[h(10),h(11)]; final=old+[h(12),h(13)]
        exports={"agent--installed":{"imageId":h(1),"diffIds":old},"agent":{"imageId":h(2),"diffIds":final}}
        report={"productionPython":{"imageId":h(1)},"stages":{"agent--installed":{"imageId":h(1)},"agent":{"imageId":h(2)}},
                "images":{h(1):{"imageId":h(1),"diffIds":old},h(2):{"imageId":h(2),"diffIds":final}}}
        self.assertTrue(agent_inherited_installed_ancestry(report,exports)["actualSameSolveInstalledOrderedAncestor"])
        # Reordered, different, truncated or unrelated final layers cannot qualify.
        for bad in ([h(11),h(10),h(12)], [h(10),h(99),h(12)], [h(10)], [h(10),h(12),h(11)]):
            with self.subTest(bad=bad):
                exports["agent"]["diffIds"]=bad;report["images"][h(2)]["diffIds"]=bad
                with self.assertRaises(ValueError):agent_inherited_installed_ancestry(report,exports)
        exports["agent"]["diffIds"]=final;report["images"][h(2)]["diffIds"]=final
        report["productionPython"]["imageId"]=h(3)
        with self.assertRaises(ValueError):agent_inherited_installed_ancestry(report,exports)
        report["productionPython"]["imageId"]=h(1);report["images"][h(2)]["diffIds"]=old
        with self.assertRaises(ValueError):agent_inherited_installed_ancestry(report,exports)

    def test_exact_final_identified_coordinate_inclusion_not_equal_counts(self):
        c={"expectedCount":2,"matchedPrimary":1,"matchedSupplement":1,"findings":0,"coverageSha256":"sha256:"+"a"*64}
        p={"expected":[A,B],"matchedPrimary":[A],"missingPrimary":[B],"matchedSupplement":[B],"stillMissing":[]}
        self.assertEqual(bind_product_identified_coverage({A,B},{A,C},c,p)["identifiedMissingOnlySupplement"],1)
        p["matchedSupplement"]=[C]
        with self.assertRaises(ValueError):bind_product_identified_coverage({A,B},{A,C},c,p)

    def test_go_linked_exact_replacement_and_unversioned_not_absence(self):
        raw_text=("/out/caddy: go1.27.5\n\tpath\tpublic.example/main\n\tmod\tpublic.example/main\t(devel)\n"
                  "\tdep\tpublic.example/a\tv1.2.3\n\t=>\tpublic.example/b\tv1.2.3\n\tdep\tpublic.example/c\tv1.2.3\n").encode()
        deps,possible=linked_go_coords(raw_text,"/out/caddy")
        self.assertEqual(deps,{B,C});self.assertEqual(possible,{A,B,C})
        with self.assertRaises(ValueError): linked_go_coords(raw_text.replace(b"public.example/b\tv1.2.3",b"../local\t(devel)"),"/out/caddy")

    def jar_and_bom(self,root,lib,markers,comps):
        jar=root/"app.jar"; bom=root/"runtime-bom.json"
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w") as z:
            z.writestr("opaque/classes/NoRead.class",b"not read")
            for group,artifact,version in markers:
                z.writestr(f"META-INF/maven/{group}/{artifact}/pom.properties",f"groupId={group}\nartifactId={artifact}\nversion={version}\n")
        with zipfile.ZipFile(jar,"w") as z:
            z.writestr("BOOT-INF/lib/"+lib,data.getvalue())
            z.writestr("BOOT-INF/classes/application.properties",b"not read")
        bom.write_text(json.dumps({"bomFormat":"CycloneDX","components":[{"group":g,"name":a,"version":v,"purl":coordinate("maven",g+":"+a,v)} for g,a,v in comps]}))
        return jar,bom

    def test_nested_primary_and_same_bom_identity(self):
        with tempfile.TemporaryDirectory() as td:
            gav=("public.example","sample","1.2.3")
            jar,bom=self.jar_and_bom(Path(td),"sample-1.2.3.jar",[gav],[gav])
            actual,possible,count=gateway_actual_gavs(jar,bom)
            key=coordinate("maven","public.example:sample","1.2.3")
            self.assertEqual((actual,possible,count),({key},{key},1))

    def test_unique_filename_runtime_classifier_and_unknown_fails(self):
        with tempfile.TemporaryDirectory() as td:
            gav=("org.jacoco","org.jacoco.agent","0.8.4")
            jar,bom=self.jar_and_bom(Path(td),"org.jacoco.agent-0.8.4-runtime.jar",[],[gav])
            actual,_,n=gateway_actual_gavs(jar,bom)
            self.assertEqual(actual,{coordinate("maven","org.jacoco:org.jacoco.agent","0.8.4")});self.assertEqual(n,1)
        with tempfile.TemporaryDirectory() as td:
            jar,bom=self.jar_and_bom(Path(td),"unmatched.jar",[],[gav])
            with self.assertRaises(ValueError): gateway_actual_gavs(jar,bom)
        with tempfile.TemporaryDirectory() as td:
            jar,bom=self.jar_and_bom(Path(td),BOOT_TOOLS[1]+"-"+BOOT_TOOLS[2]+".jar",[],[gav])
            with self.assertRaises(ValueError): gateway_actual_gavs(jar,bom)

    def test_ambiguous_primary_never_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            gav=("public.example","sample","1.2.3"); other=("other.example","sample","1.2.3")
            jar,bom=self.jar_and_bom(Path(td),"sample-1.2.3.jar",[gav,other],[gav,other])
            with self.assertRaises(ValueError): gateway_actual_gavs(jar,bom)


class TypedGateTest(unittest.TestCase):
    def report(self, overlap=0, unknown=0, new_findings=0):
        h="sha256:"+"a"*64
        images={}; stages={}; roles={}
        for i,name in enumerate(sorted(FINAL_ROLES)):
            ident="sha256:"+f"{i:064x}"; stages[name]={"imageId":ident}
            images[ident]={"imageId":ident,"packages":4,"findings":0,"reportSha256":h,"sbomSha256":h}
            coverage=None if name=="redis" else {"expectedCount":2,"expectedSetSHA256":h,"identifiedPrimary":1,"identifiedMissingOnlySupplement":1,"missingAfter":0,"findings":new_findings if name=="gateway" else 0,"coverageSHA256":h}
            roles[name]={"imageId":ident,"packages":4,"primaryFindings":0,"rawReportSHA256":h,"sbomSHA256":h,"coverage":coverage}
        row={"rawFindings":3,"previousReviewed":1,"retainedKnownOutsideProduct":2-overlap-unknown,"retainedUnclassifiedDisjointInput":0,
             "knownProductOverlap":overlap,"unclassifiedPossibleProduct":unknown,"wholeMeasuredInputDisjointFromProduct":False,"actualSupplementInputCount":4,"possibleProductOverlapCoordinateCount":1,"inputSetSHA256":h}
        return {"images":images,"stages":stages,"errors":{},"retainedRawReferenceScope":{"actualCompleteKnownScope":True},"productionMaven":{"coordinateCoverage":{"findings":3}},"reviewedProductionMavenMetadataScope":{"reviewedFindings":1},
                "productReleaseScope":{"actualCoverageComplete":True,"roles":roles,"actualGatewayNestedJarCount":1,"allPossibleProductCoordinateSetSHA256":h,"productSupplementFindings":new_findings,"retainedAuxiliaryFindings":2-overlap-unknown,"supplementRoles":{"production-maven":row},"actualAllOriginalRowsRetained":True}}

    def test_new_count_keeps_raw_unresolved_not_zero(self):
        p=public_scope(self.report(),2)
        self.assertEqual(p["retainedAuxiliaryUnresolved"],2)
        self.assertEqual(p["blockingFindings"],0)
        self.assertEqual(p["productSupplementFindings"],0)
        p=public_scope(self.report(overlap=1,unknown=1),2)
        self.assertEqual(p["blockingFindings"],2)

    def test_product_signal_cannot_retain_build_risk_as_clean(self):
        with self.assertRaises(ValueError): public_scope(self.report(new_findings=1),2)
        r=self.report(overlap=2,new_findings=1)
        self.assertEqual(public_scope(r,2)["blockingFindings"],3)
        r=self.report();r["productReleaseScope"]["roles"]["agent"]["coverage"]["missingAfter"]=1
        with self.assertRaises(ValueError): public_scope(r,2)

    def test_incomplete_and_tampered_review_count_reject(self):
        r=self.report(); r["errors"]={"distributed-product-coverage":"fixed"}; r["productReleaseScope"]=auxiliary_disposition(Path("."),r,None,False)
        self.assertFalse(public_scope(r,2)["actualCoverageComplete"]);self.assertEqual(public_scope(r,2)["blockingFindings"],2)
        r=self.report();r["productReleaseScope"]["supplementRoles"]["production-maven"]["previousReviewed"]=0
        with self.assertRaises(ValueError):public_scope(r,2)


class PublicStatusIntegrationTest(unittest.TestCase):
    def report(self):
        import public_ci_diagnostics as diag
        from test_public_input_risk_disposition import fixture
        h="sha256:"+"a"*64
        data=fixture()
        for role in FINAL_ROLES:
            r=data["images"][data["stages"][role]["imageId"]]
            r.update(findings=0,fixable=0,reportSha256=h,sbomSha256=h)
        # Keep original resolver observations as raw counts alongside 11 raw refs.
        data["findings"]=39; data["unresolvedBeforeReferenceDisposition"]=39
        data["retainedRawReferenceScope"]=diag.raw_reference_disposition(data,0)
        data["unresolvedFindings"]=6
        roles={}
        for role in FINAL_ROLES:
            r=data["images"][data["stages"][role]["imageId"]]
            cov=None if role=="redis" else {"expectedCount":1,"expectedSetSHA256":h,"identifiedPrimary":1,"identifiedMissingOnlySupplement":0,"missingAfter":0,"findings":0,"coverageSHA256":h}
            roles[role]={"imageId":r["imageId"],"packages":r["packages"],"primaryFindings":0,"rawReportSHA256":h,"sbomSHA256":h,"coverage":cov}
        scope={"actualCoverageComplete":True,"roles":roles,"actualGatewayNestedJarCount":1,"allPossibleProductCoordinateSetSHA256":h,"productSupplementFindings":0,
               "retainedAuxiliaryFindings":6,"actualAllOriginalRowsRetained":True,"supplementRoles":{}}
        for label,n in (("proxy--build-go",2),("production-maven",4)):
            scope["supplementRoles"][label]={"retainedKnownOutsideProduct":0,"retainedUnclassifiedDisjointInput":n,"knownProductOverlap":0,"unclassifiedPossibleProduct":0,"previousReviewed":0,"rawFindings":n,
                "wholeMeasuredInputDisjointFromProduct":True,"actualSupplementInputCount":1,"possibleProductOverlapCoordinateCount":0,"inputSetSHA256":h}
        data.update(productReleaseScope=scope,blockingFindings=0,status=LIMITED_STATUS)
        return data

    def test_explicit_limited_status_and_historical_count_preserved(self):
        import public_ci_diagnostics as diag
        data=self.report(); actual={"source":"a"*40,"run":1,"attempt":1}
        line=json.loads(diag.stage_line(data,actual))
        self.assertEqual(line["gate"],LIMITED_STATUS);self.assertEqual(line["unresolvedFindingCount"],6)
        self.assertEqual(line["findingCount"],39);self.assertEqual(line["productReleaseScope"]["blockingFindings"],0)
        self.assertEqual(line["productReleaseScope"]["retainedAuxiliaryUnresolved"],6)
        data["status"]="scan-complete-no-unresolved-findings"
        with self.assertRaises(ValueError):diag.stage_line(data,actual)

    def test_unknown_mixed_block_and_no_arbitrary_public_fields(self):
        import public_ci_diagnostics as diag
        data=self.report(); actual={"source":"a"*40,"run":1,"attempt":1}
        row=data["productReleaseScope"]["supplementRoles"]["production-maven"]
        row.update(retainedUnclassifiedDisjointInput=0,unclassifiedPossibleProduct=4,wholeMeasuredInputDisjointFromProduct=False,possibleProductOverlapCoordinateCount=1)
        data["productReleaseScope"]["retainedAuxiliaryFindings"]=2;data["blockingFindings"]=4;data["status"]="review-required"
        self.assertEqual(json.loads(diag.stage_line(data,actual))["productReleaseScope"]["blockingFindings"],4)
        row["unapprovedPrivateField"]="never emit"
        with self.assertRaises(ValueError):diag.stage_line(data,actual)


if __name__=="__main__":unittest.main()
