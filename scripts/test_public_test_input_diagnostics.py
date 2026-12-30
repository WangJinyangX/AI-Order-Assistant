"""Pure test input diagnostic projection; no scanner, network or host data."""
import copy
import json
import unittest
import public_ci_diagnostics as d

MARKER = "PRIVATE-MARKER-NEVER-PUBLIC"
ACTUAL = {"source":"a"*40,"run":52798399997,"attempt":1}
OWNED = "sha256:"+"b"*64
FOREIGN = "sha256:"+"c"*64


def primary(n=0):
    return {"findings":n,"fixable":n,"packages":20,"report":MARKER,
            "publicPrimarySeverity":{s:n if s=="MEDIUM" else 0 for s in d.SEVERITIES}}


def instance():
    targets={r:primary() for r in d.TEST_INPUT_ROLES}
    for r in d.TEST_INPUT_ROLES:
        if r!="source": targets[r]["coordinateCoverage"]={"findings":0,"private":MARKER}
    targets["test-maven"]=primary(2)|{"fixable":1,"coordinateCoverage":{"findings":0}}
    targets["test-node"]["coordinateCoverage"]["findings"]=3
    report={"scanner":d.SCANNER,"source":ACTUAL["source"],"status":"review-required",
            "targets":targets,"images":{OWNED:{**primary(1),"observedCreateId":OWNED},FOREIGN:primary(4)},
            "errors":{"helper:"+FOREIGN:MARKER,"unexpected-"+MARKER:MARKER},"vulnerabilityFindings":10}
    owned={"identity":dict.fromkeys(("imageId","configDigest","manifestDigest","localRootId"),OWNED)}
    return report,owned


class TestInputsPublicDiagnostics(unittest.TestCase):
    def test_exact_counts_split_supplement_and_never_emit_ids(self):
        report,owned=instance(); text=d.test_input_line(report,ACTUAL,owned,True); q=json.loads(text)
        for forbidden in (MARKER,OWNED,FOREIGN):self.assertNotIn(forbidden,text)
        self.assertEqual((q["findingCount"],q["unmappedFindings"]),(10,10))
        self.assertEqual(q["publicAdvisoryTuples"],[])
        rows={r["role"]:r for r in q["targets"]}
        self.assertEqual(rows["test-maven"]["primary"]["severity"]["MEDIUM"],2)
        self.assertEqual(rows["test-node"]["supplementFindings"],3)
        self.assertIsNone(rows["source"]["supplementFindings"])
        self.assertEqual([g["findings"] for g in q["helperGroups"]],[1,4])
        self.assertEqual((q["fixedErrorCounts"]["helper-scan"],q["fixedErrorCounts"]["unknown"]),(1,1))

    def test_missing_and_partial_supplement_not_zero(self):
        report,owned=instance(); del report["targets"]["test-maven-tool"]
        del report["targets"]["test-python"]["coordinateCoverage"]; report["errors"]["test-python"]=MARKER
        rows={r["role"]:r for r in json.loads(d.test_input_line(report,ACTUAL,owned,True))["targets"]}
        self.assertIsNone(rows["test-maven-tool"]["primary"]); self.assertEqual(rows["test-maven-tool"]["state"],"missing")
        self.assertIsNone(rows["test-python"]["supplementFindings"]); self.assertEqual(rows["test-python"]["state"],"error")

    def test_unverified_owned_role_cannot_inherit_claim(self):
        report,owned=instance(); report["errors"]["owned-fixture-coverage"]=MARKER
        q=json.loads(d.test_input_line(report,ACTUAL,owned,True))
        self.assertEqual([g["scannedImageCount"] for g in q["helperGroups"]],[0,2])
        self.assertEqual([g["findings"] for g in q["helperGroups"]],[0,5])

    def test_unknown_targets_bad_counts_false_green_fail_closed(self):
        for case in ("role","badcount","missingsev","unknownsev","bool","empty-packages","wrong-total","false-green","source"):
            report,owned=instance(); row=report["targets"]["source"]
            if case=="role": report["targets"][MARKER]=primary()
            elif case=="badcount": row["findings"]=-1
            elif case=="missingsev": del row["publicPrimarySeverity"]["HIGH"]
            elif case=="unknownsev": row["publicPrimarySeverity"][MARKER]=0
            elif case=="bool": row["publicPrimarySeverity"]["LOW"]=False
            elif case=="empty-packages": row["packages"]=0
            elif case=="wrong-total": report["vulnerabilityFindings"]=0
            elif case=="false-green": report["status"]="scanned-no-known-vulnerabilities"
            elif case=="source": report["source"]="b"*40
            with self.subTest(case=case),self.assertRaises(ValueError):d.test_input_line(report,ACTUAL,owned,True)

    def test_full_roster_required_to_report_pass(self):
        report,owned=instance(); report.update(errors={},vulnerabilityFindings=0,status="scanned-no-known-vulnerabilities")
        for role in report["targets"]:
            report["targets"][role]=primary()
            if role!="source": report["targets"][role]["coordinateCoverage"]={"findings":0}
        report["images"]={OWNED:{**primary(),"observedCreateId":OWNED}}
        self.assertEqual(json.loads(d.test_input_line(report,ACTUAL,owned,True))["findingCount"],0)
        missing=copy.deepcopy(report); del missing["targets"]["source"]
        with self.assertRaises(ValueError):d.test_input_line(missing,ACTUAL,owned,True)
        with self.assertRaises(ValueError):d.test_input_line(report,ACTUAL,None,True)
