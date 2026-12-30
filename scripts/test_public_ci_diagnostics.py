"""Pure positive/negative diagnostics tests: no Docker, Maven or scanner."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import public_ci_diagnostics as diag
import owned_mysql_fixture as fixture

MARKER="PRIVATE-MARKER-NEVER-PUBLIC"
ENV={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux",
     "GITHUB_REPOSITORY":"WangJinyangX/AI-Order-Assistant","GITHUB_JOB":"verify",
     "GITHUB_RUN_ID":"52741331483","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40}
I="sha256:"+"b"*64


def finding_counts():
    return {"UNKNOWN":0,"LOW":0,"MEDIUM":40,"HIGH":0,"CRITICAL":0}


def deployment():
    return {"schemaVersion":2,"scannerImage":diag.SCANNER,"status":"failed","images":[{
            "imageId":I,"services":["mysql","backup"],"status":"scanned","vulnerabilitiesBySeverity":finding_counts(),
            "unresolvedVulnerabilities":40,"fixableFindings":[{"package":MARKER,"version":MARKER}]*40,"unfixedFindings":[],
            "repoDigests":[MARKER],"reports":[MARKER]}],"unresolvedVulnerabilities":40,"fixableVulnerabilities":40,
            "unfixedVulnerabilities":0,"vulnerabilitiesBySeverity":finding_counts(),
            "errors":[{"stage":"image-scan","message":MARKER}]}


def stages():
    ref=next(k for k,v in diag.RAW_ROLES.items() if v=="mysql-base")
    return {"source":"a"*40,"scanner":diag.SCANNER,"status":"review-required",
            "images":{I:{"imageId":I,"findings":5,"fixable":4,"packages":12,"report":MARKER}},
            "rawRefs":{ref:I},"stages":{"mysql":{"imageId":I,"localReference":MARKER},
                                      "mysql--runtime-rpms":{"findings":3,"fixable":2,"report":MARKER}},
            "buildInputs":{"mysql--gosu-build":{"findings":2,"fixable":1,"coordinateCoverage":{"findings":1,"coverage":MARKER}}},
            "productionPython":{"coordinateCoverage":{"findings":1}},"errors":{"stage:gateway":MARKER},"findings":12}


class PublicDiagnostics(unittest.TestCase):
    def setUp(self):self.actual=diag.binding("verify",ENV)

    def test_host_binding_is_exact(self):
        self.assertEqual(self.actual,{"run":52741331483,"attempt":1,"source":"a"*40})
        for key,value in (("GITHUB_REPOSITORY",MARKER),("GITHUB_JOB","scan"),("GITHUB_RUN_ID",MARKER),
                          ("GITHUB_RUN_ATTEMPT","01"),("GITHUB_SHA",MARKER),("RUNNER_ENVIRONMENT","self-hosted")):
            with self.subTest(key=key),self.assertRaises(ValueError):diag.binding("verify",ENV|{key:value})

    def test_deployment_real_denominator_without_any_raw_tuple(self):
        text=diag.deployment_line(deployment(),self.actual); result=json.loads(text)
        self.assertNotIn(MARKER,text);self.assertEqual(result["findingCount"],40)
        self.assertEqual(result["groups"][0]["roles"],["backup","mysql"])
        self.assertEqual(result["groups"][0]["severity"],finding_counts())
        self.assertEqual(result["publicAdvisoryTuples"],[]);self.assertEqual(result["unmappedFindings"],40)
        self.assertEqual(result["errorCounts"]["image-scan"],1)

    def test_deployment_unknown_roles_duplicates_and_totals_fail(self):
        for what in ("role","image","severity","total","duplicate","error","scanner","bool"):
            m=deployment()
            if what=="role":m["images"][0]["services"]=[MARKER]
            elif what=="image":m["images"][0]["imageId"]=MARKER
            elif what=="severity":m["images"][0]["vulnerabilitiesBySeverity"][MARKER]=0
            elif what=="total":m["fixableVulnerabilities"]=39
            elif what=="duplicate":m["images"].append(copy.deepcopy(m["images"][0]))
            elif what=="error":m["errors"][0]["stage"]=MARKER
            elif what=="scanner":m["scannerImage"]=MARKER
            else:m["vulnerabilitiesBySeverity"]["HIGH"]=False
            with self.subTest(what=what),self.assertRaises(ValueError):diag.deployment_line(m,self.actual)

    def test_stage_counts_close_across_shared_image_and_separate_inputs(self):
        text=diag.stage_line(stages(),self.actual);r=json.loads(text)
        self.assertNotIn(MARKER,text);self.assertEqual(r["findingCount"],12)
        self.assertEqual(r["images"][0]["roles"],["raw:mysql-base","stage:mysql"])
        self.assertEqual(r["fixedErrorRoles"],["stage:gateway"])
        self.assertEqual(r["unmappedFindings"],12);self.assertEqual(r["publicAdvisoryTuples"],[])

    def test_stage_unknown_roles_and_missing_counts_fail(self):
        for what in ("raw","stage","resolved","error","total","image","source","fake-pass"):
            m=stages()
            if what=="raw":m["rawRefs"][MARKER]=I
            elif what=="stage":m["stages"][MARKER]={"imageId":I}
            elif what=="resolved":m["buildInputs"][MARKER]={}
            elif what=="error":m["errors"][MARKER]="x"
            elif what=="total":m["findings"]=11
            elif what=="image":m["stages"]["mysql"]["imageId"]="sha256:"+"d"*64
            elif what=="source":m["source"]=MARKER
            else:m["status"]="scan-complete-no-findings"
            with self.subTest(what=what),self.assertRaises(ValueError):diag.stage_line(m,self.actual)

    def test_projection_blocked_does_not_echo_unknown_values(self):
        m=deployment();m["images"][0]["services"]=[MARKER]
        with patch.dict(os.environ,ENV|{"GITHUB_JOB":"scan"},clear=True),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(diag.emit_scan("deployment-scan",m))
        self.assertNotIn(MARKER,out.getvalue());self.assertIn("invalid-fixed-shape",out.getvalue())

    def test_fixture_typed_phases_and_nullable_values(self):
        d=diag.FixtureDiagnostic();d.enter("probe-readiness");d.attempt();d.attempt();d.flag("probeReady",True)
        d.enter("probe-role-contract");d.flag("probeNoGrantOption",False);d.probe_termination();d.fail()
        d.enter("cleanup");d.flag("cleanupVerified",True)
        r=json.loads(diag.fixture_line({"identity":self.actual,"diagnostic":d.data},self.actual))["diagnostic"]
        self.assertEqual(r["readinessAttempts"],2);self.assertEqual(r["firstFailurePhase"],"probe-role-contract")
        self.assertFalse(r["flags"]["mavenChildLaunched"]);self.assertIsNone(r["mavenExitCode"])
        self.assertFalse(r["flags"]["probeNoGrantOption"]);self.assertTrue(r["flags"]["cleanupVerified"])

    def test_fixture_unknown_fields_counts_types_and_stale_binding_rejected(self):
        d=diag.FixtureDiagnostic();x={"identity":self.actual,"diagnostic":d.data}
        for what in ("extra","phase","flag","bool-count","exit-before-launch","identity","bool-attempt"):
            a=copy.deepcopy(x)
            if what=="extra":a["diagnostic"]["raw"]=MARKER
            elif what=="phase":a["diagnostic"]["phase"]=MARKER
            elif what=="flag":a["diagnostic"]["flags"]["probeReady"]=MARKER
            elif what=="bool-count":a["diagnostic"]["readinessAttempts"]=True
            elif what=="exit-before-launch":a["diagnostic"]["mavenExitCode"]=1
            elif what=="identity":a["identity"]["source"]="c"*40
            else:a["identity"]["attempt"]=True
            with self.subTest(what=what),self.assertRaises(ValueError):diag.fixture_line(a,self.actual)

    def test_pipeline_exit_cannot_claim_unlaunched_child_success(self):
        d=diag.FixtureDiagnostic();x={"identity":self.actual,"diagnostic":d.data}
        with self.assertRaises(ValueError):diag.fixture_line(x,self.actual,0)
        self.assertEqual(json.loads(diag.fixture_line(x,self.actual,1))["pipelineExitCode"],1)
        d.flag("mavenChildLaunched",True)
        with self.assertRaises(ValueError):diag.fixture_line(x,self.actual,1)

    def test_fixture_only_safe_projection_and_exclusive_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();state=root/"ai-order-mysql-fixture";state.mkdir();d=diag.FixtureDiagnostic()
            with patch.dict(os.environ,ENV|{"RUNNER_TEMP":str(root)},clear=True):
                d.save(state);actual=diag.bounded_fixture_file(state)
                self.assertEqual(actual["diagnostic"],d.data)
                with self.assertRaises(FileExistsError):d.save(state)
                with self.assertRaises(ValueError):diag.bounded_fixture_file(root)

    def test_probe_preserves_original_expected_failure_and_role_checks(self):
        # All tool calls mocked. The actual original probe control flow runs unchanged.
        cid="c"*64;nonce="d"*32;scope="ai-order-junit-"+"e"*32
        candidate={"scope":scope,"tag":"ai-order-fixture-mysql:"+scope}
        db="owned_failure_probe"
        for valid in (True,False):
            with self.subTest(valid=valid),tempfile.TemporaryDirectory() as tmp:
                state=Path(tmp);(state/"instances").mkdir();d=diag.FixtureDiagnostic()
                def docker(*args,**kwargs):
                    if args[:2]==("volume","create"):return args[-1]
                    if args[:2]==("container","create"):return cid
                    if args[:2]==("container","start"):return cid
                    if args[0]=="port":return "127.0.0.1:12345"
                    if args[-1].startswith("SELECT COUNT("):return "2"
                    if args[-1]=="SELECT DATABASE(),CURRENT_USER()":return db+"\ttest@%"
                    if args[-1]=="SHOW GRANTS FOR CURRENT_USER()":
                        return "GRANT USAGE ON *.* TO test\nGRANT ALL ON `owned\\_failure\\_probe`.* TO test" if valid else "GRANT ALL ON *.* TO test"
                    raise AssertionError("unexpected synthetic command")
                ready=subprocess.CompletedProcess([],0,"1","");missing=subprocess.CompletedProcess([],1,"",MARKER)
                with patch.object(fixture,"verify_candidate",return_value=candidate),\
                     patch.object(fixture,"named_containers",return_value=[]),patch.object(fixture,"named_volume",return_value=False),\
                     patch.object(fixture,"check_owned_volume"),patch.object(fixture,"check_owned_container",return_value={"image":I}),\
                     patch.object(fixture,"docker",side_effect=docker),patch.object(fixture,"retire") as retire,\
                     patch.object(fixture.subprocess,"run",side_effect=[ready,missing]) as process:
                    expected="actual synthetic readiness contract rejected" if valid else "actual maintained database role contract did not pass"
                    with self.assertRaisesRegex(ValueError,expected):fixture.start(state,nonce,fixture.PROBE,db,probe=True,diagnostic=d)
                    self.assertEqual(process.call_count,2 if valid else 1);retire.assert_called_once_with(state,nonce)
                self.assertEqual(d.data["flags"]["probeNoGlobalGrant"],valid)
                self.assertEqual(d.data["flags"]["probeSchemaGrantMatches"],valid)
                self.assertEqual(d.data["probeTerminationPhase"],"probe-expected-reject" if valid else "probe-role-contract")
                self.assertTrue(d.data["flags"]["probeRetired"])
                self.assertNotIn(MARKER,json.dumps(d.data))



class MavenRealmCategoryTests(unittest.TestCase):
    """Only synthetic AWK inputs; never run Maven or read its logs."""
    @classmethod
    def setUpClass(cls):
        import shutil
        cls.awk=shutil.which("awk")
        if not cls.awk and os.name=="nt":
            git=shutil.which("git")
            candidate=Path(git).parent.parent/"usr/bin/awk.exe" if git else None
            if candidate is not None and candidate.is_file(): cls.awk=str(candidate)
        if not cls.awk:
            if os.environ.get("GITHUB_ACTIONS")=="true": raise RuntimeError("The runner must provide awk")
            raise unittest.SkipTest("awk unavailable on this local host")
        cls.script=Path(__file__).resolve().parents[1]/"java-gateway/maven-realm.awk"
        cls.coord=b"[DEBUG] Populating class realm plugin>g:a:1\n[DEBUG]   Included: g:dep:jar:1\n"
        cls.private=MARKER.encode("ascii")
        cls.categories=("dependency-resolution","compile","test","plugin","config","unknown")
        cls.errors=(b"[ERROR] Could not resolve dependencies for project synthetic\n"
                    b"[ERROR] COMPILATION ERROR :\n"
                    b"[ERROR] Failed to execute goal org.apache.maven.plugins:maven-surefire-plugin:3.5.0:test (default-test)\n"
                    b"Caused by: org.apache.maven.plugin.PluginResolutionException: synthetic\n"
                    b"[ERROR] Non-resolvable parent POM for synthetic\n[ERROR] "+cls.private+b"\n"
                    b"[DEBUG] "+cls.private+b" DependencyResolutionException\n")

    def run_awk(self, data, *, enabled=True, environment=ENV, expected_exit=0, coords=True):
        proc=subprocess.run([self.awk,"-v","public_diagnostic="+str(int(enabled)),"-f",str(self.script)],
                            input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,
                            env={**os.environ,**environment})
        self.assertEqual(proc.returncode,expected_exit)
        self.assertEqual(proc.stdout.splitlines(),[b"plugin>g:a:1|g:dep:jar:1"] if coords else [])
        self.assertNotIn(self.private,proc.stdout+proc.stderr)
        return proc.stderr

    def assert_diagnostic(self, stderr, counts, rejected=False):
        row=json.loads(stderr)
        self.assertEqual(set(row),{"schema","kind","identity","observedErrorLines","categories","realmFilterRejected","observationOnly"})
        self.assertEqual((row["schema"],row["kind"]),("a1-public-ci-diagnostic-v1","maven-error-categories"))
        self.assertEqual(row["identity"],{"run":int(ENV["GITHUB_RUN_ID"]),"attempt":1,"source":ENV["GITHUB_SHA"]})
        self.assertEqual(row["categories"],counts)
        self.assertEqual(row["observedErrorLines"],sum(counts.values()))
        self.assertIs(row["realmFilterRejected"],rejected); self.assertIs(row["observationOnly"],True)

    def test_category_counts_only(self):
        self.assert_diagnostic(self.run_awk(self.coord+self.errors),dict.fromkeys(self.categories,1))

    def test_opt_in_and_host_binding(self):
        self.assertEqual(self.run_awk(self.coord+self.errors,enabled=False),b"")
        for k,v in (("GITHUB_REPOSITORY","synthetic/other"),("GITHUB_SHA",MARKER),("GITHUB_RUN_ID","1e3"),("RUNNER_ENVIRONMENT","self-hosted")):
            with self.subTest(key=k):
                self.assertEqual(self.run_awk(self.coord+self.errors,environment={**ENV,k:v}),b"")

    def test_original_coordinate_rejection(self):
        self.assert_diagnostic(self.run_awk(self.coord+b"[DEBUG]   Included: malformed coord with spaces\n",expected_exit=2),dict.fromkeys(self.categories,0),True)

    def test_no_error_not_a_success_claim(self):
        self.assert_diagnostic(self.run_awk(self.coord),dict.fromkeys(self.categories,0))

    def test_unknown_and_unrelated_debug(self):
        self.assert_diagnostic(self.run_awk(b"[ERROR] "+self.private+b"\n",coords=False),{**dict.fromkeys(self.categories,0),"unknown":1})
        self.assert_diagnostic(self.run_awk(b"[DEBUG] PluginResolutionException "+self.private+b"\n",coords=False),dict.fromkeys(self.categories,0))


if __name__=="__main__":
    unittest.main()
