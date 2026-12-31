"""Bounded public diagnostics for the exact hosted CI; no raw values escape.

These projections never change the original scan findings or acceptance gate.
Unknown schema, roles, and counts are rejected; no advisory tuple is approved.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat

SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SERVICES = {"gateway", "migrate", "agent", "mysql", "redis", "backup", "prometheus", "proxy", "alertmanager"}
STAGES = {"gateway--build", "gateway--runtime-system", "gateway", "agent--installed", "agent",
          "mysql--gosu-build", "mysql--runtime-rpms", "mysql--runtime-system", "mysql", "redis",
          "proxy--build", "proxy--runtime-system", "proxy", "prometheus--build", "prometheus",
          "alertmanager--build", "alertmanager"}
GO_STAGES = {"mysql--gosu-build", "proxy--build", "prometheus--build", "alertmanager--build"}
RAW_ROLES = {
    'aquasec/trivy@sha256:af6acf9a6b85dfe389a1941505c0ce9efef52a4719635e1a962f022a3d855daa': 'scanner',
    'caddy:2.11.7-alpine@sha256:e70b164da81ef698b3ad19af799ea6086ce6d9e48ed4079eb9fe26f6fbf14ee5': 'proxy-base',
    'docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183': 'frontend',
    'eclipse-temurin:25-jre-alpine@sha256:69c2a26e9894016e274c880fa542956d005b3755f84db765145185e87405bd89': 'java-base',
    'golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d': 'go-base',
    'maven:3.10.3-eclipse-temurin-21-alpine@sha256:b89cbcae2f19f63762f2d10964c2e3d87000ad8532ff04c4cebc19ef0d115f2e': 'maven-base',
    'mysql:8.4.13.1@sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378': 'mysql-base',
    'prom/alertmanager:v0.34.2@sha256:39d8bb3966c694a124428a3a88fbcffd40bd069129ecd47c059f8a3f17c55f3b': 'alertmanager-base',
    'prom/prometheus:v3.16.0@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06': 'prometheus-base',
    'python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e': 'python-base',
    'redis:8.10.5-alpine@sha256:2a58d42216369bf49c5054fd0c6dd01586c1805f84af3ec93a3bcb88f8d119cd': 'redis-base',
}

SCANNER = next(k for k,v in RAW_ROLES.items() if v == "scanner")

PHASES = {"candidate-verification", "maven-command", "build-receipt", "observer-launch", "observer-ready",
          "foreign-sentinel", "probe-contract", "probe-candidate", "probe-create", "probe-start", "probe-route",
          "probe-readiness", "probe-ready-identity", "probe-role-query", "probe-user-query", "probe-grants-query",
          "probe-role-contract", "probe-intentional-query", "probe-expected-reject", "probe-retire",
          "maven-launch", "maven-wait", "cleanup", "observer-stop", "event-reconcile", "final-receipts", "complete"}
FLAGS = ("observerReady", "foreignCreated", "probeCreated", "probeStarted", "probeRouteValid", "probeReady",
         "probeRoleCountMatches", "probeUserMatches", "probeSchemaGrantMatches", "probeNoGlobalGrant",
         "probeNoGrantOption", "probeIntentionalQueryNonzero", "probeExpectedSignalAccepted", "probeRetired",
         "mavenChildLaunched", "cleanupVerified", "observerVerified")
FIXTURE_FILE = "supervise-public-phase.json"


def need(value):
    if not value:
        raise ValueError("public-diagnostic-invalid")


def count(x):
    need(type(x) is int and 0 <= x <= 1000000)
    return x


def digest(x):
    need(type(x) is str and re.fullmatch(r"sha256:[a-f0-9]{64}", x))
    return x


def binding(job, env=None):
    env = os.environ if env is None else env
    need(all(env.get(k) == v for k,v in {"GITHUB_ACTIONS":"true", "RUNNER_ENVIRONMENT":"github-hosted",
         "RUNNER_OS":"Linux", "GITHUB_REPOSITORY":"WangJinyangX/AI-Order-Assistant", "GITHUB_JOB":job}.items()))
    run, attempt, source = (env.get(k, "") for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"))
    need(type(run) is str and re.fullmatch(r"[1-9][0-9]{0,15}",run) and type(attempt) is str and
         re.fullmatch(r"[1-9][0-9]{0,3}",attempt) and type(source) is str and re.fullmatch(r"[0-9a-f]{40}",source))
    return {"run":int(run), "attempt":int(attempt), "source":source}


def line(kind, payload):
    # All callers build a new allowlisted structure, never pass raw reports.
    need(kind in ("mysql-fixture","deployment-scan","build-stage-scan","test-input-scan"))
    result = json.dumps({"schema":"a1-public-ci-diagnostic-v1", "kind":kind, **payload}, sort_keys=True, separators=(",", ":"))
    need(len(result) <= 32768)
    return result


class FixtureDiagnostic:
    def __init__(self):
        self.data = {"phase":"candidate-verification", "firstFailurePhase":None, "probeTerminationPhase":None,
                     "readinessAttempts":0, "mavenExitCode":None, "flags":dict.fromkeys(FLAGS)}
        self.data["flags"]["mavenChildLaunched"] = False

    def enter(self, phase):
        need(phase in PHASES)
        self.data["phase"] = phase

    def flag(self, key, value):
        need(key in FLAGS and type(value) is bool)
        self.data["flags"][key] = value

    def fail(self):
        if self.data["firstFailurePhase"] is None:
            self.data["firstFailurePhase"] = self.data["phase"]

    def probe_termination(self):
        self.data["probeTerminationPhase"] = self.data["phase"]

    def attempt(self):
        self.data["readinessAttempts"] += 1

    def exit_code(self, value):
        need(type(value) is int and -255 <= value <= 255)
        self.data["mavenExitCode"] = value

    def save(self, state):
        content = {"identity":binding("verify"), "diagnostic":validate_fixture(self.data)}
        with (state/FIXTURE_FILE).open("x",encoding="utf-8",newline="\n") as file:
            json.dump(content,file,sort_keys=True)
            file.write("\n")


def validate_fixture(x):
    need(type(x) is dict and set(x)=={"phase","firstFailurePhase","probeTerminationPhase","readinessAttempts","mavenExitCode","flags"})
    need(type(x["phase"]) is str and x["phase"] in PHASES)
    for k in ("firstFailurePhase","probeTerminationPhase"):
        need(x[k] is None or (type(x[k]) is str and x[k] in PHASES))
    need(count(x["readinessAttempts"]) <= 1000)
    rc=x["mavenExitCode"]
    need(rc is None or type(rc) is int and -255<=rc<=255)
    f=x["flags"]
    need(type(f) is dict and set(f)==set(FLAGS) and all(v is None or type(v) is bool for v in f.values()))
    need(rc is None or f["mavenChildLaunched"] is True)
    if f["probeExpectedSignalAccepted"] is True:
        need(x["probeTerminationPhase"]=="probe-expected-reject" and all(f[k] is True for k in (
            "probeReady","probeRoleCountMatches","probeUserMatches","probeSchemaGrantMatches",
            "probeNoGlobalGrant","probeNoGrantOption","probeIntentionalQueryNonzero","probeRetired")))
    if f["mavenChildLaunched"] is True:
        need(f["probeExpectedSignalAccepted"] is True and f["observerReady"] is True and f["foreignCreated"] is True)
    if x["phase"]=="complete":
        need(rc is not None and f["cleanupVerified"] is True and f["observerVerified"] is True)
    return {"phase":x["phase"], "firstFailurePhase":x["firstFailurePhase"], "probeTerminationPhase":x["probeTerminationPhase"],
            "readinessAttempts":x["readinessAttempts"], "mavenExitCode":rc, "flags":{k:f[k] for k in FLAGS}}


def fixture_line(x, actual, pipeline_exit=None):
    need(type(x) is dict and set(x)=={"identity","diagnostic"} and type(x["identity"]) is dict and
         set(x["identity"])=={"run","attempt","source"} and type(x["identity"]["run"]) is int and
         type(x["identity"]["attempt"]) is int and type(x["identity"]["source"]) is str and x["identity"]==actual)
    value=validate_fixture(x["diagnostic"])
    if pipeline_exit is not None:
        need(type(pipeline_exit) is int and 0<=pipeline_exit<=255)
        if pipeline_exit==0:
            need(value["phase"]=="complete" and value["mavenExitCode"]==0 and value["firstFailurePhase"] is None)
    return line("mysql-fixture", {"identity":actual, "diagnostic":value,"pipelineExitCode":pipeline_exit})


def bounded_fixture_file(state):
    # Exact hosted temporary peer only; no file is read before regular path/FD checks.
    supplied=Path(os.environ["RUNNER_TEMP"])
    root=supplied.resolve(strict=True)
    need(supplied==root and state==root/"ai-order-mysql-fixture" and state.resolve(strict=True)==state)
    p=state/FIXTURE_FILE
    def attrs(s):return getattr(s,"st_file_attributes",0)
    def ordinary(s):return s.st_ino!=0 and not stat.S_ISLNK(s.st_mode) and not attrs(s)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400)
    def parents():
        values=[]
        for q in reversed(p.parents):
            s=q.lstat();need(ordinary(s) and stat.S_ISDIR(s.st_mode))
            values.append((s.st_dev,s.st_ino,s.st_mode,attrs(s)))
        return values
    chain=parents();before=p.lstat()
    def ident(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns,attrs(s))
    def cross(v):return (*v[:6],v[7]) if os.name=="nt" else v
    need(ordinary(before) and stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=4096)
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as file:
        opened=os.fstat(file.fileno())
        # Windows path and FD ctime representations can differ; each view must remain exact.
        need(ordinary(opened) and cross(ident(opened))==cross(ident(before)) and ident(p.lstat())==ident(before) and parents()==chain)
        raw=file.read(before.st_size+1)
        need(len(raw)==before.st_size and ident(os.fstat(file.fileno()))==ident(opened) and ident(p.lstat())==ident(before) and parents()==chain)
    def pairs(rows):
        out={}
        for k,v in rows:need(k not in out);out[k]=v
        return out
    def bad(_):raise ValueError("public-diagnostic-invalid")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)


def deployment_line(manifest, actual):
    need(manifest["schemaVersion"]==2 and manifest["scannerImage"]==SCANNER and manifest["status"] in ("passed","failed") and type(manifest["images"]) is list and len(manifest["images"])<=32)
    groups=[];seen=set(); sums=dict.fromkeys(SEVERITIES,0); total=fixable=0
    for group in manifest["images"]:
        roles=group["services"]; image=digest(group["imageId"])
        need(type(roles) is list and roles and all(type(r) is str and r in SERVICES for r in roles) and len(set(roles))==len(roles))
        need(image not in seen and group["status"] in ("scanned","failed"));seen.add(image)
        severity=group["vulnerabilitiesBySeverity"];need(type(severity) is dict and set(severity)==set(SEVERITIES))
        severity={s:count(severity[s]) for s in SEVERITIES}; n=count(group["unresolvedVulnerabilities"])
        need(type(group["fixableFindings"]) is list and type(group["unfixedFindings"]) is list)
        f=count(len(group["fixableFindings"]));u=count(len(group["unfixedFindings"]))
        need(f+u==n==sum(severity.values()))
        for s,v in severity.items():sums[s]+=v
        total+=n;fixable+=f
        groups.append({"roles":sorted(roles),"imageId":image,"status":group["status"],"severity":severity,
                       "findings":n,"fixable":f,"unfixed":u,"unmappedFindings":n})
    need(type(manifest["vulnerabilitiesBySeverity"]) is dict and set(manifest["vulnerabilitiesBySeverity"])==set(SEVERITIES))
    need(all(count(manifest["vulnerabilitiesBySeverity"][k])==v for k,v in sums.items()))
    need(total==count(manifest["unresolvedVulnerabilities"]) and fixable==count(manifest["fixableVulnerabilities"]) and
         total-fixable==count(manifest["unfixedVulnerabilities"]) and sums==manifest["vulnerabilitiesBySeverity"])
    errors=dict.fromkeys(("inventory","image-scan","java-sbom-scan","configuration"),0)
    need(type(manifest["errors"]) is list and len(manifest["errors"])<=200)
    for row in manifest["errors"]:
        need(type(row) is dict and type(row.get("stage")) is str and row["stage"] in errors);errors[row["stage"]]+=1
    need((manifest["status"]=="passed")== (not total and not sum(errors.values())))
    if manifest["status"]=="passed":
        need({r for group in groups for r in group["roles"]}==SERVICES and all(g["status"]=="scanned" for g in groups))
    return line("deployment-scan",{"identity":actual,"gate":manifest["status"],"groups":groups,
                "findingCount":total,"fixableCount":fixable,"errorCounts":errors,"publicAdvisoryTuples":[],"unmappedFindings":total})


def stage_line(report, actual):
    need(report["scanner"]==SCANNER and report["source"]==actual["source"] and report["status"] in ("review-required","scan-complete-no-findings","scan-complete-no-unresolved-findings"))
    images,raws,stages,inputs,errors=(report[k] for k in ("images","rawRefs","stages","buildInputs","errors"))
    need(all(type(v) is dict for v in (images,raws,stages,inputs,errors)) and len(images)<=40 and
         set(raws)<=set(RAW_ROLES) and set(stages)<=STAGES and set(inputs)<=GO_STAGES)
    consumers={i:[] for i in images}; component_rows=[]
    for ref,i in raws.items():
        need(i in consumers);consumers[i].append("raw:"+RAW_ROLES[ref])
    for role,row in stages.items():
        if role=="mysql--runtime-rpms":
            n=count(row["findings"]);component_rows.append({"role":role,"findings":n,"fixable":count(row["fixable"])})
            need(component_rows[-1]["fixable"]<=n)
        else:
            need(row["imageId"] in consumers);consumers[row["imageId"]].append("stage:"+role)
    image_rows=[]
    for key,row in images.items():
        need(key==row["imageId"]);n=count(row["findings"]);f=count(row["fixable"]);need(f<=n)
        image_rows.append({"imageId":digest(key),"roles":sorted(consumers[key]) or ["unassigned"],"findings":n,"fixable":f,"packages":count(row["packages"])})
    for role,row in inputs.items():
        n=count(row["findings"]);f=count(row["fixable"]);need(f<=n)
        component_rows.append({"role":"resolved:"+role,"findings":n,"fixable":f,
                               "supplementFindings":count(row["coordinateCoverage"]["findings"])})
    for key,role in (("productionPython","production-python"),("productionMaven","production-maven"),("productionMavenTool","production-maven-tool")):
        if key in report:
            component_rows.append({"role":role,"findings":count(report[key]["coordinateCoverage"]["findings"])})
    allowed={"raw:"+k:"raw:"+v for k,v in RAW_ROLES.items()}|{"stage:"+k:"stage:"+k for k in STAGES}|{
        "resolved:"+k:"resolved:"+k for k in GO_STAGES}|{k:k for k in ("production-python","production-maven","production-maven-tool","copied-inputs")}
    need(set(errors)<=set(allowed)); error_roles=sorted(allowed[k] for k in errors)
    total=sum(x["findings"] for x in image_rows)+sum(x["findings"]+x.get("supplementFindings",0) for x in component_rows)
    need(total==count(report["findings"]))
    replaced, replacement_rows, replacement_failures = 0, [], []
    if "rawReplacedGoBinaryScope" in report:
        from raw_replaced_binary_scope import summarize
        replaced,replacement_rows,replacement_failures=summarize(report["rawReplacedGoBinaryScope"],report)
    metadata_review=report.get("reviewedProxyMetadataScope",{"reviewedFindings":0,"reviewedRows":[]})
    proxy_count=metadata_scope_count(metadata_review,"proxy--build-go", next((x["supplementFindings"] for x in component_rows
                                                              if x["role"]=="resolved:proxy--build"),0))
    prod_review=report.get("reviewedProductionMavenMetadataScope",{"reviewedFindings":0,"reviewedRows":[]})
    maven_count=metadata_scope_count(prod_review,"production-maven",next((x["findings"] for x in component_rows
                                                                        if x["role"]=="production-maven"),0))
    metadata_count=proxy_count+maven_count
    metadata_roles={"resolved:proxy--build":proxy_count,"production-maven":maven_count}
    need(report.get("reviewedMetadataOnlyRoles",metadata_roles)==metadata_roles)
    unresolved=total-replaced-metadata_count
    need(0<=replaced+metadata_count<=total and count(report.get("reviewedReplacedRawFindings",0))==replaced
         and count(report.get("reviewedMetadataOnlyFindings",0))==metadata_count
         and count(report.get("unresolvedFindings",total))==unresolved)
    expected_status=("review-required" if unresolved or error_roles
                     else "scan-complete-no-unresolved-findings" if total else "scan-complete-no-findings")
    need(report["status"]==expected_status)
    if report["status"] in ("scan-complete-no-findings","scan-complete-no-unresolved-findings"):
        need(set(raws)==set(RAW_ROLES) and set(stages)==STAGES and set(inputs)==GO_STAGES and
             all(k in report for k in ("productionPython","productionMaven","productionMavenTool","verifiedFileCopies")) and
             all(consumers.values()))
    return line("build-stage-scan",{"identity":actual,"gate":report["status"],"images":image_rows,"inputs":component_rows,
                "fixedErrorRoles":error_roles,"rawRolesObserved":len(raws),"stageRolesObserved":len(stages),
                "resolvedGoRolesObserved":len(inputs),"copiedInputsVerified":"verifiedFileCopies" in report and "copied-inputs" not in errors,
                "findingCount":total,"reviewedReplacedRawFindings":replaced,"reviewedMetadataOnlyFindings":metadata_count,
                "reviewedMetadataOnlyRoles":metadata_roles,"unresolvedFindingCount":unresolved,
                "rawReplacedBinaryRoles":replacement_rows,"rawReplacementUnavailable":replacement_failures,
                "publicAdvisoryTuples":[],"unmappedFindings":unresolved})


def emit_scan(project, data):
    need(project in ("deployment-scan","build-stage-scan"))
    try:
        actual=binding("scan")
        print((deployment_line if project=="deployment-scan" else stage_line)(data,actual),flush=True)
        return True
    except Exception:
        print(line(project,{"projectionAvailable":False,"reason":"invalid-fixed-shape"}),flush=True)
        return False


TEST_INPUT_ROLES = ("source", "test-maven", "test-maven-tool", "test-node",
                    "test-python", "test-python-tools")


def _test_primary(row):
    need(type(row) is dict)
    n, f = count(row["findings"]), count(row["fixable"])
    severity = row["publicPrimarySeverity"]
    need(type(severity) is dict and set(severity) == set(SEVERITIES))
    severity = {s:count(severity[s]) for s in SEVERITIES}
    need(f <= n and sum(severity.values()) == n)
    packages = count(row["packages"]); need(packages > 0)
    return {"findings":n, "fixable":f, "severity":severity, "packages":packages}


def metadata_scope_count(scope, label, raw_count):
    from reviewed_supplement_metadata import POLICY, POLICY_SHA256, digest as sha, policies
    rows=scope["reviewedRows"]; reviewed=count(scope["reviewedFindings"])
    need(type(rows) is list and len(rows)==reviewed and reviewed<=raw_count)
    if reviewed:
        need(scope["policySHA256"]==POLICY_SHA256 and count(scope["rawFindings"])==raw_count)
        raw=POLICY.read_bytes();need(sha(raw)==POLICY_SHA256)
        candidates=policies(json.loads(raw),label)
        ordinals=set()
        for row in rows:
            ordinal=(count(row["resultOrdinal"]),count(row["vulnerabilityOrdinal"]))
            need(ordinal not in ordinals and row["coordinate"] in candidates)
            ordinals.add(ordinal);c=candidates[row["coordinate"]]
            ids=row["matchedPublicAdvisoryIDs"]
            need(type(ids) is list and bool(ids) and len(ids)==len(set(ids))
                 and set(ids)<={a["id"] for a in c["advisories"]})
            proof=({"kind":"actual-maven-resolver-pom-only","pomSHA256":c["pomSHA256"]}
                   if label in ("test-maven","production-maven") else {"kind":"actual-go-resolver-metadata-only",
                       "modSHA256":c["modSHA256"],"infoSHA256":c["infoSHA256"]})
            need(row["actualProof"]==proof)
    return reviewed


def test_input_line(report, actual, owned, owned_expected):
    """Observe only actual already-scanned counts; no coordinates or raw errors."""
    need(report["scanner"] == SCANNER and report["source"] == actual["source"]
         and report["status"] in ("review-required", "scanned-no-known-vulnerabilities", "scanned-no-unresolved-vulnerabilities")
         and type(owned_expected) is bool)
    targets, images, errors = (report[k] for k in ("targets", "images", "errors"))
    need(all(type(x) is dict for x in (targets, images, errors))
         and set(targets) <= set(TEST_INPUT_ROLES) and len(images) <= 32 and len(errors) <= 100)
    error_counts = dict.fromkeys((*TEST_INPUT_ROLES, "owned-fixture-coverage", "helper-scan", "unknown"), 0)
    for key in errors:
        if type(key) is str and key in TEST_INPUT_ROLES + ("owned-fixture-coverage",):
            error_counts[key] += 1
        elif type(key) is str and re.fullmatch(r"helper:sha256:[a-f0-9]{64}", key):
            error_counts["helper-scan"] += 1
        else:
            error_counts["unknown"] += 1
    rows, total = [], 0
    for role in TEST_INPUT_ROLES:
        row = targets.get(role)
        primary = _test_primary(row) if role in targets else None
        coverage = None
        if primary is not None and "coordinateCoverage" in row:
            need(role != "source" and type(row["coordinateCoverage"]) is dict)
            coverage = count(row["coordinateCoverage"]["findings"])
        state = ("error" if error_counts[role] else "missing" if primary is None
                 else "incomplete" if role != "source" and coverage is None else "measured")
        rows.append({"role":role, "state":state, "primary":primary, "supplementFindings":coverage})
        if primary is not None:
            total += primary["findings"] + (coverage if coverage is not None else 0)
    # Classify only the already-verified candidate, create identity and final
    # receipt; never expose unknown image IDs, role labels or report fields.
    owned_ids = set()
    if owned_expected and owned is not None and not error_counts["owned-fixture-coverage"]:
        need(type(owned) is dict and type(owned.get("identity")) is dict)
        owned_ids = {digest(owned["identity"][k]) for k in
                     ("imageId", "configDigest", "manifestDigest", "localRootId")}
    groups = {role:{"role":role, "scannedImageCount":0, "findings":0, "fixable":0,
                    "severity":dict.fromkeys(SEVERITIES,0)}
              for role in ("owned-mysql-fixture", "other-helper")}
    for key, row in images.items():
        digest(key)
        primary = _test_primary(row)
        role = ("owned-mysql-fixture" if key in owned_ids and row.get("observedCreateId") == key
                else "other-helper")
        group = groups[role]
        group["scannedImageCount"] += 1
        group["findings"] += primary["findings"]
        group["fixable"] += primary["fixable"]
        for sev, n in primary["severity"].items():
            group["severity"][sev] += n
        total += primary["findings"]
    reviewed=metadata_scope_count(report.get("reviewedTestMavenMetadataScope",{"reviewedFindings":0,"reviewedRows":[]}),
                                  "test-maven",targets.get("test-maven",{}).get("coordinateCoverage",{}).get("findings",0))
    unresolved=total-reviewed
    need(total == count(report["vulnerabilityFindings"])
         and count(report.get("reviewedMetadataOnlyFindings",0))==reviewed
         and count(report.get("unresolvedFindings",total))==unresolved)
    expected=("review-required" if unresolved or errors else
              "scanned-no-unresolved-vulnerabilities" if total else "scanned-no-known-vulnerabilities")
    need(report["status"]==expected)
    if report["status"] in ("scanned-no-known-vulnerabilities","scanned-no-unresolved-vulnerabilities"):
        need(all(row["state"] == "measured" for row in rows) and bool(images)
             and (not owned_expected or groups["owned-mysql-fixture"]["scannedImageCount"] > 0))
    return line("test-input-scan", {"identity":actual,"gate":report["status"],"targets":rows,
                "helperGroups":[groups[k] for k in ("owned-mysql-fixture","other-helper")],
                "ownedFixtureExpected":owned_expected,"fixedErrorCounts":error_counts,
                "targetRolesObserved":len(targets),"helperImagesObserved":len(images),
                "findingCount":total,"reviewedMetadataOnlyFindings":reviewed,"unresolvedFindingCount":unresolved,
                "unmappedFindings":unresolved,"publicAdvisoryTuples":[]})


def emit_test_inputs(data, owned, owned_expected):
    try:
        print(test_input_line(data, binding("verify"), owned, owned_expected), flush=True)
        return True
    except Exception:
        print(line("test-input-scan", {"projectionAvailable":False,
              "reason":"invalid-fixed-shape"}), flush=True)
        return False


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-state",type=Path,required=True)
    parser.add_argument("--pipeline-exit",type=int,required=True)
    args=parser.parse_args()
    try:
        actual=binding("verify")
        print(fixture_line(bounded_fixture_file(args.fixture_state),actual,args.pipeline_exit),flush=True)
        return 0
    except Exception:
        print(line("mysql-fixture",{"projectionAvailable":False,"reason":"invalid-or-absent-fixed-receipt"}),flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
