"""Release-risk scope from the same solve's actual distribution and original scans.

Raw results and old unresolved counts are never rewritten. An auxiliary
supplement occurrence can be retained only after complete product coverage,
and only when its measured input scope cannot overlap a distributed coordinate.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import unquote
import zipfile

from dependency_scan_coverage import coordinate, normalize_purl, inventory_purls, audit_coverage, cyclone_components
from build_stage_evidence import checked, DIGEST

FINAL_ROLES = {"gateway", "agent", "mysql", "redis", "proxy", "prometheus", "alertmanager"}
SUPPLEMENT_ROLES = {"proxy--build-go": "proxy--build", "prometheus--build-go": "prometheus--build",
                    "alertmanager--build-go": "alertmanager--build", "production-maven": "productionMaven"}
LIMITED_STATUS = "scan-complete-product-pass-with-retained-build-input-limitations"
PRODUCT_ERROR = "distributed-product-coverage"
MAVEN_PART = re.compile(r"[A-Za-z0-9_.+~-]{1,160}")
MARKER = re.compile(r"META-INF/maven/([A-Za-z0-9_.+~-]{1,160})/([A-Za-z0-9_.+~-]{1,160})/pom.properties")
LIBRARY = re.compile(r"BOOT-INF/lib/([A-Za-z0-9_.+~-]{1,240}\.jar)")
# Exact public standard Spring Boot loader helper, independently matched to
# the actual prior 58,455-byte shipped member and official Central SHA256.
# Future distinct version/bytes require actual BOM/marker or exact new evidence.
BOOT_TOOLS = ("org.springframework.boot", "spring-boot-jarmode-tools", "4.1.4")
BOOT_TOOLS_SHA = "a82b69183b3355d0cb143a685a79acaceda56dea128e85ea47b99aedbf1a07d4"


def need(ok):
    checked(ok, "actual distributed product scope incomplete")


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def set_digest(values):
    return digest(json.dumps(sorted(values), separators=(",", ":"), ensure_ascii=True).encode())


def bound_json(out, name, expected):
    need(type(name) is str and Path(name).name == name and DIGEST.fullmatch(expected))
    path = out / name
    need(path.is_file() and not path.is_symlink())
    raw = path.read_bytes()
    need(digest(raw) == expected)
    return json.loads(raw)


def linked_go_coords(raw, source):
    """Use actual go version -m from the exact copied binary, not resolved graph.

    Effective versioned replacements are measured as shipped. Original aliases
    are also possible-product coordinates for a conservative overlap check.
    Local/devel dependency replacement cannot be silently called absent.
    Main/stdlib identity remains part of the original native image scan;
    supplemental resolver rows are the external dependency coordinates.
    """
    rows = raw.decode("utf-8").splitlines()
    need(rows and rows[0] == source + ": go1.27.5")
    deps, possible, pending = set(), set(), None
    mains = paths = 0
    def versioned(name, version):
        need(re.fullmatch(r"[A-Za-z0-9._~!/-]{1,240}", name) and re.fullmatch(r"v[0-9][A-Za-z0-9._+~-]*", version))
        return coordinate("golang", name, version)
    for row in rows[1:]:
        fields = row.strip().split("\t")
        tag = fields[0]
        if tag != "=>" and pending is not None:
            deps.add(pending); pending = None
        if tag == "dep":
            need(len(fields) in (3,4))
            pending = versioned(fields[1], fields[2]); possible.add(pending)
        elif tag == "=>":
            need(pending is not None and len(fields) in (3,4))
            replacement = versioned(fields[1], fields[2])
            deps.add(replacement); possible.add(replacement); pending = None
        elif tag == "mod":
            need(len(fields) in (3,4)); mains += 1
            if fields[2] != "(devel)": possible.add(versioned(fields[1], fields[2]))
        else:
            need(tag in ("path", "build") and len(fields) == 2 and fields[1])
            if tag == "path": paths += 1
    if pending is not None: deps.add(pending)
    need(mains == paths == 1 and deps)
    return deps, possible | deps


def bom_gavs(raw):
    obj = json.loads(raw)
    need(obj.get("bomFormat") == "CycloneDX" and type(obj.get("components")) is list)
    result = set()
    todo = list(obj["components"])
    while todo:
        item = todo.pop(); need(type(item) is dict)
        parts = item.get("components", []); need(type(parts) is list); todo.extend(parts)
        purl = item.get("purl")
        candidate = None
        if type(purl) is str and purl.startswith("pkg:maven/"):
            key = normalize_purl(purl); need(key and key.startswith("pkg:maven/"))
            path, version = key.removeprefix("pkg:maven/").rsplit("@",1)
            group, artifact = unquote(path).split("/",1)
            candidate = (group, artifact, unquote(version))
        elif not purl and all(type(item.get(k)) is str and MAVEN_PART.fullmatch(item[k]) for k in ("group","name","version")):
            candidate = (item["group"],item["name"],item["version"])
        if candidate:
            need(all(MAVEN_PART.fullmatch(v) for v in candidate)); result.add(candidate)
    need(result)
    return result


def gav_key(gav):
    return coordinate("maven", gav[0] + ":" + gav[1], gav[2])


def parse_marker(text, group, artifact):
    values = {}
    for line in text.decode("iso-8859-1").splitlines():
        if not line or line.startswith(("#","!")): continue
        name, sep, value = line.partition("=")
        if name not in ("groupId", "artifactId", "version"): continue
        if not sep or name in values: return None
        values[name] = value.strip()
    if set(values) != {"groupId","artifactId","version"} or values["groupId"] != group or values["artifactId"] != artifact or not all(MAVEN_PART.fullmatch(v) for v in values.values()):
        return None
    return group,artifact,values["version"]


def gateway_actual_gavs(jar, bom):
    """Inspect shipped BOOT-INF/lib names and bounded public Maven markers only.

    The outer JAR is the private capture made during the existing final COPY
    hash pass. No application classes, configs or arbitrary ZIP members read.
    Filename fallback requires unique actual runtime BOM identity; a shaded JAR
    with multiple competing primary markers is never called an exact match.
    """
    declared = bom_gavs(bom.read_bytes())
    actual = set(); member_count = 0
    with zipfile.ZipFile(jar) as outer:
        members = [i for i in outer.infolist() if i.filename.startswith("BOOT-INF/lib/") and not i.is_dir()]
        need(members and len({i.filename for i in members}) == len(members))
        for item in members:
            name = LIBRARY.fullmatch(item.filename); need(name is not None and item.file_size > 0)
            filename = name[1]; member_count += 1
            # Read one shipped nested archive, not its classes or resource bodies.
            with outer.open(item) as body, tempfile.SpooledTemporaryFile(max_size=8*1024*1024, mode="w+b") as nested:
                sha = hashlib.sha256(); n = 0
                while data := body.read(1024*1024):
                    sha.update(data); n += len(data); nested.write(data)
                need(n == item.file_size); nested.seek(0)
                primary = set()
                with zipfile.ZipFile(nested) as archive:
                    for row in archive.infolist():
                        marker = MARKER.fullmatch(row.filename)
                        if not marker: continue
                        need(not row.is_dir() and row.file_size <= 16384)
                        with archive.open(row) as source: data = source.read(row.file_size+1)
                        need(len(data) == row.file_size)
                        gav = parse_marker(data, *marker.groups())
                        if gav:
                            prefix = gav[1] + "-" + gav[2]
                            if filename == prefix+".jar" or filename.startswith(prefix+"-"):
                                primary.add(gav)
                if primary:
                    need(len(primary) == 1 and primary <= declared); chosen = next(iter(primary))
                else:
                    # Only exact unclassified-as-auxiliary actual GAV identity;
                    # runtime JaCoCo classifier is known, not a generic suffix.
                    candidates = {g for g in declared if filename == g[1]+"-"+g[2]+".jar" or
                                  (g == ("org.jacoco","org.jacoco.agent","0.8.4") and filename == g[1]+"-"+g[2]+"-runtime.jar")}
                    if n == 58455 and sha.hexdigest() == BOOT_TOOLS_SHA:
                        candidates.add(BOOT_TOOLS)
                    need(len(candidates) == 1); chosen = next(iter(candidates))
                actual.add(gav_key(chosen))
    return actual, {gav_key(g) for g in declared} | actual, member_count


def bind_product_identified_coverage(coords, primary, coverage, proof):
    """Exact package set inclusion, not a matching aggregate count."""
    missing=coords-primary
    need(set(proof["expected"])==coords and set(proof["matchedPrimary"])==coords&primary and set(proof["missingPrimary"])==missing
         and set(proof.get("matchedSupplement",[]))==missing and not proof.get("stillMissing",[])
         and coverage["expectedCount"]==len(coords) and coverage["matchedPrimary"]==len(coords&primary) and coverage["matchedSupplement"]==len(missing))
    return {"expectedCount":len(coords),"expectedSetSHA256":set_digest(coords),"identifiedPrimary":len(coords&primary),
            "identifiedMissingOnlySupplement":len(missing),"missingAfter":0,"findings":coverage["findings"],"coverageSHA256":coverage["coverageSha256"]}

def agent_inherited_installed_ancestry(report, exports):
    """The same-solve runtime deliberately removes builder receipt files.

    Bind the actually measured installed ancestor rather than require the
    removed receipt in the final filesystem. Exact final identified-package
    coverage below remains required for the inherited shipped/vendor set.
    """
    installed=exports["agent--installed"]; final=exports["agent"]
    old_id=installed["imageId"]; final_id=final["imageId"]
    need(report["productionPython"]["imageId"]==old_id and report["stages"]["agent--installed"]["imageId"]==old_id and report["stages"]["agent"]["imageId"]==final_id)
    old=installed["diffIds"]; new=final["diffIds"]
    need(type(old) is list and type(new) is list and old and all(type(x) is str and DIGEST.fullmatch(x) for x in old+new))
    need(new[:len(old)]==old and report["images"][old_id]["imageId"]==old_id and report["images"][old_id]["diffIds"]==old and report["images"][final_id]["imageId"]==final_id and report["images"][final_id]["diffIds"]==new)
    return {"actualSameSolveInstalledOrderedAncestor":True,"installedImageId":old_id,"installedLayers":len(old),"finalLayers":len(new)}

def collect_product_coverage(out, cache, report, exports, capture, run, scanner, severities):
    """Bind same-solve final image scans, actual copied roles, and missing-only
    targeted SBOM coverage. No new full image/dependency scan or DB update.
    """
    from stage_copied_inputs import GO
    from python_installer_evidence import receipt_coordinates
    from build_stage_evidence import ROOT
    need(report.get("verifiedFileCopies") == 2 + sum(len(pairs) for _,pairs in GO.values()))
    copies = json.loads((out/"copied-inputs.json").read_bytes())
    need(len(copies) == report["verifiedFileCopies"])
    raw_by_role, role_info, possible = {}, {}, set()
    for role in sorted(FINAL_ROLES):
        ident = report["stages"][role]["imageId"]
        image = report["images"][ident]
        need(exports[role]["imageId"] == image["imageId"] == ident and image["packages"] > 0)
        raw = bound_json(out, image["report"], image["reportSha256"])
        cdx = bound_json(out, image["sbom"], image["sbomSha256"])
        need(cdx.get("bomFormat") == "CycloneDX" and cdx.get("components"))
        raw_by_role[role] = raw; possible |= inventory_purls(raw)
        role_info[role] = {"imageId":ident,"rawReportSHA256":image["reportSha256"],"sbomSHA256":image["sbomSha256"],
                           "packages":image["packages"],"primaryFindings":image["findings"],"coverage":None}
    expected = {}
    # Original same-solve COPY helper proved source and destination bytes equal.
    # Exact Go binaries, not the count of resolver graph entries.
    for role,(stage,pairs) in GO.items():
        deps = set()
        for src,dst in pairs:
            records = [r for r in copies if r["service"]==role and r["source"]==src and r["destination"]==dst]
            need(len(records)==1); row=records[0]
            need(row["sourceImageId"]==exports[role+"--"+stage]["imageId"] and row["destinationImageId"]==exports[role]["imageId"]
                 and row["goBuildInfo"]=="go-modules-"+dst.rsplit("/",1)[1]+".txt" and DIGEST.fullmatch(row["sha256"]))
            file=out/row["goBuildInfo"]; need(file.is_file() and not file.is_symlink())
            actual, aliases = linked_go_coords(file.read_bytes(), src); deps |= actual; possible |= aliases
        expected[role]=deps
    gateways = [r for r in copies if r["service"]=="gateway"]
    need(len(gateways)==2 and {r["destination"] for r in gateways}=={"/app/app.jar","/app/runtime-bom.json"})
    local = {"/app/app.jar":capture/"app.jar","/app/runtime-bom.json":capture/"runtime-bom.json"}
    for row in gateways:
        path=local[row["destination"]]
        need(row["sourceImageId"]==exports["gateway--build"]["imageId"] and row["destinationImageId"]==exports["gateway"]["imageId"]
             and path.is_file() and not path.is_symlink() and path.stat().st_size==row["bytes"] and DIGEST.fullmatch(row["sha256"]))
    expected["gateway"], possible_maven, nested_count = gateway_actual_gavs(local["/app/app.jar"],local["/app/runtime-bom.json"])
    possible |= possible_maven
    # Agent final inherits the actual installed wheel layer chain and removes
    # /app/python-installed.json along with build tools. Reuse the ancestor's
    # already-bound receipt; do not recreate or require this deleted file.
    role_info["agent"]["installedAncestry"]=agent_inherited_installed_ancestry(report,exports)
    python = report["productionPython"]
    receipt=out/python["receipt"]; inventory=out/python["inventory"]
    bound_json(out,python["receipt"],python["receiptSha256"]); bound_json(out,python["inventory"],python["inventorySha256"])
    project=ROOT/"agent-service"
    _, packages, _ = receipt_coordinates(receipt,inventory,project/"wheel-lock.json",project/"requirements.txt",project/"requirements.lock.txt",expected_platform="linux")
    expected["agent"] = packages
    for role, coords in sorted(expected.items()):
        need(coords); possible |= coords
        row=role_info[role]; primary=inventory_purls(raw_by_role[role])
        image=report["images"][row["imageId"]]
        # Reuse original coverage helper: only the exact set not detected in
        # the original final scan is submitted, on the already loaded same DB.
        coverage = audit_coverage(out,cache,"distributed-"+role,coords,[out/image["report"]],run,scanner,severities)
        proof=bound_json(out,coverage["coverage"],coverage["coverageSha256"])
        row["coverage"]=bind_product_identified_coverage(coords,primary,coverage,proof)
    return {"roles":role_info,"possibleProductCoordinates":possible,"actualGatewayNestedJarCount":nested_count}


def row_coordinate(group, vuln, missing):
    """Private exact-coordinate join only; no advisory strings are emitted.
    PURL can be absent; unique exact same inventory Name/Version is allowed.
    Contradictory supplied identity stays unresolved, not a false absence.
    """
    name,version,pid=(vuln.get(k) for k in ("PkgName","InstalledVersion","PkgID"))
    ident=vuln.get("PkgIdentifier")
    supplied=ident.get("PURL") if type(ident) is dict else None
    vp=normalize_purl(supplied) if supplied else None
    if supplied and (not vp or (vp not in missing and not any(k.lower()==vp.lower() for k in missing if k.startswith("pkg:golang/")))):
        return None, True
    if not (type(name) is str and name and type(version) is str and version and (pid is None or type(pid) is str)):
        return None, bool(supplied)
    matches=[]
    for p in group.get("Packages") or []:
        if type(p) is not dict or p.get("Name")!=name or p.get("Version")!=version: continue
        # A missing optional package ID is not contradictory when the unique
        # exact report package coordinate is otherwise proved. A present
        # differing ID is never ignored.
        if pid and p.get("ID") not in (None,"",pid): continue
        coords=inventory_purls({"Results":[{"Packages":[p]}]})
        if len(coords)!=1: continue
        key=next(iter(coords))
        if vp and key!=vp and not (key.startswith("pkg:golang/") and key.lower()==vp.lower()): continue
        matches.append(key)
    if len(matches)==1 and matches[0] in missing: return matches[0],False
    # A supplied nonempty identity that cannot bind to an actual package is
    # contradictory or unresolved in that identity, not an absent identity.
    # Never retain it through the whole-input disjointness fallback.
    return None,bool(supplied or pid)


def classify_supplement(raw, missing, product, reviewed):
    scanned=inventory_purls(raw)
    all_reported_packages_exact=True
    for group in raw["Results"]:
        for package in group.get("Packages") or []:
            coords=inventory_purls({"Results":[{"Packages":[package]}]})
            if len(coords)!=1 or not coords<=missing: all_reported_packages_exact=False
    whole_disjoint=(all_reported_packages_exact and scanned==missing and missing.isdisjoint(product))
    counts={"retainedKnownOutsideProduct":0,"retainedUnclassifiedDisjointInput":0,"knownProductOverlap":0,"unclassifiedPossibleProduct":0}
    seen=set(); raw_count=0
    for ri,group in enumerate(raw["Results"]):
        need(type(group) is dict and type(group.get("Vulnerabilities") or []) is list)
        for vi,vuln in enumerate(group.get("Vulnerabilities") or []):
            need(type(vuln) is dict); ordinal=(ri,vi); raw_count+=1
            if ordinal in reviewed: seen.add(ordinal); continue
            key, conflict=row_coordinate(group,vuln,missing)
            if key is not None:
                counts["knownProductOverlap" if key in product else "retainedKnownOutsideProduct"]+=1
            elif whole_disjoint and not conflict:
                counts["retainedUnclassifiedDisjointInput"]+=1
            else:
                counts["unclassifiedPossibleProduct"]+=1
    need(seen==reviewed and sum(counts.values())+len(reviewed)==raw_count)
    return counts | {"rawFindings":raw_count,"previousReviewed":len(reviewed),"wholeMeasuredInputDisjointFromProduct":whole_disjoint,
                     "actualSupplementInputCount":len(missing),"possibleProductOverlapCoordinateCount":len(missing&product),"inputSetSHA256":set_digest(missing)}


def auxiliary_disposition(out, report, product, complete_reference_scope):
    """No retention if product coverage or original stage/copy scope is missing.
    Keep original review ordinals disjoint from additional retained occurrences.
    """
    if product is None:
        return {"actualCoverageComplete":False,"roles":{},"productSupplementFindings":None,"retainedAuxiliaryFindings":0,"supplementRoles":{},"actualAllOriginalRowsRetained":True}
    roles=product["roles"]; need(set(roles)==FINAL_ROLES)
    product_findings=sum((r["coverage"] or {}).get("findings",0) for r in roles.values())
    eligible=complete_reference_scope and not report["errors"] and product_findings==0 and not any(r["primaryFindings"] for r in roles.values())
    entries={}; retained=0
    if eligible:
        for label,role in SUPPLEMENT_ROLES.items():
            source=report[role] if role=="productionMaven" else report["buildInputs"][role]
            coverage=source["coordinateCoverage"]
            if not coverage["findings"]: continue
            proof=bound_json(out,coverage["coverage"],coverage["coverageSha256"])
            missing=set(proof["missingPrimary"])
            need(set(proof["matchedSupplement"])==missing and not proof["stillMissing"] and len(missing)==coverage["matchedSupplement"])
            # The exact already-scanned original CDX input contains only this
            # measured missing set. Never infer whole-input disjointness from counts.
            input_bom=bound_json(out,label+"-exact-inputs.cdx.json",proof["supplementalSBOMSha256"])
            need(input_bom==cyclone_components(missing))
            raw=bound_json(out,label+"-exact-inputs.trivy.json",proof["supplementalReportSha256"])
            need(raw["ArtifactType"]=="cyclonedx" and raw["ArtifactName"]=="/reports/"+label+"-exact-inputs.cdx.json")
            review=report.get("reviewedProductionMavenMetadataScope" if role=="productionMaven" else "reviewedProxyMetadataScope",{}) if label in ("production-maven", "proxy--build-go") else {}
            ordinals={(r["resultOrdinal"],r["vulnerabilityOrdinal"]) for r in review.get("reviewedRows",[])}
            need(len(ordinals)==review.get("reviewedFindings",0))
            row=classify_supplement(raw,missing,product["possibleProductCoordinates"],ordinals)
            need(row["rawFindings"]==coverage["findings"]==proof["supplementFindings"])
            entries[label]=row
            retained += row["retainedKnownOutsideProduct"]+row["retainedUnclassifiedDisjointInput"]
    return {"actualCoverageComplete":True,"roles":roles,"actualGatewayNestedJarCount":product["actualGatewayNestedJarCount"],
            "allPossibleProductCoordinateSetSHA256":set_digest(product["possibleProductCoordinates"]),
            "productSupplementFindings":product_findings,"retainedAuxiliaryFindings":retained,"supplementRoles":entries,"actualAllOriginalRowsRetained":True}


def public_scope(report, unresolved):
    """Independently derive displayed disposition counts from typed scope.
    Original full raw/previous review and unresolved counts are retained.
    """
    scope=report["productReleaseScope"]
    need(scope["actualAllOriginalRowsRetained"] is True)
    complete=scope["actualCoverageComplete"]
    need(type(complete) is bool)
    roles=scope["roles"]; rows=scope["supplementRoles"]
    if not complete:
        need(not roles and not rows and scope["productSupplementFindings"] is None and scope["retainedAuxiliaryFindings"]==0 and report["errors"])
        return {"actualCoverageComplete":False,"retainedAuxiliaryUnresolved":0,"productSupplementFindings":None,"blockingFindings":unresolved,"roles":{},"supplementRoles":{}}
    need(set(roles)==FINAL_ROLES and DIGEST.fullmatch(scope["allPossibleProductCoordinateSetSHA256"]) and scope["actualGatewayNestedJarCount"]>0)
    product_findings=0; projected_roles={}
    coverage_fields={"expectedCount","expectedSetSHA256","identifiedPrimary","identifiedMissingOnlySupplement","missingAfter","findings","coverageSHA256"}
    supplement_fields={"retainedKnownOutsideProduct","retainedUnclassifiedDisjointInput","knownProductOverlap","unclassifiedPossibleProduct","previousReviewed","rawFindings","wholeMeasuredInputDisjointFromProduct","actualSupplementInputCount","possibleProductOverlapCoordinateCount","inputSetSHA256"}
    for name,r in roles.items():
        image=report["images"][report["stages"][name]["imageId"]]
        need(r["imageId"]==image["imageId"] and r["packages"]==image["packages"]>0 and r["primaryFindings"]==image["findings"] and r["rawReportSHA256"]==image["reportSha256"] and r["sbomSHA256"]==image["sbomSha256"])
        c=r["coverage"]
        if name!="redis":
            need(type(c) is dict and set(c)==coverage_fields and c["expectedCount"]>0 and c["expectedCount"]==c["identifiedPrimary"]+c["identifiedMissingOnlySupplement"] and c["missingAfter"]==0 and DIGEST.fullmatch(c["expectedSetSHA256"]) and DIGEST.fullmatch(c["coverageSHA256"]))
            need(all(type(c[k]) is int and c[k]>=0 for k in ("expectedCount","identifiedPrimary","identifiedMissingOnlySupplement","findings")))
            product_findings+=c["findings"]
        else: need(c is None)
        projected_roles[name]={"primaryFindings":r["primaryFindings"],"packages":r["packages"],"coverage":{k:c[k] for k in coverage_fields} if c is not None else None}
    need(product_findings==scope["productSupplementFindings"] and set(rows)<=set(SUPPLEMENT_ROLES))
    retained=0; projected_rows={}
    for label,row in rows.items():
        need(type(row) is dict and set(row)==supplement_fields)
        role=SUPPLEMENT_ROLES[label]; source=report[role] if role=="productionMaven" else report["buildInputs"][role]
        counts=("retainedKnownOutsideProduct","retainedUnclassifiedDisjointInput","knownProductOverlap","unclassifiedPossibleProduct","previousReviewed")
        need(all(type(row[k]) is int and row[k]>=0 for k in counts) and sum(row[k] for k in counts)==row["rawFindings"]==source["coordinateCoverage"]["findings"])
        expected_review=(report.get("reviewedProductionMavenMetadataScope",{}).get("reviewedFindings",0) if role=="productionMaven" else report.get("reviewedProxyMetadataScope",{}).get("reviewedFindings",0) if label=="proxy--build-go" else 0)
        need(row["previousReviewed"]==expected_review and DIGEST.fullmatch(row["inputSetSHA256"]))
        need(type(row["actualSupplementInputCount"]) is int and type(row["possibleProductOverlapCoordinateCount"]) is int and
             0<=row["possibleProductOverlapCoordinateCount"]<=row["actualSupplementInputCount"] and
             type(row["wholeMeasuredInputDisjointFromProduct"]) is bool and
             (not row["retainedUnclassifiedDisjointInput"] or row["wholeMeasuredInputDisjointFromProduct"] and row["possibleProductOverlapCoordinateCount"]==0))
        retained+=row["retainedKnownOutsideProduct"]+row["retainedUnclassifiedDisjointInput"]
        projected_rows[label]={k:row[k] for k in supplement_fields}
    need(retained==scope["retainedAuxiliaryFindings"] and 0<=retained<=unresolved)
    if retained:
        need(not report["errors"] and product_findings==0 and all(r["primaryFindings"]==0 for r in roles.values()) and report["retainedRawReferenceScope"]["actualCompleteKnownScope"] is True)
    return {"actualCoverageComplete":True,"retainedAuxiliaryUnresolved":retained,"productSupplementFindings":product_findings,"blockingFindings":unresolved-retained+product_findings,"roles":projected_roles,"supplementRoles":projected_rows}
