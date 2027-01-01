"""Exact old Prometheus/Alertmanager binaries replaced before execution.

Only actual raw-image rows attributable to a bounded old binary, with the same
solve's physical COPY, exact source/ancestor identity and a complete current
target scan, may be marked resolved by replacement. Raw reports are retained.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tarfile

RULES = {
    "prometheus": {
        "ref":"prom/prometheus:v3.16.0@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06",
        "recipe":"deploy/docker/prometheus/Dockerfile",
        "recipeSHA256":"63413191c6dfb98290af77528e6e76fff61f06378bed1d43a31eb73afde1eae7",
        "binaries": {"prometheus":("/out/prometheus","/bin/prometheus"),
                     "promtool":("/out/promtool","/bin/promtool")}},
    "alertmanager": {
        "ref":"prom/alertmanager:v0.34.2@sha256:39d8bb3966c694a124428a3a88fbcffd40bd069129ecd47c059f8a3f17c55f3b",
        "recipe":"deploy/docker/alertmanager/Dockerfile",
        "recipeSHA256":"bf7cc0940155f9d4d5958242f71613f847cea6a002c3e0143fc4d331a6cf24c0",
        "binaries": {"alertmanager":("/out/alertmanager","/bin/alertmanager"),
                     "amtool":("/out/amtool","/bin/amtool")}},
}
SEVERITIES={"UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL"}
DIGEST=re.compile(r"sha256:[a-f0-9]{64}")
FAILURES={"role-binding","report-binding","target-coverage","copy-identity"}


def need(ok):
    if not ok: raise ValueError("Exact replaced raw binary scope unavailable")


def digest_bytes(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def digest(value):
    return type(value) is str and DIGEST.fullmatch(value) is not None


def read_bound(out, filename, expected=None, *, parse_json=True):
    need(type(filename) is str and Path(filename).name == filename)
    path=out/filename
    need(path.resolve(strict=True)==path and path.parent==out and not path.is_symlink())
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode))
    with path.open("rb") as f:
        import os
        opened=os.fstat(f.fileno())
        def identity(s):return(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_nlink)
        need(identity(opened)==identity(before))
        raw=f.read()
        need(len(raw)==opened.st_size and identity(os.fstat(f.fileno()))==identity(opened))
    need(identity(path.lstat())==identity(before))
    actual=digest_bytes(raw)
    need(expected is None or actual==expected)
    def pairs(items):
        obj={}
        for key,value in items:
            need(key not in obj);obj[key]=value
        return obj
    return (json.loads(raw,object_pairs_hook=pairs) if parse_json else raw),actual


def target(report,dst):
    need(type(report) is dict and report.get("SchemaVersion")==2 and type(report.get("Results")) is list)
    # The actual scanner's two normal lexical forms for this exact public
    # executable. No inferred path or arbitrary normalization.
    rows=[(i,row) for i,row in enumerate(report["Results"]) if type(row) is dict
          and row.get("Target") in (dst,dst[1:]) and row.get("Class")=="lang-pkgs"
          and row.get("Type")=="gobinary"]
    need(len(rows)==1)
    ordinal,row=rows[0]
    need(type(row.get("Packages")) is list and bool(row["Packages"]))
    vs=row.get("Vulnerabilities",[])
    if vs is None: vs=[]
    need(type(vs) is list)
    return ordinal,row["Packages"],vs


def pkg_purl(row):
    identifier=row.get("Identifier")
    purl=identifier.get("PURL") if isinstance(identifier,dict) else None
    return purl if type(purl) is str and purl.startswith("pkg:golang/") else None


def cdx_purls(cdx):
    need(type(cdx) is dict and cdx.get("bomFormat")=="CycloneDX"
         and type(cdx.get("components")) is list and bool(cdx["components"]))
    todo=list(cdx["components"]);seen=set()
    while todo:
        row=todo.pop()
        need(type(row) is dict)
        if type(row.get("purl")) is str:seen.add(row["purl"])
        children=row.get("components",[])
        need(type(children) is list);todo.extend(children)
    return seen


def version_identity(value):
    if value.startswith("go") and value[2:3].isdigit():return value[2:]
    if value.startswith("v") and value[1:2].isdigit():return value[1:]
    return value


def current_linked(raw,source):
    # Already captured from the actual builder file whose SHA matched the
    # same-solve destination. Include the actual toolchain stdlib and modules,
    # never treat an unparseable replacement or devel owner as proved absent.
    lines=raw.decode("utf8").splitlines()
    need(bool(lines) and lines[0]==source+": go1.27.5")
    coords={("stdlib","1.27.5"),("std","1.27.5")}
    paths=[]; mains=0; deps=0
    for line in lines[1:]:
        fields=line.strip().split("\t")
        kind=fields[0]
        if kind in ("mod","dep","=>"):
            need(len(fields) in (3,4) and fields[1] and
                 (fields[2]=="(devel)" or re.fullmatch(r"v[0-9][0-9A-Za-z.+-]*",fields[2])))
            coords.add((fields[1],version_identity(fields[2])))
            if kind=="mod":mains+=1
            elif kind=="dep":deps+=1
        else:
            need(kind in ("path","build") and len(fields)==2 and bool(fields[1]))
            if kind=="path":paths.append(fields[1])
    # Preseeded stdlib aliases are not evidence of the actual executable graph.
    # All four fixed products have one real path, one main module and dependencies.
    need(len(paths)==1 and mains==1 and deps>0)
    return coords


def qualifying_rows(old_raw,old_cdx,current_raw,current_cdx,dst,linked):
    old_ordinal,old_packages,vulns=target(old_raw,dst)
    _,current_packages,current_findings=target(current_raw,dst)
    old_purls=cdx_purls(old_cdx);current_purls=cdx_purls(current_cdx)
    # Same fixed current target has a real nonempty inventory, both scanner
    # representations, and no finding. Other targets never justify a claim.
    need(not current_findings and any(pkg_purl(p) in current_purls for p in current_packages if isinstance(p,dict)))
    active=[]
    for result in current_raw["Results"]:
        need(type(result) is dict)
        packages=result.get("Packages")
        if packages is None:packages=[]
        need(type(packages) is list and all(type(p) is dict for p in packages))
        # Even a package without a PURL can establish that the old exact
        # name/version remains present; missing identity is never absence.
        active.extend(packages)
    ordinals=[]
    for i,v in enumerate(vulns):
        if type(v) is not dict:continue
        ident=v.get("PkgIdentifier")
        purl=ident.get("PURL") if isinstance(ident,dict) else None
        name,version,pid=(v.get(k) for k in ("PkgName","InstalledVersion","PkgID"))
        if (not all(type(x) is str and bool(x) for x in (name,version,v.get("VulnerabilityID")))
                or not (pid is None or type(pid) is str)
                or not (purl is None or type(purl) is str and purl.startswith("pkg:golang/"))
                or not (pid or purl) or v.get("Severity") not in SEVERITIES):
            continue
        # Trivy may omit the identifier on a vulnerability row. A unique
        # exact package ID/name/version in its original package inventory can
        # supply the PURL; no inferred coordinate or ambiguous match is used.
        matches=[p for p in old_packages if isinstance(p,dict) and (not pid or p.get("ID")==pid)
                 and p.get("Name")==name and p.get("Version")==version
                 and pkg_purl(p) and (purl is None or pkg_purl(p)==purl)]
        if len(matches)!=1:continue
        purl=pkg_purl(matches[0])
        if purl not in old_purls:continue
        # A different executable is not itself remediation when the exact
        # affected version is still physically inventoried or linked.
        ver=version_identity(version)
        if any(pkg_purl(p)==purl or type(p.get("Name")) is str and type(p.get("Version")) is str
               and p["Name"].casefold()==name.casefold() and version_identity(p["Version"])==ver for p in active):
            continue
        nfold=name.casefold()
        if any((nfold==owner.casefold() or nfold.startswith(owner.casefold()+"/"))
               and v in (ver,"(devel)") for owner,v in linked):
            continue
        ordinals.append(i)
    return old_ordinal,len(vulns),ordinals


def actual_role(report,proof,raw_objects,exports,service,root):
    rule=RULES[service];ref=rule["ref"];meta=proof["recipes"][service]
    need(meta["recipe"]==rule["recipe"] and meta["recipeSha256"]==rule["recipeSHA256"]
         and hashlib.sha256((root/rule["recipe"]).read_bytes()).hexdigest()==rule["recipeSHA256"])
    uses=[(name,s["target"],s["origin"]) for name,m in proof["recipes"].items()
          for s in m["stages"] if s["base"]==ref]
    need(uses==[(service,service,"registry")])
    old,current,builder=raw_objects[ref],exports[service],exports[service+"--build"]
    oldid,newid=old["imageId"],current["imageId"]
    need(digest(oldid) and digest(newid) and oldid!=newid and old["platform"]==current["platform"]=="linux/amd64"
         and report["rawRefs"][ref]==oldid and list(report["rawRefs"].values()).count(oldid)==1
         and not any(s.get("imageId")==oldid for s in report["stages"].values())
         and report["stages"][service]["imageId"]==newid and report["stages"][service+"--build"]["imageId"]==builder["imageId"])
    base_layers,final_layers=old["diffIds"],current["diffIds"]
    need(type(base_layers) is list and bool(base_layers) and type(final_layers) is list
         and len(final_layers)>len(base_layers) and final_layers[:len(base_layers)]==base_layers
         and all(digest(d) for d in final_layers))
    old_scan,new_scan=report["images"][oldid],report["images"][newid]
    for expected,measured in ((old,old_scan),(current,new_scan)):
        need(all(expected[k]==measured[k] for k in ("imageId","configDigest","manifestDigest","diffIds","localRootId")))
    need(new_scan["findings"]==0)
    return old,current,builder,old_scan,new_scan


def collect(report,proof,raw_objects,exports,out,root,old_file_hash):
    """Only this already-scanned private directory; never run an old binary."""
    evidence=[];failures=[]
    for service,rule in RULES.items():
        phase="role-binding"
        try:
            old,current,builder,old_scan,new_scan=actual_role(report,proof,raw_objects,exports,service,root)
            phase="report-binding"
            oldid,newid=old["imageId"],current["imageId"]
            def bound(scan,kind):
                field,extension=("report",".trivy.json") if kind=="report" else ("sbom",".cdx.json")
                prefix="image-"+scan["imageId"].split(":")[1]
                need(scan[field]==prefix+extension and digest(scan[field+"Sha256"]))
                return read_bound(out,scan[field],scan[field+"Sha256"])[0]
            # Exact originally captured scanner reports, not another scanner run.
            old_raw,old_cdx=bound(old_scan,"report"),bound(old_scan,"sbom")
            new_raw,new_cdx=bound(new_scan,"report"),bound(new_scan,"sbom")
            copies,copy_sha=read_bound(out,"copied-inputs.json")
            need(type(copies) is list and len(copies)==report["verifiedFileCopies"])
        except (KeyError,ValueError,TypeError,OSError,RuntimeError,IndexError,AttributeError,subprocess.SubprocessError,tarfile.TarError):
            failures.append({"service":service,"phase":phase});continue
        for name,(src,dst) in rule["binaries"].items():
            phase="target-coverage"
            try:
                phase="copy-identity"
                entries=[r for r in copies if r.get("service")==service and r.get("destination")==dst]
                need(len(entries)==1);entry=entries[0]
                need(entry["stage"]=="build" and entry["source"]==src and entry["sourceImageId"]==builder["imageId"]
                     and entry["destinationImageId"]==newid and type(entry["bytes"]) is int and entry["bytes"]>0
                     and digest(entry["sha256"]) and entry["goBuildInfo"]=="go-modules-"+name+".txt")
                build_info,build_info_sha=read_bound(out,entry["goBuildInfo"],parse_json=False)
                linked=current_linked(build_info,src)
                phase="target-coverage"
                ordinal,raw_count,rows=qualifying_rows(old_raw,old_cdx,new_raw,new_cdx,dst,linked)
                if not rows:continue
                phase="copy-identity"
                # This physical read is an existing exact selected-image helper:
                # docker create/cp/rm only, no original executable is started.
                old_bytes,old_sha=old_file_hash(old,dst)
                need(type(old_bytes) is int and old_bytes>0 and digest(old_sha) and old_sha!=entry["sha256"])
                evidence.append({"service":service,"binary":name,"rawImageId":oldid,"currentImageId":newid,
                                 "rawReportSHA256":old_scan["reportSha256"],"rawSBOMSHA256":old_scan["sbomSha256"],
                                 "currentReportSHA256":new_scan["reportSha256"],"currentSBOMSHA256":new_scan["sbomSha256"],
                                 "copyEvidenceSHA256":copy_sha,"currentBuildInfoSHA256":build_info_sha,"recipeSHA256":rule["recipeSHA256"],
                                 "baseAncestryVerified":True,"rawTargetOrdinal":ordinal,
                                 "rawTargetFindingCount":raw_count,"rawVulnerabilityOrdinals":rows,
                                 "oldFileSHA256":old_sha,"oldFileBytes":old_bytes,
                                 "newFileSHA256":entry["sha256"],"newFileBytes":entry["bytes"]})
            except (KeyError,ValueError,TypeError,OSError,RuntimeError,IndexError,AttributeError,subprocess.SubprocessError,tarfile.TarError):
                failures.append({"service":service,"binary":name,"phase":phase})
    return {"schema":"a1-raw-replaced-go-binary-scope-v1","rawRetained":True,
            "proofs":evidence,"failures":failures}


def summarize(scope,report):
    """Public fixed roles/counts only; independently reconcile each raw ordinal."""
    need(type(scope) is dict and set(scope)=={"schema","rawRetained","proofs","failures"}
         and scope["schema"]=="a1-raw-replaced-go-binary-scope-v1" and scope["rawRetained"] is True
         and type(scope["proofs"]) is list and len(scope["proofs"])<=4
         and type(scope["failures"]) is list and len(scope["failures"])<=6)
    rows=[];used=set();binaries=set();targets=set();by_image={}
    for x in scope["proofs"]:
        need(type(x) is dict and set(x)=={"service","binary","rawImageId","currentImageId",
             "rawReportSHA256","rawSBOMSHA256","currentReportSHA256","currentSBOMSHA256",
             "copyEvidenceSHA256","currentBuildInfoSHA256","recipeSHA256","baseAncestryVerified","rawTargetOrdinal",
             "rawTargetFindingCount","rawVulnerabilityOrdinals","oldFileSHA256","oldFileBytes","newFileSHA256","newFileBytes"})
        s,n=x["service"],x["binary"]
        need(s in RULES and n in RULES[s]["binaries"] and (s,n) not in binaries);binaries.add((s,n))
        rawid=x["rawImageId"];newid=x["currentImageId"];r=report["images"][rawid];f=report["images"][newid]
        need(report["rawRefs"][RULES[s]["ref"]]==rawid and list(report["rawRefs"].values()).count(rawid)==1
             and not any(stage.get("imageId")==rawid for stage in report["stages"].values())
             and report["stages"][s]["imageId"]==newid and rawid!=newid
             and type(r["diffIds"]) is list and bool(r["diffIds"]) and type(f["diffIds"]) is list
             and len(f["diffIds"])>len(r["diffIds"]) and f["diffIds"][:len(r["diffIds"])]==r["diffIds"]
             and all(digest(d) for d in f["diffIds"])
             and x["recipeSHA256"]==RULES[s]["recipeSHA256"] and x["baseAncestryVerified"] is True
             and x["rawReportSHA256"]==r["reportSha256"] and x["rawSBOMSHA256"]==r["sbomSha256"]
             and x["currentReportSHA256"]==f["reportSha256"] and x["currentSBOMSHA256"]==f["sbomSha256"]
             and f["findings"]==0 and digest(x["oldFileSHA256"]) and digest(x["newFileSHA256"])
             and x["oldFileSHA256"]!=x["newFileSHA256"] and digest(x["copyEvidenceSHA256"]) and digest(x["currentBuildInfoSHA256"])
             and all(type(x[k]) is int and x[k]>0 for k in ("oldFileBytes","newFileBytes")))
        ordinal=x["rawTargetOrdinal"];count=x["rawTargetFindingCount"];indices=x["rawVulnerabilityOrdinals"]
        need(type(ordinal) is int and ordinal>=0 and type(count) is int and 0<count<=r["findings"]
             and type(indices) is list and 0<len(indices)<=count and all(type(i) is int and 0<=i<count for i in indices)
             and len(set(indices))==len(indices) and (rawid,ordinal) not in targets)
        targets.add((rawid,ordinal))
        keys={(rawid,ordinal,i) for i in indices};need(not keys&used);used|=keys
        by_image[rawid]=by_image.get(rawid,0)+len(indices);need(by_image[rawid]<=r["findings"])
        rows.append({"role":"raw:"+s+"-base","binary":n,"rawTargetFindings":count,"reviewedReplacedFindings":len(indices)})
    failures=[]
    for f in scope["failures"]:
        need(type(f) is dict and set(f) in ({"service","phase"},{"service","binary","phase"})
             and f["service"] in RULES and f["phase"] in FAILURES
             and ("binary" not in f or f["binary"] in RULES[f["service"]]["binaries"]))
        failures.append({k:f[k] for k in ("service","binary","phase") if k in f})
    return len(used), rows, failures
