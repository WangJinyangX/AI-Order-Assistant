"""Exact code-advisory rows observed solely as metadata, never a raw scan waiver.

Only the reviewed test/production Maven and Caddy resolver scopes are eligible. The caller
must already have verified the real primary scan, supplemental SBOM coverage,
current role data and (for Go) actual copied binary identity. All other findings
and any missing or unknown evidence retain the original gate.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import stat

from dependency_scan_coverage import coordinate, normalize_purl

POLICY = Path(__file__).with_name("reviewed-supplemental-metadata-scope-v2.json")
POLICY_SHA256 = "16300acb0eed194cfddca2363ff067522697cd5b484f5255ca32ab59bebf52b3"
LABELS = ("test-maven", "production-maven", "proxy--build-go")
MAVEN_LABELS = ("test-maven", "production-maven")
HEX = re.compile(r"[0-9a-f]{64}")


def require(value):
    if not value:
        raise ValueError("reviewed-metadata-proof-invalid")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def load_policy(repo):
    raw = POLICY.read_bytes()
    require(digest(raw) == POLICY_SHA256)
    doc = json.loads(raw)
    require(doc["schema"] == "a1-reviewed-supplemental-metadata-scope-v2"
            and set(doc["roles"]) == set(LABELS))
    for name, sha in doc["sourceInputSHA256"].items():
        require(digest((repo / name).read_bytes()) == sha)
    return doc


def policies(doc, label):
    require(label in LABELS)
    kind = "maven" if label in MAVEN_LABELS else "golang"
    result = {}
    for row in doc["roles"][label]:
        key = coordinate(kind, row["name"], row["version"])
        require(key not in result and row["advisories"])
        result[key] = row
    return result


def ordinary_child(root, parts):
    require(root.is_dir() and not root.is_symlink() and bool(parts)
            and all(type(part) is str and part not in ("", ".", "..")
                    and not any(c in part for c in ("/", "\\", ":"))
                    and not any(ord(c)<32 or ord(c)==127 for c in part) for part in parts))
    current = root
    for i, part in enumerate(parts):
        current /= part
        s = current.lstat()
        require(not stat.S_ISLNK(s.st_mode)
                and (stat.S_ISREG(s.st_mode) if i == len(parts)-1 else stat.S_ISDIR(s.st_mode)))
    return current


def snapshot(path):
    with path.open("rb") as f:
        import os
        a = os.fstat(f.fileno()); b = path.lstat()
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1
                and (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
                and 0 < a.st_size <= 16 * 1024 * 1024)
        raw = f.read(a.st_size + 1); c = os.fstat(f.fileno()); d = path.lstat()
        identity = lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns)
        require(len(raw) == a.st_size and identity(a) == identity(c) == identity(d))
    return raw


def active_maven_files(bound, label):
    require(label in MAVEN_LABELS and bound["realms"])
    if label=="test-maven":
        require(bound["phase"]=="test" and bound["testResolverInputs"])
    else:
        require(bound["phase"]=="package" and bound["testResolverInputs"]=={})
    active = set()
    for realm in bound["realms"].values():
        active.add(realm["plugin"]["file"])
        active.update(x["file"] for x in realm["included"].values())
    active.update(x["file"] for x in bound["testResolverInputs"].values())
    require(active)
    return active


def embedded_maven_markers(root, files, candidates):
    """Reject exact old coordinates found as an embedded Maven marker, too.

    Only exact public marker names are inspected; no JAR is executed, no
    arbitrary entry payload is read. Other scanner inventory remains intact.
    """
    import os
    import zipfile
    prefixes={}
    for key,row in candidates.items():
        group,artifact=row["name"].split(":")
        prefix="META-INF/maven/"+group+"/"+artifact+"/"
        prefixes.setdefault(prefix,[]).append((key,group,artifact,row["version"]))
    blocked=set()
    for name,sha in files.items():
        if not name.endswith(".jar"):continue
        require(type(sha) is str and sha.startswith("sha256:"))
        path=ordinary_child(root,tuple(name.split("/")))
        with path.open("rb") as stream:
            before=os.fstat(stream.fileno()); actual=path.lstat()
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                    and (before.st_dev,before.st_ino)==(actual.st_dev,actual.st_ino)
                    and "sha256:"+hashlib.file_digest(stream,"sha256").hexdigest()==sha)
            with zipfile.ZipFile(stream) as jar:
                names=jar.namelist()
                for prefix,entries in prefixes.items():
                    props=prefix+"pom.properties"; pom=prefix+"pom.xml"
                    if props not in names and pom not in names:continue
                    keys={key for key,_,_,_ in entries}
                    if names.count(props)!=1 or names.count(pom)>1:
                        blocked.update(keys);continue
                    info=jar.getinfo(props)
                    if info.file_size>16384 or info.is_dir():
                        blocked.update(keys);continue
                    values={}
                    valid=True
                    for row in jar.read(info).decode("utf8").splitlines():
                        row=row.strip()
                        if not row or row.startswith(("#","!")):continue
                        k,sep,v=row.partition("=")
                        if not sep or k in values:valid=False;break
                        values[k]=v
                    for key,group,artifact,version in entries:
                        if (not valid or values.get("groupId")!=group or values.get("artifactId")!=artifact
                                or not values.get("version") or values["version"]==version):blocked.add(key)
            after=os.fstat(stream.fileno()); now=path.lstat()
            ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_nlink)
            require(ident(before)==ident(after)==ident(now))
    return blocked


def verify_production_inventory(root, files):
    """The current private same-stage copy, no alternate resolver or historical payload."""
    import os
    seen=set()
    require(root.is_dir() and not root.is_symlink())
    def unreadable(exc):
        raise ValueError("incomplete actual production Maven resolver inventory") from exc
    for directory,dirs,names in os.walk(root,followlinks=False,onerror=unreadable):
        here=Path(directory)
        require(here.is_dir() and not here.is_symlink()
                and all(not (here/d).is_symlink() for d in dirs))
        for name in names:
            path=here/name
            require(not path.is_symlink() and stat.S_ISREG(path.lstat().st_mode))
            if not name.endswith((".pom",".jar")):continue
            rel=path.relative_to(root).as_posix()
            require(rel in files and rel not in seen)
            seen.add(rel)
            if name.endswith(".pom"):
                require("sha256:"+digest(snapshot(path))==files[rel])
    # JAR bytes are verified once, in embedded_maven_markers on the same copy.
    require(seen==set(files))


def maven_metadata(doc, root, files, bound, label="test-maven"):
    """Same actual resolved input inventory and realm, exact known POM only."""
    active = active_maven_files(bound,label)
    require(type(files) is dict and files and all(f in files for f in active))
    if label=="production-maven":verify_production_inventory(root,files)
    candidates=policies(doc,label)
    import zipfile
    try:
        blocked=embedded_maven_markers(root,files,candidates)
    except zipfile.BadZipFile as exc:
        raise ValueError("unknown actual Maven archive format") from exc
    result = {}
    for key, row in candidates.items():
        if key in blocked:continue
        group, artifact = row["name"].split(":")
        version = row["version"]
        parts = (*group.split("."),artifact,version)
        prefix = "/".join(parts)+"/"
        base = artifact+"-"+version+".pom"
        rel = prefix+base
        expected = row["pomSHA256"]
        if (files.get(rel) != "sha256:"+expected
                or {name for name in files if name.startswith(prefix)} != {rel}
                or any(name.startswith(prefix) for name in active)):
            continue
        try:
            pom = ordinary_child(root, (*parts,base))
            # Maven's own repository markers and checksum sidecars are metadata.
            # Any non-ordinary/extra payload in this exact GAV directory refuses.
            allowed = {base,"_remote.repositories","resolver-status.properties"}
            allowed |= {base+s for s in (".sha1",".sha256",".sha512",".md5",".lastUpdated",".asc")}
            members = list(pom.parent.iterdir())
            require(members and all(p.name in allowed and not p.is_symlink()
                    and stat.S_ISREG(p.lstat().st_mode) for p in members))
            raw = snapshot(pom); require(digest(raw) == expected)
        except (ValueError, OSError):
            continue
        result[key] = {"kind":"actual-maven-resolver-pom-only","pomSHA256":expected}
    return result


def go_metadata(doc, lines, selected, build, test, linked):
    """From actual in-build cache measurement, independently bound roles/copy."""
    expected = policies(doc,"proxy--build-go")
    require(selected and build and test and linked and build <= selected and test <= selected)
    found = {}
    for line in lines.splitlines():
        fields = line.split(" ")
        require(len(fields) == 5)
        name,version,state,mod,info = fields
        key = coordinate("golang",name,version)
        require(key in expected and key not in found and state in ("metadata-only","unproved"))
        if state == "metadata-only":require(HEX.fullmatch(mod) and HEX.fullmatch(info))
        else:require(mod == info == "-")
        found[key] = (state,mod,info)
    require(set(found) == set(expected))
    valid = {}
    for key,(state,mod,info) in found.items():
        row = expected[key]
        name, version = row["name"],row["version"]
        if (state != "metadata-only" or (mod,info) != (row["modSHA256"],row["infoSHA256"])
                or key not in selected or key in build or key in test
                or any((owner == name or owner.startswith(name+"/")) and v in (version.removeprefix("v"),"(devel)")
                       for owner,v in linked)):
            continue
        valid[key] = {"kind":"actual-go-resolver-metadata-only","modSHA256":mod,"infoSHA256":info}
    return valid


def purl(row, field):
    value = row.get(field)
    return normalize_purl(value.get("PURL")) if isinstance(value,dict) else None


def review(raw, candidates, proven, missing):
    """One actual original supplemental vulnerability ordinal at a time."""
    require(raw["SchemaVersion"] == 2 and raw["ArtifactType"] == "cyclonedx"
            and type(raw["Results"]) is list and proven.keys() <= candidates.keys())
    accepted=[]; count=0
    for ri, group in enumerate(raw["Results"]):
        require(type(group) is dict)
        packages = group.get("Packages") or []
        vulnerabilities = group.get("Vulnerabilities") or []
        require(type(packages) is list and all(type(p) is dict for p in packages)
                and type(vulnerabilities) is list and all(type(v) is dict for v in vulnerabilities))
        for vi,v in enumerate(vulnerabilities):
            count+=1
            name,version,pid,ident = (v.get(k) for k in ("PkgName","InstalledVersion","PkgID","VulnerabilityID"))
            vp = purl(v,"PkgIdentifier")
            if (not all(type(x) is str and x for x in (name,version,ident)) or not (pid or vp)
                    or not (pid is None or type(pid) is str)
                    or (v.get("PkgIdentifier") is not None and vp is None)):
                continue
            matches=[p for p in packages if (not pid or p.get("ID") == pid)
                     and p.get("Name") == name and p.get("Version") == version
                     and purl(p,"Identifier") and (vp is None or purl(p,"Identifier") == vp)]
            if len(matches) != 1:continue
            key=purl(matches[0],"Identifier")
            if key not in proven or key not in missing:continue
            c=candidates[key]
            # PURL/actual inventory and exact installed version jointly bind the
            # known coordinate. A differently named source or ambiguous alias
            # never substitutes for the actual vulnerability row.
            if version != c["version"]:continue
            ids=sorted(a["id"] for a in c["advisories"] if ident == a["id"] or ident in a["aliases"])
            if not ids:continue
            accepted.append({"resultOrdinal":ri,"vulnerabilityOrdinal":vi,"coordinate":key,
                             "matchedPublicAdvisoryIDs":ids,"actualProof":proven[key]})
    return {"policySHA256":POLICY_SHA256,"rawFindings":count,"reviewedRows":accepted,
            "reviewedFindings":len(accepted)}


def verify_supplement(out, label, coverage, candidates, proven):
    """Reopen only the existing private coverage/scan; require exact original bytes."""
    require(label in LABELS)
    if not coverage["findings"] or not proven:return {"reviewedFindings":0,"reviewedRows":[]}
    p=out/(label+"-coverage.json");raw=snapshot(p)
    require(coverage["coverage"] == p.name and coverage["coverageSha256"] == "sha256:"+digest(raw))
    receipt=json.loads(raw)
    original=out/(label+"-exact-inputs.trivy.json");raw=snapshot(original)
    require(receipt["supplementalReportSha256"] == "sha256:"+digest(raw) and not receipt["stillMissing"])
    report=json.loads(raw)
    require(report["ArtifactName"] == "/reports/"+label+"-exact-inputs.cdx.json")
    missing=set(receipt["missingPrimary"])
    require(len(missing)==coverage["matchedSupplement"] and missing == set(receipt["matchedSupplement"]))
    result=review(report,candidates,proven,missing)
    require(result["rawFindings"] == receipt["supplementFindings"] == coverage["findings"])
    return result | {"rawReportSHA256":digest(raw),"coverageSHA256":coverage["coverageSha256"]}
