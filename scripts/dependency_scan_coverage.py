"""Bind actual resolved package coordinates to Trivy JSON. No aggregate count is a coverage claim."""
from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import quote, unquote

from build_stage_evidence import checked

TYPES = {"maven", "pypi", "golang", "npm"}


def coordinate(kind, name, version):
    checked(kind in TYPES and isinstance(name, str) and isinstance(version, str) and
            name.strip() == name and version.strip() == version and name and version and
            not any(ord(c) < 32 for c in name+version), "invalid resolved dependency coordinate")
    if kind == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif kind == "npm":
        name = name.lower()
    if kind == "maven":
        group, sep, package = name.partition(":")
        checked(sep and group and package and ":" not in package, "invalid Maven group/artifact")
        name = group + "/" + package
    return "pkg:" + kind + "/" + "/".join(quote(part, safe=".-_~") for part in name.split("/")) + "@" + quote(version, safe=".-_~")


def normalize_purl(purl):
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    package, sep, ver = body.rpartition("@")
    if not sep:
        return None
    kind, _, name = package.partition("/")
    if kind not in TYPES or not name or not ver:
        return None
    name = unquote(name)
    if kind == "maven":
        name = name.replace("/", ":", 1)
    return coordinate(kind, name, unquote(ver))


def inventory_purls(raw):
    seen = set()
    for row in raw.get("Results") or []:
        for p in row.get("Packages") or []:
            key = normalize_purl((p.get("Identifier") or {}).get("PURL"))
            if key:
                if key.startswith("pkg:golang/"):
                    # The scanner normalizes the PURL path case even for actual
                    # case-sensitive Go proxy identities. Recover only the exact
                    # reported Name/Version and require the identifier to agree.
                    name, version = p.get("Name"), p.get("Version")
                    if not isinstance(name, str) or not isinstance(version, str):
                        continue
                    exact = coordinate("golang", name, version)
                    normalized = coordinate("golang", name.lower(), version)
                    checked(key in (exact, normalized), "Go inventory name/version mismatch")
                    key = exact
                seen.add(key)
    return seen


def maven_realm(relative_files):
    expected = set()
    for value in relative_files:
        parts = Path(value).as_posix().split("/")
        checked(len(parts) >= 4 and all(x not in ("", ".", "..") for x in parts), "bad Maven repository layout")
        group, artifact, version, filename = ".".join(parts[:-3]), *parts[-3:]
        checked(filename.startswith(artifact+"-"+version) and filename.endswith((".pom", ".jar")),
                "unrecognized resolved Maven file")
        expected.add(coordinate("maven", group+":"+artifact, version))
    checked(expected, "empty Maven coordinate set")
    return expected


def go_graph(text, *, mains=None):
    expected = set()
    observed_mains = set()
    for line in text.splitlines():
        pieces = line.split()
        if len(pieces) == 1:
            checked(pieces[0] not in observed_mains, "duplicate Go main module")
            observed_mains.add(pieces[0])
            continue
        if len(pieces) == 5 and pieces[2] == "=>":
            name, ver = pieces[3:]
        else:
            checked(len(pieces) == 2, "unversioned or local Go replacement; review explicitly")
            name, ver = pieces
        expected.add(coordinate("golang", name, ver))
    checked(expected and (len(observed_mains) == 1 if mains is None
                          else bool(mains) and observed_mains == mains),
            "incomplete actual Go module set")
    return expected


def go_role_graph(text, expected, mains):
    selected=set()
    for line in text.splitlines():
        pieces=line.split()
        if not pieces:continue
        if len(pieces)==1:
            checked(pieces[0] in mains,"Build/test references unexpected workspace module")
            continue
        if len(pieces)==5 and pieces[2]=="=>": name,version=pieces[3:]
        else:
            checked(len(pieces)==2,"Unexpected actual module role row")
            name,version=pieces
        selected.add(coordinate("golang",name,version))
    checked(selected and selected<=expected,"Actual build/test module roles differ from selected full resolver graph")
    return selected


def cyclone_components(purls):
    components = []
    for key in sorted(purls):
        checked(normalize_purl(key) == key, "noncanonical input purl")
        body, ver = key[4:].rsplit("@",1)
        kind, path = body.split("/", 1)
        display = unquote(path)
        group, sep, name = display.rpartition("/")
        item = {"bom-ref": key, "type": "library", "name": name if sep else display,
                "version": unquote(ver), "purl": key}
        if sep:
            item["group"] = group
        components.append(item)
    checked(components, "empty supplemental dependency set")
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":components}


PUBLIC_SUPPLEMENT_ROLES = {"proxy--build-go", "prometheus--build-go", "alertmanager--build-go", "production-maven"}
PUBLIC_ID = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,9}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|GO-[0-9]{4}-[0-9]{3,9})")
PUBLIC_VERSION = re.compile(r"v?[0-9][A-Za-z0-9._+~-]{0,79}")
PUBLIC_COORD = re.compile(r"(?:pkg:golang/[A-Za-z0-9._~!-]+(?:/[A-Za-z0-9._~!-]+)+@v[0-9][A-Za-z0-9._~+-]*(?:%2B[A-Za-z0-9._~+-]+)?|pkg:maven/[A-Za-z0-9._~-]+/[A-Za-z0-9._~-]+@[A-Za-z0-9._~+-]+(?:%2B[A-Za-z0-9._~+-]+)?)")


def public_go_coordinates(text, known_paths=None):
    # Actual pinned upstream go.sum or exact tracked source declaration, never
    # emit an unrecognized package from a private resolver or local replacement.
    result = set()
    for line in text.splitlines():
        m = re.fullmatch(r"([A-Za-z0-9._~!/-]{1,220}) (v[0-9][A-Za-z0-9._+~-]{0,95})(?:/go.mod)? h1:[A-Za-z0-9+/=]+", line)
        if m and (known_paths is None or m[1] in known_paths):
            result.add(coordinate("golang", m[1], m[2]))
    return result


def _public_purl(row, field):
    value = row.get(field)
    return normalize_purl(value.get("PURL")) if isinstance(value, dict) else None


def public_supplement_projection(raw, missing, declared_public, label, total):
    # Optional diagnostic, never a waiver or security gate. Match the already
    # scanned expected coordinate and a unique concrete inventory Package.
    # No target/path, description, URLs, secret or arbitrary raw fields.
    if label not in PUBLIC_SUPPLEMENT_ROLES or type(total) is not int or total < 0:
        return None
    rows = []
    try:
        for ri, group in enumerate(raw["Results"]):
            packages = group.get("Packages") or []
            vulnerabilities = group.get("Vulnerabilities") or []
            for vi, vuln in enumerate(vulnerabilities):
                try:
                    name, version, pid, vid = (vuln.get(k) for k in ("PkgName","InstalledVersion","PkgID","VulnerabilityID"))
                    vp = _public_purl(vuln,"PkgIdentifier")
                    if not all(type(x) is str and x for x in (name,version,vid)) or not (pid or vp) or not (pid is None or type(pid) is str) or (vuln.get("PkgIdentifier") is not None and vp is None):
                        continue
                    matches = [p for p in packages if (not pid or p.get("ID") == pid) and p.get("Name") == name and p.get("Version") == version and _public_purl(p,"Identifier") and (vp is None or _public_purl(p,"Identifier") == vp)]
                    if len(matches) != 1:
                        continue
                    key = _public_purl(matches[0],"Identifier")
                    if key not in missing or key not in declared_public or len(key)>256 or not PUBLIC_COORD.fullmatch(key) or not PUBLIC_ID.fullmatch(vid):
                        continue
                    severity=vuln.get("Severity")
                    if severity not in ("UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL"):
                        continue
                    fixed=vuln.get("FixedVersion") or ""
                    fixes=[x.strip() for x in fixed.split(",")] if type(fixed) is str and fixed else []
                    valid=type(fixed) is str and len(fixes)<=6 and all(PUBLIC_VERSION.fullmatch(x) for x in fixes)
                    if len(rows)<48:
                        rows.append({"coordinate":key,"advisory":vid,"severity":severity,"scannerListedFixedVersions":fixes if valid else [],"fixedVersionFieldRecognized":valid,"resultOrdinal":ri,"vulnerabilityOrdinal":vi})
                except (AttributeError,TypeError,ValueError,KeyError):
                    continue
        if len(rows)>total:
            rows=[]
    except (AttributeError,TypeError,ValueError,KeyError):
        rows=[]
    return {"role":label,"rawSupplementFindings":total,"publicRows":rows,"unknownOrUnpublishedRows":total-len(rows)}


def audit_coverage(out, cache, label, actual, originals, run, scanner, severities, *, declared_public=None):
    from scan_build_stages import read_bytes_hash
    from scan_deployment_images import findings_from_report
    checked(actual and all(normalize_purl(key) == key for key in actual), "empty or invalid expected coordinates")
    primary = set()
    for path in originals:
        primary |= inventory_purls(json.loads(path.read_bytes()))
    missing = actual - primary
    info = {"expected":sorted(actual),"matchedPrimary":sorted(actual & primary),"missingPrimary":sorted(missing),
            "rawOriginals":{p.name:read_bytes_hash(p) for p in originals},"supplementFindings":0}
    record = out/(label+"-coverage.json")
    def save():
        record.write_text(json.dumps(info, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    save()
    if missing:
        inventory = out/(label+"-exact-inputs.cdx.json")
        inventory.write_text(json.dumps(cyclone_components(missing), sort_keys=True)+"\n", encoding="utf-8")
        original = out/(label+"-exact-inputs.trivy.json")
        run(["docker", "run", "--rm", "-v", f"{cache}:/cache", "-v", f"{out}:/reports", scanner, "sbom",
             "--cache-dir", "/cache", "--ignorefile", "/dev/null", "--skip-db-update","--skip-java-db-update",
             "--timeout","40m","--quiet","--scanners","vuln","--list-all-pkgs","--severity",",".join(severities),
             "--format","json","--output","/reports/"+original.name,"/reports/"+inventory.name])
        raw_supplement = json.loads(original.read_bytes())
        scanned = inventory_purls(raw_supplement)
        info.update(matchedSupplement=sorted(missing & scanned),stillMissing=sorted(missing-scanned),
                    supplementalSBOMSha256=read_bytes_hash(inventory),supplementalReportSha256=read_bytes_hash(original),
                    supplementFindings=len(findings_from_report(original, expected_sbom="/reports/"+inventory.name)))
        save()
        checked(not info["stillMissing"], label+": an actually resolved coordinate is absent even in supplemental raw scan")
    result = {"expectedCount":len(actual),"matchedPrimary":len(actual & primary),"matchedSupplement":len(missing),
              "coverage":record.name,"coverageSha256":read_bytes_hash(record),"findings":info["supplementFindings"]}
    if label in PUBLIC_SUPPLEMENT_ROLES:
        result["publicAdvisoryProjection"] = public_supplement_projection(raw_supplement if missing else {"Results":[]}, missing, declared_public if declared_public is not None else set(), label, result["findings"])
    return result
