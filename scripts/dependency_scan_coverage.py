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


def audit_coverage(out, cache, label, actual, originals, run, scanner, severities):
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
        scanned = inventory_purls(json.loads(original.read_bytes()))
        info.update(matchedSupplement=sorted(missing & scanned),stillMissing=sorted(missing-scanned),
                    supplementalSBOMSha256=read_bytes_hash(inventory),supplementalReportSha256=read_bytes_hash(original),
                    supplementFindings=len(findings_from_report(original, expected_sbom="/reports/"+inventory.name)))
        save()
        checked(not info["stillMissing"], label+": an actually resolved coordinate is absent even in supplemental raw scan")
    return {"expectedCount":len(actual),"matchedPrimary":len(actual & primary),"matchedSupplement":len(missing),
            "coverage":record.name,"coverageSha256":read_bytes_hash(record),"findings":info["supplementFindings"]}
