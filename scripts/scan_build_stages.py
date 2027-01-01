"""Scan exported immutable stages and raw bases from an already verified solve.

Collect all evidence even when one component has findings. Evidence not present,
malformed, or from a different image is not a clean scan. Raw entries, inputs
and post-install layers are distinguishable in the report.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tarfile
import zipfile

from build_stage_evidence import DIGEST, PLATFORM, ROOT, checked
from scan_deployment_images import SCANNER, SEVERITIES, findings_from_report
from public_ci_diagnostics import emit_scan, raw_reference_disposition
from stage_copied_inputs import verify_handoff
from product_release_risk_scope import collect_product_coverage, auxiliary_disposition, public_scope, LIMITED_STATUS, PRODUCT_ERROR
from stage_registry import platform_receipt
from stage_local_image import bind_reference, bound_reference, check_created_container


def diagnostic(stderr):
    """Keep the error family and a digest, never arbitrary command output."""
    if stderr is None:
        return "stderr-not-captured"
    low = stderr.lower()
    families = (
        ("unsupported-option-or-api", ("unknown flag", "unknown shorthand flag", "requires api version")),
        ("transport-timeout", ("i/o timeout", "context deadline exceeded", "connection timed out")),
        ("certificate-validation", ("x509:", "certificate verify failed", "certificate signed by unknown authority")),
        ("authentication-or-limit", ("unauthorized", "authentication required", "403 forbidden", "429 too many requests")),
        ("dependency-resolution", ("failed to resolve", "failed to parse", "failed to fetch")),
        ("missing-or-permission", ("permission denied", "no such file or directory", "no such image")),
    )
    family = next((name for name, phrases in families if any(p in low for p in phrases)), "unclassified")
    return f"{family}; stderrUtf8SHA256={hashlib.sha256(stderr.encode('utf-8')).hexdigest()}"


def run(argv, *, capture=True):
    proc = subprocess.run(argv, capture_output=capture, text=True, encoding="utf-8", errors="replace")
    if proc.returncode:
        # Deliberately omit stdout (may contain image configuration).
        raise ValueError(f"{argv[0]} {argv[1]} exited {proc.returncode}; {diagnostic(proc.stderr)}")
    return proc.stdout


def image_info(ref, *, pull=False, expected=None):
    if pull:
        run(["docker", "pull", "--platform", PLATFORM, ref])
    info, = json.loads(run(["docker", "image", "inspect", "--platform", PLATFORM, ref]))
    checked(info["Architecture"] == "amd64" and info["Os"] == "linux", "image platform mismatch")
    if pull:
        digest = ref.split("@", 1)[1]
        checked(any(r.endswith("@" + digest) for r in info.get("RepoDigests") or []),
                "pulled repository digest mismatch")
    image_id = info["Id"]
    checked(DIGEST.fullmatch(image_id), "invalid image config digest")
    receipt = platform_receipt(ref) if pull else expected
    handles = {receipt["configDigest"],receipt["manifestDigest"]} if receipt else set()
    extra={}
    if expected and "buildOutputDigest" in expected:
        extra={k:expected[k] for k in ("buildOutputDigest","archiveProofFile","archiveProofSHA256")}
        handles.add(extra["buildOutputDigest"])
    checked(image_id in handles,"local platform image does not match verified config/manifest")
    return {"imageId": image_id, "platform": PLATFORM, "diffIds": info["RootFS"]["Layers"],
            "configDigest": receipt["configDigest"], "manifestDigest": receipt["manifestDigest"],
            **extra, **({"rawPlatform": receipt} if pull else {})}


def read_bytes_hash(file):
    with file.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def copy_from(image, src, dst):
    # Opaque container ID; never start an image solely to extract its bytes.
    with bound_reference(run, image) as reference:
        cid = run(["docker", "create", "--platform", PLATFORM, "--pull", "never",
                   "--network", "none", "--entrypoint", "/not-started", reference]).strip()
        checked(len(cid) == 64 and all(c in "0123456789abcdef" for c in cid), "invalid temporary container ID")
        try:
            check_created_container(run, cid, image)
            run(["docker", "cp", f"{cid}:{src}", str(dst)])
        finally:
            run(["docker", "rm", "-v", cid])


def number_of_packages(report):
    return sum(len(row.get("Packages") or []) for row in report.get("Results") or [])


def check_scan_identity(raw, cdx, identity):
    meta = raw.get("Metadata", {})
    # Containerd-backed Docker reports the loaded root descriptor rather than
    # the config ID. This root was independently bound to one selected platform
    # before the scan, and the actual scanned ordered layer chain must still match.
    handles = {identity["configDigest"], identity["imageId"], identity["localRootId"]}
    checked(meta.get("ImageID") in handles and
            meta.get("DiffIDs") == identity["diffIds"], "Trivy measured other selected image/layers")
    image_config = meta.get("ImageConfig")
    if image_config:
        checked(image_config.get("architecture") == "amd64" and image_config.get("os") == "linux" and
                (image_config.get("rootfs") or {}).get("diff_ids") == identity["diffIds"],
                "Trivy embedded selected platform or layer chain differs")
    properties = cdx.get("metadata", {}).get("component", {}).get("properties", [])
    ids = [p["value"] for p in properties if p["name"] == "aquasecurity:trivy:ImageID"]
    layers = [p["value"] for p in properties if p["name"] == "aquasecurity:trivy:DiffID"]
    from collections import Counter
    checked(len(ids) == 1 and ids[0] == meta["ImageID"] and
            Counter(layers) == Counter(identity["diffIds"]), "SBOM differs from scanned image layers")


def scan_target(out, cache, name, kind, target, image=None, *, extra_mounts=(), maven_poms=None, include_severity=False):
    common = ["docker", "run", "--rm", "--platform", PLATFORM, "--pull", "never",
              "-v", f"{cache}:/cache", "-v", f"{out}:/reports"]
    for local, dest in extra_mounts:
        checked(Path(local).is_dir() and dest == "/inputs", "unexpected scan bind")
        common += ["-v", f"{Path(local).resolve()}:{dest}:ro"]
    if maven_poms is not None:
        # Only the independently copied actual .pom files, not the user's
        # settings.xml, Maven credentials or unrelated cache, may enter the
        # source scanner's dedicated HOME for parent/BOM resolution.
        pom_cache = Path(maven_poms).resolve()
        checked(name == "source" and kind == "fs" and target == "/inputs" and pom_cache.is_dir(), "unexpected source Maven input")
        entries = list(pom_cache.rglob("*"))
        checked(any(p.is_file() for p in entries) and all(not p.is_symlink() and (p.is_dir() or (p.is_file() and p.suffix == ".pom"))
                   for p in entries), "source Maven cache must contain only resolved POM files")
        common += ["-e", "HOME=/scan-home", "-v", f"{pom_cache}:/scan-home/.m2/repository:ro"]
    if kind == "image":
        common += ["-v", "/var/run/docker.sock:/var/run/docker.sock:ro"]
    common += [SCANNER, kind, "--cache-dir", "/cache", "--ignorefile", "/dev/null",
               "--skip-db-update", "--skip-java-db-update", "--timeout", "40m", "--quiet"]
    if kind == "image":
        common += ["--image-src", "docker", "--platform", PLATFORM]
        checked(isinstance(image, dict) and target == image["localReference"],
                "image scan requires its exact verified local reference")
    if kind == "fs":
        common += ["--include-dev-deps"]
    flags = ["--scanners", "vuln,license", "--license-full", "--list-all-pkgs", "--severity", ",".join(SEVERITIES)]
    report = out / (name + ".trivy.json")
    sbom = out / (name + ".cdx.json")
    from contextlib import nullcontext
    with bound_reference(run, image) if kind == "image" else nullcontext():
        run(common + flags + ["--format", "json", "--output", "/reports/"+report.name, target])
        raw = json.loads(report.read_text(encoding="utf-8"))
        findings = findings_from_report(report)
        run(common + ["--format", "cyclonedx", "--output", "/reports/"+sbom.name, target])
        cdx = json.loads(sbom.read_text(encoding="utf-8"))
        checked(number_of_packages(raw) > 0, f"{name}: no packages detected; manual evidence required")
    if kind == "image":
        check_scan_identity(raw, cdx, image)
    checked(cdx.get("bomFormat") == "CycloneDX" and cdx.get("components"), "incomplete CycloneDX report")
    summary = {"report": report.name, "reportSha256": read_bytes_hash(report), "sbom": sbom.name,
            "sbomSha256": read_bytes_hash(sbom), "packages": number_of_packages(raw),
            "findings": len(findings), "fixable": sum(bool(f["fixedVersion"]) for f in findings)}
    if include_severity:
        # Findings already passed the original all-severity report parser.
        # Only test-input diagnostics request these additional aggregate counts.
        summary["publicPrimarySeverity"] = {sev: sum(f["severity"] == sev for f in findings)
                                             for sev in SEVERITIES}
    return summary


def verify_staged_rpms(rows, directory):
    expected = {Path(row["path"]).name: row["digest"] for row in rows}
    checked(len(expected) == len(rows) and bool(rows), "invalid scratch input set")
    actual = {file.name: read_bytes_hash(file) for file in directory.iterdir()
              if file.is_file() and not file.is_symlink()}
    checked(actual == expected and len(actual) == len(list(directory.iterdir())),
            "staged RPM filenames, count or bytes differ from recipe")
    return expected


def rpm_database(out, cache, meta, scratch_image, mysql_base):
    # Populate a fresh Oracle RPM-only database from the actual exported scratch
    # bytes. The database is NOT the final runtime; do not scan the final image
    # twice or declare a clean scan from an OS-less scratch manifest.
    with tempfile.TemporaryDirectory(prefix="ai-order-staged-rpms-") as temp:
        inputs = Path(temp) / "rpm"
        inputs.mkdir()
        copy_from(scratch_image, "/runtime-rpms/.", inputs)
        entries = [row for row in meta["materials"] if row["stage"] == "runtime-rpms"]
        expected = verify_staged_rpms(entries, inputs)
        root = out / "rpm-root"
        root.mkdir()
        script = """set -eu
mkdir -p /scan/etc /scan/var/lib/rpm /scan/var/tmp
cp -L /etc/os-release /scan/etc/os-release
for pkg in /inputs/*.rpm; do
  rpm --checksig --verbose "$pkg"
  rpm -qp --queryformat 'INPUT %{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n' "$pkg"
done
rpm --root /scan --dbpath /var/lib/rpm --initdb
for key in /etc/pki/rpm-gpg/RPM-GPG-KEY-oracle*; do
  test -f "$key"
  rpm --root /scan --dbpath /var/lib/rpm --import "$key"
done
rpm --root /scan --dbpath /var/lib/rpm -i --nodeps --noscripts --notriggers --justdb /inputs/*.rpm
rpm --root /scan --dbpath /var/lib/rpm -qa --queryformat 'RECORDED %{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n'
chmod -R a+rX /scan
"""
        with bound_reference(run, mysql_base) as reference:
            result = run(["docker", "run", "--rm", "--platform", PLATFORM, "--pull", "never",
                          "--network", "none", "--read-only", "--user", "0:0",
                          "--tmpfs", "/tmp", "-v", f"{inputs}:/inputs:ro", "-v", f"{root}:/scan",
                          "--entrypoint", "/bin/sh", reference, "-ec", script])
        (out / "rpm-signatures-and-metadata.txt").write_text(result, encoding="utf-8")
        src = {line.removeprefix("INPUT ") for line in result.splitlines() if line.startswith("INPUT ")}
        dest = {line.removeprefix("RECORDED ") for line in result.splitlines()
                if line.startswith("RECORDED ") and not line.startswith("RECORDED gpg-pubkey ")}
        checked(src == dest and len(src) == len(expected), "isolated RPM database differs from exported RPMs")
    info = scan_target(out, cache, "mysql--runtime-rpms", "rootfs", "/reports/rpm-root")
    report = json.loads((out / info["report"]).read_text(encoding="utf-8"))
    scanned = {p["Name"] for row in report["Results"] if row.get("Class") == "os-pkgs"
               for p in row.get("Packages") or []}
    checked({s.split()[0] for s in src} <= scanned, "scanner did not inventory all staged RPMs")
    return info | {"inputHashes": expected, "artifactKind": "OS-less staged RPM inputs"}


def scan_resolved_build_inputs(exports, out, cache, report, persist):
    """Audit each builder's real resolved manifests, not just the linked runtime executables."""
    from stage_copied_inputs import GO
    from dependency_scan_coverage import audit_coverage, coordinate, go_graph, go_role_graph, maven_realm, public_go_coordinates
    # Existing reviewed public source lock establishes public module paths.
    # Checked-in Go locks establish exact publicly declared versions as well.
    public_go_paths = set()
    try:
        source_lock=json.loads((Path(__file__).resolve().parents[1]/"licenses/container-distribution.lock.json").read_bytes())
        public_go_paths={r["path"] for r in source_lock["goModules"] if isinstance(r.get("path"),str)}
    except (OSError,TypeError,ValueError,KeyError):
        pass
    for service, (stage, _) in GO.items():
        target = service + "--" + stage
        try:
            origin = exports[target]
            source = "/src/gosu" if service == "mysql" else "/src"
            with tempfile.TemporaryDirectory(prefix="ai-order-go-manifests-") as temp:
                inputs = Path(temp)
                locks = {}
                for file in ("go.mod", "go.sum"):
                    copy_from(origin, source+"/"+file, inputs/file)
                    checked((inputs/file).is_file() and (inputs/file).stat().st_size > 0, "missing resolved Go input")
                    locks[file] = read_bytes_hash(inputs/file)
                    (out/(target+"-"+file+".txt")).write_bytes((inputs/file).read_bytes())
                result = scan_target(out, cache, target+"-resolved-go", "fs", "/inputs",
                                     extra_mounts=[(inputs, "/inputs")])
            with bound_reference(run, origin) as reference:
                graph = run(["docker","run","--rm","--platform",PLATFORM,"--pull","never",
                             "--network","none","--read-only","--entrypoint","cat",reference,
                             "/build-inputs/go-modules.txt"])
            mains = None
            if service == "prometheus":
                with bound_reference(run, origin) as reference:
                    workspace = run(["docker","run","--rm","--platform",PLATFORM,"--pull","never",
                                     "--network","none","--read-only","--entrypoint","cat",reference,
                                     "/build-inputs/go-main-modules.txt"])
                (out/(target+"-workspace-mains.txt")).write_text(workspace,encoding="utf-8")
                mains = set(workspace.splitlines())
                checked(mains and len(mains) == len(workspace.splitlines()), "invalid workspace main modules")
            expected=go_graph(graph,mains=mains)
            actual_mains={line.split()[0] for line in graph.splitlines() if len(line.split())==1}
            role_records={}
            for file in ("go-module-edges.txt","go-build-selected.txt",*([] if service=="mysql" else ["go-test-selected.txt"])):
                with bound_reference(run,origin) as reference:
                    content=run(["docker","run","--rm","--platform",PLATFORM,"--pull","never","--network","none","--read-only","--entrypoint","cat",reference,"/build-inputs/"+file])
                path=out/(target+"-"+file);path.write_text(content,encoding="utf-8")
                checked(content.strip(),"Missing actual Go build graph/roles")
                role_records[file]={"path":path.name,"sha256":read_bytes_hash(path)}
                if not file.endswith("edges.txt"):
                    role_records[file]["coordinates"]=sorted(go_role_graph(content,expected,actual_mains))
            public_coordinates=set()
            try:
                actual_sum=(out/(target+"-go.sum.txt")).read_text(encoding="utf-8")
                if service in ("proxy","mysql"):
                    local_dir="caddy" if service=="proxy" else "mysql"
                    tracked_sum=(Path(__file__).resolve().parents[1]/"deploy/docker"/local_dir/"go.sum").read_text(encoding="utf-8")
                    public_coordinates=public_go_coordinates(actual_sum)&public_go_coordinates(tracked_sum)
                else:
                    public_coordinates=public_go_coordinates(actual_sum,public_go_paths)
            except (OSError,ValueError,TypeError):
                pass
            coverage = audit_coverage(out,cache,target+"-go",expected,[out/result["report"]],run,SCANNER,SEVERITIES,declared_public=public_coordinates)
            # Current actual build/test selected graph membership is evidence,
            # not an automatic non-applicability or runtime-linked claim.
            proj=coverage.get("publicAdvisoryProjection")
            if proj:
                build=set(role_records["go-build-selected.txt"]["coordinates"])
                test=set(role_records["go-test-selected.txt"]["coordinates"]) if "go-test-selected.txt" in role_records else None
                for row in proj["publicRows"]:
                    row["roleEvidence"]={"actualGoBuildSelected":row["coordinate"] in build,"actualGoTestSelected":row["coordinate"] in test if test is not None else None}
            report["buildInputs"][target] = result | {"resolvedManifests": locks, "imageId": origin["imageId"],
                                                        "coordinateCoverage": coverage,"actualRoles":role_records}
        except (ValueError, OSError, RuntimeError, KeyError) as exc:
            report["errors"]["resolved:"+target] = str(exc)
        persist()

    try:
        from python_installer_evidence import receipt_coordinates
        origin = exports["agent--installed"]
        receipt = out/"agent-python-installer-inputs.json"
        inventory = out/"agent-python-installed.json"
        copy_from(origin,"/app/build-tools/installer-inputs.json",receipt)
        copy_from(origin,"/app/python-installed.json",inventory)
        project = Path(__file__).resolve().parents[1]/"agent-service"
        actual,packages,tools=receipt_coordinates(receipt,inventory,project/"wheel-lock.json",project/"requirements.txt",project/"requirements.lock.txt",expected_platform="linux")
        coverage=audit_coverage(out,cache,"production-python",packages|tools,
                                [out/report["images"][origin["imageId"]]["report"]],run,SCANNER,SEVERITIES)
        report["productionPython"]={"imageId":origin["imageId"],"actualPackages":len(actual),"actualToolAndVendorCoordinates":len((packages|tools)-actual),"receipt":receipt.name,"receiptSha256":read_bytes_hash(receipt),"inventory":inventory.name,"inventorySha256":read_bytes_hash(inventory),"coordinateCoverage":coverage}
    except (ValueError,OSError,RuntimeError,KeyError,TypeError) as exc:
        report["errors"]["production-python"]=str(exc)
    persist()

    try:
        from maven_toolchain import entries as maven_entries,check_version as maven_version,SPEC as MAVEN_SPEC
        origin=exports["gateway--build"]
        log=out/"production-maven-actual-version.txt"
        copy_from(origin,"/build-inputs/maven-version.txt",log)
        spec=json.loads(MAVEN_SPEC.read_bytes())
        checked(maven_version(log.read_text(encoding="utf-8"),spec)=="/usr/share/maven","Actual stage Maven used another installation")
        with tempfile.TemporaryDirectory(prefix="ai-order-maven-launcher-") as temp:
            home=Path(temp)
            for folder in ("boot","lib"):
                dest=home/folder;dest.mkdir()
                copy_from(origin,"/usr/share/maven/"+folder+"/.",dest)
            startup=maven_entries(home,spec,report["source"])
        sbom=out/"production-maven-toolchain.cdx.json"
        sbom.write_text(json.dumps(startup,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        coords={coordinate("maven",r["group"]+":"+r["name"],r["version"]) for r in startup["components"]}
        coverage=audit_coverage(out,cache,"production-maven-tool",coords,[out/report["images"][origin["imageId"]]["report"]],run,SCANNER,SEVERITIES)
        report["productionMavenTool"]={"imageId":origin["imageId"],"actualJars":len(startup["components"]),"sbom":sbom.name,"sha256":read_bytes_hash(sbom),"coordinateCoverage":coverage}
    except (ValueError,OSError,RuntimeError,KeyError,TypeError) as exc:
        report["errors"]["production-maven-tool"]=str(exc)
    persist()

    try:
        origin = exports["gateway--build"]
        script = r"""set -eu
find /build-inputs/m2 -type f \( -name '*.pom' -o -name '*.jar' \) -exec sha256sum {} +
# Only Central-origin artifact names from the same existing readonly role.
# Noncentral/unknown repo IDs or metadata never enter a public diagnostic.
find /build-inputs/m2 -type f -name '_remote.repositories' -exec awk '
  /^[A-Za-z0-9._+-]+\.(pom|jar)>central=$/ {
    f=$0; sub(/>central=$/,"",f); d=FILENAME;
    sub(/\/_remote\.repositories$/,"",d); print "DOT7_PUBLIC_CENTRAL " d "/" f
  }' {} + 2>/dev/null || true
"""
        with bound_reference(run, origin) as reference:
            inventory = run(["docker", "run", "--rm", "--platform", PLATFORM, "--pull", "never",
                             "--network", "none", "--read-only", "--entrypoint", "/bin/sh",
                             reference, "-ec", script])
        public_prefix="DOT7_PUBLIC_CENTRAL /build-inputs/m2/"
        # Match origin metadata only to actual hashed inventory, no raw/path
        # projection. Optional metadata must not become a functional gate.
        public_paths={x.removeprefix(public_prefix) for x in inventory.splitlines() if x.startswith(public_prefix)}
        rows=sorted(x.split(maxsplit=1) for x in inventory.splitlines() if not x.startswith("DOT7_PUBLIC_CENTRAL "))
        checked(rows and all(len(row) == 2 and DIGEST.fullmatch("sha256:"+row[0]) and
                             row[1].startswith("/build-inputs/m2/") for row in rows), "invalid actual Maven inventory")
        checked(any("/spring-boot-maven-plugin/" in row[1] for row in rows), "production packaging plugin missing")
        index = {path.removeprefix("/build-inputs/m2/"): "sha256:"+digest for digest, path in rows}
        checked(len(index) == len(rows), "duplicate Maven input path")
        receipt = out/"maven-production-inputs.json"
        receipt.write_text(json.dumps(index, indent=2, sort_keys=True)+"\n", encoding="utf-8")
        from maven_plugin_realms import bind
        realm_file = out/"maven-production-realm.txt"
        copy_from(origin, "/build-inputs/maven-package-realm.txt", realm_file)
        project_pom=(Path(__file__).resolve().parents[1]/"java-gateway/pom.xml").read_bytes()
        # POM is the exact COPY from this solve, and contains project source material.
        # Check bytes in a private temporary path, do not publish another raw project file.
        with tempfile.TemporaryDirectory(prefix="ai-order-actual-pom-") as td:
            actual_pom=Path(td)/"pom.xml"
            copy_from(origin, "/app/pom.xml", actual_pom)
            checked(actual_pom.read_bytes()==project_pom,"Maven packaging used different project POM bytes")
        bound = out/"maven-production-realm-bound.json"
        binding=bind(realm_file.read_text(encoding="utf8"), index, project_pom, "package")
        bound.write_text(json.dumps(binding,sort_keys=True,indent=2)+"\n",encoding="utf8")
        central_files=public_paths&set(index)
        central_coordinates=set()
        try:
            if central_files:
                central_coordinates=maven_realm(central_files)
        except (ValueError,TypeError):
            pass
        coverage = audit_coverage(out,cache,"production-maven",maven_realm(index),
                                  [out/report["images"][origin["imageId"]]["report"]], run,SCANNER,SEVERITIES,declared_public=central_coordinates)
        # Existing same-solve resolver and bound plugin realm supply role facts.
        # Presence/absence is not itself a code applicability or runtime claim.
        proj=coverage.get("publicAdvisoryProjection")
        if proj:
            try:
                jars={f for f in index if f.endswith(".jar")}
                selected={r["plugin"]["file"] for r in binding["realms"].values()}
                selected|={v["file"] for r in binding["realms"].values() for v in r["included"].values()}
                jar_coords=maven_realm(jars) if jars else set()
                plugin_coords=maven_realm(selected) if selected else set()
                for row in proj["publicRows"]:
                    row["roleEvidence"]={"actualResolverJARPresent":row["coordinate"] in jar_coords,"actualPackagingPluginRealmSelected":row["coordinate"] in plugin_coords}
            except (ValueError,TypeError,KeyError):
                pass
        report["productionMaven"] = {"coordinateCoverage":coverage, "imageId": origin["imageId"], "files": len(index), "manifest": receipt.name,
                                      "sha256": read_bytes_hash(receipt), "realm":realm_file.name, "realmSHA256":read_bytes_hash(realm_file),
                                      "boundRealm":bound.name, "boundRealmSHA256":read_bytes_hash(bound)}
    except (ValueError, OSError, RuntimeError, KeyError) as exc:
        report["errors"]["production-maven"] = str(exc)
    persist()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build-evidence", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--cache-volume", required=True)
    p.add_argument("--public-ci-diagnostic", action="store_true")
    args = p.parse_args()
    proof = json.loads(args.build_evidence.read_text(encoding="utf-8"))
    checked(proof["status"] == "built-and-identity-verified", "no verified solve")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cache = args.cache_volume
    checked(cache.startswith("ai-order-") and all(c.isalnum() or c == "-" for c in cache), "unexpected cache volume")
    report = {"source": proof["source"], "scanner": SCANNER, "started": datetime.now(UTC).isoformat(),
              "images": {}, "rawRefs": {}, "stages": {}, "buildInputs": {}, "errors": {}, "status": "incomplete"}
    def save():
        (out / "stage-scan-index.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    save()
    trivy = ["docker", "run", "--rm", "-v", f"{cache}:/cache", SCANNER]
    for flag in ("--download-db-only", "--download-java-db-only"):
        run(trivy + ["image", "--cache-dir", "/cache", flag, "--quiet"])
    version = json.loads(run(trivy + ["version", "--cache-dir", "/cache", "--format", "json"]))
    checked(version.get("Version") and version.get("VulnerabilityDB", {}).get("UpdatedAt")
            and version.get("JavaDB", {}).get("UpdatedAt"), "missing scanner/database identity")
    (out / "scanner-version.json").write_text(json.dumps(version, indent=2)+"\n", encoding="utf-8")
    by_id = {}
    def record_image(info):
        image = info["imageId"]
        with bound_reference(run, info):
            if image not in by_id:
                by_id[image] = scan_target(out, cache, "image-"+image.split(":")[1], "image",
                                           info["localReference"], info)
                report["images"][image] = info | by_id[image]
            else:
                other = report["images"][image]
                checked((info["configDigest"], info["diffIds"]) ==
                        (other["configDigest"], other["diffIds"]), "same handle with differing scanned content")
        return image
    raw_objects = {}
    refs = {SCANNER} | {m["frontend"] for m in proof["recipes"].values()}
    refs |= {s["base"] for m in proof["recipes"].values() for s in m["stages"] if s["origin"] == "registry"}
    for ref in sorted(refs):
        try:
            info = bind_reference(run, ref, image_info(ref, pull=True))
            raw_objects[ref] = info
            report["rawRefs"][ref] = record_image(info)
        except (ValueError, OSError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
            report["errors"]["raw:"+ref] = str(exc)
        save()
    bound_exports = {}
    for service, meta in proof["recipes"].items():
        for stage in meta["stages"]:
            target = stage["target"]
            try:
                identity = proof["exports"][target]
                if "archiveProofFile" in identity:
                    original=args.build_evidence.parent/identity["archiveProofFile"]
                    checked(original.parent==args.build_evidence.parent and not original.is_symlink()
                            and read_bytes_hash(original)=="sha256:"+identity["archiveProofSHA256"],
                            f"{target}: selected stage proof missing or changed")
                references = stage["tags"]
                checked(isinstance(references, list) and references and
                        all(isinstance(r, str) and r for r in references),
                        f"{target}: no same-solve local reference")
                selected = []
                for reference in references:
                    checked(image_info(reference, expected=identity) == identity, f"{target}: export changed")
                    selected.append(bind_reference(run, reference, identity))
                info = selected[0]
                bound_exports[target] = info
                if stage["base"] == "scratch":
                    checked(target == "mysql--runtime-rpms", "unknown OS-less staging contract")
                    original, = [s["base"] for s in meta["stages"] if s["base"].startswith("mysql:")]
                    result = rpm_database(out, cache, meta, info, raw_objects[original])
                    report["stages"][target] = info | result
                else:
                    report["stages"][target] = {"imageId": record_image(info),
                                                 "localReference": info["localReference"],
                                                 "localRootId": info["localRootId"]}
            except (ValueError, OSError, RuntimeError, KeyError) as exc:
                report["errors"]["stage:"+target] = str(exc)
            save()
    scan_resolved_build_inputs(bound_exports, out, cache, report, save)
    product_inventory = None
    try:
        with tempfile.TemporaryDirectory(prefix="ai-order-same-solve-product-copy-") as td:
            capture = Path(td)
            report["verifiedFileCopies"] = verify_handoff(bound_exports, out, gateway_capture=capture)
            if not report["errors"]:
                try:
                    product_inventory = collect_product_coverage(out, cache, report, bound_exports, capture, run, SCANNER, SEVERITIES)
                except (ValueError, OSError, RuntimeError, KeyError, TypeError, IndexError, AttributeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile):
                    # Fixed category only; original files and any partial exact coverage evidence remain.
                    report["errors"][PRODUCT_ERROR] = "actual-distribution-coverage-incomplete"
    except (ValueError, OSError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        report["errors"]["copied-inputs"] = str(exc)
    if product_inventory is None:
        report["errors"].setdefault(PRODUCT_ERROR, "actual-distribution-coverage-incomplete")
    # The only reviewed raw replacement scope is the four historical public
    # Prometheus/Alertmanager product binary paths. All other raw inputs retain
    # the original gate; a missing/unrecognized proof leaves those rows unresolved.
    from raw_replaced_binary_scope import collect as collect_replaced, summarize as summarize_replaced
    from stage_copied_inputs import copied_file_hash
    replaced = 0
    if "verifiedFileCopies" in report and "copied-inputs" not in report["errors"]:
        try:
            replacement_scope = collect_replaced(
                report, proof, raw_objects, bound_exports, out, ROOT, copied_file_hash)
            replaced, _, _ = summarize_replaced(replacement_scope, report)
            report["rawReplacedGoBinaryScope"] = replacement_scope
        except (ValueError, OSError, RuntimeError, TypeError, KeyError, IndexError, AttributeError):
            # Unavailable evidence never changes the original alert gate.
            report["rawReplacedGoBinaryScope"] = {
                "schema":"a1-raw-replaced-go-binary-scope-v1","rawRetained":True,
                "proofs":[],"failures":[{"service":"prometheus","phase":"role-binding"},
                                       {"service":"alertmanager","phase":"role-binding"}]}
            replaced = 0
    from reviewed_supplement_metadata import load_policy, policies, go_metadata, verify_supplement
    from dependency_scan_coverage import go_graph
    from raw_replaced_binary_scope import current_linked
    metadata_review = {"reviewedFindings":0,"reviewedRows":[]}
    if "verifiedFileCopies" in report and "copied-inputs" not in report["errors"] and "proxy--build" in report["buildInputs"]:
        try:
            proxy = report["buildInputs"]["proxy--build"]
            source = bound_exports["proxy--build"]
            selected = go_graph((out/"go-build-inputs-proxy.txt").read_text(encoding="utf8"))
            roles = proxy["actualRoles"]
            build = set(roles["go-build-selected.txt"]["coordinates"])
            test = set(roles["go-test-selected.txt"]["coordinates"])
            copied = json.loads((out/"copied-inputs.json").read_bytes())
            record, = [x for x in copied if x["service"]=="proxy"]
            checked(proxy["findings"]==0 and report["images"][source["imageId"]]["findings"]==0
                    and record["sourceImageId"]==proxy["imageId"]==source["imageId"]
                    and record["destinationImageId"]==bound_exports["proxy"]["imageId"]
                    and record["source"]=="/out/caddy" and record["destination"]=="/usr/bin/caddy"
                    and record["goBuildInfo"]=="go-modules-caddy.txt", "current metadata role identity differs")
            data=(out/record["goBuildInfo"]).read_bytes()
            linked=current_linked(data,record["source"])
            with bound_reference(run,source) as reference:
                observed=run(["docker","run","--rm","--platform",PLATFORM,"--pull","never",
                              "--network","none","--read-only","--entrypoint","cat",reference,
                              "/build-inputs/go-reviewed-metadata-only.txt"])
            policy=load_policy(ROOT)
            proven=go_metadata(policy,observed,selected,build,test,linked)
            metadata_review=verify_supplement(out,"proxy--build-go",proxy["coordinateCoverage"],
                                              policies(policy,"proxy--build-go"),proven)
            # go_metadata already strictly verified the exact fixed roster,
            # enum and hash fields before any of these public values are kept.
            metadata_review["actualCacheRoleRows"]=[line.split(" ") for line in observed.splitlines()]
            metadata_review["actualCacheRoleSHA256"]="sha256:"+hashlib.sha256(observed.encode("utf8")).hexdigest()
            metadata_review["actualLinkedIdentitySHA256"]="sha256:"+hashlib.sha256(data).hexdigest()
            metadata_review["actualBuildRoleSHA256"]=roles["go-build-selected.txt"]["sha256"]
            metadata_review["actualTestRoleSHA256"]=roles["go-test-selected.txt"]["sha256"]
            metadata_review["actualBuilderImageId"]=source["imageId"]
        except (ValueError,OSError,RuntimeError,TypeError,KeyError,IndexError,AttributeError):
            metadata_review={"reviewedFindings":0,"reviewedRows":[],"unavailable":True}
    report["reviewedProxyMetadataScope"] = metadata_review
    production_metadata_review={"reviewedFindings":0,"reviewedRows":[]}
    if ("verifiedFileCopies" in report and "copied-inputs" not in report["errors"]
            and "productionMaven" in report and "production-maven" not in report["errors"]
            and report["productionMaven"]["coordinateCoverage"]["findings"]):
        try:
            from reviewed_supplement_metadata import maven_metadata,snapshot,digest
            origin=bound_exports["gateway--build"];dest=bound_exports["gateway"];prod=report["productionMaven"]
            checked(prod["imageId"]==origin["imageId"]
                    and report["images"][origin["imageId"]]["findings"]==0
                    and report["images"][dest["imageId"]]["findings"]==0
                    and prod["manifest"]=="maven-production-inputs.json"
                    and prod["boundRealm"]=="maven-production-realm-bound.json",
                    "current production Maven role identity differs")
            copied=json.loads((out/"copied-inputs.json").read_bytes())
            records=[x for x in copied if x["service"]=="gateway"]
            checked(len(records)==2 and {x["destination"] for x in records}=={"/app/app.jar","/app/runtime-bom.json"}
                    and all(x["sourceImageId"]==origin["imageId"] and x["destinationImageId"]==dest["imageId"] for x in records),
                    "current Maven copied outputs not verified")
            manifest=snapshot(out/prod["manifest"]);realm=snapshot(out/prod["boundRealm"])
            checked("sha256:"+digest(manifest)==prod["sha256"] and "sha256:"+digest(realm)==prod["boundRealmSHA256"],
                    "actual production Maven material/realm receipt differs")
            files=json.loads(manifest);bound=json.loads(realm)
            policy=load_policy(ROOT)
            # Same immutable builder; existing private stopped-container extraction.
            # No settings mount is part of this resolver path, no temporary cache
            # is exported or retained, and only exact public JAR/POM data and
            # candidate descriptor paths are inspected.
            with tempfile.TemporaryDirectory(prefix="ai-order-production-maven-metadata-") as td:
                temp=Path(td)/"m2";temp.mkdir()
                copy_from(origin,"/build-inputs/m2/.",temp)
                proven=maven_metadata(policy,temp,files,bound,label="production-maven")
                production_metadata_review=verify_supplement(out,"production-maven",prod["coordinateCoverage"],
                                                             policies(policy,"production-maven"),proven)
            production_metadata_review["actualManifestSHA256"]=prod["sha256"]
            production_metadata_review["actualPackageRealmSHA256"]=prod["boundRealmSHA256"]
            production_metadata_review["actualBuilderImageId"]=origin["imageId"]
        except (ValueError,OSError,RuntimeError,TypeError,KeyError,IndexError,AttributeError):
            production_metadata_review={"reviewedFindings":0,"reviewedRows":[],"unavailable":True}
    report["reviewedProductionMavenMetadataScope"]=production_metadata_review
    findings = sum(i["findings"] for i in report["images"].values())
    findings += sum(i.get("findings", 0) for i in report["stages"].values())
    findings += sum(i["findings"] + i["coordinateCoverage"]["findings"] for i in report["buildInputs"].values())
    findings += report.get("productionMaven",{}).get("coordinateCoverage",{}).get("findings",0)
    findings += report.get("productionMavenTool",{}).get("coordinateCoverage",{}).get("findings",0)
    findings += report.get("productionPython",{}).get("coordinateCoverage",{}).get("findings",0)
    report["findings"] = findings
    checked(0 <= replaced <= findings, "invalid actual raw replacement accounting")
    report["reviewedReplacedRawFindings"] = replaced
    proxy_count=metadata_review["reviewedFindings"]
    maven_count=production_metadata_review["reviewedFindings"]
    metadata_count=proxy_count+maven_count
    checked(0 <= proxy_count <= report.get("buildInputs",{}).get("proxy--build",{}).get("coordinateCoverage",{}).get("findings",0)
            and 0 <= maven_count <= report.get("productionMaven",{}).get("coordinateCoverage",{}).get("findings",0)
            and replaced+metadata_count <= findings, "invalid reviewed metadata accounting")
    report["reviewedMetadataOnlyFindings"] = metadata_count
    report["reviewedMetadataOnlyRoles"]={"resolved:proxy--build":proxy_count,"production-maven":maven_count}
    reference_scope = raw_reference_disposition(report, replaced)
    report["retainedRawReferenceScope"] = reference_scope
    report["unresolvedBeforeReferenceDisposition"] = findings - replaced - metadata_count
    report["unresolvedFindings"] = report["unresolvedBeforeReferenceDisposition"] - reference_scope["retainedRawReferenceFindings"]
    # Original unresolved count always remains an observation, including retained limitations.
    # Same-solve actual product coverage is the hard release boundary; positive
    # or ambiguous supplemental product overlap remains blocking.
    try:
        report["productReleaseScope"] = auxiliary_disposition(out, report, product_inventory, reference_scope["actualCompleteKnownScope"])
        product = public_scope(report, report["unresolvedFindings"])
    except (ValueError, OSError, RuntimeError, KeyError, TypeError, IndexError, AttributeError):
        report["errors"][PRODUCT_ERROR] = "actual-distribution-role-disposition-incomplete"
        report["productReleaseScope"] = auxiliary_disposition(out, report, None, False)
        product = public_scope(report, report["unresolvedFindings"])
    report["blockingFindings"] = product["blockingFindings"]
    report["status"] = ("review-required" if report["errors"] or report["blockingFindings"] or not product["actualCoverageComplete"]
                        else LIMITED_STATUS if product["retainedAuxiliaryUnresolved"]
                        else "scan-complete-no-unresolved-findings" if findings
                        else "scan-complete-no-findings")
    report["finished"] = datetime.now(UTC).isoformat()
    save()
    diagnostic_ok = not args.public_ci_diagnostic or emit_scan("build-stage-scan", report)
    return 0 if report["status"] in ("scan-complete-no-findings", "scan-complete-no-unresolved-findings", LIMITED_STATUS) and diagnostic_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
