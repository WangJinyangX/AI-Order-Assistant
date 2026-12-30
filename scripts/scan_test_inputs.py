"""Collect actual test toolchains and resolved dependencies on the CI runner.

No credentials, global Maven settings, environment dump or user Docker storage
are published. Each raw Trivy result and SBOM is written before gate evaluation.
"""
import argparse
from datetime import datetime, timezone
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile

from build_stage_evidence import DIGEST, PLATFORM, ROOT, checked
from scan_build_stages import read_bytes_hash, run, scan_target
from scan_deployment_images import SCANNER, SEVERITIES
from dependency_scan_coverage import audit_coverage, coordinate, maven_realm
from stage_registry import platform_receipt
from stage_local_image import bind_reference, docker_api_versions, selected_image, LEGACY_INSPECTION


def locked_files(tree, patterns):
    result = {}
    for pattern in patterns:
        for file in sorted(tree.rglob(pattern)):
            if file.is_symlink() or not file.is_file():
                continue
            result[str(file.relative_to(tree))] = read_bytes_hash(file)
    return result


TEST_SCAN_MODES = {"source":"fs", "test-maven":"rootfs", "test-maven-tool":"rootfs", "test-node":"fs",
                   "test-python":"rootfs", "test-python-tools":"rootfs"}


def copy_resolved_maven_poms(maven, files, destination):
    """Expose only exact resolved project POM bytes; never Maven settings."""
    rows = {name:value for name,value in files.items() if name.endswith(".pom")}
    checked(rows and not any(destination.iterdir()), "source POM cache must be exact and initially empty")
    for name, expected in rows.items():
        relative = Path(name)
        src, target = maven/relative, destination/relative
        checked(not relative.is_absolute() and ".." not in relative.parts
                and src.resolve() == src.absolute() and src.is_file() and not src.is_symlink()
                and src.resolve().is_relative_to(maven.resolve())
                and read_bytes_hash(src) == expected, "actual resolver POM changed")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        checked(read_bytes_hash(target) == expected, "copied source resolver POM bytes changed")
    checked(locked_files(destination, ["*.pom"]) == rows, "copied Maven POM source cache incomplete")
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--maven", type=Path, required=True)
    p.add_argument("--maven-home", type=Path, required=True)
    p.add_argument("--npm", type=Path, required=True)
    p.add_argument("--test-images", type=Path, required=True)
    p.add_argument("--python-work", type=Path, required=True)
    p.add_argument("--owned-fixture-state",type=Path)
    p.add_argument("--public-ci-diagnostic",action="store_true")
    args = p.parse_args()
    checked(os.getenv("GITHUB_ACTIONS") == "true", "intended for the disposable hosted test runner only")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cache = "ai-order-tests-" + os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
    checked(all(c.isalnum() or c == "-" for c in cache), "unexpected cache name")
    index = {"source": run(["git", "rev-parse", "HEAD"]).strip(), "scanner": SCANNER, "status": "incomplete",
             "started": datetime.now(timezone.utc).isoformat(), "errors": {}, "targets": {}, "images": {}}
    def write(name, obj):
        (out / name).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    def save():
        write("test-input-index.json", index)
    save()
    scanner = ["docker", "run", "--rm", "-v", f"{cache}:/cache", SCANNER]
    for switch in ["--download-db-only", "--download-java-db-only"]:
        run(scanner + ["image", "--cache-dir", "/cache", switch, "--quiet"])
    identity = json.loads(run(scanner + ["version", "--cache-dir", "/cache", "--format", "json"]))
    checked(identity.get("Version") and identity.get("VulnerabilityDB", {}).get("UpdatedAt")
            and identity.get("JavaDB", {}).get("UpdatedAt"), "test scanner databases not identified")
    write("test-scanner-version.json", identity)
    refs = {}
    for cmd, version_args in {"java": ["-version"], "mvn": ["--version"], "node": ["--version"],
                              "npm": ["--version"], "go": ["version"], "docker": ["version", "--format",
                              "{{.Client.Version}}/{{.Server.Version}}"]}.items():
        binary = Path(shutil.which(cmd) or "").resolve()
        checked(binary.is_file(), "missing hosted test tool: "+cmd)
        proc = subprocess.run([str(binary), *version_args], capture_output=True, text=True, check=True)
        refs[cmd] = {"executableSha256": read_bytes_hash(binary),
                     "version": (proc.stdout+"\n"+proc.stderr).strip().splitlines()[:6]}
    refs["python"] = {"version": sys.version, "executableSha256": read_bytes_hash(Path(sys.executable))}
    api_versions = docker_api_versions(run)
    legacy = api_versions == ("1.48", "1.48")
    checked(legacy or all(int(x.split(".")[1]) >= 49 for x in api_versions), "unsupported Docker API for helper image identity")
    refs["docker"]["apiVersions"] = list(api_versions)
    refs["docker"]["inspectionMode"] = LEGACY_INSPECTION if legacy else "explicit-platform"
    write("hosted-toolchain.json", refs)
    maven = args.maven.resolve()
    maven_home=args.maven_home.resolve()
    from maven_toolchain import entries as maven_entries,check_version as maven_version,SPEC as MAVEN_SPEC
    spec=json.loads(MAVEN_SPEC.read_bytes())
    actual_maven=run(["mvn","-B","-Dstyle.color=never","--version"])
    (out/"test-maven-actual-version.txt").write_text(actual_maven,encoding="utf-8")
    maven_version(actual_maven,spec,maven_home)
    startup=maven_entries(maven_home,spec,index["source"])
    write("test-maven-toolchain.cdx.json",startup)
    maven_startup={coordinate("maven",r["group"]+":"+r["name"],r["version"]) for r in startup["components"]}
    npm = args.npm.resolve()
    py = Path(sysconfig.get_path("purelib")).resolve()
    checked(sys.prefix != sys.base_prefix, "test Python must be its own virtualenv")
    manifest = out / "source-manifests"
    manifest.mkdir()
    for file in ("java-gateway/pom.xml", "agent-service/requirements.txt", "agent-service/requirements.lock.txt",
                 "deploy/docker/caddy/go.mod", "deploy/docker/caddy/go.sum",
                 "deploy/docker/mysql/go.mod", "deploy/docker/mysql/go.sum"):
        dest = manifest / file
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / file, dest)
    maven_files = locked_files(maven, ["*.jar", "*.pom"])
    checked(any("maven-surefire-plugin/" in key for key in maven_files), "test Maven plugins not captured")
    if args.owned_fixture_state:
        # The scoped lifecycle adapter replaces only the old helper transport.
        # Still measure every real input, even if unexpectedly retained old
        # dependencies are present; never omit their raw package reports.
        checked(any("mysql-connector-j/" in k and k.endswith(".jar") for k in maven_files)
                and any("junit-jupiter" in k and k.endswith(".jar") for k in maven_files),
                "actual Java database driver/test runner inputs missing")
        old=[k for k in maven_files if k.endswith(".jar") and
             (k.startswith("org/testcontainers/") or k.startswith("com/github/docker-java/"))]
        if old:index["errors"]["owned-fixture-legacy-jars"]="unexpected actual old helper transport JARs"
    else:
        checked(any("testcontainers/" in key for key in maven_files), "test Maven dependency payload missing")
    write("resolved-maven-artifact-sha256.json", maven_files)
    from maven_plugin_realms import bind
    realm_source = ROOT/"load/results/maven-test-realm.txt"
    realm = out/"maven-test-realm.txt"
    shutil.copyfile(realm_source, realm)
    binding = bind(realm.read_text(encoding="utf8"), maven_files, (ROOT/"java-gateway/pom.xml").read_bytes(), "test")
    write("maven-test-realm-bound.json", binding)
    index["mavenRealms"] = {"lifecycle":"test","raw":realm.name,"rawSHA256":read_bytes_hash(realm),"bound":"maven-test-realm-bound.json","boundSHA256":read_bytes_hash(out/"maven-test-realm-bound.json")}
    npm_lock = json.loads((npm/"package-lock.json").read_text(encoding="utf-8"))
    checked(npm_lock["packages"]["node_modules/playwright"]["version"] == "1.62.1", "unexpected browser driver")
    write("resolved-browser-packages.json", {name: {key: pkg.get(key) for key in ("version", "integrity", "license")}
          for name, pkg in npm_lock["packages"].items() if name})
    chromium = Path(run(["node", "-e", "console.log(require(process.argv[1]).chromium.executablePath())",
                         str(npm/"node_modules/playwright")]).strip())
    checked(chromium.is_file(), "actual installed Chromium not found")
    write("installed-browser.json", {"sha256": read_bytes_hash(chromium),
                                     "version": run([str(chromium), "--version"]).strip()})
    python_metadata = sorted(({"name": d.metadata["Name"], "version": d.version,
          "metadataSha256": hashlib.sha256((d.read_text("METADATA") or "").encode("utf-8")).hexdigest()}
          for d in metadata.distributions(path=[str(py)])), key=lambda entry: entry["name"].lower())
    write("resolved-python-metadata.json", python_metadata)
    from python_installer_evidence import receipt_coordinates
    python_work=args.python_work.resolve()
    receipt=out/"test-python-installer-inputs.json"; inventory=out/"test-python-installed.json"
    shutil.copyfile(python_work/"installer-inputs.json",receipt)
    shutil.copyfile(ROOT/"load/results/python-installed.json",inventory)
    project=ROOT/"agent-service"
    actual_python,python_coordinates,python_tools=receipt_coordinates(receipt,inventory,project/"wheel-lock.json",project/"requirements.txt",project/"requirements.lock.txt",expected_platform="linux")
    checked(actual_python=={coordinate("pypi",r["name"],r["version"]) for r in python_metadata},"Actual test venv package metadata changed since installation")
    tool_root=python_work/"tool-root"
    checked(tool_root.is_dir() and {coordinate("pypi",d.metadata["Name"],d.version) for d in metadata.distributions(path=[str(tool_root)])}=={coordinate("pypi","installer","1.1.0"),coordinate("pypi","packaging","26.3")},"Actual Python test tool root changed since installation")
    npm_installed = set()
    npm_uninstalled = {}
    for name, row in npm_lock["packages"].items():
        if not name:
            continue
        path = (npm/name/"package.json").resolve()
        checked(path.is_relative_to(npm), "unexpected resolved npm location")
        if not path.is_file():
            checked(row.get("optional") is True, "required locked npm package not installed")
            npm_uninstalled[name] = {"version":row["version"],"optional":True}
            continue
        pkg = json.loads(path.read_bytes())
        checked(pkg["version"] == row["version"], "installed npm version differs from actual lock")
        npm_installed.add(coordinate("npm",pkg["name"],pkg["version"]))
    write("optional-npm-not-installed.json", npm_uninstalled)
    resolved = {"test-maven": maven_realm(maven_files),"test-maven-tool":maven_startup,"test-node": npm_installed,
                "test-python":python_coordinates,"test-python-tools":python_tools}
    for name, folder in {"source": manifest, "test-maven": maven,"test-maven-tool":maven_home, "test-node": npm, "test-python": py,"test-python-tools":tool_root}.items():
        try:
            if name == "source":
                with tempfile.TemporaryDirectory(prefix="ai-order-source-maven-poms-") as td:
                    poms = Path(td).resolve()
                    actual_poms = copy_resolved_maven_poms(maven, maven_files, poms)
                    write("source-maven-pom-cache-sha256.json", actual_poms)
                    index["targets"][name] = scan_target(out, cache, name, TEST_SCAN_MODES[name], "/inputs",
                                                           extra_mounts=[(folder, "/inputs")], maven_poms=poms,
                                                           include_severity=args.public_ci_diagnostic)
            else:
                index["targets"][name] = scan_target(out, cache, name, TEST_SCAN_MODES[name], "/inputs",
                                                       extra_mounts=[(folder, "/inputs")],
                                                       include_severity=args.public_ci_diagnostic)
            if name in resolved:
                info = index["targets"][name]
                info["coordinateCoverage"] = audit_coverage(out,cache,name,resolved[name],[out/info["report"]],
                                                            run,SCANNER,SEVERITIES)
        except (ValueError, OSError, RuntimeError) as exc:
            index["errors"][name] = str(exc)
        save()
    events = [json.loads(line) for line in args.test_images.read_text(encoding="utf-8").splitlines() if line]
    checked(events and all(not event.get("error") and DIGEST.fullmatch(event.get("imageIdAtCreate",""))
                           for event in events), "missing actual created test image ID")
    owned=None
    if args.owned_fixture_state:
        from owned_mysql_fixture import state_path,verify_candidate,verify_events,receipt_identity,sha,BUILD_IDENTITY,ARCHIVE_IDENTITY
        state=state_path(args.owned_fixture_state)
        owned=verify_candidate(state)
        final=json.loads((ROOT/"load/results/mysql-fixture-final.json").read_bytes())
        try:
            checked(owned["context"]["source"]==index["source"] and final["scope"]==owned["scope"]
                    and final["source"]==index["source"] and final["candidateSHA256"]==sha(state/"candidate.json")
                    and final["completeOriginalFixtureSet"] and final["cleanupVerified"] and final["eventObserverVerified"]
                    and final["unknownScopeResources"]==0 and final["foreignSentinel"]["survived"]
                    and final["foreignSentinel"]["retired"],"owned candidate/complete fixture cleanup receipt differs")
            verify_events(events,final["instances"],owned)
            from owned_mysql_fixture import EXPECTED_INVOCATIONS
            suites=json.loads((ROOT/"load/results/mysql-fixture-suites.json").read_bytes())
            checked(suites["source"]==index["source"] and suites["scope"]==owned["scope"]
                    and suites["candidateSHA256"]==final["candidateSHA256"] and
                    {k:v["tests"] for k,v in suites["suites"].items()}==EXPECTED_INVOCATIONS
                    and all(DIGEST.fullmatch(v["reportSHA256"]) for v in suites["suites"].values()),
                    "actual original per-suite invocation receipt differs")
        except (ValueError,KeyError,TypeError) as exc:
            index["errors"]["owned-fixture-coverage"]="actual test fixture, event or cleanup identity differs"
        for source,name in ((state/"candidate.json","owned-test-candidate.json"),
                            (state/BUILD_IDENTITY,"owned-test-build-identity.json"),
                            (state/ARCHIVE_IDENTITY,"owned-test-archive-identity.json"),
                            (ROOT/"load/results/mysql-fixture-final.json","owned-test-final.json"),
                            (ROOT/"load/results/mysql-fixture-suites.json","owned-test-suites.json")):
            shutil.copyfile(source,out/name)
    for number, event in enumerate(events):
        helper = event["imageIdAtCreate"]
        if helper in index["images"]:
            continue
        try:
            if owned and event.get("scope")==owned["scope"] and not event.get("unexpectedOldFixture"):
                checked(event["reference"]==owned["tag"] and helper in {owned["identity"][k] for k in
                        ("imageId","configDigest","manifestDigest","localRootId")},
                        "created test helper differs from exact same build")
                identity=bind_reference(run,owned["tag"],receipt_identity(owned))
                identity["observedCreateId"]=helper
                info=scan_target(out,cache,"helper-"+str(number),"image",owned["tag"],identity,
                                 include_severity=args.public_ci_diagnostic)
                index["images"][helper]=info|identity
                save()
                continue
            observed_ref = event["reference"]
            checked(isinstance(observed_ref, str) and observed_ref and not observed_ref.startswith("-"),
                    "missing observed test reference")
            root_at_review = run(["docker", "image", "inspect", "--format", "{{.Id}}", observed_ref]).strip()
            local = selected_image(run, observed_ref, api_148=legacy)
            local_id = local["Id"]
            checked(helper in (root_at_review, local_id) and
                    local["Os"]=="linux" and local["Architecture"]=="amd64",
                    "observed test reference or platform changed")
            official = sorted(local.get("RepoDigests") or [])
            inspected = platform_receipt(official[0]) if official else None
            if inspected:
                checked(local_id in (inspected["configDigest"],inspected["manifestDigest"]),
                        "test reference platform differs")
            if legacy:
                checked(inspected and helper == root_at_review == local_id == inspected["configDigest"],
                        "legacy helper requires actual original single-platform registry config")
            # Verify the actual root observed when the container was created,
            # not a later tag lookup or the selected content ID.
            ref = official[0] if inspected else event["reference"]
            ordinary = run(["docker", "image", "inspect", "--format", "{{.Id}}", ref]).strip()
            if inspected:
                identity = {"rawPlatform": inspected, "imageId": local_id,
                            "configDigest": inspected["configDigest"],
                            "manifestDigest": inspected["manifestDigest"],
                            "diffIds": local["RootFS"]["Layers"]}
                if legacy:
                    identity.update(inspectionMode=LEGACY_INSPECTION, observedCreateId=helper)
            else:
                # Local helpers have no official registry descriptor. Retain their
                # exact saved selected bytes instead of inventing a registry digest.
                from stage_export_archive import bind
                checked(ordinary == helper, "local test helper reference changed")
                with tempfile.TemporaryDirectory(prefix="ai-order-test-helper-") as temp:
                    ar = Path(temp) / "image.tar"
                    run(["docker", "image", "save", "--output", str(ar), ref])
                    proof = bind(ar, {"id": ordinary, "platformId": local_id,
                                      "orderedDiffIDs": local["RootFS"]["Layers"]})
                raw = out / ("helper-" + str(number) + "-oci.json")
                raw.write_text(json.dumps(proof, sort_keys=True) + "\n", encoding="utf-8")
                identity = {"imageId": local_id, "configDigest": proof["configDigest"],
                            "manifestDigest": proof["selectedManifest"],
                            "diffIds": proof["orderedDiffIDs"], "localRootId": ordinary,
                            "archiveProofFile": raw.name, "archiveProofSHA256": read_bytes_hash(raw)}
                if ordinary != proof["configDigest"]:
                    identity["buildOutputDigest"] = ordinary
            bound = bind_reference(run, ref, identity)
            checked(helper in {bound["localRootId"], bound["imageId"], bound["configDigest"],
                               bound["manifestDigest"]}, "helper reference no longer denotes created input")
            info = scan_target(out,cache,"helper-"+str(number),"image",ref,bound,
                               include_severity=args.public_ci_diagnostic)
            index["images"][helper] = info | {"registry": inspected, **bound}
        except (ValueError, OSError, RuntimeError, IndexError) as exc:
            index["errors"]["helper:"+helper] = str(exc)
        save()
    metadata_review={"reviewedFindings":0,"reviewedRows":[]}
    if "test-maven" in index["targets"] and "test-maven" not in index["errors"]:
        try:
            from reviewed_supplement_metadata import load_policy, policies, maven_metadata, verify_supplement
            maven_target=index["targets"]["test-maven"]
            checked(maven_target["findings"]==0, "current Maven primary scan has findings")
            policy=load_policy(ROOT)
            proven=maven_metadata(policy,maven,maven_files,binding)
            metadata_review=verify_supplement(out,"test-maven",maven_target["coordinateCoverage"],
                                              policies(policy,"test-maven"),proven)
        except (ValueError,OSError,RuntimeError,TypeError,KeyError,IndexError,AttributeError):
            metadata_review={"reviewedFindings":0,"reviewedRows":[],"unavailable":True}
    index["reviewedTestMavenMetadataScope"]=metadata_review
    count = sum(r["findings"] for r in [*index["targets"].values(),*index["images"].values()])
    count += sum(r.get("coordinateCoverage",{}).get("findings",0) for r in index["targets"].values())
    reviewed=metadata_review["reviewedFindings"]
    checked(0 <= reviewed <= index["targets"].get("test-maven",{}).get("coordinateCoverage",{}).get("findings",0)
            and reviewed <= count, "invalid reviewed Maven metadata accounting")
    unresolved=count-reviewed
    index.update(vulnerabilityFindings=count, reviewedMetadataOnlyFindings=reviewed, unresolvedFindings=unresolved,
                 finished=datetime.now(timezone.utc).isoformat(),
                 status="review-required" if unresolved or index["errors"] else
                 "scanned-no-unresolved-vulnerabilities" if count else "scanned-no-known-vulnerabilities")
    save()
    diagnostic_ok=True
    if args.public_ci_diagnostic:
        from public_ci_diagnostics import emit_test_inputs
        diagnostic_ok=emit_test_inputs(index, owned, args.owned_fixture_state is not None)
    return int(unresolved > 0 or bool(index["errors"]) or not diagnostic_ok)


if __name__ == "__main__":
    raise SystemExit(main())
