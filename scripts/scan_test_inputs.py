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

from build_stage_evidence import DIGEST, PLATFORM, ROOT, checked
from scan_build_stages import read_bytes_hash, run, scan_target
from scan_deployment_images import SCANNER
from stage_registry import platform_receipt


def locked_files(tree, patterns):
    result = {}
    for pattern in patterns:
        for file in sorted(tree.rglob(pattern)):
            if file.is_symlink() or not file.is_file():
                continue
            result[str(file.relative_to(tree))] = read_bytes_hash(file)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--maven", type=Path, required=True)
    p.add_argument("--npm", type=Path, required=True)
    p.add_argument("--test-images", type=Path, required=True)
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
    write("hosted-toolchain.json", refs)
    maven = args.maven.resolve()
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
    checked(any("testcontainers/" in key for key in maven_files), "test Maven dependency payload missing")
    write("resolved-maven-artifact-sha256.json", maven_files)
    npm_lock = json.loads((npm/"package-lock.json").read_text(encoding="utf-8"))
    checked(npm_lock["packages"]["node_modules/playwright"]["version"] == "1.62.1", "unexpected browser driver")
    write("resolved-browser-packages.json", {name: {key: pkg.get(key) for key in ("version", "integrity", "license")}
          for name, pkg in npm_lock["packages"].items() if name})
    chromium = Path(run(["node", "-e", "console.log(require(process.argv[1]).chromium.executablePath())",
                         str(npm/"node_modules/playwright")]).strip())
    checked(chromium.is_file(), "actual installed Chromium not found")
    write("installed-browser.json", {"sha256": read_bytes_hash(chromium),
                                     "version": run([str(chromium), "--version"]).strip()})
    write("resolved-python-metadata.json", sorted(({"name": d.metadata["Name"], "version": d.version,
          "metadataSha256": hashlib.sha256((d.read_text("METADATA") or "").encode("utf-8")).hexdigest()}
          for d in metadata.distributions(path=[str(py)])), key=lambda entry: entry["name"].lower()))
    for name, folder in {"source": manifest, "test-maven": maven, "test-node": npm, "test-python": py}.items():
        try:
            index["targets"][name] = scan_target(out, cache, name, "fs", "/inputs",
                                                 extra_mounts=[(folder, "/inputs")])
        except (ValueError, OSError, RuntimeError) as exc:
            index["errors"][name] = str(exc)
        save()
    events = [json.loads(line) for line in args.test_images.read_text(encoding="utf-8").splitlines() if line]
    checked(events and all(not event.get("error") and DIGEST.fullmatch(event.get("imageIdAtCreate",""))
                           for event in events), "missing actual created test image ID")
    for number, event in enumerate(events):
        helper = event["imageIdAtCreate"]
        if helper in index["images"]:
            continue
        try:
            local, = json.loads(run(["docker","image","inspect","--platform",PLATFORM,helper]))
            local_id = local["Id"]
            checked(local["Os"]=="linux" and local["Architecture"]=="amd64", "test image platform mismatch")
            official = sorted(local.get("RepoDigests") or [])
            inspected = platform_receipt(official[0]) if official else None
            if inspected:
                checked(local_id in (inspected["configDigest"],inspected["manifestDigest"]),
                        "test reference platform differs")
            info = scan_target(out,cache,"helper-"+str(number),"image",helper,
                               {helper,local_id,*([] if not inspected else [inspected["configDigest"]])})
            index["images"][helper] = info | {"registry": inspected, "imageId": local_id,
                                               "diffIds": local["RootFS"]["Layers"]}
        except (ValueError, OSError, RuntimeError, IndexError) as exc:
            index["errors"]["helper:"+helper] = str(exc)
        save()
    count = sum(r["findings"] for r in [*index["targets"].values(),*index["images"].values()])
    index.update(vulnerabilityFindings=count, finished=datetime.now(timezone.utc).isoformat(),
                 status="review-required" if count or index["errors"] else "scanned-no-known-vulnerabilities")
    save()
    return int(count > 0 or bool(index["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
