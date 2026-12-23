"""Verify the exact corresponding Oracle RPM source against a built MySQL image."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = (
    ("gnutls", "gnutls", ROOT / "licenses/mysql-gnutls-3.8.10-10.el9_9-source.json"),
    ("sqlite-libs", "sqlite", ROOT / "licenses/mysql-sqlite-3.34.1-13.el9_9-source.json"),
    ("shadow-utils", "shadow-utils", ROOT / "licenses/mysql-shadow-utils-4.9-17.el9_9.1-source.json"),
)
OUTPUT = ROOT / ".local/mysql-runtime-source"
ORACLE = "https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/"

SPEC = importlib.util.spec_from_file_location(
    "distribution_materials", ROOT / "scripts/fetch-distribution-materials.py"
)
MATERIALS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATERIALS)


def validate_manifest(manifest, binary_package, source_package):
    version = manifest["version"]
    if manifest["schemaVersion"] != 1 or not re.fullmatch(r"[0-9.]+-[0-9.]+\.el9_[0-9.]+", version):
        raise ValueError("Unexpected MySQL RPM source lock version")
    binary = manifest["binary"]
    if binary_package == "shadow-utils" and binary.get("epoch") != 2:
        raise ValueError("The shadow-utils package epoch must be 2")
    binary_name = f"{binary_package}-{version}.x86_64.rpm"
    source_name = f"{source_package}-{version}.src.rpm"
    if len(manifest["materials"]) != 1:
        raise ValueError("Exactly one corresponding source RPM is required")
    source = manifest["materials"][0]
    if (
        binary["filename"] != binary_name
        or binary["sourceRPM"] != source_name
        or binary["sourceURL"] != ORACLE + "getPackage/" + binary_name
        or source["localPath"] != source_name
        or source["sourceURL"] != ORACLE + "getPackageSource/" + source_name
        or not re.fullmatch(r"[0-9a-f]{64}", binary["sha256"])
        or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])
    ):
        raise ValueError("MySQL RPM source lock must identify the matching fixed Oracle package")
    return source


def verify_download(path, source, record):
    if not path.is_file() or path.is_symlink():
        raise ValueError("Corresponding source RPM is absent")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    size = path.stat().st_size
    if digest != source["sha256"] or record.get("sha256") != digest:
        raise ValueError("Corresponding source RPM checksum mismatch")
    if (
        size <= 0 or record.get("bytes") != size or record.get("path") != source["localPath"]
        or (source.get("bytes") is not None and size != source["bytes"])
    ):
        raise ValueError("Corresponding source RPM download receipt mismatch")
    return {"filename": path.name, "sha256": digest, "bytes": size}


def verify_rpm_output(output, manifest, source_package):
    lines = output.splitlines()
    signatures = [
        line.strip() for line in lines
        if re.fullmatch(r"\s*.*Signature, key ID [0-9a-f]+: OK\s*", line, re.IGNORECASE)
    ]
    if not signatures:
        raise ValueError("A verified source RPM signature from the image keyring is required")
    expected = {
        "binary": manifest["binary"]["filename"].removesuffix(".rpm"),
        "source_rpm": manifest["binary"]["sourceRPM"],
        "source": source_package + "-" + manifest["version"],
        "source_package": "1",
    }
    if "epoch" in manifest["binary"]:
        expected["binary_epoch"] = str(manifest["binary"]["epoch"])
        expected["source_epoch"] = str(manifest["binary"]["epoch"])
    for key, value in expected.items():
        found = [line.split("=", 1)[1] for line in lines if line.startswith(key + "=")]
        if found != [value]:
            raise ValueError(f"Unexpected {key} RPM identity")
    return {"identities": expected, "signatures": signatures}


def run(image_id):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("Use the exact locally built MySQL image ID")
    reviewed = []
    for binary_package, source_package, lock in PACKAGES:
        manifest = json.loads(lock.read_text(encoding="utf-8"))
        source = validate_manifest(manifest, binary_package, source_package)
        reviewed.append((binary_package, source_package, lock, manifest, source))
    # A clean output directory avoids reusing stale validation receipts.
    OUTPUT.mkdir(parents=True, exist_ok=False)
    downloads = {
        record["path"]: record
        for record in MATERIALS.fetch_all({"materials": [item[4] for item in reviewed]}, OUTPUT)
    }
    query = """
set -eu
export LC_ALL=C
rpm --checksig --verbose "$1"
printf 'binary='
rpm -q --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n' "$2"
printf 'source_rpm='
rpm -q --queryformat '%{SOURCERPM}\\n' "$2"
printf 'binary_epoch='
rpm -q --queryformat '%{EPOCHNUM}\\n' "$2"
printf 'source='
rpm -qp --queryformat '%{NAME}-%{VERSION}-%{RELEASE}\\n' "$1"
printf 'source_epoch='
rpm -qp --queryformat '%{EPOCHNUM}\\n' "$1"
printf 'source_package='
rpm -qp --queryformat '%{SOURCEPACKAGE}\\n' "$1"
"""
    packages = []
    for binary_package, source_package, lock, manifest, source in reviewed:
        receipt = verify_download(OUTPUT / source["localPath"], source, downloads[source["localPath"]])
        result = subprocess.run(
            [
                "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                "--tmpfs", "/tmp",
                "--mount", f"type=bind,source={OUTPUT.resolve()},target=/evidence,readonly",
                "--entrypoint", "/bin/sh", image_id, "-c", query, "rpm-source-check",
                "/evidence/" + source["localPath"], binary_package,
            ],
            capture_output=True, text=True, encoding="utf-8", timeout=120,
        )
        # Only reads RPM metadata; no package is installed in this container.
        if result.returncode:
            raise RuntimeError("MySQL corresponding source RPM verification failed: " + result.stdout + result.stderr)
        verified = verify_rpm_output(result.stdout, manifest, source_package)
        packages.append({
            "package": binary_package,
            "advisory": manifest["upstreamAdvisory"],
            "lockSHA256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            "source": receipt,
            **verified,
        })
    result_data = {"imageId": image_id, "sourceVerified": True, "packages": packages}
    (OUTPUT / "verification.json").write_text(json.dumps(result_data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result_data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-id", required=True)
    run(parser.parse_args().image_id)
