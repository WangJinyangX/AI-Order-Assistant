"""Verify the exact corresponding Oracle RPM source against a built MySQL image."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "licenses/mysql-gnutls-3.8.10-10.el9_9-source.json"
OUTPUT = ROOT / ".local/mysql-gnutls-source"
ORACLE = "https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/"


def validate_manifest(manifest):
    version = manifest["version"]
    if manifest["schemaVersion"] != 1 or not re.fullmatch(r"[0-9.]+-[0-9.]+\.el9_[0-9.]+", version):
        raise ValueError("Unexpected MySQL RPM source lock version")
    binary = manifest["binary"]
    binary_name = f"gnutls-{version}.x86_64.rpm"
    source_name = f"gnutls-{version}.src.rpm"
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
    if size <= 0 or record.get("bytes") != size or record.get("path") != source["localPath"]:
        raise ValueError("Corresponding source RPM download receipt mismatch")
    return {"filename": path.name, "sha256": digest, "bytes": size}


def verify_rpm_output(output, manifest):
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
        "source": "gnutls-" + manifest["version"],
        "source_package": "1",
    }
    for key, value in expected.items():
        found = [line.split("=", 1)[1] for line in lines if line.startswith(key + "=")]
        if found != [value]:
            raise ValueError(f"Unexpected {key} RPM identity")
    return {"identities": expected, "signatures": signatures}


def run(image_id):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("Use the exact locally built MySQL image ID")
    manifest = json.loads(LOCK.read_text(encoding="utf-8"))
    source = validate_manifest(manifest)
    # A clean output directory avoids reusing a stale validation receipt.
    OUTPUT.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location(
        "distribution_materials", ROOT / "scripts/fetch-distribution-materials.py"
    )
    materials = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(materials)
    records = materials.fetch_all(manifest, OUTPUT)
    receipt = verify_download(OUTPUT / source["localPath"], source, records[0])
    query = """
set -eu
export LC_ALL=C
rpm --checksig --verbose "$1"
printf 'binary='
rpm -q --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' gnutls
printf 'source_rpm='
rpm -q --queryformat '%{SOURCERPM}\n' gnutls
printf 'source='
rpm -qp --queryformat '%{NAME}-%{VERSION}-%{RELEASE}\n' "$1"
printf 'source_package='
rpm -qp --queryformat '%{SOURCEPACKAGE}\n' "$1"
"""
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--tmpfs", "/tmp",
            "--mount", f"type=bind,source={OUTPUT.resolve()},target=/evidence,readonly",
            "--entrypoint", "/bin/sh", image_id, "-c", query, "rpm-source-check",
            "/evidence/" + source["localPath"],
        ],
        capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    # The command reads RPM metadata only; no package is installed in this container.
    if result.returncode:
        raise RuntimeError("MySQL corresponding source RPM verification failed: " + result.stdout + result.stderr)
    verified = verify_rpm_output(result.stdout, manifest)
    result_data = {
        "advisory": manifest["upstreamAdvisory"],
        "lockSHA256": hashlib.sha256(LOCK.read_bytes()).hexdigest(),
        "imageId": image_id,
        "sourceVerified": True,
        "source": receipt,
        **verified,
    }
    (OUTPUT / "verification.json").write_text(json.dumps(result_data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result_data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-id", required=True)
    run(parser.parse_args().image_id)
