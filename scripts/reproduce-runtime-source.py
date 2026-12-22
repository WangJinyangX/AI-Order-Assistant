"""Reproduce one previously verified Alpine application-runtime source archive, without publishing it."""

import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import tarfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("runtime_source_inputs", Path(__file__).with_name("fetch-distribution-materials.py"))
INPUTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INPUTS)


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def reproduce(spec_path, materials, output, repository=ROOT):
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    version, revision = spec["version"], spec["sourceRevision"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("A fixed application version and full source revision are required")
    expected = spec["asset"]
    if expected["name"] != f"AI-Order-Assistant-{version}-alpine-runtime-sources.tar.gz":
        raise ValueError("Source archive name does not match the reviewed version")
    lock_path = INPUTS.material_path(repository, spec["lock"]["path"])
    if digest(lock_path) != spec["lock"]["sha256"]:
        raise ValueError("Reviewed source lock has changed")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    payload = {"source-inputs.json": lock_path}
    records = {"source-inputs.json": (lock_path.stat().st_size, digest(lock_path))}
    for item in lock["materials"]:
        name = item["localPath"]
        if name in payload or any(part in {".env", ".git", ".local", "backups"} for part in PurePosixPath(name).parts):
            raise ValueError("Duplicate or private archive member: " + name)
        path = INPUTS.material_path(materials, name)
        INPUTS.verify_file(path, item)
        if digest(path) != item["sha256"] or path.stat().st_size != item["bytes"]:
            raise ValueError("Locked source bytes differ: " + name)
        payload[name] = path
        records[name] = (item["bytes"], item["sha256"])
    if not any(item["role"] == "original-notice" for item in lock["materials"]):
        raise ValueError("Original source notices are required")
    output.mkdir(parents=True, exist_ok=False)
    archive = output / expected["name"]
    with archive.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as target:
            for name, path in sorted(payload.items()):
                info = tarfile.TarInfo(name)
                info.mode = 0o644
                info.uid = info.gid = 0
                info.mtime = 0
                info.size = records[name][0]
                with path.open("rb") as stream:
                    target.addfile(info, stream)
    asset = {"name": archive.name, "bytes": archive.stat().st_size, "sha256": digest(archive)}
    if asset != expected:
        raise ValueError("Rebuilt source archive differs from the reviewed bytes")
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        if len(members) != len(records) or {member.name for member in members} != set(records):
            raise ValueError("Source archive member set has changed")
        for member in members:
            if not member.isfile():
                raise ValueError("Unexpected non-file source archive member")
            with bundle.extractfile(member) as stream:
                if (member.size, hashlib.file_digest(stream, "sha256").hexdigest()) != records[member.name]:
                    raise ValueError("Source archive read-back mismatch: " + member.name)
    receipt = {
        "version": version, "sourceRevision": revision, "asset": asset,
        "members": [{"path": name, "bytes": size, "sha256": sha256} for name, (size, sha256) in sorted(records.items())],
        "scope": lock["scope"], "readbackVerified": True,
    }
    expected_manifest = spec["manifest"]
    manifest_name = archive.name + ".manifest.json"
    manifest_text = json.dumps(receipt, indent=2) + "\n"
    if expected_manifest["lineEndings"] == "CRLF":
        manifest_text = manifest_text.replace("\n", "\r\n")
    elif expected_manifest["lineEndings"] != "LF":
        raise ValueError("Unknown reviewed manifest newline convention")
    body = manifest_text.encode("utf-8")
    if (manifest_name != expected_manifest["name"] or len(body) != expected_manifest["bytes"]
            or hashlib.sha256(body).hexdigest() != expected_manifest["sha256"]):
        raise ValueError("Rebuilt source manifest differs from the reviewed bytes")
    (output / manifest_name).write_bytes(body)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = reproduce(args.spec, args.materials, args.output)
    print(json.dumps({"asset": result["asset"], "readbackVerified": result["readbackVerified"]}))


if __name__ == "__main__":
    main()
