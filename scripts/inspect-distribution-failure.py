"""Export narrow public infrastructure package/ELF evidence from a failed distribution inspection."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

ALLOWED_IMAGES = {
    "ai-order-assistant-proxy:latest",
    "ai-order-assistant-prometheus:3.16.0-security1",
    "ai-order-assistant-alertmanager:0.34.2-security1",
}
PACKAGE_DATABASE = "lib/apk/db/installed"
DIGEST = re.compile(r"[0-9a-f]{64}")


def known_file(root, relative):
    relative_path = PurePosixPath(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts or "\\" in relative or ":" in relative:
        raise ValueError("Invalid inspection path")
    requested = root.joinpath(*relative_path.parts)
    path = requested.resolve(strict=True)
    if path != requested or not path.is_relative_to(root) or not path.is_file():
        raise ValueError("Inspection file escapes the root")
    return path


def sha256(body):
    return hashlib.sha256(body).hexdigest()


def package_summary(body):
    fields = {"P": "name", "V": "version", "o": "origin", "c": "commit", "L": "license"}
    result = []
    for package in body.decode("utf-8").split("\n\n"):
        record = {}
        for line in package.splitlines():
            key, separator, value = line.partition(":")
            if separator and key in fields:
                record[fields[key]] = value
        if record:
            result.append(record)
    return result


def collect(inspection, output):
    inspection = inspection.resolve(strict=True)
    output.mkdir(parents=True, exist_ok=False)
    exported = []
    for candidate in sorted((inspection / "images").glob("*/inventory.json")):
        relative = candidate.relative_to(inspection).as_posix()
        image = json.loads(known_file(inspection, relative).read_text(encoding="utf-8"))
        tags = set(image.get("repoTags") or [])
        if not tags or not tags.issubset(ALLOWED_IMAGES):
            continue
        image_id = image["imageId"]
        if image_id != "sha256:" + candidate.parent.name or not DIGEST.fullmatch(candidate.parent.name):
            raise ValueError("Inspection image identity mismatch")
        review = {"imageId": image_id, "repoTags": sorted(tags), "layers": []}
        for ref in image["layers"]:
            layer_sha = ref["sha256"]
            if not DIGEST.fullmatch(layer_sha) or ref["inventoryPath"] != f"layers/{layer_sha}/inventory.json":
                raise ValueError("Unexpected layer inventory identity")
            layer = json.loads(known_file(inspection, ref["inventoryPath"]).read_text(encoding="utf-8"))
            if layer["diffId"] != ref["diffId"]:
                raise ValueError("Layer diffId mismatch")
            record = {"diffId": ref["diffId"], "sha256": layer_sha, "packages": [], "elf": []}
            for item in layer["files"]:
                if item["path"] == PACKAGE_DATABASE and item.get("sha256"):
                    meta = item["metadataPath"]
                    if not meta.startswith(f"layers/{layer_sha}/metadata/") or not meta.endswith("/" + PACKAGE_DATABASE):
                        raise ValueError("Unexpected package database evidence path")
                    source = known_file(inspection, meta)
                    if source.stat().st_size != item["bytes"] or item["bytes"] > 16 * 1024 * 1024:
                        raise ValueError("Package database size mismatch")
                    body = source.read_bytes()
                    if sha256(body) != item["sha256"]:
                        raise ValueError("Package database digest mismatch")
                    filename = item["sha256"] + ".apk-installed"
                    (output / filename).write_bytes(body)
                    record["packages"].append({"path": PACKAGE_DATABASE, "sha256": item["sha256"],
                                               "bytes": len(body), "evidence": filename,
                                               "inventory": package_summary(body)})
                if item.get("elf"):
                    record["elf"].append({"path": item["path"], "sha256": item["sha256"],
                                          "bytes": item["bytes"],
                                          "goBuildInfoDetected": bool(item.get("goBuildInfoDetected"))})
            review["layers"].append(record)
        exported.append(review)
    if not exported:
        raise ValueError("No reviewed public infrastructure images have inspection evidence")
    (output / "inventory.json").write_text(json.dumps({"verified": False, "images": exported}, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inspection", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    collect(args.inspection, args.output)


if __name__ == "__main__":
    main()
