"""Resolve a pinned OCI base to its actual linux/amd64 manifest and config."""
import hashlib
import json
import subprocess

from build_stage_evidence import DIGEST, PLATFORM, checked


def registry_manifest(reference):
    digest = reference.rsplit("@", 1)[1]
    raw = subprocess.check_output(["docker", "buildx", "imagetools", "inspect", "--raw", reference])
    # Some CLI versions append a display newline; only accept bytes matching the requested digest.
    data = next((b for b in (raw, raw.removesuffix(b"\n"), raw.removesuffix(b"\r\n"))
                 if "sha256:" + hashlib.sha256(b).hexdigest() == digest), None)
    checked(data is not None, "registry descriptor bytes do not match pinned digest")
    return json.loads(data)


def platform_receipt(ref, fetch=registry_manifest):
    name, root = ref.rsplit("@", 1)
    checked(DIGEST.fullmatch(root), "pin base before platform resolution")
    obj = fetch(ref)
    manifest = root
    if "manifests" in obj:
        entries = [r for r in obj["manifests"] if r.get("platform", {}).get("os") == "linux" and
                   r["platform"].get("architecture") == "amd64" and not r["platform"].get("variant")]
        checked(len(entries) == 1, "ambiguous linux/amd64 platform")
        manifest = entries[0]["digest"]
        checked(DIGEST.fullmatch(manifest), "invalid platform digest")
        obj = fetch(name + "@" + manifest)
    config = obj.get("config", {}).get("digest", "")
    layers = [x.get("digest", "") for x in obj.get("layers", [])]
    checked(obj.get("schemaVersion") == 2 and DIGEST.fullmatch(config) and layers and
            all(DIGEST.fullmatch(d) for d in layers), "incomplete OCI platform manifest")
    return {"indexOrManifestDigest": root, "manifestDigest": manifest, "configDigest": config,
            "compressedLayers": layers, "platform": PLATFORM}
