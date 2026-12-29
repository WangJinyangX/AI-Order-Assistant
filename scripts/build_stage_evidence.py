"""Freeze all real Compose targets and intermediate stages in one Buildx Bake solve.

The local Bake output is NOT a public release, a scan, or an acceptance decision.
The same solve's metadata has to match each exported local image before its
immutable ID can be passed to the scanner. No secret values are recorded.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from stage_export_archive import bind as bind_archive, INDEXES, MANIFESTS
import uuid

ROOT = Path(__file__).resolve().parents[1]
RECIPES = {
    "gateway": "java-gateway/Dockerfile", "agent": "agent-service/Dockerfile",
    "mysql": "deploy/docker/mysql/Dockerfile", "redis": "deploy/docker/redis/Dockerfile",
    "proxy": "deploy/docker/caddy/Dockerfile", "prometheus": "deploy/docker/prometheus/Dockerfile",
    "alertmanager": "deploy/docker/alertmanager/Dockerfile",
}
ALIASES = {"migrate": "gateway", "backup": "mysql"}
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
PIN = re.compile(r"[\w./:-]+@sha256:[a-f0-9]{64}")
PLATFORM = "linux/amd64"


def checked(ok, message):
    if not ok:
        raise ValueError(message)


def describe(service, text):
    """Fail closed on undeclared/mutable upstreams or an anonymous intermediate."""
    lines = text.splitlines()
    first = re.fullmatch(r"# syntax=(\S+)", lines[0])
    checked(first and PIN.fullmatch(first[1]), f"{service}: pin the Dockerfile frontend")
    stages = []
    materials = []
    for line in lines:
        if re.match(r"(?i)^\s*FROM\s", line):
            m = re.fullmatch(r"(?i:FROM)\s+(\S+)(?:\s+(?i:AS)\s+([a-z][a-z0-9-]*))?", line.strip())
            checked(m, f"{service}: unsupported FROM form; declare its origin")
            base, alias = m.groups()
            upstream = {s["stage"]: s for s in stages if s["stage"]}
            origin = "internal" if base in upstream else ("scratch" if base == "scratch" else "registry")
            checked(origin != "registry" or PIN.fullmatch(base), f"{service}: unresolved base {base}")
            stages.append({"base": base, "stage": alias, "origin": origin})
        if re.match(r"(?i)^\s*ADD\s", line):
            m = re.fullmatch(r"ADD --checksum=(sha256:[0-9a-f]{64}) (https://\S+) (/\S+)", line.strip())
            checked(m and stages, f"{service}: unresolved ADD input")
            materials.append({"stage": stages[-1]["stage"], "digest": m[1], "url": m[2], "path": m[3]})
    checked(stages and all(s["stage"] for s in stages[:-1]), f"{service}: name each intermediate")
    names = [s["stage"] for s in stages if s["stage"]]
    checked(len(set(names)) == len(names), f"{service}: duplicate stage")
    return {"frontend": first[1], "stages": stages, "materials": materials}


def compare_alias(definition):
    # Compose tags the same runtime as two services. Only its generated service
    # label may differ; every actual alternative build definition must be reviewed.
    result = copy.deepcopy(definition)
    labels = result.get("labels", {})
    labels.pop("com.docker.compose.service", None)
    return result


def create_plan(compose, run_id, *, ci_runtime_tags=False):
    targets = compose["target"]
    checked(set(targets) == RECIPES.keys() | ALIASES.keys(), "unexpected Compose build target set")
    for alias, canonical in ALIASES.items():
        checked(compare_alias(targets[alias]) == compare_alias(targets[canonical]), f"divergent {alias} recipe")
    bake = {"target": {}, "group": {"default": {"targets": []}}}
    manifest = {}
    for service, filename in RECIPES.items():
        recipe = ROOT / filename
        spec = targets[service]
        checked(Path(spec["dockerfile"]).resolve() == recipe.resolve(), f"unexpected {service} Dockerfile")
        checked(bool(spec.get("tags")), f"{service} has no resolved runtime tag")
        checked(not spec.get("target"), f"{service}: final stage changed")
        checked(not spec.get("platforms") or spec["platforms"] == [PLATFORM], "ambiguous candidate platform")
        text = recipe.read_text(encoding="utf-8")
        meta = describe(service, text)
        meta.update(recipe=filename, recipeSha256=hashlib.sha256(recipe.read_bytes()).hexdigest())
        manifest[service] = meta
        for n, s in enumerate(meta["stages"]):
            last = n == len(meta["stages"]) - 1
            name = service if last else f"{service}--{s['stage']}"
            build = copy.deepcopy(spec)
            build["platforms"] = [PLATFORM]
            build["output"] = ["type=docker"]
            if not last:
                build["target"] = s["stage"]
            if not (last and ci_runtime_tags):
                build["tags"] = [f"ai-order-review-{name}:{run_id}"]
            bake["target"][name] = build
            bake["group"]["default"]["targets"].append(name)
            s.update(target=name, tags=build["tags"], configuredRuntimeTags=spec["tags"] if last else [], final=last)
    return bake, manifest


def invoke(argv, *, env=None, stdin=None):
    result = subprocess.run(argv, cwd=ROOT, env=env, input=stdin, capture_output=True, text=True, encoding="utf-8")
    checked(result.returncode == 0, f"{argv[:3]} exited {result.returncode}")
    return result.stdout


def needs_archive(item):
    desc=item.get("containerimage.descriptor")
    return "containerimage.config.digest" not in item or (isinstance(desc,dict) and desc.get("mediaType") in INDEXES)


def verify_export(metadata, target, image, *, archive=None, default_id=None, proof_path=None):
    # config-only/classic path keeps the existing mandatory checks. A descriptor-only
    # solve is not guessed from inspect: its selected actual bytes must prove lineage.
    item = metadata.get(target, {})
    if needs_archive(item):
        desc = item.get("containerimage.descriptor")
        root = item.get("containerimage.digest", desc.get("digest") if isinstance(desc,dict) else None)
        checked(isinstance(desc,dict) and isinstance(root,str) and DIGEST.fullmatch(root)
                and desc.get("digest")==root and type(desc.get("size")) is int and desc["size"]>0
                and desc.get("mediaType") in INDEXES | MANIFESTS, f"no exact solve descriptor: {target}")
        expected_config=item.get("containerimage.config.digest")
        checked(expected_config is None or (isinstance(expected_config,str) and DIGEST.fullmatch(expected_config)),
                f"invalid solve config for index: {target}")
        checked(archive is not None and default_id == root and image.get("Os")=="linux"
                and image.get("Architecture")=="amd64", f"wrong loaded solve or platform: {target}")
        layers=image["RootFS"]["Layers"]
        proof=bind_archive(archive,{"id":default_id,"platformId":image["Id"],"orderedDiffIDs":layers},
                           root=root,expected_config=expected_config,descriptor=desc)
        checked(proof.get("selectedManifest") and proof_path is not None, f"no saved selected platform: {target}")
        raw=(json.dumps(proof,sort_keys=True,separators=(",",":"))+"\n").encode()
        with proof_path.open("xb") as output: output.write(raw)
        return {"imageId":image["Id"],"configDigest":proof["configDigest"],"manifestDigest":proof["selectedManifest"],
                "diffIds":proof["orderedDiffIDs"],"platform":PLATFORM,"buildOutputDigest":root,
                "archiveProofFile":proof_path.name,"archiveProofSHA256":hashlib.sha256(raw).hexdigest()}
    expected = metadata.get(target, {}).get("containerimage.config.digest")
    checked(isinstance(expected, str) and DIGEST.fullmatch(expected), f"no solve config digest: {target}")
    manifest = metadata[target].get("containerimage.digest")
    if manifest is not None:
        checked(isinstance(manifest, str) and DIGEST.fullmatch(manifest), f"invalid solve manifest: {target}")
    local = image["Id"]
    desc = image.get("Descriptor") or {}
    # The containerd image store exposes the platform manifest as .Id; older
    # Docker stores return the config digest. Do not equate these identities.
    config_handle = local == expected
    manifest_handle = (local == manifest == desc.get("digest") and
                       desc.get("mediaType") in ("application/vnd.oci.image.manifest.v1+json",
                                                  "application/vnd.docker.distribution.manifest.v2+json"))
    checked((config_handle or manifest_handle) and image["Os"] == "linux" and image["Architecture"] == "amd64",
            f"local image does not match this solve: {target}")
    layers = image["RootFS"]["Layers"]
    checked(isinstance(layers, list) and layers and all(DIGEST.fullmatch(x) for x in layers),
            f"missing ordered filesystem layers: {target}")
    return {"imageId": local, "configDigest": expected, "manifestDigest": manifest,
            "diffIds": layers, "platform": PLATFORM}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--plan-only", action="store_true")
    p.add_argument("--ci-runtime-tags", action="store_true", help="use ordinary runtime tags only on an ephemeral CI runner")
    args = p.parse_args()
    source = invoke(["git", "rev-parse", "HEAD"]).strip()
    checked(re.fullmatch(r"[a-f0-9]{40}", source), "invalid source SHA")
    if not args.plan_only:
        checked(not invoke(["git", "status", "--porcelain", "--untracked-files=normal"]).strip(),
                "candidate requires a clean worktree")
        checked(os.environ.get("APP_REVISION") == source, "APP_REVISION differs from checked out source")
    env = dict(os.environ, APP_DOMAIN="example.invalid", OPERATIONS_UID="65534", OPERATIONS_GID="65534",
               APP_REVISION=source)
    for item in ("COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_PROJECT_NAME"):
        env.pop(item, None)
    spec = json.loads(invoke(["docker", "compose", "--env-file", "deploy/compose/ci/compose.env", "-p",
                              "ai-order-assistant", "-f", "compose.yaml", "-f", "deploy/compose/public.yml",
                              "-f", "deploy/compose/operations.yml", "--profile", "manual-backup",
                              "build", "--print"], env=env))
    run_id = "s" + uuid.uuid4().hex[:16]
    checked(not args.ci_runtime_tags or os.environ.get("GITHUB_ACTIONS") == "true",
            "do not change daily runtime tags on a local machine")
    bake, manifest = create_plan(spec, run_id, ci_runtime_tags=args.ci_runtime_tags)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    ledger = {"source": source, "platform": PLATFORM, "recipes": manifest, "aliases": ALIASES,
              "status": "plan-only" if args.plan_only else "incomplete", "exports": {}}
    path = output / "stages.json"

    def save():
        path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")

    save()
    if args.plan_only:
        return
    # CI should stream the useful build progress to the normal job log, never
    # store an expanded Compose config/settings file as a public artifact.
    metadata_path = output / "solve.json"
    payload = json.dumps(bake)
    proc = subprocess.run(["docker", "buildx", "bake", "-f", "-", "--metadata-file",
                           str(metadata_path), "--progress", "plain"], cwd=ROOT, env=env,
                          input=payload, text=True, encoding="utf-8")
    proc.check_returncode()
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    for target, spec in bake["target"].items():
        for tag in spec["tags"]:
            images = json.loads(invoke(["docker", "image", "inspect", "--platform", PLATFORM, tag]))
            checked(len(images) == 1, f"ambiguous {target} export")
            if not needs_archive(metadata.get(target, {})):
                item = verify_export(metadata, target, images[0])
            else:
                default_id=invoke(["docker","image","inspect","--format","{{.Id}}",tag]).strip()
                # The default save (no --platform) retains the Buildx index. Release each
                # target's ephemeral tar immediately; keep only verified selected documents.
                with tempfile.TemporaryDirectory(prefix="ai-order-reviewed-export-") as tmp:
                    archive=Path(tmp)/"output.tar"
                    subprocess.run(["docker","image","save","--output",str(archive),tag],check=True)
                    proof=output/(target+"-"+str(spec["tags"].index(tag))+"-oci.json")
                    item=verify_export(metadata,target,images[0],archive=archive,default_id=default_id,proof_path=proof)
            if target in ledger["exports"]:
                checked(all(ledger["exports"][target][k]==item[k] for k in
                            ("imageId","configDigest","manifestDigest","diffIds","platform")),"target tag identities differ")
            ledger["exports"][target] = item
            save()
    ledger["status"] = "built-and-identity-verified"
    save()


if __name__ == "__main__":
    main()
