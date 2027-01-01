"""Keep selected content identity distinct from a Docker-loadable reference."""
from contextlib import contextmanager
import json
import re
from build_stage_evidence import DIGEST, PLATFORM, checked


LEGACY_INSPECTION = "api-1.48-single-platform-config"
OWNED_TEST_INSPECTION = "owned-test-exact-local-build"


def docker_api_versions(run):
    output = run(["docker", "version", "--format", "{{.Client.APIVersion}}/{{.Server.APIVersion}}"]).strip()
    checked(re.fullmatch(r"1\.\d+/1\.\d+", output) is not None, "unrecognized Docker API capability")
    return tuple(output.split("/"))


def selected_image(run, reference, *, api_148=False):
    # This is a deliberate capability selection, never fallback on an error.
    args = ["docker", "image", "inspect"]
    if api_148:
        checked(docker_api_versions(run) == ("1.48", "1.48"), "legacy selected image requires exact API 1.48")
    else:
        args += ["--platform", PLATFORM]
    selected, = json.loads(run(args + [reference]))
    checked(selected["Os"] == "linux" and selected["Architecture"] == "amd64", "selected image platform mismatch")
    return selected


def reference_root(run, reference, identity):
    """Verify the actual loaded root AND selected ordered platform immediately."""
    if not isinstance(reference, str) or not reference or reference.startswith("-"):
        raise ValueError("missing verified local reference")
    root = run(["docker", "image", "inspect", "--format", "{{.Id}}", reference]).strip()
    owned = identity.get("inspectionMode") == OWNED_TEST_INSPECTION
    legacy = identity.get("inspectionMode") == LEGACY_INSPECTION or (
        owned and identity.get("ownerApi") == ["1.48","1.48"])
    checked(identity.get("inspectionMode") in (None, LEGACY_INSPECTION, OWNED_TEST_INSPECTION),
            "unknown image inspection mode")
    selected = selected_image(run, reference, api_148=legacy)
    raw = identity.get("rawPlatform", {})
    if owned:
        # Only the dedicated test launcher supplies this independently verified
        # same-build receipt. It is never a fallback for an official registry image.
        checked(not raw and re.fullmatch(r"ai-order-junit-[a-f0-9]{32}", identity.get("ownedFixtureScope",""))
                and re.fullmatch(r"[a-f0-9]{40}", identity.get("ownedFixtureSource",""))
                and DIGEST.fullmatch(identity.get("ownerBuildMetadataSHA256",""))
                and DIGEST.fullmatch(identity.get("ownerArchiveSHA256",""))
                and DIGEST.fullmatch(identity.get("ownerBuildOutputDigest",""))
                and identity.get("ownerOutputBinding") in {"exact-descriptor-ancestry","classic-config-and-ordered-layer-content"}
                and identity.get("ownerClassicArchive") is (identity["ownerOutputBinding"]=="classic-config-and-ordered-layer-content")
                and identity.get("ownerApi") == list(docker_api_versions(run))
                and root == identity.get("localRootId")
                and root in {identity["configDigest"],identity["ownerBuildOutputDigest"]}
                and selected["Id"] == identity["imageId"]
                and selected["RootFS"]["Layers"] == identity["diffIds"]
                and bool(identity["diffIds"]) and all(DIGEST.fullmatch(x) for x in identity["diffIds"]),
                "owner-built test image proof or actual root changed")
        if legacy or identity.get("ownerClassicArchive"):
            checked(root == selected["Id"] == identity["configDigest"],
                    "owner-built classic test image is not the exact build config")
        return root
    if legacy:
        # API 1.48 exposes a classic single platform config, not an index
        # selection. Only accept an independently selected official registry
        # config whose exact ID is the originally observed create/root ID.
        # Reject multi-index/local-only or merely tag-based evidence here.
        checked(raw and raw.get("platform") == PLATFORM and identity.get("buildOutputDigest") is None
                and DIGEST.fullmatch(raw.get("manifestDigest", ""))
                and selected["Id"] == root == identity["configDigest"] == identity["imageId"]
                == raw.get("configDigest") == identity.get("observedCreateId")
                and identity["manifestDigest"] == raw["manifestDigest"]
                and len(raw.get("compressedLayers", [])) == len(identity["diffIds"]) > 0
                and all(DIGEST.fullmatch(d) for d in raw["compressedLayers"])
                and all(DIGEST.fullmatch(d) for d in identity["diffIds"]),
                "legacy helper did not bind exact registry selected configuration and original create identity")
    expected = {identity["configDigest"], identity["manifestDigest"],
                raw.get("indexOrManifestDigest")}
    if identity.get("buildOutputDigest"):
        # An index-only build was accepted only after proving its exact root ancestry.
        expected = {identity["buildOutputDigest"]}
    checked(DIGEST.fullmatch(root) and root in expected and
            root == identity.get("localRootId", root), "local reference root changed")
    checked(selected["Os"] == "linux" and selected["Architecture"] == "amd64" and
            selected["Id"] == identity["imageId"] and
            selected["RootFS"]["Layers"] == identity["diffIds"],
            "local reference selected platform or ordered layers changed")
    if raw:
        checked(reference.endswith("@" + raw["indexOrManifestDigest"]) and
                any(d.endswith("@" + raw["indexOrManifestDigest"])
                    for d in selected.get("RepoDigests", [])),
                "local raw registry reference changed")
    return root


def bind_reference(run, reference, identity):
    return identity | {"localReference": reference,
                       "localRootId": reference_root(run, reference, identity)}


@contextmanager
def bound_reference(run, identity):
    reference = identity["localReference"]
    reference_root(run, reference, identity)
    try:
        yield reference
    finally:
        reference_root(run, reference, identity)


def check_created_container(run, cid, identity):
    image = run(["docker", "inspect", "--format", "{{.Image}}", cid]).strip()
    checked(image in {identity["localRootId"], identity["imageId"],
                      identity["configDigest"], identity["manifestDigest"]},
            "created container image differs from verified stage")
