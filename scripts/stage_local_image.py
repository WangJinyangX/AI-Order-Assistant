"""Keep selected content identity distinct from a Docker-loadable reference."""
from contextlib import contextmanager
import json
from build_stage_evidence import DIGEST, PLATFORM, checked


def reference_root(run, reference, identity):
    """Verify the actual loaded root AND selected ordered platform immediately."""
    if not isinstance(reference, str) or not reference or reference.startswith("-"):
        raise ValueError("missing verified local reference")
    root = run(["docker", "image", "inspect", "--format", "{{.Id}}", reference]).strip()
    selected, = json.loads(run(["docker", "image", "inspect", "--platform", PLATFORM, reference]))
    raw = identity.get("rawPlatform", {})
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
