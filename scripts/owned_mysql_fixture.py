"""Own an exact local maintenance MySQL image and isolated Java test fixtures.

No deployment data, ambient credentials, registry fallback, global cleanup or
unscoped container removal. Only the test supervisor prepares fixtures.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET

from build_stage_evidence import ROOT, DIGEST, PLATFORM, checked, describe
from stage_export_archive import bind as bind_archive
from stage_local_image import docker_api_versions, selected_image, bind_reference, OWNED_TEST_INSPECTION
from public_ci_diagnostics import FixtureDiagnostic

ROLE = "io.ai-order.test-scope"
INSTANCE = "io.ai-order.test-instance"
CLASS = "io.ai-order.test-class"
STATE = "candidate.json"
INTENT = "build-intent.json"
BUILD_IDENTITY = "build-metadata-identity.json"
ARCHIVE_IDENTITY = "archive-identity.json"
PRIVATE_ORIGINALS = "runner-private; original not retained in uploaded artifact"
MEDIA_TYPES = {"application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json"}
CONFIG_MEDIA_TYPES = {"application/vnd.oci.image.config.v1+json",
                      "application/vnd.docker.container.image.v1+json"}
RECIPE = ROOT / "deploy/docker/mysql"
CI_TAG = "ai-order-assistant-mysql-runtime:8.4.13.1-security1"
CLASSES = {
    "DatabaseMigrationTest": "rotation_test",
    "SupportIntegrationsMySqlIntegrationTest": "support_test",
    "NotificationMySqlIntegrationTest": "notification_test",
    "CampusCommerceMySqlIntegrationTest": "campus_test",
    "CampusFulfillmentMySqlIntegrationTest": "fulfillment_test",
    "CheckoutResponseMySqlIntegrationTest": "checkout_response_test",
    "DatabaseBoundsMySqlIntegrationTest": "bounds_test",
    "OrderBusinessMySqlIntegrationTest": "orders_test",
    "ProviderPaymentsMySqlIntegrationTest": "payment_contract",
    "WechatOAuthMySqlIntegrationTest": "oauth_boundary_test",
    "WechatReconciliationMySqlIntegrationTest": "bill_test",
    "FlywayMigrationIntegrationTest": "ai_order_assistant_migration_test",
}
EXPECTED_INVOCATIONS = {"DatabaseMigrationTest":1,"SupportIntegrationsMySqlIntegrationTest":6,
    "NotificationMySqlIntegrationTest":6,"CampusCommerceMySqlIntegrationTest":68,
    "CampusFulfillmentMySqlIntegrationTest":7,"CheckoutResponseMySqlIntegrationTest":1,
    "DatabaseBoundsMySqlIntegrationTest":3,"OrderBusinessMySqlIntegrationTest":37,
    "ProviderPaymentsMySqlIntegrationTest":25,"WechatOAuthMySqlIntegrationTest":4,
    "WechatReconciliationMySqlIntegrationTest":5,"FlywayMigrationIntegrationTest":4}
PROBE = "OwnedMysqlFailureProbe"
SCOPE_RE = re.compile(r"ai-order-junit-[0-9a-f]{32}")
ID_RE = re.compile(r"[0-9a-f]{64}")
NONCE_RE = re.compile(r"[0-9a-f]{32}")


def sha(p):
    with p.open("rb") as f:
        return "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()


def data_hash(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def write_json(p, obj):
    with p.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def update_json(p, obj):
    tmp = p.with_name(p.name + ".next")
    write_json(tmp, obj)
    tmp.replace(p)


def invoke(args, *, env=None, timeout=120):
    p = subprocess.run(args, cwd=ROOT, env=env, capture_output=True,
                       text=True, encoding="utf-8", timeout=timeout)
    if p.returncode:
        # Never dump the command line, daemon diagnostics or fixture passwords.
        raise ValueError(f"Scoped command failed: {args[0]} {args[1]} (exit {p.returncode})")
    return p.stdout.strip()


def docker(*args, **kwargs):
    return invoke(["docker", *args], **kwargs)


def engine():
    checked(not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT"),
            "explicit remote Docker endpoints are not accepted")
    endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    # Local Docker Desktop or Linux Unix socket only, no TCP/SSH/remote daemon.
    checked(endpoint in {"unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine",
                         "npipe:////./pipe/dockerDesktopLinuxEngine"} or
            (endpoint.startswith("unix://") and Path(endpoint[7:]).resolve() ==
             (Path.home()/".docker/desktop/docker.sock").resolve()),
            "local Docker engine required")
    ident = docker("info", "--format", "{{.ID}}")
    checked(re.fullmatch(r"[A-Za-z0-9:-]{8,100}", ident), "daemon identity unavailable")
    return ident


def hosted():
    return (os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.getenv("GITHUB_REPOSITORY") == "WangJinyangX/AI-Order-Assistant"
            and os.getenv("GITHUB_JOB") == "verify"
            and os.getenv("RUNNER_OS") == "Linux")


def source_context():
    source = invoke(["git", "rev-parse", "HEAD"])
    checked(re.fullmatch(r"[0-9a-f]{40}", source), "source not identified")
    prefix = RECIPE.relative_to(ROOT).as_posix()
    paths = invoke(["git", "ls-tree", "-r", "--name-only", source, "--", prefix]).splitlines()
    expected = set(paths)
    items=list(RECIPE.rglob("*"))
    checked(all(p.is_file() and p.resolve()==p.absolute() and not p.is_symlink() for p in items),
            "unexpected non-regular MySQL context member")
    actual = {p.relative_to(ROOT).as_posix() for p in items}
    checked(expected == actual and len(actual) >= 5, "unexpected MySQL build context entries")
    rows = {}
    for name in sorted(actual):
        p = ROOT/name
        checked(p.resolve() == p.absolute() and not p.is_symlink(), "unsafe build context file")
        raw = p.read_bytes()
        blob = subprocess.check_output(["git", "show", source+":"+name], cwd=ROOT)
        checked(raw == blob or raw.replace(b"\r\n", b"\n") == blob,
                "working MySQL source differs from fixed Git object")
        rows[name] = {"actualSHA256":data_hash(raw), "gitSHA256":data_hash(blob)}
    recipe = describe("mysql", (RECIPE/"Dockerfile").read_text("utf-8"))
    return {"source":source, "files":rows, "recipe":recipe}


def state_path(raw, *, fresh=False):
    p = Path(raw).absolute()
    allowed = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())).resolve(strict=True)
    checked(p.parent.resolve(strict=True) == p.parent and p.is_relative_to(allowed) and p != allowed,
            "test state must be within the private temporary root")
    if fresh:
        p.mkdir(mode=0o700, exist_ok=False)
        (p/"instances").mkdir(mode=0o700)
    else:
        checked(p.is_dir() and not p.is_symlink() and p.resolve() == p, "test state not established")
    return p


def receipt_identity(receipt):
    result = dict(receipt["identity"])
    result.update(inspectionMode=OWNED_TEST_INSPECTION, ownedFixtureScope=receipt["scope"],
                  ownedFixtureSource=receipt["context"]["source"],
                  ownerBuildMetadataSHA256=receipt["buildMetadataSHA256"],
                  ownerArchiveSHA256=receipt["archiveProofSHA256"],
                  ownerApi=receipt["api"])
    return result


def verify_classic_saved_selection(proof, expected):
    """Bind independently regenerated Docker-save metadata to actual content.

    A classic image store is keyed by config. Docker save can regenerate the
    manifest from the selected local config and layers. The original build
    output descriptor and regenerated manifest have distinct identities.
    The exact original documents stay runner-private.
    """
    selected=proof.get("selectedManifest")
    ancestry=proof.get("savedAncestry")
    documents=proof.get("sealedDocuments",{})
    checked(isinstance(selected,str) and DIGEST.fullmatch(selected) and
            isinstance(ancestry,list) and bool(ancestry) and ancestry[-1]==selected and
            expected in documents and selected in documents,
            "classic save lacks its actual selected configuration and manifest")
    raw_config=base64.b64decode(documents[expected],validate=True)
    raw_manifest=base64.b64decode(documents[selected],validate=True)
    checked(data_hash(raw_config)==expected and data_hash(raw_manifest)==selected,
            "classic saved document identity differs")
    config=json.loads(raw_config);manifest=json.loads(raw_manifest)
    cfg=manifest.get("config",{})
    layers=manifest.get("layers",[])
    packed=proof.get("orderedPackedLayers")
    diff=proof["orderedDiffIDs"]
    checked(config.get("os")=="linux" and config.get("architecture")=="amd64" and
            config.get("rootfs",{}).get("type")=="layers" and
            config["rootfs"].get("diff_ids")==diff and
            manifest.get("schemaVersion")==2 and cfg.get("digest")==expected and
            cfg.get("size")==len(raw_config) and cfg.get("mediaType") in CONFIG_MEDIA_TYPES and
            isinstance(packed,list) and len(packed)==len(diff)==len(layers)>0 and all(
                isinstance(row,dict) and DIGEST.fullmatch(row.get("digest","")) and
                type(row.get("size")) is int and row["size"]>0 for row in layers) and
            [row["digest"] for row in layers]==packed and
            isinstance(proof["actualDockerSaveManifest"],list) and len(proof["actualDockerSaveManifest"])==1 and
            proof["actualDockerSaveManifest"][0].get("Layers")==["blobs/sha256/"+d[7:] for d in packed],
            "classic saved manifest does not bind the verified local content")
    return len(raw_config)


def validate_metadata(metadata, local, root, proof):
    expected = metadata.get("containerimage.config.digest")
    manifest = metadata.get("containerimage.digest")
    desc = metadata.get("containerimage.descriptor") or {}
    checked(isinstance(manifest,str) and DIGEST.fullmatch(manifest) and
            (not desc or desc.get("digest") == manifest), "actual Buildx manifest not recorded")
    if expected is None:
        if desc.get("mediaType") in CONFIG_MEDIA_TYPES and root==manifest==proof["configDigest"]:
            expected=proof["configDigest"]
        else:
            checked(desc and root==manifest and manifest in proof["savedAncestry"] and
                    proof["selectedManifest"],"descriptor-only build needs exact saved selected ancestry")
            expected=proof["configDigest"]
    checked(isinstance(expected,str) and DIGEST.fullmatch(expected),"actual build config not proven")
    raw=base64.b64decode(proof["actualDockerSaveManifestBase64"],validate=True)
    checked(data_hash(raw)==proof["actualDockerSaveManifestSHA256"] and
            json.loads(raw)==proof["actualDockerSaveManifest"],"saved Docker manifest bytes changed")
    checked(proof["configDigest"] == expected and proof["orderedDiffIDs"] == local["RootFS"]["Layers"]
            and local["Os"] == "linux" and local["Architecture"] == "amd64", "saved local image differs from actual build")
    binding="exact-descriptor-ancestry"
    if root == expected:
        checked(local["Id"] == expected, "classic build selected config differs")
        if manifest==expected or proof["selectedManifest"]:
            config_size=verify_classic_saved_selection(proof,expected)
            media=desc.get("mediaType");size=desc.get("size")
            if manifest==expected:
                # The classic Moby exporter can report config as its result.
                checked(media is None or media in CONFIG_MEDIA_TYPES,
                        "classic build config descriptor type differs")
                checked(size is None or type(size) is int and size==config_size,
                        "classic build config descriptor byte size differs")
            else:
                # Preserve the original manifest/index digest separately.
                # Only the exact config and complete verified layer chain
                # establish equivalence to this same loaded candidate.
                checked(metadata.get("containerimage.config.digest")==expected and
                        (media is None or media in MEDIA_TYPES),
                        "classic output lacks authoritative selected build config")
                checked(size is None or type(size) is int and size>0,
                        "invalid original build output descriptor size")
        else:
            checked(desc.get("mediaType") not in CONFIG_MEDIA_TYPES,
                    "config descriptor cannot claim manifest identity")
        binding="classic-config-and-ordered-layer-content"
    else:
        checked(desc.get("mediaType") not in CONFIG_MEDIA_TYPES and
                root == manifest and manifest in proof["savedAncestry"] and
                local["Id"] in (root, proof["selectedManifest"], expected),
                "actual image root not in same build descriptor chain")
    return {"imageId":local["Id"],"configDigest":expected,
            "manifestDigest":proof["selectedManifest"] or manifest,
            "diffIds":proof["orderedDiffIDs"],"localRootId":root,
            "ownerBuildOutputDigest":manifest, "ownerClassicArchive":root==expected,
            "ownerOutputBinding":binding}


def build_projection(metadata, original_sha):
    """Strict typed projection only; default provenance/annotations stay private."""
    checked(isinstance(metadata,dict) and DIGEST.fullmatch(original_sha),"invalid raw build metadata identity")
    manifest=metadata.get("containerimage.digest")
    expected=metadata.get("containerimage.config.digest")
    desc=metadata.get("containerimage.descriptor")
    checked(isinstance(manifest,str) and DIGEST.fullmatch(manifest) and
            (expected is None or isinstance(expected,str) and DIGEST.fullmatch(expected)),"invalid Buildx output digest")
    public_desc=None
    if desc is not None:
        checked(isinstance(desc,dict) and desc.get("digest")==manifest,"invalid Buildx output descriptor")
        size=desc.get("size");media=desc.get("mediaType")
        checked((size is None or type(size) is int and 0<size<=2**63-1) and
                (media is None or isinstance(media,str) and media in MEDIA_TYPES|CONFIG_MEDIA_TYPES),"invalid Buildx descriptor fields")
        checked(media not in CONFIG_MEDIA_TYPES or (expected is None or manifest==expected) and
                type(size) is int and size>0,
                "invalid typed build config descriptor identity")
        public_desc={"digest":manifest,"size":size,"mediaType":media}
    return {"schema":1,"originalSHA256":original_sha,"originalPublished":False,
            "originalRetention":PRIVATE_ORIGINALS,"outputDigest":manifest,"configDigest":expected,
            "descriptor":public_desc}


def archive_projection(proof, original_sha):
    """Exact verified digests only; full descriptors and image config stay private."""
    checked(isinstance(proof,dict) and DIGEST.fullmatch(original_sha),"invalid raw archive identity")
    def digest_list(name):
        values=proof[name]
        checked(isinstance(values,list) and all(isinstance(x,str) and DIGEST.fullmatch(x) for x in values),"invalid archive digest list")
        return values
    config,manifest=proof["configDigest"],proof["selectedManifest"]
    raw_manifest=proof["actualDockerSaveManifestSHA256"]
    checked(all(isinstance(x,str) and DIGEST.fullmatch(x) for x in (config,raw_manifest)) and
            (manifest is None or isinstance(manifest,str) and DIGEST.fullmatch(manifest)),"invalid archive identity digests")
    layers,packed=digest_list("orderedDiffIDs"),digest_list("orderedPackedLayers")
    checked(layers and len(layers)==len(packed),"invalid archive ordered layer proof")
    documents=proof["sealedDocuments"]
    checked(isinstance(documents,dict) and config in documents,"missing original archive documents")
    for digest,encoded in documents.items():
        checked(isinstance(digest,str) and DIGEST.fullmatch(digest) and isinstance(encoded,str) and
                data_hash(base64.b64decode(encoded,validate=True))==digest,"invalid original archive document digest")
    return {"schema":1,"originalSHA256":original_sha,"originalPublished":False,
            "originalRetention":PRIVATE_ORIGINALS,"configDigest":config,"selectedManifest":manifest,
            "savedAncestry":digest_list("savedAncestry"),
            "absentOtherPlatformOrAttestation":digest_list("absentOtherPlatformOrAttestation"),
            "orderedDiffIDs":layers,"orderedPackedLayers":packed,
            "dockerSaveManifestSHA256":raw_manifest,"verifiedDocumentDigests":sorted(documents)}


def image_roots():
    ids=docker("image","ls","-a","--no-trunc","-q").splitlines()
    checked(all(DIGEST.fullmatch(x) for x in ids),"local image identity inventory unavailable")
    return sorted(set(ids))


def intent_binding(intent):
    checked(intent.get("schema")==1 and intent.get("project")=="AI-Order-Assistant" and
            SCOPE_RE.fullmatch(intent.get("scope","")) and intent.get("tag")=="ai-order-fixture-mysql:"+intent["scope"] and
            re.fullmatch("[a-f0-9]{40}",intent.get("source","")) and intent.get("tagAbsentBeforeBuild") is True and
            engine()==intent.get("daemon") and list(docker_api_versions(invoke))==intent.get("api"),"owned build intent or daemon differs")
    checked(isinstance(intent.get("preexistingImageIds"),list) and all(DIGEST.fullmatch(x) for x in intent["preexistingImageIds"]),
            "owned build preflight image identities unavailable")


def observe_loaded(intent):
    intent_binding(intent)
    local=selected_image(invoke,intent["tag"],api_148=intent["api"]==["1.48","1.48"])
    root=docker("image","inspect","--format","{{.Id}}",intent["tag"])
    layers=local["RootFS"]["Layers"]
    checked(local["Os"]=="linux" and local["Architecture"]=="amd64" and
            all(DIGEST.fullmatch(x) for x in (local["Id"],root)) and isinstance(layers,list) and
            layers and all(DIGEST.fullmatch(x) for x in layers),"owned loaded image identity unavailable")
    return {"rootId":root,"platformId":local["Id"],"orderedDiffIDs":layers},local


def loaded_output_matches(observed, projection):
    root,platform=observed["rootId"],observed["platformId"]
    config,manifest=projection["configDigest"],projection["outputDigest"]
    return ((root==config and platform==config) or (root==manifest and projection["descriptor"] is not None))


def cleanup_owned_loaded_tag(state):
    """Remove only a proven new, exact tag. A partially observed load is not permission."""
    path=state/INTENT
    if not path.is_file():return "creation-not-started"
    intent=json.loads(path.read_bytes());intent_binding(intent)
    presence=docker("image","ls","--no-trunc","-q",intent["tag"])
    if not presence:
        intent["cleanupStatus"]="tag-absent";update_json(path,intent);return "tag-absent"
    checked(len(set(presence.splitlines()))==1,"owned tag lookup ambiguous")
    checked(intent.get("buildExitCodeZero") is True and intent.get("actualLoaded") and intent.get("metadataLinkVerified") is True,
            "owned tag remains; exact successful build identity not proven")
    raw=state/"build-metadata.json"
    checked(raw.is_file() and sha(raw)==intent.get("metadataSHA256"),"owned tag remains; build metadata identity differs")
    projection=build_projection(json.loads(raw.read_bytes()),sha(raw))
    observed,_=observe_loaded(intent)
    checked(observed==intent["actualLoaded"] and loaded_output_matches(observed,projection),"owned tag remains; actual image changed")
    checked(not docker("container","ls","-aq","--filter","ancestor="+intent["tag"]),"candidate image still used by a container")
    if {observed["rootId"],observed["platformId"]}.intersection(intent["preexistingImageIds"]):
        tags=json.loads(docker("image","inspect","--format","{{json .RepoTags}}",intent["tag"])) or []
        checked(isinstance(tags,list) and any(isinstance(tag,str) and tag!=intent["tag"] and tag!="<none>:<none>" for tag in tags),
                "owned tag remains; removing the only reference could remove a pre-existing image")
    # Recheck exact same daemon, selected image and tag immediately before mutation.
    checked(observe_loaded(intent)[0]==observed,"owned tag remains; actual image changed before cleanup")
    docker("image","rm","--no-prune",intent["tag"])
    checked(not docker("image","ls","--no-trunc","-q",intent["tag"]),"unique test image tag still exists")
    intent["cleanupStatus"]="tag-retired";update_json(path,intent);return "tag-retired"


def prepare(state, ci_alias=False):
    context = source_context()
    daemon = engine()
    api = docker_api_versions(invoke)
    legacy = api == ("1.48", "1.48")
    checked(legacy or all(int(x.split(".")[1]) >= 49 for x in api), "unsupported Docker inspection capability")
    if ci_alias:
        checked(hosted() and context["source"] == os.getenv("GITHUB_SHA"), "CI alias only on exact hosted checkout")
        checked(not docker("image", "ls", "--no-trunc", "-q", CI_TAG), "CI image alias already exists")
    scope = "ai-order-junit-" + uuid.uuid4().hex
    tag = "ai-order-fixture-mysql:" + scope
    checked(not docker("image", "ls", "--no-trunc", "-q", tag), "owned candidate tag already exists")
    preexisting=image_roots()
    checked(not docker("image","ls","--no-trunc","-q",tag) and engine()==daemon,"candidate tag or daemon changed before build")
    intent_path=state/INTENT
    intent={"schema":1,"project":"AI-Order-Assistant","source":context["source"],"daemon":daemon,
            "api":list(api),"scope":scope,"tag":tag,"tagAbsentBeforeBuild":True,
            "preexistingImageIds":preexisting,"phase":"building","cleanupStatus":"not-requested"}
    write_json(intent_path,intent)
    info=state/"build-metadata.json"
    try:
        p=subprocess.run(["docker","buildx","build","--platform",PLATFORM,"--target","runtime",
                          "--load","--metadata-file",str(info),"--tag",tag,str(RECIPE)],cwd=ROOT)
        intent["buildExitCodeZero"]=p.returncode==0
        intent["phase"]="build-returned";update_json(intent_path,intent)
        checked(p.returncode==0,"maintenance MySQL build failed")
        observed,local=observe_loaded(intent)
        intent["actualLoaded"]=observed
        intent["phase"]="load-observed";update_json(intent_path,intent)
        checked(info.is_file(),"maintenance MySQL build metadata missing")
        metadata=json.loads(info.read_bytes())
        projection=build_projection(metadata,sha(info))
        intent["metadataSHA256"]=projection["originalSHA256"]
        intent["metadataLinkVerified"]=loaded_output_matches(observed,projection)
        update_json(intent_path,intent)
        checked(intent["metadataLinkVerified"] and source_context()==context and engine()==daemon,"build output, context or daemon changed")
        root_id=observed["rootId"]
        with tempfile.TemporaryDirectory(prefix="archive-",dir=state) as tmp:
            archive=Path(tmp)/"image.tar"
            docker("image","save","--output",str(archive),tag,timeout=600)
            proof=bind_archive(archive,{"id":root_id,"platformId":local["Id"],
                                       "orderedDiffIDs":local["RootFS"]["Layers"]},
                               expected_config=metadata.get("containerimage.config.digest"))
            with tarfile.open(archive,"r") as tar:raw=tar.extractfile("manifest.json").read()
            proof["actualDockerSaveManifest"]=json.loads(raw)
            proof["actualDockerSaveManifestBase64"]=base64.b64encode(raw).decode("ascii")
            proof["actualDockerSaveManifestSHA256"]=data_hash(raw)
        identity=validate_metadata(metadata,local,root_id,proof)
        write_json(state/"archive-proof.json",proof)
        write_json(state/BUILD_IDENTITY,projection)
        write_json(state/ARCHIVE_IDENTITY,archive_projection(proof,sha(state/"archive-proof.json")))
        receipt={"schema":1,"scope":scope,"tag":tag,"daemon":daemon,"api":list(api),
                 "context":context,"identity":identity,"buildMetadataSHA256":sha(info),
                 "archiveProofSHA256":sha(state/"archive-proof.json"),
                 "buildIdentityProjectionSHA256":sha(state/BUILD_IDENTITY),
                 "archiveIdentityProjectionSHA256":sha(state/ARCHIVE_IDENTITY)}
        write_json(state/STATE,receipt)
        verify_candidate(state)
        if ci_alias:
            docker("image","tag",tag,CI_TAG)
            bind_reference(invoke,CI_TAG,receipt_identity(receipt))
        intent["phase"]="candidate-verified";update_json(intent_path,intent)
        return receipt
    except BaseException:
        # Keep the original failure; cleanup only if the unique load is proven.
        try:cleanup_owned_loaded_tag(state)
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
            intent=json.loads(intent_path.read_bytes())
            intent["cleanupStatus"]="identity-or-cleanup-blocked";update_json(intent_path,intent)
            print("Owned candidate tag remains unretired or unverified; inspect private exact build intent.",file=sys.stderr)
        raise


def verify_candidate(state):
    receipt = json.loads((state/STATE).read_bytes())
    checked(set(receipt)=={"schema","scope","tag","daemon","api","context","identity","buildMetadataSHA256",
            "archiveProofSHA256","buildIdentityProjectionSHA256","archiveIdentityProjectionSHA256"} and
            receipt["schema"]==1 and SCOPE_RE.fullmatch(receipt["scope"]) and
            receipt["tag"]=="ai-order-fixture-mysql:"+receipt["scope"],"unrecognized test candidate")
    checked(engine() == receipt["daemon"] and source_context() == receipt["context"], "candidate source or daemon changed")
    checked(list(docker_api_versions(invoke)) == receipt["api"], "candidate Docker API changed")
    meta_path,proof_path=state/"build-metadata.json",state/"archive-proof.json"
    checked(sha(meta_path)==receipt["buildMetadataSHA256"] and sha(proof_path)==receipt["archiveProofSHA256"],
            "candidate build proof differs")
    seen = selected_image(invoke, receipt["tag"], api_148=receipt["api"] == ["1.48","1.48"])
    root_id=docker("image","inspect","--format","{{.Id}}",receipt["tag"])
    metadata,proof=json.loads(meta_path.read_bytes()),json.loads(proof_path.read_bytes())
    checked(validate_metadata(metadata,seen,root_id,proof)==receipt["identity"],"candidate identity differs from its exact build")
    checked(sha(state/BUILD_IDENTITY)==receipt["buildIdentityProjectionSHA256"] and
            sha(state/ARCHIVE_IDENTITY)==receipt["archiveIdentityProjectionSHA256"] and
            json.loads((state/BUILD_IDENTITY).read_bytes())==build_projection(metadata,sha(meta_path)) and
            json.loads((state/ARCHIVE_IDENTITY).read_bytes())==archive_projection(proof,sha(proof_path)),
            "candidate identity projections differ from private originals")
    bind_reference(invoke, receipt["tag"],receipt_identity(receipt))
    return receipt


def fixture_file(state, nonce):
    checked(NONCE_RE.fullmatch(nonce), "invalid owned fixture nonce")
    return state/"instances"/(nonce+".json")


def named_containers(name):
    matches = []
    for line in docker("container","ls","-a","--no-trunc","--filter","name=^/"+name+"$",
                       "--format","{{.ID}} {{.Names}}").splitlines():
        ident, n = line.split(" ",1)
        if n == name:
            checked(ID_RE.fullmatch(ident), "unknown container identity")
            matches.append(ident)
    checked(len(matches) <= 1, "ambiguous owned fixture name")
    return matches


def named_volume(name):
    return name in docker("volume","ls","--filter","name="+name,"--format","{{.Name}}").splitlines()


def check_owned_container(r, record, cid):
    data=json.loads(docker("container","inspect","--format",
        '{"id":{{json .Id}},"image":{{json .Image}},"labels":{{json .Config.Labels}},"mounts":{{json .Mounts}},"running":{{json .State.Running}}}',cid))
    ident=r["identity"]
    checked(data["id"] == cid and (not record.get("container") or record["container"] == cid)
            and data["image"] in {ident["localRootId"],ident["imageId"],ident["configDigest"],ident["manifestDigest"]},
            "owned container image or identity changed")
    checked(all(data["labels"].get(k)==v for k,v in ((ROLE,r["scope"]),(INSTANCE,record["nonce"]),(CLASS,record["class"]))),
            "container owner changed")
    checked(len(data["mounts"])==1 and data["mounts"][0]["Type"]=="volume"
            and data["mounts"][0]["Name"]==record["name"] and data["mounts"][0]["Destination"]=="/var/lib/mysql",
            "unexpected test container mount")
    return data


def check_owned_volume(r,record):
    name=record["name"]
    data=json.loads(docker("volume","inspect","--format",'{"name":{{json .Name}},"labels":{{json .Labels}}}',name))
    checked(data["name"]==name and data["labels"].get(ROLE)==r["scope"]
            and data["labels"].get(INSTANCE)==record["nonce"] and data["labels"].get(CLASS)==record["class"],
            "volume owner changed")


def retire(state,nonce):
    r=json.loads((state/STATE).read_bytes())
    p=fixture_file(state,nonce)
    if not p.exists(): return
    record=json.loads(p.read_bytes())
    checked(record["nonce"]==nonce and record["name"]==r["scope"]+"-"+nonce and engine()==r["daemon"],
            "retirement scope or daemon changed")
    found=named_containers(record["name"])
    if found:
        cid=found[0]
        owned=check_owned_container(r,record,cid)
        if owned["running"]: docker("container","stop","--time","10",cid,timeout=40)
        check_owned_container(r,record,cid)
        docker("container","rm",cid)
        checked(not named_containers(record["name"]), "owned container still exists")
    if named_volume(record["name"]):
        check_owned_volume(r,record)
        checked(not docker("container","ls","-aq","--filter","volume="+record["name"]), "owned volume has another consumer")
        docker("volume","rm",record["name"])
        checked(not named_volume(record["name"]), "owned volume still exists")
    record.update(retired=True,containerAbsent=True,volumeAbsent=True)
    update_json(p,record)


def start(state,nonce,clazz,db,*,probe=False,diagnostic=None):
    # Only the synthetic supervisor passes this typed diagnostic; ordinary Java fixtures are unchanged.
    def phase(value):
        if diagnostic is not None:diagnostic.enter(value)
    def flag(key,value):
        if diagnostic is not None:diagnostic.flag(key,value)
    phase("probe-contract")
    checked((clazz==PROBE and db=="owned_failure_probe" and probe) or CLASSES.get(clazz)==db,
            "unreviewed Java fixture contract")
    phase("probe-candidate")
    r=verify_candidate(state);name=r["scope"]+"-"+nonce
    p=fixture_file(state,nonce)
    checked(not p.exists() and not named_containers(name) and not named_volume(name),"fixture already exists")
    rec={"nonce":nonce,"class":clazz,"database":db,"name":name,"retired":False,"probe":probe}
    write_json(p,rec)
    labels=["--label",ROLE+"="+r["scope"],"--label",INSTANCE+"="+nonce,"--label",CLASS+"="+clazz]
    try:
        phase("probe-create")
        checked(docker("volume","create",*labels,name)==name, "owned volume creation differs")
        check_owned_volume(r,rec)
        # Synthetic values only; not inherited from any .env or daily credentials.
        env=dict(os.environ,MYSQL_DATABASE=db,MYSQL_USER="test",MYSQL_PASSWORD="test",
                 MYSQL_ROOT_PASSWORD="test",DB_APP_PASSWORD=secrets.token_hex(24),DB_MIGRATION_PASSWORD=secrets.token_hex(24))
        cid=docker("container","create","--pull","never","--name",name,*labels,
                   "--publish","127.0.0.1::3306","--mount","type=volume,source="+name+",target=/var/lib/mysql",
                   *[part for k in ("MYSQL_DATABASE","MYSQL_USER","MYSQL_PASSWORD","MYSQL_ROOT_PASSWORD","DB_APP_PASSWORD","DB_MIGRATION_PASSWORD") for part in ("--env",k)],
                   r["tag"],env=env)
        checked(ID_RE.fullmatch(cid),"invalid created test container")
        rec["container"]=cid
        observed=check_owned_container(r,rec,cid)
        rec["imageIdAtCreate"]=observed["image"];rec["reference"]=r["tag"]
        update_json(p,rec)
        flag("probeCreated",True)
        phase("probe-start")
        verify_candidate(state)
        docker("container","start",cid)
        flag("probeStarted",True)
        phase("probe-route")
        route=docker("port",cid,"3306/tcp")
        m=re.fullmatch(r"127\.0\.0\.1:(\d+)",route)
        flag("probeRouteValid",bool(m and 0<int(m[1])<=65535))
        checked(m and 0<int(m[1])<=65535,"test MySQL port not loopback")
        # The existing Java JDBC contract still verifies the real published route
        # before returning to any original test. Here wait for authenticated DB readiness.
        phase("probe-readiness")
        until=time.monotonic()+180
        while True:
            check_owned_container(r,rec,cid)
            try:
                if diagnostic is not None:diagnostic.attempt()
                result=subprocess.run(["docker","container","exec","--env","MYSQL_PWD=test",cid,
                       "mysql","--protocol=TCP","-h127.0.0.1","-utest",db,"-Nse","SELECT 1"],
                       cwd=ROOT,capture_output=True,text=True,encoding="utf-8",timeout=10)
                if result.returncode==0 and result.stdout.strip()=="1":break
            except subprocess.TimeoutExpired:
                pass  # bounded initial readiness, not a skipped business query
            checked(time.monotonic()<until,"owned MySQL readiness timed out")
            time.sleep(1)
        flag("probeReady",True)
        phase("probe-ready-identity")
        verify_candidate(state)
        rec.update(port=int(m[1]),ready=True)
        update_json(p,rec)
        if probe:
            # Verify the actual final-image initialization contract and original
            # test account, without echoing grants or synthetic passwords.
            root_query="SELECT COUNT(*) FROM mysql.user WHERE User IN ('ai_order_app','ai_order_migrator') AND Host='%';"
            phase("probe-role-query")
            roles=docker("container","exec","--env","MYSQL_PWD=test",cid,"mysql","--protocol=TCP",
                         "-h127.0.0.1","-uroot","-Nse",root_query)
            flag("probeRoleCountMatches",roles=="2")
            phase("probe-user-query")
            user=docker("container","exec","--env","MYSQL_PWD=test",cid,"mysql","--protocol=TCP",
                        "-h127.0.0.1","-utest",db,"-Nse","SELECT DATABASE(),CURRENT_USER()")
            flag("probeUserMatches",user==db+"\t"+"test@%")
            phase("probe-grants-query")
            grants=docker("container","exec","--env","MYSQL_PWD=test",cid,"mysql","--protocol=TCP",
                          "-h127.0.0.1","-utest",db,"--raw","-Nse","SHOW GRANTS FOR CURRENT_USER()").splitlines()
            phase("probe-role-contract")
            flag("probeSchemaGrantMatches",any("ON `"+db.replace("_","\\_")+"`.*" in g for g in grants))
            flag("probeNoGlobalGrant",all("ON *.*" not in g or g.startswith("GRANT USAGE ON *.*") for g in grants))
            flag("probeNoGrantOption",not any("WITH GRANT OPTION" in g.upper() for g in grants))
            checked(roles=="2" and user==db+"\ttest@%" and any("ON `"+db.replace("_","\\_")+"`.*" in g for g in grants)
                    and all("ON *.*" not in g or g.startswith("GRANT USAGE ON *.*") for g in grants)
                    and not any("WITH GRANT OPTION" in g.upper() for g in grants),
                    "actual maintained database role contract did not pass")
            rec["actualFixtureRoleContract"]=True
            update_json(p,rec)
            # A real deliberately unsatisfied readiness query in this owned
            # synthetic fixture proves the same exception retirement path.
            phase("probe-intentional-query")
            result=subprocess.run(["docker","container","exec","--env","MYSQL_PWD=test",cid,
                    "mysql","--protocol=TCP","-h127.0.0.1","-utest",db,"-Nse","SELECT fixture_missing_contract_column"],
                    cwd=ROOT,capture_output=True,text=True,encoding="utf-8",timeout=10)
            flag("probeIntentionalQueryNonzero",result.returncode!=0)
            checked(result.returncode!=0,"expected synthetic readiness-contract failure did not occur")
            rec["actualUnsatisfiedReadiness"]=True
            update_json(p,rec)
            phase("probe-expected-reject")
            raise ValueError("actual synthetic readiness contract rejected")
        return rec["port"]
    except BaseException:
        if diagnostic is not None:diagnostic.probe_termination()
        phase("probe-retire")
        retire(state,nonce)
        flag("probeRetired",True)
        raise


def status(state,nonce):
    p=fixture_file(state,nonce)
    if not p.exists():return False
    rec=json.loads(p.read_bytes())
    if rec.get("retired"):return False
    r=verify_candidate(state);found=named_containers(rec["name"])
    if not found:return False
    return bool(check_owned_container(r,rec,found[0])["running"] and rec.get("ready"))


def sweep(state):
    r=json.loads((state/STATE).read_bytes())
    checked(engine()==r["daemon"],"cleanup daemon changed")
    for p in sorted((state/"instances").glob("*.json")):
        retire(state,p.stem)
    checked(not docker("container","ls","-aq","--filter","label="+ROLE+"="+r["scope"])
            and not docker("volume","ls","-q","--filter","label="+ROLE+"="+r["scope"]),
            "unknown scope resources remain; do not remove unrecorded objects")
    rows=[json.loads(p.read_bytes()) for p in sorted((state/"instances").glob("*.json"))]
    checked(all(x.get("retired") and x.get("containerAbsent") and x.get("volumeAbsent") for x in rows),
            "incomplete owned test cleanup")
    return rows


def copy_build_receipts(state,results):
    results.mkdir(parents=True,exist_ok=True)
    # No original Buildx metadata, provenance, selected config or archive
    # documents enter an artifact through either receipt or scan output.
    intent_path=state/INTENT
    intent=json.loads(intent_path.read_bytes()) if intent_path.is_file() else {}
    phase=intent.get("phase","creation-not-started")
    cleanup=intent.get("cleanupStatus","not-requested")
    checked(phase in {"creation-not-started","building","build-returned","load-observed","candidate-verified"} and
            cleanup in {"not-requested","tag-absent","tag-retired","identity-or-cleanup-blocked"},"invalid prepare diagnosis")
    diagnostic={"schema":1,"phase":phase,"cleanupStatus":cleanup,"buildExitCodeZero":intent.get("buildExitCodeZero") is True,
                "rawBuildMetadataPresent":(state/"build-metadata.json").is_file(),
                "rawArchiveProofPresent":(state/"archive-proof.json").is_file(),
                "originalsPublished":False,"originalRetention":PRIVATE_ORIGINALS}
    diagnostic_path=results/"mysql-fixture-prepare-status.json"
    if not diagnostic_path.exists():write_json(diagnostic_path,diagnostic)
    else:checked(json.loads(diagnostic_path.read_bytes())==diagnostic,"existing prepare diagnosis differs")
    if phase!="candidate-verified":return
    r=verify_candidate(state)  # Rebind strict schema/typed fields to actual private originals at egress.
    for src,dst,digest in ((STATE,"mysql-fixture-candidate.json",sha(state/STATE)),
            (BUILD_IDENTITY,"mysql-fixture-build-identity.json",r["buildIdentityProjectionSHA256"]),
            (ARCHIVE_IDENTITY,"mysql-fixture-archive-identity.json",r["archiveIdentityProjectionSHA256"])):
        source=state/src
        checked(source.is_file() and sha(source)==digest,"candidate typed receipt differs")
        target=results/dst
        if not target.exists():
            with target.open("xb") as f:f.write(source.read_bytes())
        else:checked(target.read_bytes()==source.read_bytes(),"existing candidate receipt differs")


def foreign_sentinel(state, r):
    # A separate synthetic session owned by this supervisor, never a daily resource.
    foreign=dict(r,scope=r["scope"]+"-foreign")
    nonce=uuid.uuid4().hex
    rec={"nonce":nonce,"class":"ForeignSessionSentinel","name":foreign["scope"]+"-"+nonce}
    path=state/"foreign-sentinel.json"
    write_json(path,rec)
    name=rec["name"]
    labels=["--label",ROLE+"="+foreign["scope"],"--label",INSTANCE+"="+nonce,"--label",CLASS+"="+rec["class"]]
    checked(not named_containers(name) and not named_volume(name),"sentinel identity already exists")
    checked(docker("volume","create",*labels,name)==name,"sentinel volume differs")
    check_owned_volume(foreign,rec)
    cid=docker("container","create","--pull","never","--network","none","--name",name,*labels,
               "--mount","type=volume,source="+name+",target=/var/lib/mysql",r["tag"],"/never-started")
    checked(ID_RE.fullmatch(cid),"sentinel ID unavailable")
    rec["container"]=cid
    update_json(path,rec)
    observed=check_owned_container(foreign,rec,cid)
    checked(not observed["running"],"sentinel must remain stopped")
    return rec


def retire_sentinel(state,r,*,expect_survival):
    path=state/"foreign-sentinel.json"
    if not path.exists():return None
    rec=json.loads(path.read_bytes())
    foreign=dict(r,scope=r["scope"]+"-foreign")
    checked(engine()==r["daemon"] and NONCE_RE.fullmatch(rec["nonce"])
            and rec["name"]==foreign["scope"]+"-"+rec["nonce"],"sentinel identity changed")
    found=named_containers(rec["name"])
    vol=named_volume(rec["name"])
    if rec.get("retired"):
        checked(not found and not vol,"retired sentinel unexpectedly reappeared")
        return rec
    if expect_survival:
        checked(len(found)==1 and vol,"foreign session did not survive test cleanup")
    if found:
        observed=check_owned_container(foreign,rec,found[0])
        checked(not observed["running"],"foreign sentinel was started")
        docker("container","rm",found[0])
    if vol:
        check_owned_volume(foreign,rec)
        checked(not docker("container","ls","-aq","--filter","volume="+rec["name"]),"sentinel has another consumer")
        docker("volume","rm",rec["name"])
    checked(not named_containers(rec["name"]) and not named_volume(rec["name"]),"sentinel retirement not complete")
    rec.update(survived=bool(found and vol and expect_survival),retired=True)
    update_json(path,rec)
    return rec


def verify_events(events,rows,receipt):
    expected={x["container"]:x for x in rows if x.get("container")}
    observed={}
    for x in events:
        checked(not x.get("error") and not x.get("unexpectedOldFixture") and
                x.get("scope")==receipt["scope"] and x.get("container") not in observed,
                "unexpected, duplicated or unverified test creation")
        item=expected.get(x["container"])
        checked(item and x.get("fixtureClass")==item["class"] and x.get("fixtureNonce")==item["nonce"]
                and x.get("imageIdAtCreate")==item.get("imageIdAtCreate")
                and x.get("reference")==item.get("reference")==receipt["tag"],"test event and actual create differ")
        observed[x["container"]]=x
    checked(set(expected)==set(observed) and expected,"actual event/fixture identity set differs")


def publish_receipts(state,results,rows,require_all,foreign,cleanup_ok,observer_ok):
    r=json.loads((state/STATE).read_bytes())
    copy_build_receipts(state,results)
    normal=[x for x in rows if not x["probe"]]
    probes=[x for x in rows if x["probe"]]
    complete=(collections_count(normal)=={k:1 for k in CLASSES} and
              len(probes)==1 and probes[0].get("actualUnsatisfiedReadiness") is True and probes[0].get("actualFixtureRoleContract") is True and
              all(x.get("ready") and x.get("imageIdAtCreate") for x in rows) and
              foreign and foreign.get("survived") and foreign.get("retired") and cleanup_ok and observer_ok)
    write_json(results/"mysql-fixture-final.json",{"scope":r["scope"],"source":r["context"]["source"],
            "candidateSHA256":sha(state/STATE),"daemon":r["daemon"],"instances":rows,
            "completeOriginalFixtureSet":bool(complete),"foreignSentinel":foreign,
            "cleanupVerified":cleanup_ok,"eventObserverVerified":observer_ok,"unknownScopeResources":0 if cleanup_ok else None})
    if require_all:checked(complete,"required original class fixture, failure probe or cleanup missing")


def collections_count(rows):
    from collections import Counter
    return dict(Counter(r["class"] for r in rows))


def supervise(state,command,results,require_all):
    diagnostic=FixtureDiagnostic()
    try:
        return _supervise(state,command,results,require_all,diagnostic)
    except BaseException:
        diagnostic.fail()
        raise
    finally:
        if hosted():
            # A failed observation write must not replace an existing primary failure.
            primary_failed=sys.exc_info()[0] is not None
            try:diagnostic.save(state)
            except (OSError,ValueError,TypeError):
                if not primary_failed:raise


def _supervise(state,command,results,require_all,diagnostic):
    receipt=verify_candidate(state)
    diagnostic.enter("maven-command")
    checked(command and Path(command[0]).name.lower() in ("mvn","mvn.cmd","mvn.exe"),"Maven command required")
    launcher=shutil.which(command[0])
    checked(launcher and Path(launcher).name.lower() in ("mvn","mvn.cmd","mvn.exe"),"Maven launcher unavailable")
    command=[launcher,*command[1:]]
    env=dict(os.environ,AI_ORDER_TEST_FIXTURE_STATE=str(state),AI_ORDER_TEST_PYTHON=sys.executable,
             AI_ORDER_TEST_FIXTURE_SCRIPT=str(Path(__file__).resolve()))
    diagnostic.enter("build-receipt")
    copy_build_receipts(state,results)
    stop_file=state/"stop-observer"
    event_file=results/"mysql-container-events.jsonl";ids_file=results/"test-images-at-create.jsonl"
    observer_command=[sys.executable,"-u",str(ROOT/"scripts/record_test_image_identities.py"),
            str(event_file),str(ids_file),"--owned-scope",receipt["scope"],"--stop-file",str(stop_file)]
    if hosted():observer_command.append("--hosted")
    diagnostic.enter("observer-launch")
    observer=subprocess.Popen(observer_command,cwd=ROOT)
    child=None;rc=1;sentinel=None
    def interrupted(signum,frame):raise KeyboardInterrupt()
    old={s:signal.signal(s,interrupted) for s in (signal.SIGINT,signal.SIGTERM)}
    try:
        diagnostic.enter("observer-ready")
        until=time.monotonic()+10
        while not (event_file.is_file() and ids_file.is_file()):
            checked(observer.poll() is None and time.monotonic()<until,"actual create observer not ready")
            time.sleep(0.05)
        diagnostic.flag("observerReady",True)
        if require_all:
            diagnostic.enter("foreign-sentinel")
            sentinel=foreign_sentinel(state,receipt)
            diagnostic.flag("foreignCreated",True)
            nonce=uuid.uuid4().hex
            try:start(state,nonce,PROBE,"owned_failure_probe",probe=True,diagnostic=diagnostic)
            except ValueError as ex:
                diagnostic.flag("probeExpectedSignalAccepted",str(ex)=="actual synthetic readiness contract rejected")
                checked(str(ex)=="actual synthetic readiness contract rejected","probe failed before actual rejection")
            else:raise ValueError("actual synthetic failure probe did not fail")
        diagnostic.enter("maven-launch")
        child=subprocess.Popen(command,cwd=ROOT/"java-gateway",env=env)
        diagnostic.flag("mavenChildLaunched",True)
        diagnostic.enter("maven-wait")
        rc=child.wait()
        diagnostic.exit_code(rc)
        if rc:diagnostic.fail()
    finally:
        if sys.exc_info()[0] is not None:diagnostic.fail()
        diagnostic.enter("cleanup")
        # Preserve and retire scoped evidence even if the Maven child failed.
        if child is not None and child.poll() is None:
            child.terminate()
            try:child.wait(timeout=20)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=10)
        cleanup=False;foreign=None;rows=[];failure=None
        try:
            rows=sweep(state)
            foreign=retire_sentinel(state,receipt,expect_survival=sentinel is not None)
            cleanup=True
        except (ValueError,OSError,KeyError,subprocess.SubprocessError) as ex:
            failure=ex
            rows=[json.loads(p.read_bytes()) for p in sorted((state/"instances").glob("*.json"))]
            # If fixture cleanup did not converge, still retire only our exact
            # sentinel if safely identifiable; never wipe other objects.
            try:foreign=retire_sentinel(state,receipt,expect_survival=False)
            except (ValueError,OSError,KeyError,subprocess.SubprocessError):pass
        diagnostic.flag("cleanupVerified",cleanup)
        diagnostic.enter("observer-stop")
        alive=observer.poll() is None
        if alive:stop_file.touch(exist_ok=False)
        try:observer.wait(timeout=20)
        except subprocess.TimeoutExpired:
            observer.terminate();observer.wait(timeout=10)
        try:
            observer_ok=alive and observer.returncode==0
            diagnostic.enter("event-reconcile")
            if rc==0 and require_all and cleanup and observer_ok:
                events=[json.loads(line) for line in ids_file.read_text("utf-8").splitlines() if line]
                try:verify_events(events,rows,receipt)
                except (ValueError,KeyError):observer_ok=False
            diagnostic.flag("observerVerified",observer_ok)
            diagnostic.enter("final-receipts")
            publish_receipts(state,results,rows,require_all and rc==0,foreign,cleanup,observer_ok)
            if failure:raise failure
            checked(observer_ok,"test creation event observer failed")
        finally:
            for k,v in old.items():signal.signal(k,v)
    diagnostic.enter("complete")
    return rc


def verify_suites(reports):
    out={}
    for clazz,count in EXPECTED_INVOCATIONS.items():
        matches=list(reports.glob("TEST-*."+clazz+".xml"))
        checked(len(matches)==1,"original Java fixture suite missing or duplicated")
        p=matches[0];suite=ET.parse(p).getroot()
        checked(int(suite.get("tests","0"))==count and
                all(int(suite.get(k,"0"))==0 for k in ("skipped","errors","failures")),
                "original Java fixture suite invocations or outcome differ")
        out[clazz]={"tests":count,"reportSHA256":sha(p)}
    checked(sum(x["tests"] for x in out.values())==167 and set(out)==set(CLASSES),
            "original database suite coverage differs")
    return out


def cleanup_image(state):
    if not (state/STATE).is_file():return cleanup_owned_loaded_tag(state)
    r=json.loads((state/STATE).read_bytes())
    checked(engine()==r["daemon"] and SCOPE_RE.fullmatch(r["scope"]) and
            r["tag"]=="ai-order-fixture-mysql:"+r["scope"],"candidate cleanup identity differs")
    sweep(state)
    retire_sentinel(state,r,expect_survival=False)
    if docker("image","ls","--no-trunc","-q",r["tag"]):
        bind_reference(invoke,r["tag"],receipt_identity(r))
    return cleanup_owned_loaded_tag(state)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","start","status","stop","supervise","alias","sweep","verify-deployment","verify-suites","cleanup-image"))
    p.add_argument("--state",required=True,type=Path)
    p.add_argument("--ci-alias",action="store_true")
    p.add_argument("--nonce")
    p.add_argument("--class-name")
    p.add_argument("--database")
    p.add_argument("--container")
    p.add_argument("--reports",type=Path)
    p.add_argument("--results",type=Path)
    p.add_argument("--require-all",action="store_true")
    args,command=p.parse_known_args()
    state=state_path(args.state,fresh=args.action=="prepare")
    if args.action=="prepare":
        try:prepare(state,args.ci_alias)
        finally:
            if args.results:copy_build_receipts(state,args.results.resolve())
    elif args.action=="start":print(start(state,args.nonce,args.class_name,args.database))
    elif args.action=="status":print("running" if status(state,args.nonce) else "stopped")
    elif args.action=="stop":retire(state,args.nonce)
    elif args.action=="sweep":
        sweep(state)
        retire_sentinel(state,json.loads((state/STATE).read_bytes()),expect_survival=False)
    elif args.action=="cleanup-image":cleanup_image(state)
    elif args.action=="verify-suites":
        r=verify_candidate(state)
        checked(args.results and args.reports and hosted(),"exact hosted fixture reports required")
        write_json(args.results.resolve()/"mysql-fixture-suites.json",{"source":r["context"]["source"],
                   "scope":r["scope"],"candidateSHA256":sha(state/STATE),"suites":verify_suites(args.reports.resolve())})
    elif args.action=="verify-deployment":
        r=verify_candidate(state)
        checked(hosted() and args.results and ID_RE.fullmatch(args.container or ""), "exact hosted deployment required")
        content=json.loads(docker("container","inspect","--format",
            '{"id":{{json .Id}},"image":{{json .Image}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}}}',args.container))
        checked(content["id"]==args.container and content["project"]=="ai-order-clean" and content["service"]=="mysql"
                and content["image"] in {r["identity"][k] for k in ("imageId","configDigest","manifestDigest","localRootId")},
                "actual disposable deployment differs from tested MySQL candidate")
        bind_reference(invoke,"ai-order-clean-mysql-runtime:8.4.13.1-security1",receipt_identity(r))
        write_json(args.results.resolve()/"mysql-fixture-deployment.json",content|{"candidateSHA256":sha(state/STATE)})
    elif args.action=="alias":
        r=verify_candidate(state)
        checked(hosted(),"ordinary CI aliases only on exact hosted runner")
        alias="ai-order-clean-mysql-runtime:8.4.13.1-security1"
        checked(not docker("image","ls","--no-trunc","-q",alias),"clean CI image alias already exists")
        docker("image","tag",r["tag"],alias);bind_reference(invoke,alias,receipt_identity(r))
    else:
        checked(args.results is not None and bool(command),"supervisor requires results and Maven command")
        return supervise(state,command[1:] if command[0]=="--" else command,args.results.resolve(),args.require_all)
    return 0


if __name__=="__main__":
    try:sys.exit(main())
    except (ValueError,OSError,RuntimeError,KeyError,subprocess.SubprocessError,KeyboardInterrupt) as exc:
        # Do not print child output or credentials; a failed scope may be inspected locally.
        if isinstance(exc,ValueError):print(str(exc),file=sys.stderr)
        else:print("Owned MySQL fixture failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
