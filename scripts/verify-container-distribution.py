"""Verify reviewed materials and every distributed infrastructure-image layer before upload."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]


def load_script(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inspector = load_script("distribution_inspector", "inspect-distribution-images.py")
fetcher = load_script("distribution_fetcher", "fetch-distribution-materials.py")
apk_upgrade = load_script("apk_upgrade_layer", "verify-apk-upgrade-layer.py")


def safe_path(name):
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise ValueError("Unsafe distribution material path: " + name)
    return path.as_posix().removeprefix("./").rstrip("/")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_build_inputs(lock, repository):
    records = []
    for relative, expected in lock["buildInputs"].items():
        relative = safe_path(relative)
        path = repository / relative
        if not path.resolve().is_relative_to(repository.resolve()) or path.is_symlink() or not path.is_file():
            raise ValueError("Build input is missing or escapes the repository: " + relative)
        observed = sha256(path)
        if observed != expected:
            raise ValueError("Build input changed: " + relative)
        records.append({"path": relative, "sha256": observed})
    for directory, expected in lock.get("buildInputDirectories", {}).items():
        root = repository / safe_path(directory)
        if not root.resolve().is_relative_to(repository.resolve()):
            raise ValueError("Build input directory escapes the repository")
        actual = []
        pending = [root]
        while pending:
            path = pending.pop()
            metadata = path.lstat()
            if path.is_symlink() or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Unsupported symlink/reparse build input boundary: " + str(path))
            if path.is_dir():
                pending.extend(path.iterdir())
            elif path.is_file():
                relative = path.relative_to(repository).as_posix()
                if relative not in lock["buildInputs"]:
                    raise ValueError("A build context file lacks its locked content hash: " + relative)
                actual.append(relative)
            else:
                raise ValueError("Unsupported build input file type")
        if sorted(actual) != sorted(expected):
            raise ValueError("Build input directory file set changed: " + directory)
    return records


def verify_bundle(bundle, output, repository=ROOT):
    identifier = bundle["id"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", identifier):
        raise ValueError("Invalid material bundle ID")
    if "upstreamInputLock" in bundle:
        relative = safe_path(bundle["upstreamInputLock"])
        input_path = fetcher.material_path(repository, relative)
        input_lock = json.loads(input_path.read_text(encoding="utf-8"))
        records = fetcher.fetch_all(input_lock, output / "upstream" / identifier)
        files = {record["path"]: record for record in records}
        if not files:
            raise ValueError("A reviewed input lock cannot be empty")
        return {
            "id": identifier,
            "upstreamInputLock": relative,
            "inputLockSHA256": sha256(input_path),
            "requiredMembersVerified": True,
            "verifiedMemberCount": len(files),
            "verifiedMembers": files,
            "externalSources": [],
        }
    url = urllib.parse.urlsplit(bundle["url"])
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ValueError("Material bundles require public HTTPS URLs")
    item = {"localPath": "bundles/" + identifier + ".tar.gz", "sourceURL": bundle["url"],
            "sha256": bundle["sha256"], "bytes": bundle["bytes"]}
    acquired = fetcher.acquire(item, output)
    required = {}
    for record in bundle["requiredMembers"]:
        name = safe_path(record["path"])
        if name in required or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"]):
            raise ValueError("Duplicate or invalid required material member: " + name)
        required[name] = record
    if not required:
        raise ValueError("A reviewed material bundle cannot have an empty required member list")
    manifest = safe_path(bundle["manifestPath"])
    seen, files = set(), {}
    with tarfile.open(output / item["localPath"], "r:*") as archive:
        for member in archive:
            name = safe_path(member.name)
            if name in seen:
                raise ValueError("Duplicate material archive member: " + name)
            seen.add(name)
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError("Material archive contains a link or non-file: " + name)
            observed = hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest()
            if name in required:
                expected = required[name]
                if expected["bytes"] != member.size or expected["sha256"] != observed:
                    raise ValueError("Required material hash or size mismatch: " + name)
            elif name != manifest:
                raise ValueError("Unreviewed file in material bundle: " + name)
            files[name] = {"sha256": observed, "bytes": member.size}
    missing = set(required) - set(files)
    if missing or manifest not in files:
        raise ValueError("Missing required material or manifest: " + repr(sorted(missing | ({manifest} - set(files)))))
    external_sources = []
    for source in bundle.get("externalSources", []):
        name = safe_path(source["filename"])
        if "/" in name:
            raise ValueError("External source must have a plain filename")
        item = {
            "localPath": f"external-sources/{identifier}/{name}",
            "sourceURL": source["url"],
            "sha256": source["sha256"],
            "bytes": source["bytes"],
        }
        external_sources.append({**source, "verifiedSHA256": fetcher.acquire(item, output)["sha256"]})
    return {"id": identifier, "url": bundle["url"], "sha256": acquired["digest"], "bytes": acquired["bytes"],
            "manifestPath": manifest, "manifestSHA256": files[manifest]["sha256"],
            "requiredMembersVerified": True, "verifiedMemberCount": len(files), "verifiedMembers": files,
            "externalSources": external_sources}


def require_bundles(identifiers, bundles):
    if not identifiers or any(identifier not in bundles for identifier in identifiers):
        raise ValueError("A component is missing its verified source/notice bundle")


def verify_go_binary(binary, lock, bundles):
    if binary.get("error") or not binary.get("buildInfo"):
        raise ValueError("Go build information could not be read: " + binary["path"])
    info = binary["buildInfo"]
    toolchains = [item for item in lock["goToolchains"]
                  if item["version"].removeprefix("go") == info["GoVersion"].removeprefix("go")]
    if not toolchains:
        raise ValueError("Unreviewed Go toolchain: " + info["GoVersion"])
    for toolchain in toolchains:
        require_bundles([toolchain["bundle"]], bundles)
    main = info.get("Main", {})
    main_records = [item for item in lock["mainModules"] if item["path"] == main.get("Path")
                    and ("version" not in item or item["version"] == main.get("Version"))]
    if not main_records:
        raise ValueError("Unreviewed Go main module: " + repr(main))
    for record in main_records:
        require_bundles([record["bundle"]], bundles)
        materials = record.get("materials", [])
        if not materials or any(safe_path(path) not in bundles[record["bundle"]]["verifiedMembers"] for path in materials):
            raise ValueError("Go main module lacks its verified source materials")
    dependencies = []
    for dependency in info.get("Deps") or []:
        effective = dependency.get("Replace") or dependency
        if dependency.get("Replace") and effective.get("Version") in {None, "", "(devel)"}:
            replacements = [item for item in lock["localReplacements"]
                            if item["path"] == dependency["Path"] and item["directory"] == effective["Path"]]
            if not replacements or not lock["buildInputs"]:
                raise ValueError("Unreviewed local Go replacement: " + repr(dependency))
            for replacement in replacements:
                require_bundles([replacement["bundle"]], bundles)
            dependencies.append({"path": dependency["Path"], "version": dependency.get("Version"),
                                 "localReplacement": effective["Path"]})
            continue
        matches = [item for item in lock["goModules"] if item["path"] == effective.get("Path")
                   and item["version"] == effective.get("Version") and item["h1"] == effective.get("Sum")]
        if not matches or not effective.get("Sum", "").startswith("h1:"):
            raise ValueError("Unreviewed Go dependency/version/h1: " + repr(effective))
        for record in matches:
            require_bundles([record["bundle"]], bundles)
        dependencies.append({"path": dependency["Path"], "effectivePath": effective["Path"],
                             "version": effective["Version"], "h1": effective["Sum"]})
    return {"path": binary["path"], "sha256": binary["sha256"], "toolchain": info["GoVersion"],
            "main": main, "dependencies": dependencies}


def restricted_database_policy(layer, lock):
    """The newly reviewed database may only occur in its proven whole layer."""
    restricted = []
    for file in layer["files"]:
        name = safe_path(file["path"])
        matches = [item for item in lock["approvedOsDatabases"]
                   if item["path"] == name and item["sha256"] == file.get("sha256")]
        if any("requiredLayerProof" in item for item in matches):
            if len(matches) != 1:
                raise ValueError("Ambiguous restricted OS database approval")
            restricted.append(matches[0])
    if len(restricted) > 1:
        raise ValueError("Multiple restricted OS databases in one layer")
    return restricted[0] if restricted else None


def reviewed_restricted_canonicals(policy):
    expected = policy["requiredLayerProof"]
    primary = expected["canonicalSHA256"]
    if "independentReviewedCanonicalAlternative" not in policy:
        return (primary,)
    other = policy["independentReviewedCanonicalAlternative"]
    # Exactly one alternative is supported, and only for the actual DB/V2
    # scope independently reproduced on the same official five base layers.
    if (policy.get("path") != "lib/apk/db/installed"
            or policy.get("sha256") != "524482f5e8484a0c6c1b2fd8c3b05ed3da62540487d123ce500528f050a91861"
            or policy.get("databaseBytes") != 31830
            or expected.get("kind") != apk_upgrade.V2
            or primary != "80b1f79ad1b28ddb7655e473b7102e7110a38ee64889bb71e3cbee0798e4ac73"
            or other != {"canonicalSHA256": "f8ea3cf496e2d8f35997842b8f45aa5118463975d6793808aaa229ea6eb6daaa",
                         "formalProjectionSHA256": "eb86f6535049abb9394d3aded12768f5d9131e7a55fed523177dfa4e25f3b344",
                         "independentLocalReceiptSHA256": "f000bf3a15051969ac7da93b944ac803ea419caf89cafd94c6ee50579497ddc5"}):
        raise ValueError("Unreviewed restricted whole-layer canonical alternative")
    return (primary, other["canonicalSHA256"])


def verify_restricted_apk_proof(policy, proof):
    expected = policy["requiredLayerProof"]
    if (not isinstance(proof, dict)
            or proof.get("canonicalSHA256") not in reviewed_restricted_canonicals(policy)
            or any(proof.get(key) != expected.get(key)
                   for key in ("memberCount", "transactionMtimeCount"))):
        raise ValueError("Restricted OS database lacks its exact whole-layer proof")
    if expected.get("kind") == apk_upgrade.V2:
        if (set(proof) != {"canonicalSHA256", "memberCount", "transactionMtimeCount",
                          "independentCanonicalAgreement", "logLineCount", "logHeaderIndices",
                          "layerDiffID", "baseDiffIDs"}
                or type(proof["memberCount"]) is not int
                or type(proof["transactionMtimeCount"]) is not int
                or proof["independentCanonicalAgreement"] is not True
                or type(proof["logLineCount"]) is not int
                or proof["logLineCount"] != expected["logLineCount"]
                or proof["logHeaderIndices"] != expected["logHeaderIndices"]
                or proof["baseDiffIDs"] != expected["baseDiffIDs"]
                or type(proof["layerDiffID"]) is not str
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", proof["layerDiffID"])):
            raise ValueError("Restricted OS database lacks its exact V2 dual proof")


def v2_base_ancestry(image, item, policy):
    expected = policy["baseDiffIDs"]
    index = item["index"]
    actual = image["rootfsDiffIds"]
    if (image["platform"] != "linux/amd64" or type(index) is not int or index != 5
            or type(expected) is not list or len(expected) != 5
            or not all(type(x) is str and re.fullmatch(r"sha256:[a-f0-9]{64}", x) for x in expected)
            or len(set(expected)) != 5
            or type(actual) is not list or len(actual) <= index
            or actual[:index] != expected or actual[index] != item["diffId"]):
        raise ValueError("Restricted V2 OS layer is not on its exact reviewed five base layers")
    return actual[:index]


def verify_v2_inventory(layer, restricted, proof):
    files = layer["files"]
    expected_elf = restricted["expectedElfFiles"]
    database = [item for item in files if safe_path(item["path"]) == restricted["path"]
                and item.get("sha256") == restricted["sha256"]]
    elf_rows = [item for item in files if item.get("elf") is True]
    if any(type(item.get("bytes")) is not int or item["bytes"] <= 0
           or type(item.get("sha256")) is not str
           or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"]) for item in elf_rows):
        raise ValueError("Restricted V2 OS layer actual ELF identity malformed")
    actual_elf = sorted(
        [{"path": safe_path(item["path"]), "bytes": item["bytes"], "sha256": item["sha256"]}
         for item in elf_rows], key=lambda x: x["path"])
    if (len(database) != 1 or type(database[0].get("bytes")) is not int
            or database[0]["bytes"] != restricted["databaseBytes"]
            or proof["layerDiffID"] != layer["diffId"]
            or type(expected_elf) is not list or len(expected_elf) != 22
            or not all(type(x) is dict and set(x) == {"path", "bytes", "sha256"}
                       and type(x["bytes"]) is int and x["bytes"] > 0
                       for x in expected_elf)
            or len({x["path"] for x in expected_elf}) != 22
            or actual_elf != expected_elf):
        raise ValueError("Restricted V2 OS layer database or actual ELF inventory differs")



PUBLIC_V2_REVIEW_DB_SHA256 = "524482f5e8484a0c6c1b2fd8c3b05ed3da62540487d123ce500528f050a91861"


def public_v2_review_context(restricted, image, env):
    if (restricted.get("sha256") != PUBLIC_V2_REVIEW_DB_SHA256
            or restricted.get("databaseBytes") != 31830
            or restricted["requiredLayerProof"].get("kind") != apk_upgrade.V2
            or image.get("repoTags") != ["ai-order-assistant-proxy:latest"]
            or image.get("platform") != "linux/amd64"
            or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != "WangJinyangX/AI-Order-Assistant"
            or env.get("GITHUB_JOB") != "scan" or env.get("RUNNER_OS") != "Linux"):
        return None
    source, run, attempt = (env.get("GITHUB_SHA", ""), env.get("GITHUB_RUN_ID", ""),
                            env.get("GITHUB_RUN_ATTEMPT", ""))
    if (not re.fullmatch(r"[a-f0-9]{40}", source)
            or not re.fullmatch(r"[1-9][0-9]{0,17}", run)
            or not re.fullmatch(r"[1-9][0-9]{0,8}", attempt)):
        return None
    return {"source": source, "run": int(run), "attempt": int(attempt)}


def public_v2_mismatch_review(restricted, image, item, inventory, proof, review, identity):
    """Safe evidence of a blocked actual canonical mismatch, never approval."""
    if identity is None:
        return None
    try:
        expected = restricted["requiredLayerProof"]
        expected_canonical, actual_canonical = expected["canonicalSHA256"], proof["canonicalSHA256"]
        if (actual_canonical in reviewed_restricted_canonicals(restricted)
                or any(not re.fullmatch(r"[a-f0-9]{64}", v) for v in
                       (actual_canonical, expected_canonical, item["sha256"]))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", image["imageId"])
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", item["diffId"])
                or proof["layerDiffID"] != item["diffId"]
                or item["index"] != 5 or proof["baseDiffIDs"] != expected["baseDiffIDs"]
                or proof["independentCanonicalAgreement"] is not True
                or any(proof[k] != expected[k] for k in ("memberCount", "transactionMtimeCount",
                                                       "logLineCount", "logHeaderIndices"))):
            return None
        # This is the original exact physical DB/ELF gate, not an inferred
        # role or a waiver from the canonical check.
        verify_v2_inventory(inventory, restricted, proof)
        if set(review) != {"knownPublicMemberFingerprints", "unprojectedMemberCount"}:
            return None
        rows = review["knownPublicMemberFingerprints"]
        allowed = {hashlib.sha256(name.encode("utf-8")).hexdigest()
                   for name in apk_upgrade.PUBLIC_REVIEW_MEMBER_PATHS}
        if (type(rows) is not list or len(rows) > len(allowed)
                or type(review["unprojectedMemberCount"]) is not int
                or review["unprojectedMemberCount"] != proof["memberCount"] - len(rows)):
            return None
        checked = {}
        ordinals = set()
        for row in rows:
            keys = {"ordinal", "publicPathSHA256", "kind", "normalizedHeaderSHA256",
                    "transactionMtimeNormalized"}
            if row.get("kind") == "regular":
                keys.add("publicContentSHA256")
            if (set(row) != keys or row["publicPathSHA256"] not in allowed
                    or row["publicPathSHA256"] in checked
                    or row["kind"] not in apk_upgrade.PUBLIC_REVIEW_MEMBER_TYPES.values()
                    or type(row["ordinal"]) is not int or not 0 <= row["ordinal"] < proof["memberCount"]
                    or row["ordinal"] in ordinals
                    or type(row["transactionMtimeNormalized"]) is not bool
                    or not re.fullmatch(r"[a-f0-9]{64}", row["normalizedHeaderSHA256"])
                    or ("publicContentSHA256" in row
                        and not re.fullmatch(r"[a-f0-9]{64}", row["publicContentSHA256"]))):
                return None
            checked[row["publicPathSHA256"]] = row
            ordinals.add(row["ordinal"])
        # The 22 bound ELF file content digests must also match the exact
        # verified physical inventory, not simply look like arbitrary hashes.
        for elf in restricted["expectedElfFiles"]:
            key = hashlib.sha256(elf["path"].encode("utf-8")).hexdigest()
            if key not in checked or checked[key].get("publicContentSHA256") != elf["sha256"]:
                return None
        return {"schema": "a1-public-ci-diagnostic-v1", "kind": "restricted-v2-canonical-mismatch",
                "identity": identity, "scope": "canonical-different-while-structure-db-elf-equal",
                "imageId": image["imageId"], "actualLayerDiffID": item["diffId"],
                "actualArchiveLayerSHA256": item["sha256"], "baseDiffIDs": proof["baseDiffIDs"],
                "expectedCanonicalSHA256": expected_canonical, "actualCanonicalSHA256": actual_canonical,
                "independentCanonicalAgreement": True, "memberCount": proof["memberCount"],
                "transactionMtimeCount": proof["transactionMtimeCount"], "logLineCount": proof["logLineCount"],
                "logHeaderIndices": proof["logHeaderIndices"], "actualDatabaseSHA256": restricted["sha256"],
                "actualDatabaseBytes": restricted["databaseBytes"], "actualVerifiedElfCount": 22,
                "knownPublicMemberFingerprints": rows, "unprojectedMemberCount": review["unprojectedMemberCount"],
                "promotionAllowed": False}
    except (KeyError, TypeError, ValueError, AttributeError, UnicodeError):
        # Do not emit unexpected values. The caller still runs the original
        # strict physical/canonical verification and raises its original error.
        return None


def verify_layer(layer, lock, bundles, restricted_proof=None):
    if layer["errors"]:
        raise ValueError("Unparsed Go binaries in distributed layer")
    go_records = [verify_go_binary(binary, lock, bundles) for binary in layer["goBinaries"]]
    go_paths = {safe_path(item["path"].lstrip("/")) for item in go_records}
    known_databases = {"lib/apk/db/installed", "var/lib/apk/db/installed", "var/lib/dpkg/status"}
    known_databases.update(item["path"] for item in lock["approvedOsDatabases"])
    databases = []
    approved_native = set(lock["approvedNativeElfSHA256"])
    restricted = restricted_database_policy(layer, lock)
    restricted_native = {}
    if restricted:
        verify_restricted_apk_proof(restricted, restricted_proof)
        if restricted["requiredLayerProof"].get("kind") == apk_upgrade.V2:
            verify_v2_inventory(layer, restricted, restricted_proof)
        restricted_native = restricted["restrictedNative"]
    for file in layer["files"]:
        name = safe_path(file["path"])
        if name in known_databases and file.get("sha256"):
            matches = [item for item in lock["approvedOsDatabases"] if item["path"] == name and item["sha256"] == file["sha256"]]
            if not matches:
                raise ValueError("Unreviewed OS package database: " + name + " " + file["sha256"])
            for item in matches:
                require_bundles(item["bundles"], bundles)
            databases.append({"path": name, "sha256": file["sha256"]})
        if (file.get("elf") and name not in go_paths and file["sha256"] not in approved_native
                and restricted_native.get(name) != file["sha256"]):
            raise ValueError("Unreviewed native ELF: " + name + " " + file["sha256"])
        if file.get("goBuildInfoDetected") and name not in go_paths:
            raise ValueError("Detected Go binary lacks verified build information: " + name)
    approvals = [item for item in lock["approvedLayers"] if item["diffId"] == layer["diffId"]]
    if approvals:
        for item in approvals:
            require_bundles(item["bundles"], bundles)
        approval = "exact-reviewed-layer"
    elif databases:
        approval = "reviewed-os-database-upgrade"
    else:
        allowed = {safe_path(name) for name in lock["compiledGoPaths"]}
        if not go_paths or not go_paths.issubset(allowed):
            raise ValueError("Unknown layer without an approved OS database or approved Go-copy contents")
        for file in layer["files"]:
            name = safe_path(file["path"])
            if file["type"] == tarfile.DIRTYPE.decode():
                continue
            if name not in go_paths or name not in allowed or not file.get("goBuildInfoDetected"):
                raise ValueError("Unreviewed file in new Go-copy layer: " + name)
        approval = "verified-go-copy-layer"
    result = {"diffId": layer["diffId"], "approval": approval, "osDatabases": databases, "goBinaries": go_records,
              "filesInspected": len(layer["files"])}
    if restricted:
        result["restrictedLayerProof"] = restricted_proof
    return result


def write_distribution_materials(lock, bundles, receipt, output, repository):
    notices = ["AI-Order-Assistant infrastructure distribution — original third-party notices\n\n"]
    notices.append((repository / "LICENSE").read_text(encoding="utf-8"))
    sources = []
    for item in lock["bundles"]:
        members = item.get("noticeMembers", [])
        if not members:
            raise ValueError("A distributed source bundle needs its original notice members")
        identifier = item["id"]
        verified = bundles[identifier]
        if "upstreamInputLock" in item:
            upstream = output / "upstream" / identifier
            for member in members:
                name = safe_path(member)
                if name not in verified["verifiedMembers"]:
                    raise ValueError("An original notice is absent from the verified inputs")
                body = (upstream / name).read_text(encoding="utf-8")
                notices.append("\n\nOriginal notice member: " + identifier + ":" + name + "\n\n" + body)
            input_lock = json.loads((repository / verified["upstreamInputLock"]).read_text(encoding="utf-8"))
            sources.append({
                "id": identifier,
                "upstreamInputLock": verified["upstreamInputLock"],
                "inputLockSHA256": verified["inputLockSHA256"],
                "files": input_lock["materials"],
                "noticeMembers": members,
            })
            continue
        with tarfile.open(output / "bundles" / (identifier + ".tar.gz"), "r:*") as archive:
            for member in members:
                name = safe_path(member)
                if name not in bundles[item["id"]]["verifiedMembers"]:
                    raise ValueError("An original notice is absent from the verified bundle")
                body = archive.extractfile(name).read()
                notices.append("\n\nOriginal notice member: " + item["id"] + ":" + name + "\n\n" + body.decode("utf-8"))
        source = {key: item[key] for key in ("id", "url", "sha256", "bytes", "noticeMembers")}
        if bundles[item["id"]]["externalSources"]:
            source["externalSources"] = bundles[item["id"]]["externalSources"]
        sources.append(source)
    (output / "NOTICES.txt").write_bytes("".join(notices).encode("utf-8"))
    inspector.write_json(output / "source-materials.json", {
        "schemaVersion": 1, "archiveSHA256": receipt["archiveSHA256"], "images": receipt["images"],
        "materials": sources, "allRequiredMaterialMembersReadAndVerified": True,
    })
    return {"noticesSHA256": sha256(output / "NOTICES.txt"), "sourceMaterialsSHA256": sha256(output / "source-materials.json")}


def verify_archive(archive_path, lock_path, output, repository=ROOT, write_notices=False):
    output.mkdir(parents=True, exist_ok=True)
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    inputs = verify_build_inputs(lock, repository)
    inspection = output / "inspection"
    inspection.mkdir(exist_ok=False)
    scratch = output / "scratch"
    scratch.mkdir(exist_ok=False)
    images, inventories, restricted_proofs = [], {}, {}
    with tarfile.open(archive_path, "r:*") as archive:
        seen = set()
        for member in archive.getmembers():
            name = safe_path(member.name)
            if name in seen or not (member.isfile() or member.isdir()):
                raise ValueError("Duplicate or linked Docker archive member: " + name)
            seen.add(name)
        manifests = json.load(archive.extractfile("manifest.json"))
        if not manifests:
            raise ValueError("No images in distribution archive")
        for entry in manifests:
            image = inspector.inspect_image(archive, entry, inspection, scratch)
            if not image["platform"].startswith("linux/"):
                raise ValueError("Only reviewed Linux infrastructure images are supported")
            for item in image["layers"]:
                inventory_path = inspection / item["inventoryPath"]
                inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
                policy = restricted_database_policy(inventory, lock)
                if policy:
                    config = json.load(archive.extractfile(entry["Config"]))
                    history = [record for record in config.get("history", [])
                               if not record.get("empty_layer")]
                    if len(history) != len(image["layers"]):
                        raise ValueError("Restricted OS layer lacks complete build history")
                    context = public_v2_review_context(policy, image, os.environ)
                    review = {} if context is not None else None
                    if review is not None:
                        proof = apk_upgrade.prove_layer(
                            scratch / (item["sha256"] + ".blob"),
                            history[item["index"]], policy["requiredLayerProof"], public_review=review,
                        )
                    else:
                        proof = apk_upgrade.prove_layer(
                            scratch / (item["sha256"] + ".blob"),
                            history[item["index"]], policy["requiredLayerProof"],
                        )
                    if policy["requiredLayerProof"].get("kind") == apk_upgrade.V2:
                        proof["baseDiffIDs"] = v2_base_ancestry(image, item, policy["requiredLayerProof"])
                    if review is not None:
                        observation = public_v2_mismatch_review(policy, image, item, inventory, proof, review, context)
                        if observation is not None:
                            print("A1 restricted V2 public review: " + json.dumps(
                                observation, sort_keys=True, separators=(",", ":")), flush=True)
                    verify_restricted_apk_proof(policy, proof)
                    restricted_proofs[item["diffId"]] = proof
                if item["diffId"] not in inventories:
                    inventories[item["diffId"]] = inventory_path
            images.append({"imageId": image["imageId"], "repoTags": image["repoTags"], "diffIds": image["rootfsDiffIds"]})
    # The actual candidate inventory remains available if an upstream source server
    # fails. No layer is approved and no success receipt is written until every
    # corresponding material and original notice has passed the existing gate.
    bundles = {}
    for item in lock["bundles"]:
        if item["id"] in bundles:
            raise ValueError("Duplicate material bundle ID")
        if "upstreamInputLock" in item and item["upstreamInputLock"] not in lock["buildInputs"]:
            raise ValueError("Source input lock is missing its reviewed content hash")
        bundles[item["id"]] = verify_bundle(item, output, repository)
    if not bundles:
        raise ValueError("No reviewed distribution material bundles")
    layers = {}
    for diff_id, path in inventories.items():
        inventory = json.loads(path.read_text(encoding="utf-8"))
        layers[diff_id] = verify_layer(inventory, lock, bundles, restricted_proofs.get(diff_id))
    receipt = {"verified": True, "archiveSHA256": sha256(archive_path), "archiveBytes": archive_path.stat().st_size,
               "lockSHA256": sha256(lock_path), "buildInputs": inputs,
               "buildInputDirectories": lock.get("buildInputDirectories", {}), "images": images,
               "layers": list(layers.values()), "bundles": [{key: value for key, value in item.items() if key != "verifiedMembers"} for item in bundles.values()],
               "inspectionScope": "Every file in every distributed layer, including overwritten and whiteout-hidden files",
               "startedContainers": False}
    if write_notices:
        receipt["accompanyingMaterials"] = write_distribution_materials(lock, bundles, receipt, output, repository)
    inspector.write_json(output / "verification.json", receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--write-notices", action="store_true", help="Write original notices and bound source URLs beside the verified archive")
    args = parser.parse_args()
    result = verify_archive(args.archive, args.lock, args.output.resolve(), args.repository.resolve(), args.write_notices)
    print(json.dumps({"verified": True, "images": len(result["images"]), "layers": len(result["layers"]), "archiveSHA256": result["archiveSHA256"]}))


if __name__ == "__main__":
    main()
