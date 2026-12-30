"""Strict content proof for the narrowly reviewed Caddy apk-upgrade layer.

Only the two reviewed generated payloads and the explicitly listed member
mtimes can vary with the build transaction. No raw account or log contents
are returned or written. Other bytes and header metadata are exact.
"""
import datetime as dt
import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

UTC = dt.timezone.utc
COMMAND = "RUN /bin/sh -c apk upgrade --no-cache # buildkit"
LOG_HEADERS = (
    (23, rb"Running `apk upgrade --no-cache` at "),
    (31, rb"Running `apk upgrade --no-cache --no-self-upgrade` at "),
)
LOG_TIME = rb"([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})"
MAX_TRANSACTION_SECONDS = 600
MAX_LAYER_BYTES = 100 * 1024 * 1024
MAX_GENERATED_BYTES = 32 * 1024
V2 = "caddy-alpine-apk-upgrade-v2"
INDEPENDENT_SOURCE_SHA = "39e0a08435519a356c950af2f76c3d51ce38398c74e620ade865c5f068c06cc3"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _reject():
    # Never expose dynamically read archive payloads.
    raise ValueError("Reviewed Caddy apk layer content or metadata differs")


def _log(data, end, expected_line_count=48):
    lines = data.splitlines(keepends=True)
    starts = []
    if len(lines) != expected_line_count:
        _reject()
    for i, prefix in LOG_HEADERS:
        pattern = re.escape(prefix) + LOG_TIME + rb"\n"
        match = re.fullmatch(pattern, lines[i])
        if not match:
            _reject()
        start = dt.datetime.strptime(match.group(1).decode("ascii"), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        starts.append(start)
        lines[i] = prefix + b"<transaction-time>\n"
    if not (starts[0] <= starts[1] <= end and (end - starts[0]).total_seconds() <= MAX_TRANSACTION_SECONDS):
        _reject()
    return b"".join(lines), starts[0]


def _shadow(data, first, end):
    lines = data.splitlines(keepends=True)
    matches = 0
    day_first = int(first.timestamp()) // 86400
    day_end = int(end.timestamp()) // 86400
    for i, line in enumerate(lines):
        if not line.startswith(b"klogd:"):
            continue
        fields = line.split(b":")
        if len(fields) != 9 or not re.fullmatch(rb"[0-9]+", fields[2]):
            _reject()
        if not day_first <= int(fields[2]) <= day_end:
            _reject()
        fields[2] = b"<transaction-day>"
        lines[i] = b":".join(fields)
        matches += 1
    if matches != 1:
        _reject()
    return b"".join(lines)


def _independent_layer_proof(data, history, expected_paths):
    # Load exactly the raw-header algorithm independently reviewed and used
    # on the actual R3 diagnostic. No module shadowing or bytecode lookup.
    path = Path(__file__).with_name("caddy_short_layer_secondary.py")
    if path.is_symlink() or not path.is_file():
        _reject()
    source = path.read_bytes()
    if _sha(source) != INDEPENDENT_SOURCE_SHA:
        _reject()
    module = {"__name__": "reviewed_caddy_raw_header_proof"}
    exec(compile(source, str(path), "exec"), module)
    return module["canonical_independent"](data, history, tuple(expected_paths))



# Exact public package-path candidates from the independently reviewed R3
# contract, limited to bin/sbin/lib/usr outside generated APK databases.
# No etc account/config, logs, or dynamically discovered paths are exported.
PUBLIC_REVIEW_MEMBER_PATHS = frozenset((
    "bin",
    "bin/busybox",
    "bin/sh",
    "lib",
    "lib/ld-musl-x86_64.so.1",
    "lib/libc.musl-x86_64.so.1",
    "sbin",
    "sbin/apk",
    "sbin/ldconfig",
    "usr",
    "usr/bin",
    "usr/bin/curl",
    "usr/bin/getconf",
    "usr/bin/getent",
    "usr/bin/iconv",
    "usr/bin/ldd",
    "usr/bin/ssl_client",
    "usr/lib",
    "usr/lib/engines-3",
    "usr/lib/engines-3/afalg.so",
    "usr/lib/engines-3/capi.so",
    "usr/lib/engines-3/loader_attic.so",
    "usr/lib/engines-3/padlock.so",
    "usr/lib/libapk.so.3.0.0",
    "usr/lib/libbrotlicommon.so.1",
    "usr/lib/libbrotlicommon.so.1.2.1",
    "usr/lib/libbrotlidec.so.1",
    "usr/lib/libbrotlidec.so.1.2.1",
    "usr/lib/libbrotlienc.so.1",
    "usr/lib/libbrotlienc.so.1.2.1",
    "usr/lib/libcrypto.so.3",
    "usr/lib/libcurl.so.4",
    "usr/lib/libcurl.so.4.8.0",
    "usr/lib/libssl.so.3",
    "usr/lib/libz.so.1",
    "usr/lib/libz.so.1.4",
    "usr/lib/libzstd.so.1",
    "usr/lib/libzstd.so.1.6.0",
    "usr/lib/ossl-modules",
    "usr/lib/ossl-modules/legacy.so",
    "usr/share",
    "usr/share/udhcpc",
))

PUBLIC_REVIEW_MEMBER_TYPES = {"0": "regular", "\x00": "regular", "1": "hardlink",
                              "2": "symlink", "5": "directory"}


def public_member_fingerprints(records, transaction_paths):
    result = []
    for index, row in enumerate(records):
        name = row["name"]
        kind = PUBLIC_REVIEW_MEMBER_TYPES.get(row["type"])
        if name not in PUBLIC_REVIEW_MEMBER_PATHS or kind is None:
            continue
        item = {"ordinal": index, "publicPathSHA256": _sha(name.encode("utf-8")),
                "kind": kind, "normalizedHeaderSHA256": row["headerSHA256"],
                "transactionMtimeNormalized": name in transaction_paths}
        if kind == "regular":
            item["publicContentSHA256"] = row["digest"]
        result.append(item)
    return {"knownPublicMemberFingerprints": result,
            "unprojectedMemberCount": len(records) - len(result)}


def prove_layer(blob, history, policy, *, public_review=None):
    """Bind every distributed member and the allowed generated fields."""
    if history.get("created_by") != COMMAND or history.get("empty_layer"):
        _reject()
    try:
        end = dt.datetime.fromisoformat(history["created"].replace("Z", "+00:00"))
    except (AttributeError, KeyError, ValueError):
        _reject()
    if end.utcoffset() != dt.timedelta(0):
        _reject()
    kind = policy.get("kind")
    if kind not in ("caddy-alpine-apk-upgrade-v1", V2):
        _reject()
    v2 = kind == V2
    if v2:
        if (set(policy) != {"kind", "memberCount", "transactionMtimePaths",
                            "canonicalSHA256", "transactionMtimeCount",
                            "logLineCount", "logHeaderIndices", "baseDiffIDs"}
                or type(policy["memberCount"]) is not int or not 0 < policy["memberCount"] <= MAX_LAYER_BYTES // 512
                or type(policy["transactionMtimeCount"]) is not int
                or type(policy["transactionMtimePaths"]) is not list
                or not all(type(x) is str for x in policy["transactionMtimePaths"])
                or policy["transactionMtimeCount"] != len(policy["transactionMtimePaths"])
                or type(policy["logLineCount"]) is not int or policy["logLineCount"] != 50
                or policy["logHeaderIndices"] != [23, 31]
                or type(policy["canonicalSHA256"]) is not str
                or not re.fullmatch(r"[a-f0-9]{64}", policy["canonicalSHA256"])
                or type(policy["baseDiffIDs"]) is not list or len(policy["baseDiffIDs"]) != 5
                or not all(type(x) is str and re.fullmatch(r"sha256:[a-f0-9]{64}", x)
                           for x in policy["baseDiffIDs"])
                or len(set(policy["baseDiffIDs"])) != 5):
            _reject()
    expected_paths = policy["transactionMtimePaths"]
    variable_paths = set(expected_paths)
    if len(variable_paths) != len(expected_paths) or not variable_paths:
        _reject()
    with blob.open("rb") as source:
        magic = source.read(2)
        source.seek(0)
        if magic == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=source) as decompressed:
                data = decompressed.read(MAX_LAYER_BYTES + 1)
        else:
            data = source.read(MAX_LAYER_BYTES + 1)
    if len(data) > MAX_LAYER_BYTES or len(data) % 512:
        _reject()
    records = []
    generated = {}
    position = 0
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            name = member.name
            # The approved layer has only ordinary headers. Hidden/extra
            # extended headers, names, members or nonzero trailer are refused.
            if (name in seen or member.pax_headers or archive.pax_headers
                    or (member.offset, member.offset_data) != (position, position + 512)):
                _reject()
            seen.add(name)
            position = member.offset_data + (member.size + 511) // 512 * 512
            if position > len(data):
                _reject()
            if any(data[member.offset_data + member.size:position]):
                _reject()
            header = bytearray(data[member.offset:member.offset_data])
            if name in variable_paths:
                # Only mtime and its checksum can change; all other raw
                # header bytes are still compared, including unused areas.
                header[136:156] = bytes(20)
            row = {"headerSHA256": _sha(header), "name": name, "type": member.type.decode("ascii"), "mode": member.mode,
                   "uid": member.uid, "gid": member.gid, "uname": member.uname, "gname": member.gname,
                   "link": member.linkname, "devmajor": member.devmajor, "devminor": member.devminor,
                   "mtime": member.mtime, "size": member.size}
            if name in ("etc/shadow", "var/log/apk.log"):
                if not member.isfile() or member.size > MAX_GENERATED_BYTES:
                    _reject()
                generated[name] = archive.extractfile(member).read()
            elif member.isfile():
                row["digest"] = _sha(archive.extractfile(member).read())
            records.append(row)
    if len(data) - position < 1024 or any(data[position:]):
        _reject()
    if len(records) != policy["memberCount"] or not variable_paths.issubset(seen) or set(generated) != {"etc/shadow", "var/log/apk.log"}:
        _reject()
    normalized_log, first = _log(generated["var/log/apk.log"], end, policy["logLineCount"] if v2 else 48)
    normalized = {"var/log/apk.log": normalized_log, "etc/shadow": _shadow(generated["etc/shadow"], first, end)}
    for row in records:
        name = row["name"]
        if v2 and name not in variable_paths and first.timestamp() <= row["mtime"] <= end.timestamp():
            _reject()
        if name in variable_paths:
            if not first.timestamp() <= row["mtime"] <= end.timestamp():
                _reject()
            row["mtime"] = "<transaction-time>"
        if name in normalized:
            payload = normalized[name]
            row["size"] = len(payload)
            row["digest"] = _sha(payload)
    canonical = _sha(json.dumps(records, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    proof = {"canonicalSHA256": canonical, "memberCount": len(records), "transactionMtimeCount": len(variable_paths)}
    if v2:
        try:
            other = _independent_layer_proof(data, history, expected_paths)
        except Exception:
            _reject()
        if (type(other) is not dict or set(other) != {"canonicalSHA256", "memberCount",
                "transactionMtimeCount", "transactionMtimeFlags", "logLineCount",
                "logHeaderIndices", "layerDiffID"}
                or any(other[k] != v for k, v in proof.items())
                or type(other["memberCount"]) is not int
                or type(other["transactionMtimeCount"]) is not int
                or type(other["transactionMtimeFlags"]) is not list
                or len(other["transactionMtimeFlags"]) != len(expected_paths)
                or any(flag is not True for flag in other["transactionMtimeFlags"])
                or type(other["logLineCount"]) is not int
                or other["logLineCount"] != policy["logLineCount"]
                or other["logHeaderIndices"] != policy["logHeaderIndices"]
                or other["layerDiffID"] != "sha256:" + _sha(data)):
            _reject()
        proof.update(independentCanonicalAgreement=True, logLineCount=other["logLineCount"],
                     logHeaderIndices=other["logHeaderIndices"], layerDiffID=other["layerDiffID"])
        if public_review is not None:
            # Optional diagnostic only. It cannot change the proof or the
            # subsequent strict policy comparison, including on any failure.
            try:
                public_review.update(public_member_fingerprints(records, variable_paths))
            except (KeyError, TypeError, ValueError, UnicodeError):
                public_review.clear()
    return proof
