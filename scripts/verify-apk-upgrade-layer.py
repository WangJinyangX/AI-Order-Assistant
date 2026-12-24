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


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _reject():
    # Never expose dynamically read archive payloads.
    raise ValueError("Reviewed Caddy apk layer content or metadata differs")


def _log(data, end):
    lines = data.splitlines(keepends=True)
    starts = []
    if len(lines) != 48:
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


def prove_layer(blob, history, policy):
    """Bind every distributed member and the allowed generated fields."""
    if history.get("created_by") != COMMAND or history.get("empty_layer"):
        _reject()
    try:
        end = dt.datetime.fromisoformat(history["created"].replace("Z", "+00:00"))
    except (AttributeError, KeyError, ValueError):
        _reject()
    if end.utcoffset() != dt.timedelta(0):
        _reject()
    if policy.get("kind") != "caddy-alpine-apk-upgrade-v1":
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
    normalized_log, first = _log(generated["var/log/apk.log"], end)
    normalized = {"var/log/apk.log": normalized_log, "etc/shadow": _shadow(generated["etc/shadow"], first, end)}
    for row in records:
        name = row["name"]
        if name in variable_paths:
            if not first.timestamp() <= row["mtime"] <= end.timestamp():
                _reject()
            row["mtime"] = "<transaction-time>"
        if name in normalized:
            payload = normalized[name]
            row["size"] = len(payload)
            row["digest"] = _sha(payload)
    canonical = _sha(json.dumps(records, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return {"canonicalSHA256": canonical, "memberCount": len(records), "transactionMtimeCount": len(variable_paths)}
