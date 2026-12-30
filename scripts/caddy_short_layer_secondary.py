"""Independent, non-extracting proof of a narrowly reviewed Caddy layer.

Input is the actual uncompressed tar byte string, not its first-party parser's
records. No archive is extracted; no filename, account data, or log text is
returned. Invalid or unrecognized encodings fail closed.
"""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

_LIMIT = 100 * 1024 * 1024
_SMALL = 32 * 1024
_BLOCK = 512
_UTC = timezone.utc
_EPOCH = datetime(1970, 1, 1, tzinfo=_UTC)
_COMMAND = "RUN /bin/sh -c apk upgrade --no-cache # buildkit"
_FAILURE = "Independent Caddy layer proof rejected"
_LOG_NAMES = (b"Running `apk upgrade --no-cache` at ",
              b"Running `apk upgrade --no-cache --no-self-upgrade` at ")
_CLOCK = re.compile(rb"([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})")
_EPOCH_DECIMAL = re.compile(rb"[0-9]{1,20}")
_CREATED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)")
_OCTAL = re.compile(rb"[0-7]+")


# The public diagnostic has a finite vocabulary. Neither exception text nor
# archive-derived names, indexes, account data, timestamps, or log bytes
# enter this report. Some categories are shared with the primary verifier;
# this verifier does not add a rejection predicate solely to emit one.
_DIAGNOSTIC_CATEGORIES = frozenset((
    "input", "header", "duplicate", "type", "member-path",
    "path-dot-prefix", "path-absolute-or-parent", "link", "padding",
    "trailer", "history", "log-shape", "log-time", "shadow-shape",
    "shadow-day", "transaction-mtime-unknown", "transaction-mtime-empty",
    "tar-format", "normalization", "unclassified",
))


class LayerCanonicalFailure(ValueError):
    def __init__(self, code):
        super().__init__(_FAILURE)
        self.code = code if code in _DIAGNOSTIC_CATEGORIES else "unclassified"


def _need(condition, code):
    if not condition:
        raise LayerCanonicalFailure(code)


def _digest(data):
    return sha256(data).hexdigest()


def _cstring(field, code="header"):
    first, sep, rest = field.partition(b"\x00")
    _need(not sep or not any(rest), code)
    try:
        result = first.decode("utf-8", "strict")
    except UnicodeError:
        raise LayerCanonicalFailure(code) from None
    _need(not any(ord(c) < 32 or ord(c) == 127 for c in result), code)
    return result


def _number(field):
    # POSIX octal only, not GNU base-256, negative, or ambiguous encodings.
    # NUL/space may pad a field, but nothing nonblank may follow a NUL.
    first, sep, rest = field.partition(b"\x00")
    _need(not sep or all(c in (0, 32) for c in rest), "header")
    digits = first.strip(b" ")
    if not digits:
        _need(all(c in (0, 32) for c in field), "header")
        return 0
    _need(_OCTAL.fullmatch(digits) is not None, "header")
    return int(digits, 8)


def _entry_path(path):
    _need(isinstance(path, str) and path, "member-path")
    _need(not path.startswith("/") and ".." not in path.split("/"),
          "path-absolute-or-parent")
    _need(path != "." and not path.startswith("./"), "path-dot-prefix")
    _need("\\" not in path
          and not any(ord(c) < 32 or ord(c) == 127 for c in path)
          and all(part not in ("", ".", "..") for part in path.split("/")),
          "member-path")
    return path

def _link_path(name, target, kind):
    # Validate the target spelling and its lexical containment in the image.
    # We do not access, resolve, or create the target on the host.
    _need(target and "\\" not in target
          and not any(ord(c) < 32 or ord(c) == 127 for c in target), "link")
    if kind == "1":
        # POSIX hard-link member name is relative to the archive root.
        _need(not target.startswith("/"), "link")
        parts = target.split("/")
        if parts and parts[0] == ".":
            parts = parts[1:]
        _need(parts and all(p not in ("", ".", "..") for p in parts), "link")
        return
    _need(kind == "2", "link")
    if target.startswith("/"):
        stack = []
        parts = target[1:].split("/")
        if parts == [""]:
            return
    else:
        stack = name.split("/")[:-1]
        parts = target.split("/")
    _need(all(part for part in parts), "link")
    for part in parts:
        if part == ".":
            continue
        if part == "..":
            _need(bool(stack), "link")
            stack.pop()
        else:
            stack.append(part)


def _header(block):
    _need(type(block) is bytes and len(block) == _BLOCK, "header")
    _need(_number(block[148:156]) ==
          sum(block[:148]) + (32 * 8) + sum(block[156:]), "header")
    stamp = block[257:265]
    if stamp == b"ustar\x0000":
        prefix = _cstring(block[345:500], "member-path")
        _need(not any(block[500:512]), "header")
    elif stamp == b"ustar  \x00":
        # Plain GNU header only; no sparse extents, metadata continuation,
        # long-name/long-link or GNU extension fields are accepted.
        _need(not any(block[345:512]), "tar-format")
        prefix = ""
    else:
        _need(False, "tar-format")
    name = _cstring(block[0:100], "member-path")
    try:
        kind = block[156:157].decode("ascii", "strict")
    except UnicodeError:
        raise LayerCanonicalFailure("type") from None
    if kind == "\x00" and name.endswith("/"):
        kind = "5"  # The ordinary pre-USTAR directory convention.
    if kind == "5" and name.endswith("/"):
        name = name[:-1]
    if prefix:
        name = prefix + "/" + name
    _entry_path(name)
    _need(kind in ("0", "\x00", "5", "1", "2", "3"), "type")
    link = _cstring(block[157:257], "link")
    size = _number(block[124:136])
    mode = _number(block[100:108])
    uid = _number(block[108:116])
    gid = _number(block[116:124])
    mtime = _number(block[136:148])
    major = _number(block[329:337])
    minor = _number(block[337:345])
    _need(0 <= mode <= 0o7777 and 0 <= size <= _LIMIT, "header")
    _need(major == minor == 0, "type")
    if kind in ("1", "2"):
        _link_path(name, link, kind)
    else:
        _need(not link, "link")
    if kind not in ("0", "\x00"):
        _need(size == 0, "type")
    if kind == "3":
        base = name.rsplit("/", 1)[-1]
        _need(base.startswith(".wh.") and len(base) > 4, "type")
    return {"name": name, "type": kind, "mode": mode, "uid": uid, "gid": gid,
            "uname": _cstring(block[265:297]), "gname": _cstring(block[297:329]),
            "link": link, "devmajor": major, "devminor": minor, "mtime": mtime,
            "size": size}


def _end_time(history):
    _need(type(history) is dict and history.get("created_by") == _COMMAND
          and not history.get("empty_layer", False), "history")
    stamp = history.get("created")
    _need(isinstance(stamp, str) and _CREATED.fullmatch(stamp) is not None,
          "history")
    try:
        result = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        raise LayerCanonicalFailure("history") from None
    _need(result.utcoffset() is not None and result.utcoffset().total_seconds() == 0,
          "history")
    return result


def _log_bytes(data, end):
    _need(len(data) <= _SMALL, "log-shape")
    lines = data.splitlines(keepends=True)
    _need(0 < len(lines) <= 256, "log-shape")
    positions = [None, None]
    starts = [None, None]
    for index, line in enumerate(lines):
        for kind, token in enumerate(_LOG_NAMES):
            if not line.startswith(token):
                continue
            _need(positions[kind] is None, "log-shape")
            tail = line[len(token):]
            _need(tail.endswith(b"\n") and _CLOCK.fullmatch(tail[:-1]) is not None,
                  "log-shape")
            try:
                starts[kind] = datetime.strptime(tail[:-1].decode("ascii"),
                                                 "%Y-%m-%d %H:%M:%S").replace(tzinfo=_UTC)
            except (ValueError, OverflowError):
                raise LayerCanonicalFailure("log-time") from None
            positions[kind] = index
            lines[index] = token + b"<transaction-time>\n"
    _need(all(p is not None for p in positions) and positions[0] < positions[1], "log-shape")
    _need(starts[0] <= starts[1] <= end and (end - starts[0]).total_seconds() <= 600, "log-time")
    return b"".join(lines), starts[0], len(lines), positions


def _shadow_bytes(data, first, end):
    _need(len(data) <= _SMALL, "shadow-shape")
    lines = data.splitlines(keepends=True)
    seen = 0
    first_day = (first - _EPOCH).days
    last_day = (end - _EPOCH).days
    for index, line in enumerate(lines):
        if not line.startswith(b"klogd:"):
            continue
        fields = line.split(b":")
        _need(len(fields) == 9 and _EPOCH_DECIMAL.fullmatch(fields[2]) is not None, "shadow-shape")
        _need(first_day <= int(fields[2]) <= last_day, "shadow-day")
        seen += 1
        _need(seen == 1, "shadow-shape")
        fields[2] = b"<transaction-day>"
        lines[index] = b":".join(fields)
    _need(seen == 1, "shadow-shape")
    return b"".join(lines)


def _proof(data, history, allowed_paths):
    _need(type(data) is bytes and len(data) <= _LIMIT, "input")
    _need(2 * _BLOCK <= len(data) and len(data) % _BLOCK == 0, "trailer")
    _need(type(allowed_paths) is tuple and len(allowed_paths) <= 200000, "input")
    allowed = {_entry_path(x) for x in allowed_paths}
    _need(len(allowed) == len(allowed_paths), "input")
    end = _end_time(history)
    # Keep the raw header, not reconstructed header metadata. The primary's
    # only approved normalization is the exact mtime+checksum byte slice.
    seen = set()
    records = []
    raw_headers = []
    generated = {}
    cursor = 0
    while cursor + _BLOCK <= len(data):
        header = data[cursor:cursor + _BLOCK]
        if not any(header):
            break
        row = _header(header)
        name = row["name"]
        _need(name not in seen, "duplicate")
        seen.add(name)
        start = cursor + _BLOCK
        stop = start + row["size"]
        padded_stop = start + ((row["size"] + _BLOCK - 1) // _BLOCK) * _BLOCK
        _need(stop <= padded_stop <= len(data), "trailer")
        _need(not any(memoryview(data)[stop:padded_stop]), "padding")
        regular = row["type"] in ("0", "\x00")
        if name in ("var/log/apk.log", "etc/shadow"):
            _need(regular, "type")
            _need(row["size"] <= _SMALL,
                  "log-shape" if name == "var/log/apk.log" else "shadow-shape")
            generated[name] = data[start:stop]
        elif regular:
            row["digest"] = _digest(memoryview(data)[start:stop])
        raw_headers.append(header)
        records.append(row)
        cursor = padded_stop
    _need(len(records)>0 and len(data)-cursor >= 2*_BLOCK
          and not any(memoryview(data)[cursor:]), "trailer")
    _need("var/log/apk.log" in generated, "log-shape")
    _need("etc/shadow" in generated, "shadow-shape")
    log, first, line_count, indices = _log_bytes(generated["var/log/apk.log"], end)
    shadow = _shadow_bytes(generated["etc/shadow"], first, end)
    normalized = {"var/log/apk.log": log, "etc/shadow": shadow}
    first_epoch = (first - _EPOCH).total_seconds()
    end_epoch = (end - _EPOCH).total_seconds()
    changed = set()
    for row, header in zip(records, raw_headers, strict=True):
        name = row["name"]
        if first_epoch <= row["mtime"] <= end_epoch:
            _need(name in allowed, "transaction-mtime-unknown")
            changed.add(name)
            row["mtime"] = "<transaction-time>"
            canonical_header = bytearray(header)
            canonical_header[136:156] = bytes(20)
            row["headerSHA256"] = _digest(canonical_header)
        else:
            row["headerSHA256"] = _digest(header)
        if name in normalized:
            original_header_bound_payload = normalized[name]
            row["size"] = len(original_header_bound_payload)
            row["digest"] = _digest(original_header_bound_payload)
    try:
        canonical = json.dumps(records, ensure_ascii=True, sort_keys=True,
                               separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, OverflowError):
        raise LayerCanonicalFailure("normalization") from None
    return {"canonicalSHA256": _digest(canonical),
            "memberCount": len(records),
            "transactionMtimeCount": len(changed),
            "transactionMtimeFlags": [name in changed for name in allowed_paths],
            "logLineCount": line_count, "logHeaderIndices": indices,
            "layerDiffID": "sha256:" + _digest(data)}


def canonical_independent_diagnostic(
    data: bytes, history: dict, allowed_paths: tuple[str, ...]
) -> tuple[dict | None, dict]:
    """Return the same proof, or one fixed, non-sensitive failure category.

    No failure carries input values, even if the underlying exception does.
    Unexpected errors fail closed with the separate unclassified category.
    """
    try:
        proof = _proof(data, history, allowed_paths)
    except LayerCanonicalFailure as failure:
        code = failure.code
        if code not in _DIAGNOSTIC_CATEGORIES:
            code = "unclassified"
        return None, {"status": "failed", "category": code}
    except Exception:
        return None, {"status": "failed", "category": "unclassified"}
    return proof, {"status": "passed", "category": "none"}


def canonical_independent(data: bytes, history: dict, allowed_paths: tuple[str, ...]) -> dict:
    """Preserve the original success and fixed ValueError interface."""
    proof, report = canonical_independent_diagnostic(data, history, allowed_paths)
    if report["status"] != "passed":
        raise ValueError(_FAILURE) from None
    return proof
