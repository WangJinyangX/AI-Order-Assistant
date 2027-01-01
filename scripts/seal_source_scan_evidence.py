"""Seal raw release reviews on CI; unpack only explicitly verified owner evidence under .local.

Uses OpenSSL CMS and this project's public recipient. No private material is
provided to GitHub. The Windows owner key stays DPAPI-wrapped under .local.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import zipfile

from build_stage_evidence import ROOT, checked

CERT = ROOT/"scripts/audit-recipient.pem"
PRIVATE = ROOT/".local/integration-secrets/dot7-audit.dpapi"
ENCRYPTED_KEY = ROOT/".local/integration-secrets/dot7-recipient-key.pem"
SCOPES = {"build":(".local/stage-build",".local/stage-scan","security-reports"),
          "test":(".local/test-stage-scan","load/results/test-images-at-create.jsonl","load/results/mysql-fixture-candidate.json","load/results/mysql-fixture-build-identity.json","load/results/mysql-fixture-archive-identity.json","load/results/mysql-fixture-prepare-status.json","load/results/mysql-fixture-final.json","load/results/mysql-fixture-suites.json","load/results/mysql-fixture-deployment.json","load/results/cart-ack-loss.json","load/results/cart-ack-services.json","load/results/python-installed.json","load/results/python-installer-inputs.json","load/results/maven-test-realm.txt")}
FILES = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,150}\.(?:json|jsonl|txt)")
MAX_FILE, MAX_SUM = 256 << 20, 2 << 30


def sha(data):
    return hashlib.sha256(data).hexdigest()


def filehash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_ids(commit, run_id, attempt):
    checked(re.fullmatch(r"[a-f0-9]{40}",commit) and re.fullmatch(r"[1-9][0-9]{0,20}",run_id)
            and re.fullmatch(r"[1-9][0-9]{0,5}",attempt),"invalid build identity")


def allowed(kind, name):
    p = Path(name)
    return not p.is_absolute() and not set(p.parts) & {"", ".", ".."} and bool(FILES.fullmatch(p.name)) and (
        name in SCOPES[kind] or p.parent.as_posix() in SCOPES[kind])


def source_files(kind):
    items = {}
    for entry in SCOPES[kind]:
        local = ROOT/entry
        paths = sorted(local.iterdir()) if local.is_dir() else ([local] if local.is_file() else [])
        for p in paths:
            name = p.relative_to(ROOT).as_posix()
            if not p.is_file() or not allowed(kind,name):
                continue
            checked(p.resolve() == p.absolute() and not p.is_symlink(), "unsafe evidence input")
            length = p.stat().st_size
            checked(0 < length <= MAX_FILE, "unexpected evidence size")
            items[name] = (p, length, filehash(p))
    checked(items and sum(r[1] for r in items.values()) <= MAX_SUM, "missing or oversize evidence")
    return items


def openssl(*arguments, stdin=None):
    r = subprocess.run(["openssl",*map(str,arguments)], input=stdin, capture_output=True, timeout=600,
                       stdin=subprocess.DEVNULL if stdin is None else None)
    checked(r.returncode == 0,"OpenSSL operation failed; no raw material logged")
    return r.stdout


def public_recipient_sha():
    return sha(openssl("x509","-in",CERT,"-outform","DER"))


def dpapi(data, *, protect):
    checked(os.name == "nt","the reviewer key is protected by this Windows account")
    method = "Protect" if protect else "Unprotect"
    program = ("$ErrorActionPreference='Stop';$m=[IO.MemoryStream]::new();[Console]::OpenStandardInput().CopyTo($m);"
               "$b=[Security.Cryptography.ProtectedData]::"+method+"($m.ToArray(),$null,"
               "[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::OpenStandardOutput().Write($b,0,$b.Length)")
    p = subprocess.run(["pwsh","-NoLogo","-NoProfile","-NonInteractive","-Command",program],input=data,
                       capture_output=True,timeout=30)
    checked(p.returncode == 0 and p.stdout, "owner's Windows key store unavailable")
    return p.stdout


def init_recipient():
    checked(not PRIVATE.exists() and not ENCRYPTED_KEY.exists() and not CERT.exists() and PRIVATE.parent.is_dir(),
            "do not replace an owner recipient")
    password = secrets.token_urlsafe(60).encode("ascii")+b"\n"
    key = openssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072",
                  "-aes-256-cbc","-pass","stdin",stdin=password)
    checked(key.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"),"clear keys are not stored")
    # OpenSSL for Windows cannot read '-key -'. Only encrypted PKCS#8 leaves memory.
    with tempfile.TemporaryDirectory(dir=PRIVATE.parent) as tmp:
        cfg=Path(tmp)/"recipient.cnf"
        cfg.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=AI-Order-Assistant release audit\n",encoding="ascii")
        keyfile=Path(tmp)/"encrypted.pem"
        keyfile.write_bytes(key)
        cert = openssl("req","-config",cfg,"-new","-x509","-sha256","-days","730",
                       "-addext","keyUsage=critical,keyEncipherment","-key",keyfile,"-passin","stdin",stdin=password)
    wrapped = dpapi(password,protect=True)
    checked(dpapi(wrapped,protect=False) == password and b"BEGIN CERTIFICATE" in cert, "cannot recover new recipient")
    with ENCRYPTED_KEY.open("xb") as f:
        f.write(key)
    with PRIVATE.open("xb") as f:
        f.write(wrapped)
    with CERT.open("xb") as f:
        f.write(cert)
    return {"publicCertificateSHA256":public_recipient_sha(),"localOwnerRecoveryVerified":True}


def seal(kind, commit, run_id, attempt):
    check_ids(commit,run_id,attempt)
    checked(kind in SCOPES and CERT.is_file(), "missing audit scope or public recipient")
    items = source_files(kind)
    meta = {"format":1,"kind":kind,"source":commit,"runId":run_id,"attempt":attempt}
    # Only the encrypted bundle includes the names and raw originals.
    manifest = meta | {"files":{k:{"bytes":r[1],"sha256":r[2]} for k,r in items.items()}}
    path = ROOT/".local/sealed-audit"/kind
    path.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="owner-only-audit-",dir=path.parent) as temporary:
        archive = Path(temporary)/"reports.zip"
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=3) as z:
            for name,(p,_,_) in items.items():
                z.write(p,name)
            z.writestr("manifest.json",json.dumps(manifest,sort_keys=True))
        out = path/"reports.cms"
        openssl("cms","-encrypt","-binary","-aes-256-gcm","-in",archive,"-outform","DER","-out",out,
                "-recip",CERT,"-keyopt","rsa_padding_mode:oaep")
    projection = meta | {"reports":len(items),"originalBytes":sum(r[1] for r in items.values()),
                         "sealedBytes":out.stat().st_size,"sealedSHA256":filehash(out),
                         "recipientSHA256":public_recipient_sha(),"recordedUTC":datetime.now(timezone.utc).isoformat()}
    (path/"receipt.json").write_text(json.dumps(projection,indent=2)+"\n",encoding="utf-8")
    return projection


def verify_private(bundle, kind, commit, run_id, attempt, destination):
    check_ids(commit,run_id,attempt)
    local = (ROOT/".local").resolve()
    bundle, destination = bundle.resolve(), destination.resolve()
    checked(bundle.is_relative_to(local) and destination.is_relative_to(local) and not destination.exists()
            and destination.parent.is_dir(), "open only a new isolated local evidence directory")
    receipt = json.loads((bundle/"receipt.json").read_bytes())
    sealed = bundle/"reports.cms"
    expected = {"format":1,"kind":kind,"source":commit,"runId":run_id,"attempt":attempt}
    checked(all(receipt.get(k)==v for k,v in expected.items()) and receipt["sealedSHA256"]==filehash(sealed)
            and receipt["recipientSHA256"]==public_recipient_sha(),"incorrect sealed object or candidate")
    password = dpapi(PRIVATE.read_bytes(), protect=False)
    with tempfile.TemporaryDirectory(prefix="owner-audit-open-",dir=destination.parent) as temporary:
        tmp = Path(temporary)
        archive = tmp/"reports.zip"
        openssl("cms","-decrypt","-binary","-inform","DER","-in",sealed,"-recip",CERT,"-inkey",ENCRYPTED_KEY,
                "-passin","stdin","-out",archive,stdin=password)
        del password
        with zipfile.ZipFile(archive,"r") as z:
            infos = z.infolist()
            members = {i.filename:i for i in infos}
            checked(len(members)==len(infos) and "manifest.json" in members and len(infos)<=1000 and
                    members["manifest.json"].file_size<(2<<20) and all(i.file_size<=MAX_FILE for i in infos)
                    and sum(i.file_size for i in infos)<=MAX_SUM+(2<<20), "invalid sealed inventory")
            inventory=json.loads(z.read("manifest.json"))
            checked(all(inventory.get(k)==v for k,v in expected.items()), "wrong internal build identity")
            rows=inventory["files"]
            checked(set(rows)==set(members)-{"manifest.json"} and len(rows)==receipt["reports"]
                    and sum(row["bytes"] for row in rows.values())==receipt["originalBytes"],"missing original")
            extracted=tmp/"validated"
            extracted.mkdir()
            for name,row in rows.items():
                checked(allowed(kind,name) and members[name].file_size==row["bytes"],"unexpected source report")
                to=extracted/name
                checked(to.resolve().is_relative_to(extracted),"invalid local path")
                to.parent.mkdir(parents=True,exist_ok=True)
                with z.open(name) as src, to.open("xb") as dst:
                    while block:=src.read(1024*1024):
                        dst.write(block)
                checked(filehash(to)==row["sha256"],"original digest mismatch")
            (extracted/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n",encoding="utf-8")
            (extracted/"manifest.json").write_text(json.dumps(inventory,indent=2)+"\n",encoding="utf-8")
            extracted.rename(destination)
    return {"recovered":len(rows),"allOriginalHashesVerified":True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("seal","open","init"))
    p.add_argument("--kind",choices=tuple(SCOPES))
    p.add_argument("--source",default=os.getenv("GITHUB_SHA"))
    p.add_argument("--run",default=os.getenv("GITHUB_RUN_ID"))
    p.add_argument("--attempt",default=os.getenv("GITHUB_RUN_ATTEMPT"))
    p.add_argument("--bundle",type=Path)
    p.add_argument("--destination",type=Path)
    a=p.parse_args()
    if a.action=="init":
        result=init_recipient()
    elif a.action=="seal":
        result=seal(a.kind,a.source,a.run,a.attempt)
    else:
        result=verify_private(a.bundle,a.kind,a.source,a.run,a.attempt,a.destination)
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    try:
        main()
    except Exception as e:
        sys.exit("Audit evidence operation stopped: "+type(e).__name__)
