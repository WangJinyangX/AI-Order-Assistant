"""Verify copied release inputs by hashing the actual files in two immutable exports."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
from xml.etree import ElementTree
from pathlib import Path

from build_stage_evidence import ROOT, DIGEST, PLATFORM, checked
from stage_local_image import bound_reference, check_created_container


def command(argv):
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8")
    checked(proc.returncode == 0, f"{argv[0]} {argv[1]} failed while reading copied inputs")
    return proc.stdout

GO = {
    "mysql": ("gosu-build", (("/out/gosu", "/usr/local/bin/gosu"),)),
    "proxy": ("build", (("/out/caddy", "/usr/bin/caddy"),)),
    "prometheus": ("build", (("/out/prometheus", "/bin/prometheus"), ("/out/promtool", "/bin/promtool"))),
    "alertmanager": ("build", (("/out/alertmanager", "/bin/alertmanager"), ("/out/amtool", "/bin/amtool"))),
}


def copied_file_hash(image, path, *, capture=None):
    with bound_reference(command, image) as reference:
        cid = command(["docker", "create", "--platform", PLATFORM, "--pull", "never",
                       "--network", "none", "--entrypoint", "/not-started", reference]).strip()
        checked(len(cid) == 64 and all(c in "0123456789abcdef" for c in cid), "invalid helper ID")
        try:
            check_created_container(command, cid, image)
            with subprocess.Popen(["docker", "cp", f"{cid}:{path}", "-"], stdout=subprocess.PIPE) as process:
                with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                    entries = []
                    for item in archive:
                        checked(item.isfile() and item.size > 0, "expected exactly one ordinary file")
                        with archive.extractfile(item) as content:
                            if capture is None:
                                entries.append((item.size, "sha256:" + hashlib.file_digest(content, "sha256").hexdigest()))
                            else:
                                checked(isinstance(capture, Path) and capture.parent.is_dir(), "invalid private COPY capture")
                                sha = hashlib.sha256(); size = 0
                                with capture.open("xb") as target:
                                    while data := content.read(1024*1024):
                                        size += len(data); sha.update(data); target.write(data)
                                checked(size == item.size, "private COPY capture differs from actual file")
                                entries.append((size, "sha256:"+sha.hexdigest()))
                while process.stdout.read(65536):
                    pass
                checked(process.wait() == 0 and len(entries) == 1, "copy produced no unique file")
                return entries[0]
        finally:
            command(["docker", "rm", "-v", cid])


def verify_handoff(exports, directory, *, gateway_capture=None):
    template = "{http://maven.apache.org/POM/4.0.0}"
    pom = ElementTree.parse(ROOT / "java-gateway/pom.xml").getroot()
    artifact = pom.findtext(template + "artifactId") + "-" + pom.findtext(template + "version") + ".jar"
    copies = {"gateway": ("build", (("/app/target/" + artifact, "/app/app.jar"),
                                    ("/app/target/classes/META-INF/sbom/application.cdx.json", "/app/runtime-bom.json"))),
              **GO}
    entries = []
    for service, (stage, pairs) in copies.items():
        origin = exports[service + "--" + stage]
        final = exports[service]
        if service in GO:
            # go.mod/go.sum in the image plus the original resolver output covers the
            # build module graph; go version -m below is the smaller linked-binary set.
            with bound_reference(command, origin) as reference:
                graph = command(["docker", "run", "--rm", "--platform", PLATFORM, "--pull", "never",
                                 "--network", "none", "--read-only", "--entrypoint", "cat", reference,
                                 "/build-inputs/go-modules.txt"])
            modules = [line.split()[0] for line in graph.splitlines() if line.strip()]
            checked(len(set(modules)) == len(modules) and len(modules) > 1, "incomplete Go module graph")
            (directory / ("go-build-inputs-"+service+".txt")).write_text(graph, encoding="utf-8")
        for src, dst in pairs:
            left = copied_file_hash(origin, src)
            if service == "gateway" and gateway_capture is not None:
                checked(dst in ("/app/app.jar", "/app/runtime-bom.json"), "unexpected Gateway private capture")
                right = copied_file_hash(final, dst, capture=gateway_capture/dst.rsplit("/",1)[1])
            else:
                right = copied_file_hash(final, dst)
            checked(left == right, f"{service}: intermediate/final file mismatch: {dst}")
            record = {"service": service, "stage": stage, "source": src, "sourceImageId": origin["imageId"],
                      "destination": dst, "destinationImageId": final["imageId"], "bytes": left[0], "sha256": left[1]}
            if service in GO:
                with bound_reference(command, origin) as reference:
                    raw = command(["docker", "run", "--rm", "--platform", PLATFORM, "--pull", "never",
                                   "--network", "none", "--read-only", "--entrypoint", "go", reference,
                                   "version", "-m", src])
                checked("\tpath\t" in raw and ("\tdep\t" in raw or "\tmod\t" in raw), "no Go module provenance")
                name = "go-modules-" + dst.rsplit("/", 1)[1] + ".txt"
                (directory / name).write_text(raw, encoding="utf-8")
                record["goBuildInfo"] = name
            entries.append(record)
    (directory / "copied-inputs.json").write_text(json.dumps(entries, indent=2)+"\n", encoding="utf-8")
    return len(entries)
