"""Verify copied release inputs by hashing the actual files in two immutable exports."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
from xml.etree import ElementTree

from build_stage_evidence import ROOT, DIGEST, checked

GO = {
    "mysql": ("gosu-build", (("/out/gosu", "/usr/local/bin/gosu"),)),
    "proxy": ("build", (("/out/caddy", "/usr/bin/caddy"),)),
    "prometheus": ("build", (("/out/prometheus", "/bin/prometheus"), ("/out/promtool", "/bin/promtool"))),
    "alertmanager": ("build", (("/out/alertmanager", "/bin/alertmanager"), ("/out/amtool", "/bin/amtool"))),
}


def copied_file_hash(image, path):
    checked(DIGEST.fullmatch(image), "copy by immutable image ID")
    cid = subprocess.check_output(["docker", "create", "--network", "none", "--entrypoint", "/not-started", image],
                                  text=True).strip()
    checked(len(cid) == 64 and all(c in "0123456789abcdef" for c in cid), "invalid helper ID")
    try:
        with subprocess.Popen(["docker", "cp", f"{cid}:{path}", "-"], stdout=subprocess.PIPE) as process:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                entries = []
                for item in archive:
                    checked(item.isfile() and item.size > 0, "expected exactly one ordinary file")
                    with archive.extractfile(item) as content:
                        entries.append((item.size, "sha256:" + hashlib.file_digest(content, "sha256").hexdigest()))
            # Drain possible tar padding before waiting for the Docker process.
            while process.stdout.read(65536):
                pass
            checked(process.wait() == 0 and len(entries) == 1, "copy produced no unique file")
            return entries[0]
    finally:
        subprocess.run(["docker", "rm", "-v", cid], check=True, stdout=subprocess.DEVNULL)


def verify_handoff(exports, directory):
    template = "{http://maven.apache.org/POM/4.0.0}"
    pom = ElementTree.parse(ROOT / "java-gateway/pom.xml").getroot()
    artifact = pom.findtext(template + "artifactId") + "-" + pom.findtext(template + "version") + ".jar"
    copies = {"gateway": ("build", (("/app/target/" + artifact, "/app/app.jar"),
                                    ("/app/target/classes/META-INF/sbom/application.cdx.json", "/app/runtime-bom.json"))),
              **GO}
    entries = []
    for service, (stage, pairs) in copies.items():
        origin = exports[service + "--" + stage]["imageId"]
        final = exports[service]["imageId"]
        if service in GO:
            # go.mod/go.sum in the image plus the original resolver output covers the
            # build module graph; go version -m below is the smaller linked-binary set.
            graph = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "--read-only",
                                            "--entrypoint", "cat", origin, "/build-inputs/go-modules.txt"],
                                           text=True, encoding="utf-8")
            modules = [line.split()[0] for line in graph.splitlines() if line.strip()]
            checked(len(set(modules)) == len(modules) and len(modules) > 1, "incomplete Go module graph")
            (directory / ("go-build-inputs-"+service+".txt")).write_text(graph, encoding="utf-8")
        for src, dst in pairs:
            left = copied_file_hash(origin, src)
            right = copied_file_hash(final, dst)
            checked(left == right, f"{service}: intermediate/final file mismatch: {dst}")
            record = {"service": service, "stage": stage, "source": src, "sourceImageId": origin,
                      "destination": dst, "destinationImageId": final, "bytes": left[0], "sha256": left[1]}
            if service in GO:
                raw = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "--read-only",
                                               "--entrypoint", "go", origin, "version", "-m", src],
                                              text=True, encoding="utf-8")
                checked("\tpath\t" in raw and ("\tdep\t" in raw or "\tmod\t" in raw), "no Go module provenance")
                name = "go-modules-" + dst.rsplit("/", 1)[1] + ".txt"
                (directory / name).write_text(raw, encoding="utf-8")
                record["goBuildInfo"] = name
            entries.append(record)
    (directory / "copied-inputs.json").write_text(json.dumps(entries, indent=2)+"\n", encoding="utf-8")
    return len(entries)
