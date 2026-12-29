"""Observe the image actually attached to each Testcontainers create event.

Run on the disposable Java test runner, not against a daily user's daemon.
Only selected non-secret identifiers are copied to the identity receipt.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import signal
import subprocess
import sys

from build_stage_evidence import DIGEST, checked


def main():
    checked(len(sys.argv) == 3, "supply event and identity file paths")
    events, ids = map(Path, sys.argv[1:])
    start = datetime.now(timezone.utc).isoformat()
    stream = subprocess.Popen(["docker", "events", "--since", start, "--filter", "type=container",
                               "--filter", "label=org.testcontainers=true", "--format", "{{json .}}"],
                              stdout=subprocess.PIPE, text=True, encoding="utf-8")
    def stop(*unused):
        stream.terminate()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        with events.open("x", encoding="utf-8") as raw, ids.open("x", encoding="utf-8") as receipts:
            for line in stream.stdout:
                raw.write(line)
                raw.flush()
                event = json.loads(line)
                if event["Action"] != "create":
                    continue
                cid = event["Actor"]["ID"]
                checked(re.fullmatch("[a-f0-9]{64}", cid), "invalid test container identity")
                item = {"container": cid, "createdNano": event["timeNano"],
                        "reference": event["Actor"]["Attributes"]["image"]}
                result = subprocess.run(["docker", "container", "inspect", "--format", "{{.Image}}", cid],
                                        capture_output=True, text=True)
                digest = result.stdout.strip()
                if result.returncode == 0 and DIGEST.fullmatch(digest):
                    item["imageIdAtCreate"] = digest
                else:
                    item["error"] = "could not pin this test container at creation"
                receipts.write(json.dumps(item) + "\n")
                receipts.flush()
    finally:
        if stream.poll() is None:
            stream.terminate()
        stream.wait(timeout=15)


if __name__ == "__main__":
    main()
