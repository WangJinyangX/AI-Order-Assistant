"""Observe the image actually attached to each Testcontainers create event.

Run on the disposable Java test runner, not against a daily user's daemon.
Only selected non-secret identifiers are copied to the identity receipt.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from build_stage_evidence import DIGEST, checked


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events",type=Path)
    parser.add_argument("ids",type=Path)
    parser.add_argument("--owned-scope")
    parser.add_argument("--stop-file",type=Path)
    parser.add_argument("--hosted",action="store_true")
    args=parser.parse_args()
    events,ids=args.events,args.ids
    start = datetime.now(timezone.utc).isoformat()
    command=["docker","events","--since",start,"--filter","type=container","--format","{{json .}}"]
    if args.hosted:
        checked(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted"
                and os.getenv("GITHUB_REPOSITORY")=="WangJinyangX/AI-Order-Assistant"
                and os.getenv("GITHUB_JOB")=="verify" and os.getenv("RUNNER_OS")=="Linux",
                "unscoped event observation is allowed only in the dedicated hosted job")
    if args.owned_scope:
        checked(re.fullmatch(r"ai-order-junit-[a-f0-9]{32}",args.owned_scope),"invalid owned test event scope")
        if not args.hosted:command+=["--filter","label=io.ai-order.test-scope="+args.owned_scope]
    else:command+=["--filter","label=org.testcontainers=true"]
    stream = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    if args.stop_file:
        def monitor():
            while stream.poll() is None:
                if args.stop_file.is_file():
                    stream.terminate();return
                time.sleep(0.05)
        threading.Thread(target=monitor,daemon=True).start()
    def stop(*unused):
        stream.terminate()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        with events.open("x", encoding="utf-8") as raw, ids.open("x", encoding="utf-8") as receipts:
            for line in stream.stdout:
                event = json.loads(line)
                attrs=event["Actor"]["Attributes"]
                if args.owned_scope:
                    own=attrs.get("io.ai-order.test-scope")==args.owned_scope
                    old=args.hosted and attrs.get("org.testcontainers")=="true"
                    if not (own or old):continue
                    # Do not publish arbitrary container labels or names.
                    projection={"Action":event["Action"],"timeNano":event["timeNano"],
                                "container":event["Actor"]["ID"],"reference":attrs.get("image"),
                                "scope":attrs.get("io.ai-order.test-scope"),
                                "fixtureClass":attrs.get("io.ai-order.test-class"),
                                "fixtureNonce":attrs.get("io.ai-order.test-instance"),
                                "unexpectedOldFixture":bool(old and not own)}
                    raw.write(json.dumps(projection)+"\n")
                else:raw.write(line)
                raw.flush()
                if event["Action"] != "create":
                    continue
                cid = event["Actor"]["ID"]
                checked(re.fullmatch("[a-f0-9]{64}", cid), "invalid test container identity")
                item = {"container": cid, "createdNano": event["timeNano"],
                        "reference": attrs["image"]}
                if args.owned_scope:item.update({k:projection[k] for k in ("scope","fixtureClass","fixtureNonce","unexpectedOldFixture")})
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
