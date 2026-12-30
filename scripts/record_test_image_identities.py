"""Observe the image actually attached to each Testcontainers create event.

Run on the disposable Java test runner, not against a daily user's daemon.
Only selected non-secret identifiers are copied to the identity receipt.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import time

from build_stage_evidence import DIGEST, checked
from owned_mysql_fixture import CLASSES, PROBE, SCOPE_RE, ID_RE, NONCE_RE


# Official container event names. Docker appends command arguments to the
# exec_create/exec_start actions; those arguments never leave this process.
# https://docs.docker.com/reference/cli/docker/system/events/
EVENTS={"attach","commit","copy","create","destroy","detach","die","exec_create","exec_detach",
        "exec_die","exec_start","export","health_status","kill","oom","pause","rename","resize",
        "restart","start","stop","top","unpause","update","prune"}
HEALTH={"health_status: starting":"health_status_starting","health_status: healthy":"health_status_healthy",
        "health_status: unhealthy":"health_status_unhealthy"}


def canonical_action(action):
    if not isinstance(action,str):return None
    if action in EVENTS:return action
    if action in HEALTH:return HEALTH[action]
    if any(action.startswith(kind+": ") and action[len(kind)+2:] and "\n" not in action and "\r" not in action
           for kind in ("exec_create","exec_start")):
        return action.split(":",1)[0]
    return None


def owned_projection(event,scope,hosted):
    # Ignore unrelated containers; for selected unknown/old events emit only
    # fixed classification, never arbitrary reference, label, command or ID.
    if not isinstance(event,dict) or not isinstance(event.get("Actor"),dict) or not isinstance(event["Actor"].get("Attributes"),dict):
        return {"Action":"invalid","error":"invalid-container-event","unexpectedOldFixture":False}
    actor=event["Actor"];attrs=actor["Attributes"]
    own=attrs.get("io.ai-order.test-scope")==scope
    old=hosted and attrs.get("org.testcontainers")=="true"
    if not (own or old):return None
    if old and not own:return {"Action":"invalid","error":"unexpected-old-test-fixture","unexpectedOldFixture":True}
    action=canonical_action(event.get("Action"))
    cid=actor.get("ID");reference=attrs.get("image");clazz=attrs.get("io.ai-order.test-class")
    nonce=attrs.get("io.ai-order.test-instance");nanos=event.get("timeNano")
    if not (event.get("Type")=="container" and action and isinstance(cid,str) and ID_RE.fullmatch(cid) and
            reference=="ai-order-fixture-mysql:"+scope and isinstance(clazz,str) and clazz in {*CLASSES,PROBE} and
            isinstance(nonce,str) and NONCE_RE.fullmatch(nonce) and type(nanos) is int and 0<nanos<2**63):
        return {"Action":"invalid","error":"invalid-owned-test-event","unexpectedOldFixture":False}
    return {"Action":action,"timeNano":nanos,"container":cid,"reference":reference,
            "scope":scope,"fixtureClass":clazz,"fixtureNonce":nonce,"unexpectedOldFixture":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events",type=Path)
    parser.add_argument("ids",type=Path)
    parser.add_argument("--owned-scope",required=True)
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
    checked(SCOPE_RE.fullmatch(args.owned_scope),"invalid owned test event scope")
    if not args.hosted:command+=["--filter","label=io.ai-order.test-scope="+args.owned_scope]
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
    invalid_count=0
    try:
        with events.open("x",encoding="utf-8") as projected, ids.open("x",encoding="utf-8") as receipts:
            for line in stream.stdout:
                try:event=json.loads(line)
                except (ValueError,TypeError):event=None
                projection=owned_projection(event,args.owned_scope,args.hosted)
                if projection is None:continue
                projected.write(json.dumps(projection)+"\n");projected.flush()
                if projection.get("error"):
                    invalid_count+=1
                    receipts.write(json.dumps({"error":projection["error"],"unexpectedOldFixture":projection["unexpectedOldFixture"]})+"\n")
                    receipts.flush();continue
                if projection["Action"]!="create":continue
                cid=projection["container"]
                item={"container":cid,"createdNano":projection["timeNano"],
                      **{k:projection[k] for k in ("reference","scope","fixtureClass","fixtureNonce","unexpectedOldFixture")}}
                result=subprocess.run(["docker","container","inspect","--format","{{.Image}}",cid],capture_output=True,text=True)
                digest=result.stdout.strip()
                if result.returncode==0 and DIGEST.fullmatch(digest):item["imageIdAtCreate"]=digest
                else:item["error"]="could not pin this test container at creation";invalid_count+=1
                receipts.write(json.dumps(item)+"\n");receipts.flush()
            checked(invalid_count==0,"invalid or unexpected owned event count: "+str(invalid_count))

    finally:
        if stream.poll() is None:
            stream.terminate()
        stream.wait(timeout=15)


if __name__ == "__main__":
    main()
