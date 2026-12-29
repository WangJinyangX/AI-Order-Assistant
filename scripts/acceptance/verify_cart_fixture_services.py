"""Confirm the complete disposable cart-loss CI stack before the real browser test."""
import argparse
import json
import re
import subprocess
from pathlib import Path

PROJECT = "ai-order-eval-cart-ci"
SERVICES = {"gateway", "agent", "model-fixture", "mysql", "redis", "migrate"}
STACK = ["docker", "compose", "--env-file", ".local/campus-fixture.env",
         "-p", PROJECT, "-f", "compose.yaml", "-f", "deploy/compose/isolated.yml",
         "-f", "deploy/compose/eval-fixture.yml", "-f", "deploy/compose/cart-ack-loss-fixture.yml",
         "-f", ".local/campus-fixture-images.yml", "-f", ".local/cart-loss-port.yml"]
SHA = re.compile(r"sha256:[a-f0-9]{64}")
# Docker may omit Health entirely for a one-shot container. Ask the daemon
# for one typed scoped record instead of dereferencing the optional map key.
# Only selected State fields survive parsing; no environment or labels other
# than the two Compose identity keys are fetched or written.
INSPECT_FORMAT = (
    '{"containerId":{{json .Id}},"imageId":{{json .Image}},"state":{{json .State}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}}}'
)


def inspect_receipt(raw, requested_id, expected_image):
    row = json.loads(raw)
    if not isinstance(row, dict) or set(row) != {"containerId", "imageId", "state", "project", "service"}:
        raise ValueError("Unexpected actual service receipt")
    state = row["state"]
    if not isinstance(state, dict) or not isinstance(state.get("Status"), str) or type(state.get("ExitCode")) is not int:
        raise ValueError("Invalid Docker service state")
    health = state.get("Health")
    if health is None:
        status = "none"
    elif isinstance(health, dict) and isinstance(health.get("Status"), str):
        status = health["Status"]
    else:
        raise ValueError("Invalid Docker health metadata")
    if (row["containerId"] != requested_id
            or not isinstance(row["imageId"], str) or not SHA.fullmatch(row["imageId"])
            or not isinstance(expected_image, str) or not SHA.fullmatch(expected_image)
            or not isinstance(row["project"], str) or not isinstance(row["service"], str)):
        raise ValueError("Unexpected actual scoped service identity")
    return {"containerId": row["containerId"], "imageId": row["imageId"],
            "expectedImageId": expected_image, "state": state["Status"], "health": status,
            "exit": state["ExitCode"], "project": row["project"], "service": row["service"]}



def validate(rows):
    if set(rows) != SERVICES:
        raise ValueError("Missing exact isolated cart fixture services")
    seen = set()
    for name, row in rows.items():
        cid = row["containerId"]
        if (not re.fullmatch(r"[a-f0-9]{64}", cid) or cid in seen
                or row["project"] != PROJECT or row["service"] != name
                or not SHA.fullmatch(row["expectedImageId"]) or row["imageId"] != row["expectedImageId"]):
            raise ValueError("Incorrect scoped service/image identity: " + name)
        seen.add(cid)
        if name == "migrate":
            if row["state"] != "exited" or row["exit"] != 0:
                raise ValueError("Incomplete isolated migration")
        elif row["state"] != "running" or row["health"] != "healthy":
            raise ValueError("Unhealthy required fixture service: " + name)


def command(*args):
    r = subprocess.run(args, check=True, capture_output=True, text=True, encoding="utf-8")
    return r.stdout.strip()


def capture(rows, progress=None):
    if progress is None:
        progress = {}
    progress.update(phase="compose-config", service=None)
    # Read only this exact checked-in synthetic CI project. Never log the
    # expanded Compose environment or runtime container configuration.
    cfg = json.loads(command(*STACK, "config", "--format", "json"))["services"]
    for service in sorted(SERVICES):
        progress.update(phase="compose-ps", service=service)
        ids = command(*STACK, "ps", "-a", "-q", service).splitlines()
        if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{64}", ids[0]):
            raise ValueError("Required isolated service absent: " + service)
        image = cfg[service]["image"]
        if not image or not isinstance(image, str):
            raise ValueError("Missing expected isolated image")
        progress["phase"] = "expected-image"
        image_id = command("docker", "image", "inspect", "--format", "{{.Id}}", image)
        progress["phase"] = "container-inspect"
        raw = command("docker", "container", "inspect", "--format", INSPECT_FORMAT, ids[0])
        progress["phase"] = "receipt-parse"
        rows[service] = inspect_receipt(raw, ids[0], image_id)
    progress.update(phase="validate-complete-stack", service=None)
    validate(rows)
    # Both the simulated provider and Python service come from the exact same
    # candidate agent image; the provider runs its explicit synthetic command.
    if rows["agent"]["imageId"] != rows["model-fixture"]["imageId"]:
        raise ValueError("Synthetic provider image not the selected agent build")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    if args.report != Path("load/results/cart-ack-services.json"):
        raise ValueError("Only fixed private CI service receipt allowed")
    rows = {}
    progress = {}
    try:
        capture(rows, progress)
    except (ValueError, OSError, subprocess.SubprocessError, KeyError) as exc:
        with args.report.open("x", encoding="utf8") as f:
            json.dump({"status": "incomplete_fixture", "project": PROJECT,
                       "services": rows, "absent": sorted(SERVICES-set(rows)),
                       "errorClass": type(exc).__name__, "failurePhase": progress.get("phase"),
                       "failedService": progress.get("service"),
                       "commandReturnCode": exc.returncode if isinstance(exc, subprocess.CalledProcessError) else None}, f, indent=2)
        raise
    with args.report.open("x", encoding="utf8") as f:
        json.dump({"status": "actual_healthy_complete_stack", "project": PROJECT, "services": rows}, f, indent=2)
    print("Verified all six actual isolated services and selected image identities")


if __name__ == "__main__":
    main()
