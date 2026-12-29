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


def capture(rows):
    # Read only this exact checked-in synthetic CI project. Never log the
    # expanded Compose environment or runtime container configuration.
    cfg = json.loads(command(*STACK, "config", "--format", "json"))["services"]
    for service in sorted(SERVICES):
        ids = command(*STACK, "ps", "-a", "-q", service).splitlines()
        if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{64}", ids[0]):
            raise ValueError("Required isolated service absent: " + service)
        image = cfg[service]["image"]
        if not image or not isinstance(image, str):
            raise ValueError("Missing expected isolated image")
        image_id = command("docker", "image", "inspect", "--format", "{{.Id}}", image)
        # Inspect only safe typed fields, never an environment or private configuration.
        fields = command("docker", "container", "inspect", "--format",
                         '{{.Id}}|{{.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.State.ExitCode}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}',
                         ids[0]).split("|")
        if len(fields) != 7:
            raise ValueError("Unexpected actual service receipt")
        cid, actual, state, health, exit_code, project, label = fields
        rows[service] = {"containerId": cid, "imageId": actual, "expectedImageId": image_id,
                         "state": state, "health": health, "exit": int(exit_code),
                         "project": project, "service": label}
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
    try:
        capture(rows)
    except (ValueError, OSError, subprocess.SubprocessError, KeyError) as exc:
        with args.report.open("x", encoding="utf8") as f:
            json.dump({"status": "incomplete_fixture", "project": PROJECT,
                       "services": rows, "absent": sorted(SERVICES-set(rows)),
                       "errorClass": type(exc).__name__}, f, indent=2)
        raise
    with args.report.open("x", encoding="utf8") as f:
        json.dump({"status": "actual_healthy_complete_stack", "project": PROJECT, "services": rows}, f, indent=2)
    print("Verified all six actual isolated services and selected image identities")


if __name__ == "__main__":
    main()
