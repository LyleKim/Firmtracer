"""Build a document-based review sequence from simulation versions and links."""

from datetime import date
from difflib import unified_diff
import json

PLANNABLE = {"recommended_upgrade_review", "newer_release_review"}


def build_simulation_plan(topology, assessments, evidence, *, today=None):
    today = today or date.today()
    facts = {row["device_id"]: row.get("archive_facts", []) for row in evidence}
    lab_identities = {row["device_id"]: row.get("lab_identity") for row in evidence}
    devices = {device["id"]: device for device in topology["devices"]}
    steps = []
    for assessment in assessments:
        simulation = assessment["simulation_assessment"]
        if simulation["status"] not in PLANNABLE:
            continue
        device_id = assessment["device_id"]
        device = devices[device_id]
        rows = facts[device_id]
        version = simulation["version"]
        train = ".".join(version.split(".")[:2]) + ".x"
        lifecycle = next((row for row in rows if row["kind"] == "software_lifecycle"
                          and row["release"] == train and row["support_ends"]), None)
        expired = lifecycle is not None and date.fromisoformat(lifecycle["support_ends"]) < today
        links = []
        for link in topology["links"]:
            for start, end in (("from", "to"), ("to", "from")):
                if link[f"{start}_device"] == device_id:
                    links.append({
                        "port": link[f"{start}_port"], "peer": devices[link[f"{end}_device"]]["name"],
                        "peer_port": link[f"{end}_port"],
                    })
        steps.append({
            "device_id": device_id, "name": device["name"], "model": device["model"], "current": version,
            "product_id": (lab_identities[device_id] or {}).get("product_id"),
            "boot_file": simulation["boot_file"], "grade": "필요" if expired else "권장",
            "grade_reason": lifecycle if expired else None,
            "candidates": [row for row in simulation["comparisons"] if row["relation"] == "newer"],
            "restart": next((row for row in rows if row["kind"] == "restart"), None),
            "notes": [row for row in rows if row["kind"] in {"release_change", "upgrade_condition", "security_change"}],
            "affected_links": links,
        })
    steps.sort(key=lambda step: (
        step["grade_reason"]["support_ends"] if step["grade_reason"] else "9999",
        len(step["affected_links"]), step["name"], step["device_id"],
    ))
    before, after = {}, {}
    for index, step in enumerate(steps, 1):
        step["order"] = index
        key = f'{step["name"]} ({step["device_id"]})'
        before[key] = {"ios": step["current"], "boot_file": step["boot_file"]}
        after[key] = {
            "ios": None,
            "candidate_versions": [row["release"] for row in step["candidates"]],
            "grade": step["grade"], "order": index,
            "restart_required_for_documented_full_image_install": True if step["restart"] else None,
            "potentially_interrupted_links": step["affected_links"],
        }
        if step["product_id"]:
            after[key]["assumed_product_id"] = step["product_id"]
    before_lines = (json.dumps(before, ensure_ascii=False, indent=2) + "\n").splitlines(keepends=True)
    after_lines = (json.dumps(after, ensure_ascii=False, indent=2) + "\n").splitlines(keepends=True)
    diff = "".join(unified_diff(before_lines, after_lines,
                               fromfile="before/pkt-firmware.json", tofile="proposed/pkt-firmware.json"))
    return {"steps": steps, "diff": diff}
