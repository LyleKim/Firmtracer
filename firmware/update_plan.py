"""Build a reviewable plan from the deterministic assessment."""

import hashlib
import json

from firmware.cisco import version_key

CHECKLIST = (
    "장비와 목표 이미지의 호환성, 저장 공간, 업그레이드 경로를 확인합니다.",
    "백업과 복구 경로를 확인하고 영향 장비의 유지보수 시간대를 확정합니다.",
    "시험 환경에서 변경과 복구를 검증하고 변경 전후 연결성과 서비스 상태를 비교합니다.",
)


def build_update_plan(sha256, topology, identified, assessments):
    devices = {device["device_id"]: device for device in identified}
    peers = {device_id: set() for device_id in devices}
    for link in topology["links"]:
        source, target = link["from_device"], link["to_device"]
        peers[source].add(target)
        peers[target].add(source)

    changes = []
    excluded = []
    for result in assessments:
        device_id = result["device_id"]
        device = devices[device_id]
        current = (device["verified_inventory"] or {}).get("current_version")
        target = result["target_version"]
        if result["reason"] or not result["evidence"] or not current or not target:
            excluded.append({"device_id": device_id, "reason": result["reason"] or "no_reviewed_change"})
            continue
        if version_key(target) <= version_key(current):
            excluded.append({"device_id": device_id, "reason": "target_not_newer"})
            continue
        changes.append({
            "device_id": device_id, "name": device["simulation"]["name"], "model": device["model"],
            "current_version": current, "target_version": target,
            "linked_device_ids": sorted(peers[device_id]), "evidence": result["evidence"],
        })

    plan = {
        "topology_sha256": sha256,
        "changes": changes,
        "excluded": excluded,
        "validation": "evidence_checks_passed" if changes else "no_validated_changes",
        "manual_checks": CHECKLIST if changes else (),
    }
    revision = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return {**plan, "revision": revision,
            "status": "awaiting_approval" if changes else "blocked"}
