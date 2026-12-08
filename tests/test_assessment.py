import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from dotenv import dotenv_values

from firmware.assessment import MAX_LOCAL_JSON_BYTES, STAGES, ExecutableTopologyExtractor
from firmware.cisco import FAMILIES, ORIGIN
from firmware.guidance import RECOMMENDED
from firmware.main import create_app
from firmware.model_sources import ArchiveFact, MODEL_PROFILES, ModelProfile
from firmware.archive_assist import ArchiveAssist
from firmware.summary import DEFAULT_MODEL, GROQ_URL
from firmware.simulation_boot import assess_simulated_boot

FIXTURE = b"synthetic Firmtracer assessment fixture, passed via multipart"
MODEL = "C9300-24T"
CURRENT = "17.12.4"
TARGET = "17.12.5"
RELEASE_SOURCE = ORIGIN + "/c/en/us/td/docs/test/iosxe.html"
RELEASE_TEXT = "This release fixes the synthetic file transfer issue."
GENERIC_TEXT = "Mandatory software upgrade."
TOPOLOGY_SOURCE = "synthetic normalized topology"
INVENTORY_SOURCE = "synthetic verified lab inventory"


def wait_for_analysis(client, receipt):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        response = client.get("/api/analyses/" + receipt["id"])
        response.raise_for_status()
        job = response.json()
        if job["status"] in {"completed", "failed"}:
            return job
        time.sleep(0.01)
    raise AssertionError(f"assessment did not settle: {receipt['id']}")


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.topology = root / "topology"
        self.inventory = root / "inventory"
        self.topology.mkdir()
        self.inventory.mkdir()
        self.rules = root / "applicability.json"
        digest = hashlib.sha256(FIXTURE).hexdigest()
        self.topology_file = self.topology / f"{digest}.json"
        self.devices = {
            "applicable": {"model": MODEL, "current_version": CURRENT, "features": {"file_transfer": True}},
            "current_missing": {"model": MODEL, "features": {"file_transfer": True}},
            "feature_missing": {"model": MODEL, "current_version": CURRENT},
            "feature_disabled": {"model": MODEL, "current_version": CURRENT, "features": {"file_transfer": False}},
            "identity_mismatch": {"model": "C9300-48T", "current_version": CURRENT},
            "unsupported": {"model": MODEL, "current_version": CURRENT, "features": {"file_transfer": True}},
        }
        self.bundle = {
            "sha256": digest, "source": TOPOLOGY_SOURCE,
            "devices": [
                {"id": key, "name": key, "model": "2950T-24" if key == "unsupported" else MODEL}
                for key in self.devices
            ],
        }
        self.write(self.topology_file, self.bundle)
        self.write(self.inventory / f"{digest}.json", {
            "sha256": digest,
            "devices": {key: {"source": INVENTORY_SOURCE, **row} for key, row in self.devices.items()},
        })
        self.write(self.rules, {"rules": [{
            "model": MODEL, "current_version": CURRENT, "target_version": TARGET,
            "required_features": {"file_transfer": True}, "review_source": "synthetic applicability review",
            "release_source": RELEASE_SOURCE, "release_text": RELEASE_TEXT,
        }]})
        self.requests = []
        self.guidance_status = 200
        self.release_status = 200
        self.second_candidate = ""
        self.release_text = RELEASE_TEXT

    def write(self, path, payload):
        path.write_text(json.dumps(payload), encoding="utf-8")

    def mock_cisco(self, request):
        self.requests.append(str(request.url))
        if str(request.url) == RECOMMENDED["catalyst"]:
            return httpx.Response(self.guidance_status, text=f"""
                <table><tr><th>Hardware</th><th>Recommended Release Version</th></tr>
                <tr><td>{MODEL}</td><td>{TARGET} {self.second_candidate}</td></tr>
                <tr><td>C9300-48T</td><td>17.12.99</td></tr></table>
            """)
        if str(request.url) == FAMILIES["catalyst"][1]:
            return httpx.Response(200, text=f'<a href="{RELEASE_SOURCE}">'
                                  "Release Notes for Cisco Catalyst 9300 Series Switches, 17.12.x</a>")
        if str(request.url) == RELEASE_SOURCE:
            return httpx.Response(self.release_status, text=f"""
                <main><h2>Fixed issues {CURRENT}</h2><p>Older synthetic issue.</p>
                <h2>Security updates {TARGET}</h2><p>{self.release_text}</p><p>{GENERIC_TEXT}</p></main>
            """)
        raise AssertionError(f"unexpected Cisco request: {request.url}")

    def app(self, **options):
        return create_app(
            poll_seconds=0, transport=httpx.MockTransport(self.mock_cisco),
            topology_dir=self.topology, inventory_dir=self.inventory, applicability_file=self.rules,
            **options,
        )

    def upload(self, client, packet=FIXTURE, name="supported-fixture.pkt"):
        response = client.post("/api/analyses", files={"file": (name, packet)})
        self.assertEqual(response.status_code, 202, response.text)
        receipt = response.json()
        self.assertEqual(response.headers["Location"], "/api/analyses/" + receipt["id"])
        self.assertEqual(receipt["status"], "queued")
        self.assertEqual(receipt["sha256"], hashlib.sha256(packet).hexdigest())
        return wait_for_analysis(client, receipt)

    def results(self, job):
        self.assertEqual(job["status"], "completed", job)
        self.assertEqual(tuple(job["stages"]), STAGES)
        return {row["device_id"]: row for row in job["stages"]["assess_devices"]["assessments"]}

    def test_applicable_evidence_and_holds(self):
        with TestClient(self.app()) as client:
            job = self.upload(client)
        results = self.results(job)
        self.assertEqual(results["applicable"]["grade"], "필요")
        self.assertEqual(results["applicable"]["target_version"], TARGET)
        self.assertEqual(results["applicable"]["evidence"]["text"], RELEASE_TEXT)
        expected = {
            "current_missing": "missing_current_version",
            "feature_missing": "missing_feature_facts",
            "feature_disabled": "feature_conditions_not_met",
            "identity_mismatch": "inventory_model_mismatch",
            "unsupported": "inventory_model_mismatch",
        }
        for device_id, reason in expected.items():
            with self.subTest(device_id=device_id):
                self.assertEqual(results[device_id]["reason"], reason)
                self.assertEqual(results[device_id]["grade"], "판정 보류")
                self.assertIsNone(results[device_id]["evidence"])
        identified = {row["device_id"]: row for row in job["stages"]["identify_devices"]["identified"]}
        self.assertEqual(identified["applicable"]["simulation"]["source"], TOPOLOGY_SOURCE)
        self.assertEqual(identified["applicable"]["verified_inventory"]["source"], INVENTORY_SOURCE)
        self.assertEqual(identified["unsupported"]["model"], "2950T-24")
        self.assertIsNone(identified["unsupported"]["verified_inventory"])
        self.assertEqual(self.requests, [RECOMMENDED["catalyst"], FAMILIES["catalyst"][1], RELEASE_SOURCE])

    def test_missing_export_invalid_export_and_worker_recovery(self):
        with TestClient(self.app()) as client:
            self.assertEqual(client.get("/api/analyses/unknown").status_code, 404)
            self.assertEqual(client.post("/api/analyses", files={"file": ("file.txt", FIXTURE)}).status_code, 422)
            self.assertEqual(client.post("/api/analyses", files={"file": ("empty.pkt", b"")}).status_code, 422)
            missing = self.upload(client, b"unregistered packet")
            self.assertEqual((missing["status"], missing["stage"], missing["error"]),
                             ("failed", "load_topology", "topology_export_missing"))
            self.write(self.topology_file, {**self.bundle, "sha256": "0" * 64})
            mismatch = self.upload(client)
            self.assertEqual(mismatch["error"], "topology_export_hash_mismatch")
            self.write(self.topology_file, {**self.bundle, "devices": self.bundle["devices"] * 2})
            self.assertEqual(self.upload(client)["error"], "topology_export_invalid")
            self.write(self.topology_file, self.bundle)
            self.assertEqual(self.results(self.upload(client))["applicable"]["grade"], "필요")

    def test_unconfigured_extractor(self):
        with TestClient(create_app(poll_seconds=0)) as client:
            job = self.upload(client)
        self.assertEqual((job["status"], job["error"]), ("failed", "topology_extractor_not_configured"))

    def test_dynamic_converter_limits_and_worker_recovery(self):
        script = self.topology.parent / "converter.py"
        script.write_text(
            """import hashlib, json, sys, time
packet = sys.stdin.buffer.read()
if packet == b'large':
    sys.stdout.buffer.write(b'x' * int(sys.argv[1]))
elif packet == b'slow':
    time.sleep(30)
elif packet == b'invalid':
    print('invalid JSON')
elif packet == b'failed':
    sys.exit(1)
else:
    print(json.dumps({
        'sha256': hashlib.sha256(packet).hexdigest(),
        'source': 'test converter',
        'devices': [{'id': 'sw', 'name': 'Switch', 'model': '2950T-24'}],
    }))
""",
            encoding="utf-8",
        )
        extractor = ExecutableTopologyExtractor(
            (sys.executable, str(script), str(MAX_LOCAL_JSON_BYTES + 1)), timeout=1,
        )
        with TestClient(create_app(poll_seconds=0, topology_extractor=extractor)) as client:
            for packet, error in [
                (b"large", "topology_converter_output_too_large"),
                (b"slow", "topology_converter_timed_out"),
                (b"invalid", "topology_converter_output_invalid"),
                (b"failed", "topology_converter_failed"),
            ]:
                with self.subTest(packet=packet):
                    job = self.upload(client, packet)
                    self.assertEqual((job["status"], job["stage"], job["error"]),
                                     ("failed", "load_topology", error))
            job = self.upload(client)
        self.assertEqual(job["stages"]["load_topology"]["topology"]["source"], "test converter")
        self.assertEqual(self.results(job)["sw"]["reason"], "inventory_not_configured")

    def test_archives_bind_exact_models_without_network_or_upgrade_target(self):
        models = {
            "router": "Cisco 1841", "switch": "Cisco Catalyst 2950T-24",
            "switch_alias": "WS-C2950T-24", "other_switch": "2950-24",
            "similar_router": "1841-UNKNOWN", "pc": "PC-PT",
        }
        self.bundle["devices"] = [
            {"id": key, "name": key, "model": model} for key, model in models.items()
        ]
        self.write(self.topology_file, self.bundle)
        digest = self.bundle["sha256"]
        self.write(self.inventory / f"{digest}.json", {"sha256": digest, "devices": {
            "switch_alias": {"source": INVENTORY_SOURCE, "model": "2950T-24", "current_version": "12.1(12c)EA1"},
            "pc": {"source": INVENTORY_SOURCE, "model": "PC-PT", "current_version": "12.1(12c)EA1"},
        }})
        with TestClient(self.app()) as client:
            job = self.upload(client)
        results = self.results(job)
        self.assertEqual(self.requests, [])
        collected = {row["device_id"]: row for row in job["stages"]["collect_firmware_evidence"]["firmware_evidence"]}
        self.assertEqual(set(results), set(models))
        for result in results.values():
            self.assertEqual((result["grade"], result["target_version"], result["evidence"]), ("판정 보류", None, None))
        router = collected["router"]["archive_facts"]
        self.assertEqual([fact["release"] for fact in router], ["12.4(6)XE", "15.1XB", None])
        self.assertIn("c1841-ipbase-mz", router[0]["images"])
        self.assertEqual({fact["model"] for fact in router}, {"1841"})
        self.assertEqual(collected["switch"]["archive_facts"], collected["switch_alias"]["archive_facts"])
        self.assertEqual(collected["switch"]["archive_facts"][0]["release"], "12.1(12c)EA1")
        self.assertEqual(results["router"]["reason"], "inventory_device_missing")
        self.assertEqual(results["switch_alias"]["reason"], "archive_compatibility_unverified")
        self.assertEqual(results["other_switch"]["reason"], "unsupported_model")
        self.assertNotIn("archive_facts", collected["similar_router"])
        self.assertEqual(collected["pc"]["firmware_applicability"], "not_applicable")
        self.assertEqual(collected["pc"]["archive_facts"], [])
        self.assertEqual(results["pc"]["reason"], "simulated_endpoint_no_cisco_firmware")

    def test_generic_title_without_reviewed_evidence_stays_on_hold(self):
        self.release_text = "A generic security announcement."
        with TestClient(self.app()) as client:
            result = self.results(self.upload(client))["applicable"]
        self.assertEqual(result["reason"], "reviewed_release_evidence_missing")
        self.assertEqual(result["grade"], "판정 보류")
        self.assertIsNone(result["evidence"])

    def test_plan_decisions_require_authentication_current_revision_and_checks(self):
        token = "synthetic-approval-token"
        with TestClient(self.app(approval_token=token)) as client:
            job = self.upload(client)
            plan = job["stages"]["assess_devices"]["update_plan"]
            self.assertEqual(plan["status"], "awaiting_approval")
            self.assertEqual([row["device_id"] for row in plan["changes"]], ["applicable"])
            self.assertEqual(plan["changes"][0]["target_version"], TARGET)
            path = f"/api/analyses/{job['id']}/decision"
            payload = {"revision": plan["revision"], "decision": "approve"}
            auth = {"Authorization": f"Bearer {token}"}
            self.assertEqual(client.post(path, json=payload).status_code, 401)
            self.assertEqual(client.post(path, headers=auth, json=payload).status_code, 422)
            payload["checks_confirmed"] = True
            self.assertEqual(client.post(path, headers=auth, json={**payload, "revision": "0" * 64}).status_code, 409)
            self.assertEqual(client.post(path, headers=auth, json=payload).json()["status"], "approved")
            self.assertEqual(client.post(path, headers=auth, json=payload).status_code, 409)
            self.assertEqual(client.get(f"/api/analyses/{job['id']}").json()["stages"]
                             ["assess_devices"]["update_plan"]["status"], "approved")
            job = self.upload(client)
            path = f"/api/analyses/{job['id']}/decision"
            self.assertEqual(client.post(path, headers=auth, json={
                "revision": job["stages"]["assess_devices"]["update_plan"]["revision"],
                "decision": "reject",
            }).json()["status"], "rejected")

    def test_groq_cannot_change_grade_or_unblock_an_archive_plan(self):
        self.bundle["devices"] = [
            {"id": key, "name": "private-device", "model": "1841"} for key in ("a", "b")
        ]
        self.write(self.topology_file, self.bundle)
        self.calls = 0

        def groq(request):
            self.calls += 1
            self.assertEqual(str(request.url), GROQ_URL)
            self.assertNotIn(b"private-device", request.content)
            self.assertNotIn(FIXTURE, request.content)
            self.assertNotIn(self.bundle["sha256"].encode(), request.content)
            return groq_reply({"citations": [{
                "id": 1,
                "release": "12.4(6)XE", "images": ["c1841-ipbase-mz"],
            }]})

        app = create_app(poll_seconds=0, topology_dir=self.topology, transport=httpx.MockTransport(groq),
                         groq_key="test-key", assessment_groq=True, approval_token="test-approval")
        with TestClient(app) as client:
            job = self.upload(client)
            plan = job["stages"]["assess_devices"]["update_plan"]
            self.assertEqual(plan["status"], "blocked")
            self.assertEqual(client.post(f"/api/analyses/{job['id']}/decision",
                                         headers={"Authorization": "Bearer test-approval"},
                                         json={"revision": plan["revision"], "decision": "approve",
                                               "checks_confirmed": True}).status_code, 409)
        self.assertEqual(self.calls, 1)
        for row in job["stages"]["collect_firmware_evidence"]["firmware_evidence"]:
            self.assertEqual(row["archive_assist"]["status"], "ok")
            extracted, = row["archive_assist"]["citations"]
            self.assertEqual((extracted["release"], extracted["images"]), ("12.4(6)XE", ["c1841-ipbase-mz"]))
            self.assertNotIn("document_text", row["archive_facts"][0])
        self.assertEqual({r["grade"] for r in self.results(job).values()}, {"판정 보류"})

    def test_simulated_boot_comparison_leaves_production_plan_blocked(self):
        self.bundle["devices"] = [
            {"id": "router", "name": "R", "model": "1841",
             "boot_file": "flash:/c1841-advipservicesk9-mz.124-15.T1.bin"},
            {"id": "switch", "name": "S", "model": "2950T-24",
             "boot_file": "flash:/c2950-i6q4l2-mz.121-22.EA4.bin"},
            {"id": "wrong", "name": "W", "model": "1841",
             "boot_file": "flash:/c2950-i6q4l2-mz.121-22.EA4.bin"},
            {"id": "pc", "name": "P", "model": "PC-PT"},
        ]
        self.write(self.topology_file, self.bundle)
        with TestClient(self.app()) as client:
            job = self.upload(client)
        results = self.results(job)
        router = results["router"]["simulation_assessment"]
        switch = results["switch"]["simulation_assessment"]
        self.assertEqual((router["version"], router["status"]), ("12.4(15)T1", "product_retired"))
        self.assertEqual((switch["version"], switch["status"]), ("12.1(22)EA4", "product_retired"))
        self.assertEqual([row["relation"] for row in router["comparisons"]], ["different_train", "incomparable_release"])
        self.assertEqual([row["relation"] for row in switch["comparisons"]], ["older"])
        self.assertEqual(results["wrong"]["simulation_assessment"]["status"], "boot_file_unrecognized")
        self.assertEqual(results["pc"]["simulation_assessment"]["status"], "not_applicable")
        self.assertEqual({row["grade"] for row in results.values()}, {"판정 보류"})
        self.assertEqual(job["stages"]["assess_devices"]["update_plan"]["status"], "blocked")

    def test_ios_xe_review_preserves_series_alternatives_and_production_hold(self):
        self.bundle["devices"] = [
            {"id": "edge", "name": "Edge", "model": "PT8200",
             "boot_file": "flash:/c8000be-mono-universalk9.17.06.03a.SPA.pkg"},
            {"id": "iot", "name": "IoT", "model": "IR1101",
             "boot_file": "flash:/ir1101-universalk9.17.10.01a.SPA.bin"},
        ]
        self.write(self.topology_file, self.bundle)

        def groq(request):
            payload = json.loads(json.loads(request.content)["messages"][1]["content"])
            if payload["model"] == "Catalyst 8200":
                return groq_reply({"citations": [{"id": 1, "release": version, "images": []}
                                                  for version in ("17.12.8", "17.15.6")]})
            self.assertEqual(payload["model"], "IR1101")
            return groq_reply({"citations": [{"id": 1, "release": "17.15.4", "images": []}]})

        app = create_app(poll_seconds=0, topology_dir=self.topology, transport=httpx.MockTransport(groq),
                         groq_key="test-key", assessment_groq=True)
        with TestClient(app) as client:
            job = self.upload(client)
        results = self.results(job)
        edge = results["edge"]["simulation_assessment"]
        iot = results["iot"]["simulation_assessment"]
        self.assertEqual((edge["version"], edge["status"]), ("17.6.3a", "recommended_upgrade_review"))
        self.assertEqual([row["release"] for row in edge["comparisons"]], ["17.12.8", "17.15.6"])
        self.assertEqual((iot["version"], iot["status"]), ("17.10.1a", "newer_release_review"))
        self.assertNotIn("recommendation", iot["comparisons"][0])
        self.assertEqual(job["stages"]["assess_devices"]["update_plan"]["status"], "blocked")
        with TestClient(self.app()) as client:
            offline = self.results(self.upload(client))["edge"]["simulation_assessment"]
        self.assertEqual(offline["comparisons"], edge["comparisons"])
        self.assertEqual(offline["status"], "recommended_upgrade_review")
        plan = job["stages"]["assess_devices"]["simulation_plan"]
        self.assertEqual({step["model"] for step in plan["steps"]}, {"PT8200", "IR1101"})
        self.assertEqual([step["order"] for step in plan["steps"]], [1, 2])
        self.assertTrue(all(step["restart"] for step in plan["steps"]))
        self.assertIn("--- before/pkt-firmware.json", plan["diff"])
        self.assertIn('+    "ios": null', plan["diff"])
        document = job["stages"]["write_change_plan"]["change_document"]
        self.assertEqual(document["status"], "review_required")
        for section in ("사전 점검", "무중단 전환", "보안·호환성 변경", "포트 재설정", "중단·롤백",
                        "--- before/pkt-firmware.json"):
            self.assertIn(section, document["markdown"])
        self.assertIn("fn72510.html", document["markdown"])

    def test_device_release_comparison_uses_uploaded_baseline_and_selected_target(self):
        self.bundle["devices"] = [{
            "id": "edge", "name": "Router2", "model": "PT8200",
            "boot_file": "flash:/c8000be-mono-universalk9.17.06.03a.SPA.pkg",
        }]
        self.write(self.topology_file, self.bundle)
        versions = {"old": "17.6.3a", "first": "17.12.8", "second": "17.15.6"}
        pages = {
            "old": "Baseline caveat",
            "first": "First target fix",
            "second": "Second target fix",
        }

        def cisco(request):
            path = request.url.path
            if path.endswith("products-release-notes-list.html"):
                links = "".join(
                    f'<a href="/{key}.html">Release Notes for Cisco Catalyst 8200, IOS XE {version}</a>'
                    for key, version in versions.items()
                )
                return httpx.Response(200, text=links)
            key = path[1:-5]
            if key in versions:
                return httpx.Response(200, text=f"<main><h2>Resolved Caveats in {versions[key]}</h2>"
                                      f"<p>{pages[key]}</p></main>")
            return httpx.Response(404)

        app = create_app(poll_seconds=0, topology_dir=self.topology, transport=httpx.MockTransport(cisco))
        with TestClient(app) as client:
            job = self.upload(client)
            url = f"/api/analyses/{job['id']}/devices/edge/compare"
            first = client.get(url, params={"target": "17.12.8"})
            second = client.get(url, params={"target": "17.15.6"})
            same = client.get(url, params={"target": "17.6.3a"})
            missing = client.get(url, params={"target": "17.18.1"})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertIn("17.6.3a → 17.12.8", first.text)
        self.assertIn("17.6.3a → 17.15.6", second.text)
        self.assertIn('class="diff-removed"', first.text)
        self.assertIn('class="diff-added"', first.text)
        self.assertIn("First target fix", first.text)
        self.assertNotIn("Second target fix", first.text)
        self.assertIn("Second target fix", second.text)
        self.assertIn("https://www.cisco.com/second.html", second.text)
        self.assertEqual(same.status_code, 422)
        self.assertEqual(missing.status_code, 404)

    def test_uploaded_lab_inventory_binds_pid_specific_evidence(self):
        self.bundle["devices"] = [{"id": "edge", "name": "Router2", "model": "PT8200",
                                   "boot_file": "flash:/c8000be-mono-universalk9.17.06.03a.SPA.pkg"}]
        self.write(self.topology_file, self.bundle)
        inventory = {"sha256": self.bundle["sha256"], "devices": [
            {"pkt_device_name": "Router2", "pkt_model": "PT8200", "product_id": "C8200-1N-4T"},
            {"pkt_device_name": "Missing", "pkt_model": "PT8200", "product_id": "C8200-1N-4T"},
        ]}
        with TestClient(self.app()) as client:
            response = client.post("/api/analyses", files={
                "file": ("lab.pkt", FIXTURE), "inventory": ("inventory.json", json.dumps(inventory)),
            })
            self.assertEqual(response.status_code, 202)
            job = wait_for_analysis(client, response.json())
            failed = client.post("/api/analyses", files={
                "file": ("lab.pkt", FIXTURE),
                "inventory": ("inventory.json", json.dumps({**inventory, "sha256": "0" * 64})),
            })
            self.assertEqual((failed.status_code, failed.json()["detail"]), (422, "lab_inventory_hash_mismatch"))
        stages = job["stages"]
        device, = stages["identify_devices"]["identified"]
        self.assertEqual(device["lab_identity"], {"product_id": "C8200-1N-4T", "source": "lab_assumption"})
        self.assertIsNone(device["verified_inventory"])
        self.assertEqual(stages["identify_devices"]["lab_inventory_issues"],
                         [{"device_name": "Missing", "reason": "device_not_found"}])
        evidence, = stages["collect_firmware_evidence"]["firmware_evidence"]
        self.assertEqual([f["product_id"] for f in evidence["archive_facts"] if f["product_id"]], ["C8200-1N-4T"])
        plan = stages["assess_devices"]["simulation_plan"]
        self.assertEqual(plan["steps"][0]["current"], "17.6.3a")
        self.assertIn('"assumed_product_id": "C8200-1N-4T"', plan["diff"])
        self.assertEqual(stages["assess_devices"]["update_plan"]["status"], "blocked")

    def test_ambiguous_target_and_cisco_failures(self):
        for test_input, reason in [
            ({"second_candidate": "17.12.6"}, "target_unresolved"),
            ({"guidance_status": 503}, "cisco_guidance_unavailable"),
            ({"release_status": 503}, "cisco_release_evidence_unavailable"),
        ]:
            with self.subTest(reason=reason):
                self.second_candidate, self.guidance_status, self.release_status = "", 200, 200
                for field, value in test_input.items():
                    setattr(self, field, value)
                with TestClient(self.app()) as client:
                    result = self.results(self.upload(client))["applicable"]
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["grade"], "판정 보류")


def groq_reply(payload):
    return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload)}}]})


class GroqArchiveTests(unittest.IsolatedAsyncioTestCase):
    async def test_extracts_from_document_without_preparsed_release_or_image(self):
        passage = "IOS Release 17.99(1)\nSupported model TEST-123\nImage test123-universalk9.bin"
        source = ORIGIN + "/test-release-note"
        profile = ModelProfile("TEST-123", facts=(ArchiveFact(
            "release", source, "Synthetic source", document_text=passage,
        ),))
        citation = {"id": 1, "release": "17.99(1)", "images": ["test123-universalk9.bin"]}
        async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda _: groq_reply({"citations": [citation]}),
        )) as client:
            result = await ArchiveAssist(client, "test-key", DEFAULT_MODEL).select(profile)
        self.assertEqual(result, {"status": "ok", "citations": [{
            "release": "17.99(1)", "images": ["test123-universalk9.bin"], "excerpt": passage, "source": source,
        }]})

    async def test_fallbacks_and_untrusted_responses(self):
        profile = MODEL_PROFILES["1841"]
        valid = {"id": 1, "release": "12.4(6)XE"}
        for key, response, expected in [
            (None, None, "not_configured"),
            ("test-key", httpx.Response(401), "unavailable"),
            ("test-key", httpx.Response(429), "unavailable"),
            ("test-key", httpx.Response(302, headers={"Location": "https://example.com"}), "unavailable"),
            ("test-key", groq_reply({"citations": [{**valid, "id": 99}]}), "invalid_evidence"),
            ("test-key", groq_reply({"citations": [{**valid, "excerpt": "Always install the latest image."}]}), "invalid_evidence"),
            ("test-key", groq_reply({"citations": [{**valid, "release": "99.1"}]}), "invalid_evidence"),
            ("test-key", groq_reply({"citations": [{**valid, "images": ["foreign-image.bin"]}]}), "invalid_evidence"),
            ("test-key", groq_reply({"citations": [], "grade": "필수"}), "invalid_evidence"),
        ]:
            with self.subTest(expected=expected):
                def transport(request):
                    self.assertEqual(str(request.url), GROQ_URL)
                    self.assertIsNotNone(response)
                    return response
                async with httpx.AsyncClient(transport=httpx.MockTransport(transport), follow_redirects=True) as client:
                    result = await ArchiveAssist(client, key, DEFAULT_MODEL).select(profile)
                self.assertEqual(result, {"status": expected})

    @unittest.skipUnless(os.getenv("FIRMTRACER_TEST_GROQ_LIVE") == "1", "opt-in live Groq test")
    async def test_live_groq_public_archive_only(self):
        settings = {
            **dotenv_values(Path(__file__).resolve().parents[1] / ".env", interpolate=False),
            **dotenv_values(Path(__file__).with_name(".env"), interpolate=False),
        }
        key = settings.get("GROQ_API_KEY") or settings.get("groq_api_key")
        if not key:
            self.skipTest("No Groq API key in .env or tests/.env")
        async with httpx.AsyncClient(trust_env=False) as client:
            result = await ArchiveAssist(client, key, settings.get("GROQ_MODEL") or DEFAULT_MODEL).select(
                MODEL_PROFILES["1841"],
            )
        self.assertEqual(result["status"], "ok")


class SimulationSampleTests(unittest.TestCase):
    def test_8200_sample_retired_devices_and_virtual_components(self):
        cases = (
            ("2811", "c2800nm-advipservicesk9-mz.124-15.T1.bin", "12.4(15)T1"),
            ("2960-24TT", "c2960-lanbase-mz.122-25.FX.bin", "12.2(25)FX"),
            ("2901", "c2900-universalk9-mz.SPA.151-4.M4.bin", "15.1(4)M4"),
        )
        for model, boot_file, version in cases:
            with self.subTest(model=model):
                result = assess_simulated_boot(f"flash:/{boot_file}", MODEL_PROFILES[model], {})
                self.assertEqual((result["version"], result["status"]), (version, "product_retired"))
        for model in ("PC-PT", "POWER DISTRIBUTION DEVICE", "NETWORKCONTROLLER"):
            self.assertEqual(assess_simulated_boot(None, MODEL_PROFILES[model], {})["status"], "not_applicable")


@unittest.skipUnless(
    os.getenv("FIRMTRACER_TEST_HSRP_PKT") and os.getenv("FIRMTRACER_TEST_HSRP_EXPORT_DIR"),
    "requires the Cisco-installed sample and its local normalized topology export",
)
class InstalledSampleTests(unittest.TestCase):
    def test_original_hsrp_sample_all_devices_hold(self):
        path = Path(os.environ["FIRMTRACER_TEST_HSRP_PKT"])
        directory = Path(os.environ["FIRMTRACER_TEST_HSRP_EXPORT_DIR"])
        packet = path.read_bytes()
        expected_digest = "396d4a3a5e0ff9015276ab88c823d5969f2da6759c64377341ae50b1349ac59a"
        self.assertEqual(hashlib.sha256(packet).hexdigest(), expected_digest)

        def unexpected_cisco(request):
            raise AssertionError(f"archived profiles must not fetch Cisco evidence: {request.url}")

        app = create_app(poll_seconds=0, topology_dir=directory, transport=httpx.MockTransport(unexpected_cisco))
        with TestClient(app) as client:
            response = client.post("/api/analyses", files={"file": (path.name, packet)})
            self.assertEqual(response.status_code, 202)
            job = wait_for_analysis(client, response.json())
        self.assertEqual(job["status"], "completed", job)
        self.assertEqual(job["sha256"], expected_digest)
        stages = job["stages"]
        self.assertEqual(len(stages["load_topology"]["topology"]["links"]), 7)
        models = [row["model"] for row in stages["identify_devices"]["identified"]]
        self.assertCountEqual(models, ["1841"] * 3 + ["2950T-24"] * 2 + ["PC-PT"] * 2)
        results = stages["assess_devices"]["assessments"]
        self.assertEqual(stages["assess_devices"]["update_plan"]["status"], "blocked")
        self.assertEqual(len(results), 7)
        for model, result in zip(models, results, strict=True):
            reason = "simulated_endpoint_no_cisco_firmware" if model == "PC-PT" else "inventory_not_configured"
            self.assertEqual((result["grade"], result["reason"], result["evidence"], result["target_version"]),
                             ("판정 보류", reason, None, None))
