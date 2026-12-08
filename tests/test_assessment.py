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

from firmware.assessment import MAX_LOCAL_JSON_BYTES, STAGES, ExecutableTopologyExtractor
from firmware.cisco import FAMILIES, ORIGIN
from firmware.guidance import RECOMMENDED
from firmware.main import create_app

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

    def app(self):
        return create_app(
            poll_seconds=0, transport=httpx.MockTransport(self.mock_cisco),
            topology_dir=self.topology, inventory_dir=self.inventory, applicability_file=self.rules,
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
        self.assertEqual(len(results), 7)
        for model, result in zip(models, results, strict=True):
            reason = "simulated_endpoint_no_cisco_firmware" if model == "PC-PT" else "inventory_not_configured"
            self.assertEqual((result["grade"], result["reason"], result["evidence"], result["target_version"]),
                             ("판정 보류", reason, None, None))
