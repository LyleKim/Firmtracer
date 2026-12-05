"""Read-only device assessment from a local, normalized topology export."""

import asyncio
import hashlib
import logging
import os
import re
import signal
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Protocol, TypedDict
from uuid import uuid4

import httpx
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, ValidationError, model_validator

from firmware.cisco import VERSION, version_key
from firmware.change_document import build_change_document
from firmware.model_sources import MODEL_PROFILES
from firmware.monitor import difference, recommend, releases
from firmware.simulation_boot import assess_simulated_boot
from firmware.simulation_plan import build_simulation_plan
from firmware.update_plan import build_update_plan

MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_LOCAL_JSON_BYTES = 2 * 1024 * 1024
STAGES = ("load_topology", "identify_devices", "collect_firmware_evidence", "assess_devices", "write_change_plan")
MODEL_FAMILIES = {
    "nexus": re.compile(r"N9K-C9[A-Z0-9]+(?:-[A-Z0-9]+)*"),
    "catalyst": re.compile(r"C9300(?:LM|L|X)?-[A-Z0-9]+(?:-[A-Z0-9]+)*"),
    "ucs": re.compile(r"UCSC-C[0-9]{3}(?:-[A-Z0-9]+)+"),
}
logger = logging.getLogger(__name__)

Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]
Digest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class LocalRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Device(LocalRecord):
    id: Label
    name: Label
    model: Label
    boot_file: Label | None = None


class Link(LocalRecord):
    from_device: Label
    from_port: Label
    to_device: Label
    to_port: Label


class Topology(LocalRecord):
    sha256: Digest
    source: Label
    devices: list[Device] = Field(min_length=1, max_length=500)
    links: list[Link] = Field(default_factory=list, max_length=2000)

    @model_validator(mode="after")
    def validate_ids(self):
        ids = {device.id for device in self.devices}
        if len(ids) != len(self.devices):
            raise ValueError("device IDs must be unique")
        if any(link.from_device not in ids or link.to_device not in ids for link in self.links):
            raise ValueError("link endpoints must reference known device IDs")
        return self


class InventoryDevice(LocalRecord):
    source: Label
    model: Label
    current_version: Label | None = None
    features: dict[Label, StrictBool] = Field(default_factory=dict)


class Inventory(LocalRecord):
    sha256: Digest
    devices: dict[Label, InventoryDevice]


class LabInventoryDevice(LocalRecord):
    pkt_device_name: Label
    pkt_model: Label
    product_id: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,39}$")]
    identity_source: Literal["lab_assumption"] = "lab_assumption"


class LabInventory(LocalRecord):
    sha256: Digest | None = None
    devices: list[LabInventoryDevice] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def validate_names(self):
        if len({row.pkt_device_name for row in self.devices}) != len(self.devices):
            raise ValueError("device names in the inventory must be unique")
        return self


class Applicability(LocalRecord):
    review_source: Label
    model: Label
    current_version: Label
    target_version: Label
    required_features: dict[Label, StrictBool]
    release_source: Label
    release_text: str = Field(min_length=1, max_length=4000)


class ApplicabilityRules(LocalRecord):
    rules: list[Applicability] = Field(default_factory=list, max_length=1000)


class AssessmentError(Exception):
    """A job error with a safe, public reason code."""


class TopologyExtractor(Protocol):
    async def extract(self, packet: bytes) -> Topology: ...


def read_local_record(path, schema, missing, invalid):
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_LOCAL_JSON_BYTES + 1)
        if len(data) > MAX_LOCAL_JSON_BYTES:
            raise AssessmentError(invalid)
        return schema.model_validate_json(data)
    except FileNotFoundError as exc:
        raise AssessmentError(missing) from exc
    except (OSError, ValidationError) as exc:
        raise AssessmentError(invalid) from exc


@dataclass(frozen=True)
class LocalTopologyExtractor:
    directory: Path | None

    async def extract(self, packet):
        if self.directory is None:
            raise AssessmentError("topology_extractor_not_configured")
        digest = hashlib.sha256(packet).hexdigest()
        return await asyncio.to_thread(
            read_local_record, self.directory / f"{digest}.json", Topology,
            "topology_export_missing", "topology_export_invalid",
        )


@dataclass(frozen=True)
class ExecutableTopologyExtractor:
    command: tuple[str, ...]
    timeout: float = 15

    async def extract(self, packet):
        try:
            process = await asyncio.create_subprocess_exec(
                *self.command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, start_new_session=True,
                env={key: value for key, value in os.environ.items()
                     if key.upper() not in {"GROQ_API_KEY", "FIRMTRACER_APPROVAL_TOKEN"}},
            )
        except (OSError, ValueError) as exc:
            raise AssessmentError("topology_converter_unavailable") from exc

        async def send():
            try:
                process.stdin.write(packet)
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()

        async def receive():
            data = bytearray()
            while chunk := await process.stdout.read(65536):
                if len(data) + len(chunk) > MAX_LOCAL_JSON_BYTES:
                    raise AssessmentError("topology_converter_output_too_large")
                data.extend(chunk)
            return data

        writer = asyncio.create_task(send())
        reader = asyncio.create_task(receive())
        finished = False
        try:
            _, data, returncode = await asyncio.wait_for(
                asyncio.gather(writer, reader, process.wait()), self.timeout,
            )
            finished = True
        except asyncio.TimeoutError as exc:
            raise AssessmentError("topology_converter_timed_out") from exc
        finally:
            if not finished:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                writer.cancel()
                reader.cancel()
                await asyncio.gather(writer, reader, return_exceptions=True)
                # Drain buffered stdout after termination so the pipe transport can close.
                while await process.stdout.read(65536):
                    pass
                await process.wait()
        if returncode:
            raise AssessmentError("topology_converter_failed")
        try:
            return Topology.model_validate_json(data)
        except ValidationError as exc:
            raise AssessmentError("topology_converter_output_invalid") from exc


class AssessmentState(TypedDict, total=False):
    packet: bytes
    sha256: str
    topology: dict[str, Any]
    identified: list[dict[str, Any]]
    firmware_evidence: list[dict[str, Any]]
    assessments: list[dict[str, Any]]
    update_plan: dict[str, Any]
    simulation_plan: dict[str, Any]
    lab_inventory: LabInventory | None
    lab_inventory_issues: list[dict[str, str]]
    change_document: dict[str, str]


def model_key(model):
    key = " ".join(model.upper().split()).removeprefix("CISCO ")
    profile = MODEL_PROFILES.get(key)
    return profile.model if profile else key


def device_family(model):
    return next((family for family, pattern in MODEL_FAMILIES.items() if pattern.fullmatch(model)), None)


def match_lab_inventory(topology, inventory):
    matched = {}
    issues = []
    if inventory is None:
        return matched, issues
    by_name = {}
    for device in topology["devices"]:
        by_name.setdefault(device["name"], []).append(device)
    for row in inventory.devices:
        devices = by_name.get(row.pkt_device_name, [])
        pid = row.product_id.upper()
        reason = "device_not_found"
        if len(devices) > 1:
            reason = "ambiguous_device_name"
        elif devices:
            device = devices[0]
            model = model_key(device["model"])
            profile = MODEL_PROFILES.get(model)
            if model_key(row.pkt_model) != model:
                reason = "model_mismatch"
            elif not profile or pid not in profile.lab_product_ids:
                reason = "product_id_not_supported"
            else:
                matched[device["id"]] = {"product_id": pid, "source": row.identity_source}
                continue
        issues.append({"device_name": row.pkt_device_name, "reason": reason})
    return matched, issues


class DeviceAssessment:
    def __init__(self, monitor, guidance, extractor, inventory_dir, rules_path, archive_assist=None):
        self.monitor = monitor
        self.guidance = guidance
        self.extractor = extractor
        self.inventory_dir = inventory_dir
        self.rules_path = rules_path
        self.archive_assist = archive_assist
        graph = StateGraph(AssessmentState)
        for stage in STAGES:
            graph.add_node(stage, getattr(self, stage))
        for before, after in zip((START, *STAGES), (*STAGES, END)):
            graph.add_edge(before, after)
        self.graph = graph.compile()

    async def load_topology(self, state):
        topology = await self.extractor.extract(state["packet"])
        if topology.sha256 != state["sha256"]:
            raise AssessmentError("topology_export_hash_mismatch")
        return {"topology": topology.model_dump()}

    async def identify_devices(self, state):
        inventory = {}
        inventory_status = "inventory_not_configured"
        if self.inventory_dir is not None:
            digest = state["sha256"]
            try:
                record = await asyncio.to_thread(
                    read_local_record, self.inventory_dir / f"{digest}.json", Inventory,
                    "inventory_missing", "inventory_invalid",
                )
                if record.sha256 != digest:
                    raise AssessmentError("inventory_hash_mismatch")
                inventory = record.devices
                inventory_status = "inventory_device_missing"
            except AssessmentError as exc:
                inventory_status = str(exc)

        lab_devices, lab_issues = match_lab_inventory(state["topology"], state.get("lab_inventory"))
        identified = []
        for device in state["topology"]["devices"]:
            model = model_key(device["model"])
            family = device_family(model)
            profile = MODEL_PROFILES.get(model)
            observed = inventory.get(device["id"])
            reason = "unsupported_model"
            verified = None
            if profile and profile.simulated_endpoint:
                reason = "simulated_endpoint_no_cisco_firmware"
            elif profile or family is not None:
                reason = inventory_status
                if observed is not None:
                    reason = "inventory_model_mismatch"
                    if model_key(observed.model) == model:
                        verified = observed.model_dump()
                        reason = "missing_current_version"
                        if observed.current_version:
                            if profile:
                                reason = "archive_compatibility_unverified"
                            else:
                                reason = "invalid_current_version"
                                if VERSION[family].fullmatch(observed.current_version) and not observed.current_version.endswith(".x"):
                                    reason = None
            identified.append({
                "device_id": device["id"], "model": model, "family": family,
                "simulation": {"source": state["topology"]["source"], **device},
                "lab_identity": lab_devices.get(device["id"]),
                "verified_inventory": verified, "reason": reason,
            })
        return {"identified": identified, "lab_inventory_issues": lab_issues}

    async def collect_firmware_evidence(self, state):
        rules = []
        rules_status = "applicability_rules_not_configured"
        if self.rules_path is not None:
            try:
                configuration = await asyncio.to_thread(
                    read_local_record, self.rules_path, ApplicabilityRules,
                    "applicability_rules_missing", "applicability_rules_invalid",
                )
                rules = configuration.rules
                rules_status = "applicability_unresolved"
            except AssessmentError as exc:
                rules_status = str(exc)
        evidence = []
        release_cache = {}
        archive_cache = {}
        for device in state["identified"]:
            result = await self.collect_device(device, rules, rules_status, release_cache)
            profile = MODEL_PROFILES.get(device["model"])
            if self.archive_assist and profile and profile.facts:
                if profile.model not in archive_cache:
                    archive_cache[profile.model] = await self.archive_assist.select(profile)
                result["archive_assist"] = archive_cache[profile.model]
            evidence.append({"device_id": device["device_id"], "lab_identity": device["lab_identity"], **result})
        return {"firmware_evidence": evidence}

    async def collect_device(self, device, rules, rules_status, release_cache):
        profile = MODEL_PROFILES.get(device["model"])
        if profile:
            pid = (device["lab_identity"] or {}).get("product_id")
            return {
                "reason": device["reason"],
                "firmware_applicability": "not_applicable" if profile.simulated_endpoint else "unverified",
                "archive_facts": [
                    {**{key: value for key, value in asdict(fact).items() if key != "document_text"},
                     "model": fact.product_id or profile.model, "provenance": "reviewed_cisco_archive"}
                    for fact in profile.facts if fact.product_id is None or fact.product_id == pid
                ],
            }
        if device["reason"]:
            return {"reason": device["reason"]}
        family, model = device["family"], device["model"]
        inventory = device["verified_inventory"]
        current = inventory["current_version"]
        guidance = await self.guidance.recommendations(family)
        if guidance["rows"] is None:
            reason = "cisco_guidance_unavailable" if guidance["available"] else "target_unresolved"
            return {"reason": reason, "guidance_source": guidance["source"]}

        rows = [row for row in guidance["rows"] if model_key(row["condition"]) == model]
        candidates = sorted({
            version for row in rows for version in row["versions"]
            if not version.endswith(".x") and version_key(version) > version_key(current)
        }, key=lambda version: (version_key(version), version))
        context = {"guidance_source": guidance["source"], "candidates": candidates}
        if len(candidates) != 1:
            return {**context, "reason": "target_unresolved"}
        target = candidates[0]
        context["target_version"] = target

        key = (family, current, target)
        if key not in release_cache:
            try:
                snapshot = await self.monitor.load_missing(family, (current, target))
                versions = releases(snapshot)
                # Compare release-specific entries only. Shared and intermediate notes
                # need separate applicability reviews before they can support a grade.
                release_cache[key] = difference(versions[current]["items"], versions[target]["items"])
            except (httpx.HTTPError, KeyError, ValueError):
                release_cache[key] = None
        added = release_cache[key]
        if added is None:
            return {**context, "reason": "cisco_release_evidence_unavailable"}

        matching = [
            rule for rule in rules if model_key(rule.model) == model
            and (rule.current_version, rule.target_version) == (current, target)
        ]
        applicable = []
        missing = set()
        has_confirmed_conditions = False
        for rule in matching:
            facts = inventory["features"]
            if any(name in facts and facts[name] != expected for name, expected in rule.required_features.items()):
                continue
            unknown = rule.required_features.keys() - facts.keys()
            if unknown:
                missing.update(unknown)
                continue
            has_confirmed_conditions = True
            for item in added:
                if item["category"] in {"security", "fixed", "features", "upgrade"} and (
                    item["source"], item["text"]
                ) == (rule.release_source, rule.release_text):
                    applicable.append({"item": item, "review_source": rule.review_source,
                                       "required_features": rule.required_features})

        reason = rules_status
        if applicable:
            reason = None
        elif missing:
            reason = "missing_feature_facts"
        elif has_confirmed_conditions:
            reason = "reviewed_release_evidence_missing"
        elif matching:
            reason = "feature_conditions_not_met"
        return {**context, "reason": reason, "missing_features": sorted(missing), "applicable": applicable}

    async def assess_devices(self, state):
        devices = {device["device_id"]: device for device in state["identified"]}
        assessments = [
            {"device_id": row["device_id"], "reason": row["reason"],
             "target_version": row.get("target_version"),
             "simulation_assessment": assess_simulated_boot(
                 devices[row["device_id"]]["simulation"].get("boot_file"),
                 MODEL_PROFILES.get(devices[row["device_id"]]["model"]),
                 row,
             ),
             **recommend([entry["item"] for entry in row.get("applicable", [])])}
            for row in state["firmware_evidence"]
        ]
        return {
            "assessments": assessments,
            "update_plan": build_update_plan(state["sha256"], state["topology"], state["identified"], assessments),
            "simulation_plan": build_simulation_plan(state["topology"], assessments, state["firmware_evidence"]),
        }

    async def write_change_plan(self, state):
        return {"change_document": build_change_document(state["simulation_plan"])}


class AssessmentJobs:
    def __init__(self, graph):
        self.graph = graph
        self.queue = asyncio.Queue(maxsize=8)
        self.jobs = {}

    def submit(self, packet, lab_inventory=None):
        if self.queue.full():
            raise AssessmentError("assessment_queue_full")
        if len(self.jobs) >= 64:
            finished = next((key for key, job in self.jobs.items() if job["status"] in {"completed", "failed"}), None)
            if finished is not None:
                del self.jobs[finished]
        job_id = uuid4().hex
        digest = hashlib.sha256(packet).hexdigest()
        if lab_inventory and lab_inventory.sha256 and lab_inventory.sha256 != digest:
            raise AssessmentError("lab_inventory_hash_mismatch")
        job = {"id": job_id, "sha256": digest, "status": "queued", "stage": None, "stages": {}}
        self.jobs[job_id] = job
        self.queue.put_nowait((job, packet, lab_inventory))
        return {**job, "stages": {}}

    async def execute(self, job, packet, lab_inventory):
        async for update in self.graph.astream(
            {"packet": packet, "sha256": job["sha256"], "lab_inventory": lab_inventory}, stream_mode="updates",
        ):
            for stage, output in update.items():
                job["stages"][stage] = output
                index = STAGES.index(stage) + 1
                job["stage"] = STAGES[index] if index < len(STAGES) else None

    async def run(self):
        while True:
            job, packet, lab_inventory = await self.queue.get()
            job.update(status="running", stage=STAGES[0])
            try:
                await asyncio.wait_for(self.execute(job, packet, lab_inventory), timeout=120)
            except AssessmentError as exc:
                job.update(status="failed", error=str(exc))
            except asyncio.TimeoutError:
                job.update(status="failed", error="assessment_timed_out")
            except Exception:
                logger.exception("Assessment job %s failed at %s", job["id"], job["stage"])
                job.update(status="failed", error="assessment_failed")
            else:
                job["status"] = "completed"
            finally:
                self.queue.task_done()
                del packet, lab_inventory
