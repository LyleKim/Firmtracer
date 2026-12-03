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
from typing import Annotated, Any, Protocol, TypedDict
from uuid import uuid4

import httpx
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, ValidationError, model_validator

from firmware.cisco import VERSION, version_key
from firmware.model_sources import MODEL_PROFILES
from firmware.monitor import difference, recommend, releases

MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_LOCAL_JSON_BYTES = 2 * 1024 * 1024
STAGES = ("load_topology", "identify_devices", "collect_firmware_evidence", "assess_devices")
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


def model_key(model):
    key = " ".join(model.upper().split()).removeprefix("CISCO ")
    profile = MODEL_PROFILES.get(key)
    return profile.model if profile else key


def device_family(model):
    return next((family for family, pattern in MODEL_FAMILIES.items() if pattern.fullmatch(model)), None)


class DeviceAssessment:
    def __init__(self, monitor, guidance, extractor, inventory_dir, rules_path):
        self.monitor = monitor
        self.guidance = guidance
        self.extractor = extractor
        self.inventory_dir = inventory_dir
        self.rules_path = rules_path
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
                "verified_inventory": verified, "reason": reason,
            })
        return {"identified": identified}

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
        for device in state["identified"]:
            result = await self.collect_device(device, rules, rules_status, release_cache)
            evidence.append({"device_id": device["device_id"], **result})
        return {"firmware_evidence": evidence}

    async def collect_device(self, device, rules, rules_status, release_cache):
        profile = MODEL_PROFILES.get(device["model"])
        if profile:
            return {
                "reason": device["reason"],
                "firmware_applicability": "not_applicable" if profile.simulated_endpoint else "unverified",
                "archive_facts": [
                    {**asdict(fact), "model": profile.model, "provenance": "reviewed_cisco_archive"}
                    for fact in profile.facts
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
        return {"assessments": [
            {"device_id": row["device_id"], "reason": row["reason"],
             "target_version": row.get("target_version"),
             **recommend([entry["item"] for entry in row.get("applicable", [])])}
            for row in state["firmware_evidence"]
        ]}


class AssessmentJobs:
    def __init__(self, graph):
        self.graph = graph
        self.queue = asyncio.Queue(maxsize=8)
        self.jobs = {}

    def submit(self, packet):
        if self.queue.full():
            raise AssessmentError("assessment_queue_full")
        if len(self.jobs) >= 64:
            finished = next((key for key, job in self.jobs.items() if job["status"] in {"completed", "failed"}), None)
            if finished is not None:
                del self.jobs[finished]
        job_id = uuid4().hex
        digest = hashlib.sha256(packet).hexdigest()
        job = {"id": job_id, "sha256": digest, "status": "queued", "stage": None, "stages": {}}
        self.jobs[job_id] = job
        self.queue.put_nowait((job, packet))
        return {**job, "stages": {}}

    async def execute(self, job, packet):
        async for update in self.graph.astream({"packet": packet, "sha256": job["sha256"]}, stream_mode="updates"):
            for stage, output in update.items():
                job["stages"][stage] = output
                index = STAGES.index(stage) + 1
                job["stage"] = STAGES[index] if index < len(STAGES) else None

    async def run(self):
        while True:
            job, packet = await self.queue.get()
            job.update(status="running", stage=STAGES[0])
            try:
                await asyncio.wait_for(self.execute(job, packet), timeout=120)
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
                del packet
