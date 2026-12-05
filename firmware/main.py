import asyncio
import json
import os
from datetime import datetime, timezone
from hmac import compare_digest
from contextlib import asynccontextmanager, suppress
from html import escape
from pathlib import Path
from typing import Literal

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError

from firmware.archive_assist import ArchiveAssist
from firmware.analysis_ui import BASE_STYLES, render_analysis
from firmware.assessment import (
    MAX_LOCAL_JSON_BYTES, MAX_UPLOAD_BYTES, AssessmentError, AssessmentJobs, DeviceAssessment,
    ExecutableTopologyExtractor, LabInventory, LocalTopologyExtractor,
)
from firmware.cisco import DEVICE_RELEASE_CATALOGS, FAMILIES, VERSION
from firmware.guidance import CiscoGuidance
from firmware.monitor import Monitor, Store, compare, release_versions, releases
from firmware.summary import DEFAULT_MODEL, Summarizer

Family = Literal["nexus", "catalyst", "ucs"]


class PlanDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    decision: Literal["approve", "reject"]
    checks_confirmed: StrictBool = False


CATEGORY_LABELS = {
    "history": "릴리스 이력", "security": "보안", "known": "알려진 문제",
    "fixed": "수정된 문제", "upgrade": "업그레이드", "compatibility": "호환성",
    "features": "기능", "overview": "개요",
}
EVENT_LABELS = {"new_release": "새 릴리스", "document_revision": "문서 개정"}


def create_app(
    database_url=None, poll_seconds=3600, transport=None, groq_key=None, groq_model=DEFAULT_MODEL,
    *, topology_dir=None, inventory_dir=None, applicability_file=None, topology_extractor=None,
    assessment_groq=False, approval_token=None,
):
    @asynccontextmanager
    async def lifespan(app):
        store = Store(database_url)
        async with httpx.AsyncClient(
            timeout=15, follow_redirects=True, transport=transport
        ) as client:
            monitor = Monitor(store, client)
            app.state.monitor = monitor
            app.state.guidance = CiscoGuidance(client)
            app.state.summarizer = Summarizer(client, groq_key, groq_model)
            assessment = DeviceAssessment(
                monitor, app.state.guidance,
                topology_extractor if topology_extractor is not None else LocalTopologyExtractor(topology_dir),
                inventory_dir, applicability_file,
                ArchiveAssist(client, groq_key, groq_model) if assessment_groq else None,
            )
            app.state.assessments = AssessmentJobs(assessment.graph)
            worker = asyncio.create_task(app.state.assessments.run())
            task = asyncio.create_task(monitor.poll(poll_seconds)) if poll_seconds > 0 else None
            try:
                yield
            finally:
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker
                if task:
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
                if store.engine is not None:
                    store.engine.dispose()

    app = FastAPI(title="Cisco 펌웨어 모니터", lifespan=lifespan)

    @app.post("/api/analyses", status_code=202)
    async def upload_topology(request: Request, response: Response, file: UploadFile,
                              inventory: UploadFile | None = None):
        try:
            if not (file.filename or "").lower().endswith(".pkt"):
                raise HTTPException(422, "pkt_file_required")
            if file.size is not None and file.size > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "pkt_file_too_large")
            packet = await file.read(MAX_UPLOAD_BYTES + 1)
            if len(packet) > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "pkt_file_too_large")
            if not packet:
                raise HTTPException(422, "pkt_file_empty")
            lab_inventory = None
            if inventory is not None:
                raw = await inventory.read(MAX_LOCAL_JSON_BYTES + 1)
                if len(raw) > MAX_LOCAL_JSON_BYTES:
                    raise HTTPException(413, "lab_inventory_too_large")
                try:
                    lab_inventory = LabInventory.model_validate_json(raw)
                except ValidationError as exc:
                    raise HTTPException(422, "lab_inventory_invalid") from exc
            try:
                job = request.app.state.assessments.submit(packet, lab_inventory)
            except AssessmentError as exc:
                status = 422 if str(exc) == "lab_inventory_hash_mismatch" else 503
                raise HTTPException(status, str(exc)) from exc
            response.headers["Location"] = f"/api/analyses/{job['id']}"
            return job
        finally:
            await file.close()
            if inventory is not None:
                await inventory.close()

    @app.get("/api/analyses/{analysis_id}")
    async def analysis_status(request: Request, analysis_id: str):
        job = request.app.state.assessments.jobs.get(analysis_id)
        if job is None:
            raise HTTPException(404, "analysis_not_found")
        return job

    @app.get("/api/analyses/{analysis_id}/devices/{device_id}/compare", response_class=HTMLResponse)
    async def compare_analysis_device(
        request: Request, analysis_id: str, device_id: str, target: str = Query(max_length=40),
    ):
        job = await analysis_status(request, analysis_id)
        if job["status"] != "completed":
            raise HTTPException(409, "분석 완료 후 릴리스를 비교할 수 있습니다.")
        stages = job["stages"]
        device = next((row for row in stages["identify_devices"]["identified"]
                       if row["device_id"] == device_id), None)
        if device is None:
            raise HTTPException(404, "분석에서 장비를 찾지 못했습니다.")
        assessment = next(row for row in stages["assess_devices"]["assessments"]
                          if row["device_id"] == device_id)
        family = {"PT8200": "edge8200", "IR1101": "ir1101"}.get(device["model"], device.get("family"))
        before = (device.get("verified_inventory") or {}).get("current_version")
        before = before or (assessment.get("simulation_assessment") or {}).get("version")
        if family not in DEVICE_RELEASE_CATALOGS and family not in FAMILIES:
            raise HTTPException(422, "이 모델에 연결된 릴리스 목록이 없습니다.")
        if not before or not all(VERSION[family].fullmatch(value) and not value.endswith(".x")
                                 for value in (before, target)) or target == before:
            raise HTTPException(422, "현재 버전과 다른 개별 릴리스 번호를 입력하세요.")
        try:
            if family in DEVICE_RELEASE_CATALOGS:
                snapshot, failures = await request.app.state.monitor.load_device_comparison(family, before, target)
                result = compare(snapshot, before, target)
                name, _ = DEVICE_RELEASE_CATALOGS[family]
            else:
                result = await comparison(request, family, before, target)
                name = FAMILIES[family][0]
                failures = []
        except KeyError as exc:
            raise HTTPException(404, f"Cisco 문서에서 개별 릴리스를 확인하지 못했습니다. {exc.args[0]}") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, "Cisco 릴리스 문서를 불러오지 못했습니다.") from exc

        summary = await request.app.state.summarizer.summarize(name, result)
        overview = render_summary(summary)
        if summary["status"] != "ok":
            order = ("security", "upgrade", "known", "fixed", "compatibility", "features")
            highlights = []
            for category in order:
                item = next((row for row in result["added"] if row["category"] == category), None)
                if item is not None:
                    highlights.append(item)
            overview += item_list(highlights) if highlights else ""
        missing = f"<p>읽지 못한 문서 계열 {escape(', '.join(failures))}</p>" if failures else ""
        return (
            f"<h4>{escape(before)} → {escape(target)} · 핵심 변경</h4>{overview}"
            f"<p>{escape(result['coverage'])}</p>{missing}"
            "<p>공동 릴리스 노트에는 다른 모델의 항목도 포함될 수 있습니다. 현재 장비 적용 여부는 Cisco 원문과 구성을 확인하세요.</p>"
            + render_diff(result, expanded=True)
        )

    @app.post("/api/analyses/{analysis_id}/decision")
    async def decide_plan(request: Request, analysis_id: str, decision: PlanDecision,
                          authorization: str = Header(default="")):
        if not approval_token:
            raise HTTPException(503, "approval_not_configured")
        if not compare_digest(authorization.encode(), f"Bearer {approval_token}".encode()):
            raise HTTPException(401, "approval_authentication_failed")
        job = request.app.state.assessments.jobs.get(analysis_id)
        if job is None:
            raise HTTPException(404, "analysis_not_found")
        plan = job["stages"].get("assess_devices", {}).get("update_plan")
        if job["status"] != "completed" or not plan or plan["status"] != "awaiting_approval":
            raise HTTPException(409, "plan_not_awaiting_approval")
        if plan["revision"] != decision.revision:
            raise HTTPException(409, "plan_revision_mismatch")
        if decision.decision == "approve" and not decision.checks_confirmed:
            raise HTTPException(422, "manual_checks_required")
        plan["status"] = "approved" if decision.decision == "approve" else "rejected"
        plan["decided_at"] = datetime.now(timezone.utc).isoformat()
        return {"status": plan["status"], "revision": plan["revision"], "decided_at": plan["decided_at"]}

    @app.get("/api/families")
    def families():
        return [{"id": key, "name": value[0], "source": value[1]} for key, value in FAMILIES.items()]

    @app.get("/analyses", response_class=HTMLResponse, include_in_schema=False)
    def analyses_ui():
        return render_analysis()

    @app.get("/assets/analysis.js", include_in_schema=False)
    def analyses_script():
        return FileResponse(Path(__file__).with_name("analysis.js"), media_type="text/javascript")

    @app.get("/api/{family}/releases")
    def versions(request: Request, family: Family):
        snapshot = request.app.state.monitor.store.get(family)
        return {
            "versions": release_versions(snapshot),
            "checked_at": snapshot.get("checked_at"),
            "errors": snapshot["errors"],
        }

    @app.get("/api/{family}/events")
    def events(request: Request, family: Family):
        return request.app.state.monitor.store.get(family)["events"]

    async def comparison(request, family, before, after):
        if not all(VERSION[family].fullmatch(version) for version in (before, after)):
            raise HTTPException(422, "이 장비군에 맞는 두 버전 번호를 입력하세요.")
        try:
            snapshot = await request.app.state.monitor.load_missing(family, (before, after))
            result = compare(snapshot, before, after)
            versions = releases(snapshot)
            result["guidance"] = await request.app.state.guidance.comparison(family, versions[before], versions[after])
            return result
        except KeyError as exc:
            raise HTTPException(404, f"Cisco 문서에서 버전을 찾지 못했습니다. {exc.args[0]}") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, f"Cisco 문서를 읽지 못했습니다. {exc}") from exc

    @app.get("/api/{family}/compare")
    async def compare_api(
        request: Request, family: Family, before: str = Query(max_length=40), after: str = Query(max_length=40),
        summarize: bool = False,
    ):
        result = await comparison(request, family, before, after)
        if summarize:
            result["summary"] = await request.app.state.summarizer.summarize(FAMILIES[family][0], result)
        return result

    @app.post("/api/{family}/scan")
    async def scan_api(request: Request, family: Family):
        monitor = request.app.state.monitor
        await monitor.scan(family)
        return versions(request, family)

    @app.post("/scan/{family}", include_in_schema=False)
    async def scan_ui(request: Request, family: Family):
        await request.app.state.monitor.scan(family)
        return RedirectResponse(f"/?family={family}", status_code=303)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def home(
        request: Request, family: Family = "nexus", before: str = Query("", max_length=40),
        after: str = Query("", max_length=40),
    ):
        monitor = request.app.state.monitor
        result = None
        error = ""
        if before and after:
            try:
                result = await comparison(request, family, before.strip(), after.strip())
                result['summary'] = await request.app.state.summarizer.summarize(FAMILIES[family][0], result)
            except HTTPException as exc:
                error = str(exc.detail)
        recommendations = (result["guidance"]["recommendations"] if result
                           else await request.app.state.guidance.recommendations(family))
        return render(family, monitor.store.get(family), before, after, result, error, recommendations)

    return app


def link(url, label="Cisco 원문"):
    return f'<a href="{escape(url, quote=True)}">{escape(label)}</a>'


def item_list(items):
    visible = items[:20]
    rows = "".join(
        f'<li><strong>{CATEGORY_LABELS[item["category"]]}</strong> {escape(item["text"][:500])} '
        f'{link(item["source"], "원문")}</li>'
        for item in visible
    )
    rest = f"<p>외 {len(items) - len(visible)}개 · 전체 항목은 API에서 확인</p>" if len(items) > len(visible) else ""
    return f"<ul>{rows}</ul>{rest}" if rows else "<p>감지된 항목 없음</p>"


def render_summary(summary):
    if summary["status"] != "ok":
        message = {
            "no_changes": "수집된 문서에서 텍스트 차이를 찾지 못했습니다.",
            "baseline_only": "차이는 기준 문서에서만 확인됩니다. 아래에서 해당 항목을 볼 수 있습니다.",
            "not_configured": "Groq 키가 설정되면 이곳에 AI 요약이 표시됩니다.",
            "unavailable": "지금은 AI 요약을 가져오지 못했습니다. 아래에서 문서 차이를 확인할 수 있습니다.",
        }[summary["status"]]
        return f"<p>{message}</p>"
    points = []
    for point in summary["points"]:
        sources = " · ".join(link(url, f"근거 {index}") for index, url in enumerate(point["sources"], 1))
        points.append(
            f'<li><small>{escape(point["kind"])}</small> <strong>{escape(point["title"])}</strong>'
            f'<div>{escape(point["detail"])} <small>{sources}</small></div></li>'
        )
    return f'<div class="brief"><p><strong>AI 요약</strong> {escape(summary["overview"])}</p><ul>{"".join(points)}</ul></div>'


def render_recommendations(data, before="", after=""):
    source = link(data["source"])
    if data["rows"] is None:
        status = "이 장비군의 권장판은 모델별 Cisco 문서에서 확인하세요." if not data["available"] else "Cisco 권장판 표를 불러오지 못했습니다."
        return f"<p>{status} {source}</p>"
    matches = []
    for version, label in ((after, "목표"), (before, "기준")):
        if any(version in row["versions"] for row in data["rows"]):
            matches.append(f'<span class="guidance-tag">{label} {escape(version)} · Cisco 권장</span>')
    rows = "".join(
        f'<li><strong>{escape(", ".join(row["versions"]))}</strong> · {escape(row["condition"])}</li>'
        for row in data["rows"]
    )
    message = "".join(matches) or ("<span>선택한 버전은 조회한 권장 표에 없습니다.</span>" if after else "")
    return (f'{message}<details><summary>Cisco 권장 버전과 적용 조건</summary>'
            f'<ul>{rows}</ul>{source}</details>')


def render_security(data, label, version):
    entries = []
    for row in data["advisories"]:
        severity = row["severity"]
        tone = " danger" if severity in {"Critical", "High"} else ""
        cvss = f' · 공지 CVSS {escape(row["cvss"])}' if row["cvss"] else ""
        cves = ", ".join(row["matched_cves"] or row["cves"])
        entries.append(
            f'<li><strong class="guidance-tag{tone}">Cisco {escape(severity)}{cvss}</strong> '
            f'{link(row["source"], row["title"])} <small>{escape(cves)}</small></li>'
        )
    if not entries:
        entries.append("<li>릴리스 노트와 연결된 Cisco 공지에서 심각도를 확인하지 못했습니다.</li>")
    references = [link(url, "연결된 보안 공지") for url in data["linked"] if url not in {row["source"] for row in data["advisories"]}]
    references += [link(url, "Cisco Field Notice") for url in data["field_notices"]]
    fix = f'<p><strong>보안 수정 언급</strong> · {link(data["fix_source"], "릴리스 노트")}</p>' if data["fix_source"] else ""
    cves = f'<p><small>릴리스 노트 CVE · {escape(", ".join(data["cves"]))}</small></p>' if data["cves"] else ""
    return (f'<div class="security-version"><strong>{label} {escape(version)}</strong>{fix}{cves}'
            f'<ul>{"".join(entries)}</ul><small>{" · ".join(references)}</small></div>')


def render_guidance(result):
    data = result["guidance"]
    security = "".join(
        render_security(data["security"][side], label, result[side])
        for side, label in (("to", "목표"), ("from", "기준")) if side == "to" or result["from"] != result["to"]
    )
    methods = "".join(
        f'<li><strong>{escape(label)}</strong> · {escape(text)} {link(source)}</li>'
        for label, text, source in data["install"]
    )
    evidence = (
        f'<details><summary>목표 릴리스 노트의 재부팅·설치 관련 문구</summary>{item_list(data["install_evidence"])}</details>'
        if data["install_evidence"] else "<p><small>수집한 목표 릴리스 노트에서 버전별 재부팅·설치 조건을 확인하지 못했습니다.</small></p>"
    )
    return f"""
    <div class="guidance"><h3>업데이트 전 확인</h3>
    {render_recommendations(data['recommendations'], result['from'], result['to'])}
    <h4>Cisco 보안 공지 심각도</h4>{security}
    <p><small>수집한 릴리스 노트에 연결된 공지의 심각도입니다. 전체 공지와 장비 적용 여부, 수정 버전은 Cisco에서 확인하세요. {link(data['security']['to']['source'], 'Cisco 보안 조회')}</small></p>
    <h4>재부팅·설치 방식</h4><ul>{methods}</ul>{evidence}</div>"""


def render_diff(result, *, expanded=False):
    columns = (
        ("removed", "−", "기준", result["from"]),
        ("added", "+", "목표", result["to"]),
    )
    by_category = {}
    for side, _, _, _ in columns:
        for item in result[side]:
            by_category.setdefault(item["category"], {}).setdefault(side, []).append(item)

    headers = "".join(
        f'<div><strong>{label} {escape(version)}</strong><small>{symbol}{len(result[side])}</small></div>'
        for side, symbol, label, version in columns
    )
    sections = []
    for category, label in CATEGORY_LABELS.items():
        if category not in by_category:
            continue
        panes = []
        for side, symbol, side_label, _ in columns:
            lines = []
            for item in by_category[category].get(side, ()):
                version = item.get("document_version")
                context = f'<small class="diff-version">중간 버전 {escape(version)}</small>' if version else ""
                lines.append(
                    f'<li class="diff-{side}"><span class="diff-sign" aria-hidden="true">{symbol}</span>'
                    f'<div>{context}{escape(item["text"])} <small>{link(item["source"], "원문")}</small></div></li>'
                )
            rows = "".join(lines) or '<li class="diff-empty">변경 항목 없음</li>'
            panes.append(f'<ul aria-label="{side_label} · {label}">{rows}</ul>')
        sections.append(f'<h4 class="diff-category">{label}</h4><div class="diff-grid">{"".join(panes)}</div>')

    content = (
        f'<div class="diff-view"><div class="diff-grid diff-head">{headers}</div>{"".join(sections)}</div>'
        if sections else "<p>감지된 문서 차이 없음</p>"
    )
    sources = " · ".join(link(url, f"문서 {index}") for index, url in enumerate(result["sources"], 1))
    middle = ", ".join(result["intermediate"]) or "없음"
    open_attribute = " open" if expanded else ""
    return f"""
    <details class="diff"{open_attribute}><summary>문서 차이 <span>−{len(result['removed'])} · +{len(result['added'])}</span></summary>
    <p><small>− 기준 쪽에서만 확인 · + 목표 쪽에서 확인. 문서의 표기 차이입니다.</small></p>
    {content}
    <p><small>수집된 중간 버전 {escape(middle)} · {sources}</small></p></details>"""


def render(family, snapshot, before, after, result, error, recommendations):
    tabs = " · ".join(
        f'<strong>{escape(name)}</strong>' if key == family else link(f"/?family={key}", name)
        for key, (name, _) in FAMILIES.items()
    )
    versions = release_versions(snapshot)
    options = "".join(f'<option value="{escape(version, quote=True)}">' for version in versions)
    status = escape(snapshot.get("checked_at", "첫 수집 대기 중"))
    problems = "".join(f"<li>{escape(message)}</li>" for message in snapshot["errors"])
    problem_list = f"<details><summary>수집 오류 {len(snapshot['errors'])}건</summary><ul>{problems}</ul></details>" if problems else ""
    recommended_versions = {version for row in recommendations["rows"] or [] for version in row["versions"]}
    event_cards = ""
    for event in snapshot["events"][:10]:
        rec = event["recommendation"]
        evidence = item_list([rec["evidence"]]) if rec["evidence"] else ""
        recommended = ' <span class="guidance-tag">Cisco 권장</span>' if event["version"] in recommended_versions else ""
        event_cards += f"""
        <details><summary>{EVENT_LABELS[event['kind']]} · {escape(event['version'])} · 예비 등급 {rec['grade']}{recommended}</summary>
        <p>{rec['action']} · {link(event['source'])}</p>{evidence}
        <h3>추가</h3>{item_list(event['added'])}<h3>삭제</h3>{item_list(event['removed'])}</details>"""
    comparison_html = f'<p role="alert">{escape(error)}</p>' if error else ""
    if result:
        comparison_html = f"""
        <h3>{escape(result['from'])} → {escape(result['to'])}</h3>
        {render_guidance(result)}
        {render_summary(result['summary'])}
        <p><small>{escape(result['coverage'])}</small></p>
        {render_diff(result)}"""
    general_guidance = render_recommendations(recommendations) if not result else ""
    return f"""<!doctype html>
<html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cisco 펌웨어 모니터</title>
<style>
{BASE_STYLES}
.brief{{background:#f2f6fa;border-left:3px solid #07569c;padding:.25rem 1rem}}
.brief li{{margin:.6rem 0}}
.guidance{{background:#f5f7fa;border:1px solid #cad4dd;padding:.6rem 1rem;margin-bottom:1rem;border-radius:.45rem}}
.guidance h3,.guidance h4{{margin:.55rem 0}}
.guidance ul{{margin:.35rem 0;padding-left:1.35rem}}
.guidance p{{margin:.4rem 0}}
.security-version{{margin-top:.5rem}}
.guidance-tag{{display:inline-block;background:#e3efff;color:#174472;border-radius:.3rem;padding:.05rem .45rem;margin-right:.35rem;font-weight:650}}
.guidance-tag.danger{{background:#ffe3de;color:#861c14}}
details{{margin:.6rem 0}} summary{{cursor:pointer}} li{{overflow-wrap:anywhere}} small{{color:#415368}}
.diff{{border:1px solid #cad4dd;border-radius:.45rem}}
.diff summary{{padding:.65rem .85rem;font-weight:650}}
.diff summary span{{margin-left:.6rem;color:#415368;font-variant-numeric:tabular-nums}}
.diff>p{{margin:.6rem .85rem}}
.diff-view{{overflow-x:auto}}
.diff-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));min-width:32rem}}
.diff-head{{background:#eef2f6}}
.diff-head>div{{display:flex;justify-content:space-between;gap:.5rem;padding:.55rem .75rem}}
.diff-grid>*+*{{border-left:1px solid #cad4dd}}
.diff-grid ul{{padding:0;margin:0;list-style:none}}
.diff-category{{font-size:.85rem;margin:0;padding:.3rem .75rem;border-block:1px solid #cad4dd;background:#f6f8fa}}
.diff-grid li{{display:grid;grid-template-columns:1rem minmax(0,1fr);gap:.4rem;padding:.4rem .65rem;border-bottom:1px solid #cad4dd66}}
.diff-sign{{font:700 1rem/1.6 ui-monospace,monospace}}
.diff-removed{{background:#ffebe9;color:#70211f}}
.diff-added{{background:#e6ffec;color:#114527}}
.diff-grid .diff-empty{{display:block;background:#fafbfc;color:#536275}}
.diff-version{{display:block}}
</style>
<h1>Cisco 펌웨어 모니터</h1><nav>{tabs} · <a href="/analyses">.pkt 장비 분석</a></nav>
<p><small>최근 확인 {status} · 수집 버전 {len(versions)}개</small></p>
<form method="post" action="/scan/{family}"><button>지금 확인</button> {link(FAMILIES[family][1], "Cisco 릴리스 목록")}</form>
{problem_list}
{general_guidance}
<section><h2>버전 비교</h2><form>
<input type="hidden" name="family" value="{family}">
<label>기준 <input name="before" list="versions" maxlength="40" value="{escape(before, quote=True)}" required></label>
<label>목표 <input name="after" list="versions" maxlength="40" value="{escape(after, quote=True)}" required></label>
<datalist id="versions">{options}</datalist><button>비교</button></form>{comparison_html}</section>
<section><h2>감지된 변경</h2>{event_cards or '<p>첫 수집을 기준으로 이후 릴리스와 문서 변경이 표시됩니다.</p>'}</section>
<p><a href="/docs">API 문서</a></p></html>"""


load_dotenv(Path(__file__).resolve().parent.parent / ".env")


def configured_path(name):
    value = os.getenv(name)
    return Path(value).expanduser().resolve() if value else None


def configured_converter():
    value = os.getenv("FIRMTRACER_TOPOLOGY_COMMAND")
    if not value:
        return None
    error = "FIRMTRACER_TOPOLOGY_COMMAND must be a JSON array starting with an absolute executable path"
    try:
        command = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(error) from exc
    if (not isinstance(command, list) or not command or
            not all(isinstance(arg, str) and "\0" not in arg for arg in command) or
            not Path(command[0]).is_absolute()):
        raise ValueError(error)
    return ExecutableTopologyExtractor(tuple(command))


app = create_app(
    os.getenv("FIRMWARE_DATABASE_URL"), float(os.getenv("FIRMWARE_POLL_SECONDS", "3600")),
    groq_key=os.getenv("GROQ_API_KEY") or os.getenv("groq_api_key"),
    groq_model=os.getenv("GROQ_MODEL") or DEFAULT_MODEL,
    topology_dir=configured_path("FIRMTRACER_TOPOLOGY_DIR"),
    inventory_dir=configured_path("FIRMTRACER_INVENTORY_DIR"),
    applicability_file=configured_path("FIRMTRACER_APPLICABILITY_FILE"),
    topology_extractor=configured_converter(),
    assessment_groq=os.getenv("FIRMTRACER_ASSESSMENT_GROQ") == "1",
    approval_token=os.getenv("FIRMTRACER_APPROVAL_TOKEN"),
)
