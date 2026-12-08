import asyncio
import json
import os
from contextlib import asynccontextmanager, suppress
from html import escape
from pathlib import Path
from typing import Literal

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse

from firmware.analysis_ui import render_analysis
from firmware.assessment import (
    MAX_UPLOAD_BYTES, AssessmentError, AssessmentJobs, DeviceAssessment, ExecutableTopologyExtractor,
    LocalTopologyExtractor,
)
from firmware.cisco import FAMILIES, VERSION
from firmware.guidance import CiscoGuidance
from firmware.diff_ui import DIFF_STYLES
from firmware.monitor import Monitor, Store, compare, release_versions, releases
from firmware.summary import DEFAULT_MODEL, Summarizer

Family = Literal["nexus", "catalyst", "ucs"]
CATEGORY_LABELS = {
    "history": "릴리스 이력", "security": "보안", "known": "알려진 문제",
    "fixed": "수정된 문제", "upgrade": "업그레이드", "compatibility": "호환성",
    "features": "기능", "overview": "개요",
}
EVENT_LABELS = {"new_release": "새 릴리스", "document_revision": "문서 개정"}


def create_app(
    database_url=None, poll_seconds=3600, transport=None, groq_key=None, groq_model=DEFAULT_MODEL,
    *, topology_dir=None, inventory_dir=None, applicability_file=None, topology_extractor=None,
):
    @asynccontextmanager
    async def lifespan(app):
        store = Store(database_url)
        async with httpx.AsyncClient(
            timeout=15, follow_redirects=True, transport=transport, headers={"User-Agent": "FirmwareMonitor/0.1"}
        ) as client:
            monitor = Monitor(store, client)
            app.state.monitor = monitor
            app.state.guidance = CiscoGuidance(client)
            app.state.summarizer = Summarizer(client, groq_key, groq_model)
            assessment = DeviceAssessment(
                monitor, app.state.guidance,
                topology_extractor if topology_extractor is not None else LocalTopologyExtractor(topology_dir),
                inventory_dir, applicability_file,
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
    async def upload_topology(request: Request, response: Response, file: UploadFile):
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
            try:
                job = request.app.state.assessments.submit(packet)
            except AssessmentError as exc:
                raise HTTPException(503, str(exc)) from exc
            response.headers["Location"] = f"/api/analyses/{job['id']}"
            return job
        finally:
            await file.close()

    @app.get("/api/analyses/{analysis_id}")
    async def analysis_status(request: Request, analysis_id: str):
        job = request.app.state.assessments.jobs.get(analysis_id)
        if job is None:
            raise HTTPException(404, "analysis_not_found")
        return job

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
        analysis_url = next((route.path for route in app.routes if route.name == "analyses_ui"), None)
        return render(family, monitor.store.get(family), before, after, result, error, recommendations,
                      analysis_url=analysis_url)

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


def render_diff(result):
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
    return f"""
    <details class="diff"><summary>문서 차이 <span>−{len(result['removed'])} · +{len(result['added'])}</span></summary>
    <p><small>− 기준 쪽에서만 확인 · + 목표 쪽에서 확인. 문서의 표기 차이입니다.</small></p>
    {content}
    <p><small>수집된 중간 버전 {escape(middle)} · {sources}</small></p></details>"""


def render(family, snapshot, before, after, result, error, recommendations, *, analysis_url=None):
    tabs = "".join(
        f'<a href="/?family={key}"'
        + (' aria-current="page"' if key == family else '')
        + f'>{escape(name)}</a>'
        for key, (name, _) in FAMILIES.items()
    )
    versions = release_versions(snapshot)
    options = "".join(f'<option value="{escape(version, quote=True)}">' for version in versions)
    checked_at = snapshot.get("checked_at")
    status = escape(checked_at.replace("T", " ").replace("+00:00", " UTC")) if checked_at else "첫 수집 대기 중"
    family_name, catalog_url = FAMILIES[family]
    analysis_link = link(analysis_url, ".pkt 장비 분석") if analysis_url else ""
    problems = "".join(f"<li>{escape(message)}</li>" for message in snapshot["errors"])
    problem_list = f"<details><summary>수집 오류 {len(snapshot['errors'])}건</summary><ul>{problems}</ul></details>" if problems else ""
    recommended_versions = {version for row in recommendations["rows"] or [] for version in row["versions"]}
    event_cards = []
    for event in snapshot["events"][:10]:
        rec = event["recommendation"]
        evidence = item_list([rec["evidence"]]) if rec["evidence"] else ""
        recommended = ' <span class="guidance-tag">Cisco 권장</span>' if event["version"] in recommended_versions else ""
        event_cards.append(f"""
        <details class="event"><summary><strong>{escape(event['version'])}</strong>
        <span>{EVENT_LABELS[event['kind']]} · 예비 등급 {escape(rec['grade'])}</span>{recommended}</summary>
        <div class="event-body"><p>{escape(rec['action'])} · {link(event['source'])}</p>{evidence}
        <h3>추가</h3>{item_list(event['added'])}<h3>삭제</h3>{item_list(event['removed'])}</div></details>""")
    comparison_html = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    if result:
        comparison_html = f"""
        <section class="panel" aria-labelledby="result-title">
          <h2 id="result-title">비교 결과</h2>
          <p class="version-pair">{escape(result['from'])} <span aria-label="에서">→</span> {escape(result['to'])}</p>
          {render_summary(result['summary'])}
          {render_diff(result)}
          <p class="muted">{escape(result['coverage'])}</p>
          {render_guidance(result)}
        </section>"""
    general_guidance = "" if result else f"""
      <details class="recommendations"><summary>Cisco 권장 릴리스</summary>
      {render_recommendations(recommendations)}</details>"""
    events = "".join(event_cards) or (
        "<p class='muted'>감지된 변경이 아직 없습니다. 첫 수집 이후 새 릴리스와 문서 개정이 여기에 표시됩니다.</p>"
    )
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cisco 펌웨어 모니터</title>
<style>
:root{{--ink:#15253a;--muted:#475c72;--line:#d9e2eb;--accent:#124d91;--surface:#fff;--canvas:#f2f6fa}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--canvas);color:var(--ink);font:16px/1.6 system-ui,sans-serif}}
a{{color:var(--accent);text-underline-offset:.2em}}
:focus-visible{{outline:3px solid #1967bd;outline-offset:3px}}
h1,h2,h3,h4{{line-height:1.3}}
h1{{margin:.35rem 0 1rem;font-size:clamp(1.75rem,4vw,2.65rem);letter-spacing:-.04em}}
h2{{margin:0 0 .75rem;font-size:1.25rem;letter-spacing:-.025em}}
p{{margin:.65rem 0;overflow-wrap:anywhere}}
li,summary{{overflow-wrap:anywhere}}
summary{{cursor:pointer}}
small,.muted{{color:var(--muted)}}
.shell{{width:min(72rem,100% - 2rem);margin-inline:auto}}
.skip{{position:absolute;top:.5rem;left:1rem;background:white;padding:.5rem;transform:translateY(-160%);z-index:1}}
.skip:focus{{transform:none}}
.masthead{{background:#102641;color:#fff}}
.topbar{{padding:1rem 0 0;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.75rem}}
.brand{{font-weight:700;letter-spacing:.03em}}
.masthead a{{color:#e3eeff}}
.family-nav{{display:flex;flex-wrap:wrap;gap:.35rem;padding-bottom:.85rem}}
.family-nav a{{padding:.45rem .75rem;border-radius:.4rem;text-decoration:none;font-size:.9rem}}
.family-nav a:hover{{background:#243e5f}}
.family-nav [aria-current]{{background:#e8f1ff;color:#102641;font-weight:700}}
.family-nav [aria-current]:hover{{background:#d1e4ff}}
.masthead :focus-visible{{outline-color:#b8d7ff}}
main{{padding-block:1.4rem}}
.workspace{{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr);gap:1rem;align-items:start}}
.panel{{min-width:0;background:var(--surface);border:1px solid var(--line);border-radius:.75rem;padding:clamp(1rem,3vw,1.5rem)}}
main > .panel,#comparison-result:not(:empty){{margin-top:1rem}}
.compare-form{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr)) auto;gap:.75rem;align-items:end}}
.compare-form label{{display:grid;gap:.3rem;font-weight:650}}
input,button{{font:inherit;border:1px solid #8498ae;border-radius:.4rem;min-height:2.75rem;padding:.5rem .72rem}}
input{{width:100%;min-width:0;background:#fff;color:var(--ink);font-family:ui-monospace,monospace}}
button{{cursor:pointer;background:white;color:var(--accent);font-weight:700}}
button:hover{{background:#edf4fd}}
.primary{{background:var(--accent);border-color:var(--accent);color:white}}
.primary:hover{{background:#0d3d75}}
.collection-data{{margin:.7rem 0 1rem;display:grid;gap:.65rem}}
.collection-data dt{{color:var(--muted);font-size:.86rem}}
.collection-data dd{{margin:0;font-weight:650;overflow-wrap:anywhere}}
.collection-actions{{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap}}
.recommendations{{margin-top:1rem;border-top:1px solid var(--line);padding-top:.75rem}}
.error{{color:#802319;background:#fff1ee;padding:.7rem;border-radius:.4rem}}
.version-pair{{font:700 clamp(1rem,3vw,1.38rem)/1.5 ui-monospace,monospace}}
.brief{{background:#edf5ff;border-left:3px solid #1257a1;padding:.45rem 1rem;margin:.9rem 0}}
.brief li{{margin:.6rem 0}}
.guidance{{background:#f5f8fa;border:1px solid var(--line);padding:.6rem 1rem;margin-top:1rem;border-radius:.45rem}}
.guidance h3,.guidance h4{{margin:.55rem 0}}
.guidance ul{{margin:.35rem 0;padding-left:1.35rem}}
.guidance-tag{{display:inline-block;background:#e3efff;color:#174472;border-radius:.3rem;padding:.05rem .45rem;margin-right:.35rem;font-weight:650}}
.guidance-tag.danger{{background:#ffe3de;color:#861c14}}
.event{{border-top:1px solid var(--line)}}
.event summary{{padding:.75rem .15rem}}
.event summary span{{margin-inline:.55rem;color:var(--muted)}}
.event-body{{padding:0 .25rem .75rem}}
footer{{padding-bottom:1.5rem;font-size:.9rem}}
{DIFF_STYLES}
@media(max-width:45rem){{.workspace{{grid-template-columns:1fr}}}}
@media(max-width:32rem){{
  .compare-form{{grid-template-columns:1fr}}
  .diff-grid{{min-width:0}}
  .diff-head>div{{flex-wrap:wrap}}
  .diff-grid li{{padding:.35rem;gap:.2rem}}
}}
</style>
</head>
<body>
<a class="skip" href="#main">본문으로 건너뛰기</a>
<header class="masthead">
  <div class="shell">
    <div class="topbar"><span class="brand">Firmtracer</span>{analysis_link}</div>
    <h1>Cisco 펌웨어 모니터</h1>
    <nav class="family-nav" aria-label="장비군">{tabs}</nav>
  </div>
</header>
<main id="main" class="shell">
  <div class="workspace">
    <section class="panel" aria-labelledby="compare-title">
      <h2 id="compare-title">릴리스 비교</h2>
      <p class="muted" id="compare-help">{escape(family_name)} 버전을 목록에서 선택하거나 직접 입력하세요.</p>
      <form class="compare-form" action="/#comparison-result" aria-describedby="compare-help">
        <input type="hidden" name="family" value="{family}">
        <label>기준 버전 <input name="before" list="versions" maxlength="40" value="{escape(before, quote=True)}" required></label>
        <label>목표 버전 <input name="after" list="versions" maxlength="40" value="{escape(after, quote=True)}" required></label>
        <datalist id="versions">{options}</datalist><button class="primary">비교</button>
      </form>
      {general_guidance}
    </section>
    <section class="panel" aria-labelledby="collection-title">
      <h2 id="collection-title">수집 상태</h2>
      <dl class="collection-data">
        <div><dt>최근 확인</dt><dd>{status}</dd></div>
        <div><dt>수집된 릴리스</dt><dd>{len(versions)}개</dd></div>
      </dl>
      <div class="collection-actions">
        <form method="post" action="/scan/{family}"><button>지금 수집</button></form>
        {link(catalog_url, "Cisco 릴리스 목록")}
      </div>
      {problem_list}
    </section>
  </div>
  <div id="comparison-result" tabindex="-1">{comparison_html}</div>
  <section class="panel" aria-labelledby="events-title">
    <h2 id="events-title">최근 감지된 변경</h2>{events}
  </section>
</main>
<footer class="shell"><a href="/docs">API 문서</a></footer>
</body>
</html>"""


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
)
