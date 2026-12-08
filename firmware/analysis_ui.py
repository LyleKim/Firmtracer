from firmware.assessment import MAX_UPLOAD_BYTES, STAGES
from firmware.diff_ui import DIFF_STYLES


BASE_STYLES = """
body{font:16px/1.6 system-ui,sans-serif;max-width:55rem;margin:2rem auto;padding:0 1rem;color:#1a2633}
a{color:#07569c} h1,h2,h3{line-height:1.25} section{border-top:1px solid #ccd4dd;margin-top:1.5rem}
label,input,button{margin:0 .3rem .4rem 0} input,button{font:inherit;padding:.25rem .45rem}
"""
STAGE_LABELS = {
    "load_topology": "네트워크 토폴로지 파싱",
    "identify_devices": "장비 모델·운영 버전 확인",
    "collect_firmware_evidence": "Cisco 펌웨어 문서 분석",
    "assess_devices": "업데이트 판정·계획 검증",
    "write_change_plan": "펌웨어 업데이트 작업 계획서 작성",
}


def render_analysis():
    stages = "".join(
        f'<li data-stage="{stage}">{STAGE_LABELS[stage]} · <strong>대기</strong></li>'
        for stage in STAGES
    )
    return f"""<!doctype html>
<html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>.pkt 장비 분석 · Firmtracer</title>
<style>
{BASE_STYLES}
html{{background:#f2f5f9}}
body{{max-width:72rem;padding:0 clamp(1rem,4vw,3rem);margin:1.5rem auto 3rem}}
main{{overflow-wrap:anywhere}}
nav a{{font-weight:700;text-decoration:none}}
h1{{font-size:clamp(1.75rem,4vw,2.5rem);letter-spacing:-.035em;margin:1rem 0}}
h2{{font-size:1.35rem;margin:.15rem 0 .85rem}}
p{{margin:.4rem 0 .8rem}}
form,.panel,.device{{padding:clamp(.85rem,2vw,1.35rem);background:#fff;border:1px solid #d9e2ed;border-radius:.8rem}}
#upload{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr)) auto;gap:1rem;align-items:start}}
#submit{{align-self:center}}
label{{display:block;font-weight:650}}
input,button{{max-width:100%;box-sizing:border-box}}
button,.download{{font:inherit;border-radius:.5rem;border:1px solid #bac8da;background:#fff;color:#21405d;font-weight:650;padding:.55rem .85rem;cursor:pointer}}
#submit,.download.primary{{background:#124d80;color:#fff;border-color:#124d80}}
button:disabled{{opacity:.6;cursor:default}}
button:focus-visible,a:focus-visible,summary:focus-visible,input:focus-visible{{outline:3px solid #156faa;outline-offset:3px}}
small,.muted{{color:#415368}} [role=alert]{{color:#861c14}}
li{{margin:.35rem 0}}
section{{border:0;margin-top:1.35rem}}
#stages{{display:grid;grid-template-columns:repeat(auto-fit,minmax(10rem,1fr));gap:.5rem;padding:0;list-style:none;margin:.6rem 0 0}}
#stages li{{display:grid;background:#eaf0f7;padding:.5rem .7rem;border-radius:.5rem;font-size:.85rem;margin:0}}
[data-state=running] strong{{color:#07569c}} [data-state=completed] strong{{color:#216347}}
#result-tabs{{display:flex;gap:.5rem;margin-bottom:.8rem;border-bottom:1px solid #d9e2ed}}
[role=tab]{{border:0;border-radius:.5rem .5rem 0 0;background:transparent;margin:0;padding:.7rem 1.15rem;border-bottom:3px solid transparent}}
[role=tab][aria-selected=true]{{color:#124d80;background:#e7f1fb;border-bottom-color:#175e96}}
.metrics{{display:flex;flex-wrap:wrap;gap:.45rem;margin:.7rem 0}}
.metric{{background:#e9f0f7;color:#254665;border-radius:.4rem;padding:.25rem .55rem;font-size:.9rem}}
#devices{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.75rem;margin-top:1rem}}
.device h3,.device p{{margin:.25rem 0}} .device h3{{font-size:1.08rem}}
.device h4{{margin:.55rem 0 .25rem}}
.device details{{margin-top:.6rem}}
.finding{{font-weight:650;color:#1b526f}}
.evidence{{border-top:1px solid #e3eaf3;padding-top:.55rem;font-size:.92rem}}
summary{{cursor:pointer;font-weight:650}}
.plan-steps{{padding-left:1.4rem}} .plan-steps>li{{background:#f4f7fb;border-radius:.55rem;padding:.8rem;margin-bottom:.65rem}}
.document-actions{{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin:.5rem 0 1rem}}
.download{{display:inline-block;text-decoration:none}}
pre{{max-height:28rem;overflow:auto;background:#edf2f8;padding:.85rem;border-radius:.5rem;font-size:.88rem}}
@media(max-width:42rem){{#upload,#devices{{grid-template-columns:minmax(0,1fr)}} #submit{{justify-self:start}}}}
{DIFF_STYLES}
.device {{min-width:0}}
.release-compare {{margin:.8rem 0;display:flex;gap:.5rem;align-items:end;flex-wrap:wrap}}
.release-compare label {{display:grid;gap:.25rem}}
</style>
<nav><a href="/">Cisco 펌웨어 모니터</a></nav>
<main>
<h1>.pkt 장비 분석</h1>
<form id="upload" action="/api/analyses" method="post" enctype="multipart/form-data">
<div>
<label for="packet">Packet Tracer 파일</label>
<input id="packet" type="file" name="file" accept=".pkt" required aria-describedby="file-limit">
<div id="file-limit"><small>.pkt · 최대 {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB</small></div>
</div>
<div>
<label for="inventory">장비 인벤토리 JSON (선택)</label>
<input id="inventory" type="file" name="inventory" accept=".json,application/json">
</div>
<button id="submit" type="submit">분석 시작</button>
</form>
<section class="panel" aria-labelledby="progress-title">
<h2 id="progress-title">진행 상태</h2>
<p id="status" role="status">파일을 선택해 분석을 시작하세요.</p>
<p id="error" role="alert"></p>
<button id="resume" type="button" hidden>상태 조회 다시 시도</button>
<ol id="stages">{stages}</ol>
</section>
<section id="results" aria-label="분석 및 작업 계획" hidden>
<div id="result-tabs" role="tablist" aria-label="결과 보기">
<button id="analysis-tab" type="button" role="tab" aria-controls="analysis-panel" aria-selected="true">분석 결과</button>
<button id="plan-tab" type="button" role="tab" aria-controls="plan-panel" aria-selected="false" tabindex="-1">작업 계획</button>
</div>
<section id="analysis-panel" class="panel" role="tabpanel" aria-labelledby="analysis-tab" tabindex="0">
<h2>토폴로지와 장비</h2>
<p id="topology" class="muted"></p>
<div id="analysis-summary" class="metrics"></div>
<details><summary>장비 간 연결</summary><ul id="topology-links"></ul></details>
<div id="devices"></div>
</section>
<section id="plan-panel" class="panel" role="tabpanel" aria-labelledby="plan-tab" tabindex="0" hidden>
<h2>펌웨어 업데이트 작업 계획</h2>
<div id="simulation-plan"></div>
<section id="plan-review" aria-labelledby="plan-title" hidden>
<h3 id="plan-title">실제 장비 계획 검토</h3>
<p id="plan-status" role="status"></p>
<ul id="plan-changes"></ul>
<form id="plan-decision" hidden>
<ul id="plan-checks"></ul>
<label><input id="checks-confirmed" type="checkbox"> 위 검증 항목을 확인했습니다.</label>
<label for="approval-token">승인 토큰</label>
<input id="approval-token" type="password" autocomplete="off" required>
<button type="submit" value="approve">계획 승인</button>
<button type="submit" value="reject">반려</button>
<p id="decision-error" role="alert"></p>
</form>
</section>
</section>
</section>
</main>
<script src="/assets/analysis.js" defer></script></html>"""
