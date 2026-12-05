from firmware.assessment import MAX_UPLOAD_BYTES, STAGES


BASE_STYLES = """
body{font:16px/1.6 system-ui,sans-serif;max-width:55rem;margin:2rem auto;padding:0 1rem;color:#1a2633}
a{color:#07569c} h1,h2,h3{line-height:1.25} section{border-top:1px solid #ccd4dd;margin-top:1.5rem}
label,input,button{margin:0 .3rem .4rem 0} input,button{font:inherit;padding:.25rem .45rem}
"""
STAGE_LABELS = {
    "load_topology": "토폴로지 읽기",
    "identify_devices": "장비 식별",
    "collect_firmware_evidence": "펌웨어 근거 수집",
    "assess_devices": "장비별 판정",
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
main{{overflow-wrap:anywhere}}
form{{padding:1rem;background:#f5f7fa;border:1px solid #cad4dd;border-radius:.45rem}}
label{{display:block;font-weight:650}} input{{max-width:100%;box-sizing:border-box}}
small{{color:#415368}} [role=alert]{{color:#861c14}}
li{{margin:.35rem 0}} [data-state=running] strong{{color:#07569c}}
.device{{padding:.75rem 1rem;margin:.6rem 0;background:#f5f7fa;border-radius:.45rem}}
.device h3,.device p{{margin:.3rem 0}}
</style>
<nav><a href="/">Cisco 펌웨어 모니터</a></nav>
<main>
<h1>.pkt 장비 분석</h1>
<form id="upload" action="/api/analyses" method="post" enctype="multipart/form-data">
<label for="packet">Packet Tracer 파일</label>
<input id="packet" type="file" name="file" accept=".pkt" required aria-describedby="file-limit">
<button id="submit" type="submit">분석 시작</button>
<div id="file-limit"><small>.pkt · 최대 {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB</small></div>
</form>
<section aria-labelledby="progress-title">
<h2 id="progress-title">진행 상태</h2>
<p id="status" role="status">파일을 선택해 분석을 시작하세요.</p>
<p id="error" role="alert"></p>
<button id="resume" type="button" hidden>상태 조회 다시 시도</button>
<ol id="stages">{stages}</ol>
</section>
<section id="results" aria-labelledby="results-title" hidden>
<h2 id="results-title">장비별 결과</h2>
<p id="topology"></p>
<div id="devices"></div>
</section>
</main>
<script src="/assets/analysis.js" defer></script></html>"""
