"""Render the simulated upgrade assessment as a reviewable change document."""

import re


def markdown_text(value):
    return re.sub(r"([\\`*_\[\]<>])", r"\\\1", " ".join(value.split()))


def build_change_document(simulation_plan):
    steps = simulation_plan["steps"]
    if not steps:
        return {
            "status": "no_candidates",
            "markdown": "# 장비 펌웨어 업데이트 작업 계획서\n\n계획에 넣을 업데이트 후보가 확인되지 않았습니다.\n",
        }

    sources = {}

    def cite(url):
        return f'[{sources.setdefault(url, len(sources) + 1)}]'

    lines = [
        "# 장비 펌웨어 업데이트 작업 계획서",
        "",
        "- 상태: 검토 초안. 목표 이미지, 작업 시간, 승인자와 복구 시한은 확정 전입니다.",
        "- 기준: .pkt 부팅 이미지와 Cisco 문서. 인벤토리의 제품 ID는 실습 지정값입니다.",
        "- 역할: 작업 담당자는 백업·업그레이드·복구를, 검증 담당자는 전후 비교와 다음 작업 승인 여부를 담당합니다.",
        "",
        "## 시작 조건과 작업 순서",
        "",
        "제품 ID, 설치 모드, ROMMON, 이미지 서명·체크섬, 여유 저장 공간과 중간 버전 조건을 확인합니다. "
        "승인된 작업 창과 콘솔 복구 경로를 확보하고, 한 번에 한 대만 작업합니다.",
        "",
    ]
    for step in steps:
        device = markdown_text(step["name"])
        candidates = ", ".join(f'{row["release"]} {cite(row["source"])}' for row in step["candidates"])
        pid = f' · 실습 지정 PID {step["product_id"]}' if step["product_id"] else ""
        lines.extend([
            f'### {step["order"]}. {device} · {step["model"]}{pid}',
            "",
            f'- 등급: **{step["grade"]}**. 기준 IOS {step["current"]} → 비교 후보 {candidates}. 최종 목표는 미확정입니다.',
        ])
        if step["grade_reason"]:
            fact = step["grade_reason"]
            lines.append(f'- 우선순위 근거: {fact["text"]} {cite(fact["source"])}')
        if step["restart"]:
            fact = step["restart"]
            lines.append("- 무중단 전환: 확인되지 않았습니다. 지원되는 설치 절차에서 이미지를 사전 전송할 수 있어도, 활성화 시 서비스 중단을 계획합니다.")
            lines.append(f'- 재시작: {fact["text"]} {cite(fact["source"])}')
        else:
            lines.append("- 온라인 설치와 재시작: 문서 근거가 부족합니다. 설치 절차 확인 전 작업을 시작하지 않습니다.")
        for link in step["affected_links"]:
            port, peer, peer_port = (markdown_text(link[key]) for key in ("port", "peer", "peer_port"))
            lines.append(f"- 직접 영향: {device} {port} ↔ {peer} {peer_port} 일시 단절 가능.")
        lines.append("- 포트 재설정: 필요성이 확인되지 않았습니다. 기존 포트 설정을 유지하는 계획으로, 작업 전후 포트 상태·속도·IP 및 VLAN 설정을 비교합니다.")
        labels = {"release_change": "기능·결함 변경", "upgrade_condition": "업그레이드 조건",
                  "security_change": "보안·호환성 변경"}
        for fact in step["notes"]:
            lines.append(f'- {labels[fact["kind"]]}: {fact["text"]} {cite(fact["source"])}')
        if not any(fact["kind"] == "security_change" for fact in step["notes"]):
            lines.append("- 보안 변경: 후보와 현재 구성에 적용되는 변경은 미확인입니다.")
        lines.extend([
            "",
            "1. **사전 점검** — 실행·시작 설정과 부팅 변수를 백업하고 기존 이미지 및 복구 경로를 확인합니다. "
            "인터페이스 상태, 경로, 피어와 사용 중인 터널의 기준 상태를 기록합니다.",
            "2. **업데이트** — 승인된 목표 이미지와 경유 버전을 준비합니다. 설치 모드에 맞는 Cisco 절차로 검증한 이미지를 적용하고, 필요한 재시작을 작업 창 안에서 진행합니다.",
            "3. **검증** — 부팅 버전과 부팅 설정, 직접 연결 포트와 라우팅 이웃, 기준 통신 및 사용 중인 터널의 복구를 확인합니다. 통과한 뒤에만 다음 장비 작업을 시작합니다.",
            "4. **중단·롤백** — 부팅 실패, 핵심 링크·경로·터널 미복구 또는 설정 불일치 시 다음 작업을 중단합니다. "
            "설치 모드에 맞는 Cisco 롤백 절차 또는 검증한 기존 이미지·설정으로 복구한 후 기준 검증을 반복합니다.",
            "",
        ])
    lines.extend([
        "## 확인 범위",
        "",
        "영향 범위는 .pkt의 직접 연결만 확인했습니다. 우회 경로, 실제 단절 시간, 실행 설정, "
        "목표 이미지의 설치·롤백 성공은 별도 시험이 필요합니다.",
        "",
        "## Cisco 원문",
        "",
        *(f"- [{number}]" for number in sources.values()),
        "",
        *(f"[{number}]: {url}" for url, number in sources.items()),
        "",
        "## 현재와 제안 상태 diff",
        "",
        "```diff",
        simulation_plan["diff"].rstrip(),
        "```",
        "",
    ])
    return {"status": "review_required", "markdown": "\n".join(lines)}
