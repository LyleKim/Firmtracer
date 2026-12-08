"use strict";

const form = document.querySelector("#upload");
const fileInput = document.querySelector("#packet");
const inventoryInput = document.querySelector("#inventory");
const submit = document.querySelector("#submit");
const resume = document.querySelector("#resume");
const statusLine = document.querySelector("#status");
const errorLine = document.querySelector("#error");
const stages = document.querySelectorAll("[data-stage]");
const results = document.querySelector("#results");
const tabs = [...document.querySelectorAll("#result-tabs [role=tab]")];
const planContent = document.querySelector("#simulation-plan");
const review = document.querySelector("#plan-review");
const decisionForm = document.querySelector("#plan-decision");
const decisionError = document.querySelector("#decision-error");
const approvalToken = document.querySelector("#approval-token");
const checksConfirmed = document.querySelector("#checks-confirmed");
let activePlan = null;
const statusLabels = {queued: "대기열에 등록됨", running: "분석 중", completed: "분석 완료", failed: "분석 실패"};
const reasonLabels = {
    unsupported_model: "이 모델에 연결된 Cisco 펌웨어 자료가 없습니다.",
    inventory_not_configured: "실제 장비 인벤토리가 설정되지 않아 운영 버전을 확인할 수 없습니다.",
    inventory_missing: "이 토폴로지의 인벤토리가 없어 운영 버전을 확인할 수 없습니다.",
    inventory_device_missing: "이 장비의 인벤토리가 없어 운영 버전을 확인할 수 없습니다.",
    missing_current_version: "인벤토리에 운영 버전이 없습니다.",
    archive_compatibility_unverified: "검토된 업데이트 대상과 장비별 이미지 호환성을 확인할 수 없습니다.",
    simulated_endpoint_no_cisco_firmware: "Packet Tracer의 모의 PC로, Cisco 장비 펌웨어 적용 대상이 아닙니다.",
};
let currentJob = null;
let filename = "";

function selectResultTab(selected) {
    for (const tab of tabs) {
        const active = tab === selected;
        tab.setAttribute("aria-selected", String(active));
        tab.tabIndex = active ? 0 : -1;
        document.getElementById(tab.getAttribute("aria-controls")).hidden = !active;
    }
}

for (const [index, tab] of tabs.entries()) {
    tab.addEventListener("click", () => selectResultTab(tab));
    tab.addEventListener("keydown", event => {
        const destination = {
            ArrowLeft: (index + tabs.length - 1) % tabs.length,
            ArrowRight: (index + 1) % tabs.length,
            Home: 0, End: tabs.length - 1,
        }[event.key];
        if (destination === undefined) return;
        event.preventDefault();
        selectResultTab(tabs[destination]);
        tabs[destination].focus();
    });
}

function lockUpload(locked) {
    fileInput.disabled = locked;
    inventoryInput.disabled = locked;
    submit.disabled = locked;
}

async function requestJob(url, options) {
    let response;
    try {
        response = await fetch(url, {cache: "no-store", signal: AbortSignal.timeout(30000), ...options});
    } catch {
        throw new Error("서버 연결을 확인하고 다시 시도하세요.");
    }
    const job = await response.json().catch(() => null);
    if (!response.ok) {
        const labels = {
            lab_inventory_invalid: "인벤토리 JSON 형식 또는 장비 이름 중복을 확인하세요.",
            lab_inventory_hash_mismatch: "인벤토리에 지정된 해시와 업로드한 .pkt가 일치하지 않습니다.",
            lab_inventory_too_large: "장비 인벤토리 JSON이 크기 한도를 초과했습니다.",
        };
        const detail = typeof job?.detail === "string" ? job.detail : `HTTP ${response.status}`;
        const error = new Error(labels[detail] ?? detail);
        error.status = response.status;
        throw error;
    }
    if (typeof job?.id !== "string" || !Object.hasOwn(statusLabels, job.status) ||
        !job.stages || typeof job.stages !== "object" || Array.isArray(job.stages)) {
        throw new Error("서버의 분석 상태 응답을 읽을 수 없습니다.");
    }
    return job;
}

function showProgress(job) {
    const status = job ? statusLabels[job.status] : "업로드 중";
    statusLine.textContent = `${status} · ${filename}`;
    for (const row of stages) {
        const stage = row.dataset.stage;
        const completed = job && Object.hasOwn(job.stages, stage);
        const active = job?.stage === stage;
        row.dataset.state = completed ? "completed" : active ? job.status : "";
        row.querySelector("strong").textContent = completed ? "완료" :
            active ? (job.status === "failed" ? "실패" : "진행 중") : "대기";
    }
}

function addText(parent, tag, text) {
    const element = document.createElement(tag);
    element.textContent = text;
    parent.append(element);
    return element;
}

function addSource(parent, source) {
    const label = document.createElement("small");
    if (typeof source === "string" && /^https:\/\/www\.cisco\.com\//i.test(source)) {
        const link = addText(label, "a", "Cisco 원문");
        link.href = source;
    } else {
        label.textContent = source ?? "";
    }
    parent.append(label);
}

function showChangeDocument(parent, report) {
    if (!report?.markdown) return;
    if (report.status === "no_candidates") {
        addText(parent, "p", "작업 계획에 넣을 업데이트 후보가 확인되지 않았습니다.");
        return;
    }
    const actions = document.createElement("div");
    actions.className = "document-actions";
    const download = document.createElement("a");
    download.textContent = "작업 계획서 다운로드";
    download.href = `data:text/markdown;charset=utf-8,${encodeURIComponent(report.markdown)}`;
    download.download = "firmware-change-plan.md";
    download.className = "download primary";
    actions.append(download);
    addText(actions, "small", "검토 초안 · 목표 버전과 작업 시간 미확정");
    parent.append(actions);
    const details = document.createElement("details");
    addText(details, "summary", "전체 계획서 미리보기");
    addText(details, "pre", report.markdown).style.whiteSpace = "pre-wrap";
    parent.append(details);
}

function showSimulationPlan(parent, plan) {
    if (!plan?.steps.length) return;
    const section = document.createElement("section");
    addText(section, "h3", "업데이트 순서 및 재시작 영향");
    addText(section, "p", "지원이 먼저 끝난 버전을 우선 검토합니다. 한 번에 한 대씩 진행하고 연결 복구를 확인한 다음 다음 장비로 넘어가는 계획입니다.");
    const steps = document.createElement("ol");
    steps.className = "plan-steps";
    for (const step of plan.steps) {
        const item = document.createElement("li");
        const model = step.product_id ? `${step.model} → ${step.product_id}` : step.model;
        addText(item, "strong", `${step.name} · ${model} · ${step.grade}`);
        addText(item, "p", `현재 ${step.current} → 비교 후보 ${step.candidates.map(row => row.release).join(", ")} · 최종 목표 미확정`);
        if (step.grade_reason) {
            addText(item, "p", step.grade_reason.text);
            addSource(item, step.grade_reason.source);
        }
        for (const note of step.notes) {
            addText(item, "p", note.text);
            addSource(item, note.source);
        }
        if (step.restart) {
            addText(item, "p", `재시작 · ${step.restart.text}`);
            addSource(item, step.restart.source);
        }
        for (const link of step.affected_links) {
            addText(item, "p", `재시작 시 일시 단절 가능 · ${step.name} ${link.port} ↔ ${link.peer} ${link.peer_port}`);
        }
        steps.append(item);
    }
    section.append(steps);
    addText(section, "p", "연결 영향은 .pkt의 직접 연결 기준입니다. 하위 서비스 영향과 단절 시간은 확인되지 않았습니다.");
    const diff = document.createElement("details");
    addText(diff, "summary", "현재와 제안의 파일 diff");
    addText(diff, "p", "분석용 상태 명세의 diff입니다. 최종 목표 버전은 null로 둡니다.");
    addText(diff, "pre", plan.diff).style.whiteSpace = "pre-wrap";
    const download = document.createElement("a");
    download.textContent = "계획 diff 다운로드";
    download.href = `data:text/plain;charset=utf-8,${encodeURIComponent(plan.diff)}`;
    download.download = "pkt-firmware-plan.diff";
    diff.append(download);
    section.append(diff);
    parent.append(section);
}

function showPlan(jobId, plan, devices, simulationReport = false) {
    if (!plan) return;
    if (plan.status === "blocked" && simulationReport) {
        review.hidden = true;
        activePlan = null;
        return;
    }
    const labels = {
        blocked: "실제 장비 변경 계획 보류 · 운영 버전과 적용 조건을 확인해야 합니다.",
        awaiting_approval: "문서와 인벤토리 근거 검사를 통과했습니다. 검증 결과를 확인하고 승인하거나 반려할 수 있습니다.",
        approved: "계획 승인 기록 완료",
        rejected: "계획 반려 기록 완료",
    };
    const changes = document.querySelector("#plan-changes");
    const checks = document.querySelector("#plan-checks");
    changes.replaceChildren();
    checks.replaceChildren();
    for (const change of plan.changes) {
        const peers = change.linked_device_ids.map(id => devices.get(id)?.simulation.name ?? id);
        addText(changes, "li", `${change.name} (${change.model}) · ${change.current_version} → ${change.target_version} · 토폴로지 연결 장비 ${peers.join(", ") || "없음"}`);
    }
    for (const check of plan.manual_checks) addText(checks, "li", check);
    document.querySelector("#plan-status").textContent = labels[plan.status];
    decisionForm.hidden = plan.status !== "awaiting_approval";
    activePlan = decisionForm.hidden ? null : {jobId, plan, devices};
    review.hidden = false;
}

decisionForm.addEventListener("submit", async event => {
    event.preventDefault();
    const active = activePlan;
    const decision = event.submitter?.value;
    if (!active || !decision) return;
    const token = approvalToken.value;
    approvalToken.value = "";
    decisionError.textContent = "";
    const buttons = decisionForm.querySelectorAll("button");
    for (const button of buttons) button.disabled = true;
    try {
        const response = await fetch(`/api/analyses/${encodeURIComponent(active.jobId)}/decision`, {
            method: "POST", headers: {"Content-Type": "application/json", Authorization: `Bearer ${token}`},
            body: JSON.stringify({revision: active.plan.revision, decision, checks_confirmed: checksConfirmed.checked}),
            signal: AbortSignal.timeout(10000),
        });
        if (response.status === 401) throw new Error("승인 토큰을 확인하세요.");
        if (response.status === 422) throw new Error("승인 전에 검증 항목을 확인하세요.");
        if (response.status === 503) throw new Error("서버에 승인 토큰이 설정되지 않았습니다.");
        if (response.status === 409) {
            const latest = await requestJob(`/api/analyses/${encodeURIComponent(active.jobId)}`);
            if (activePlan === active) showResults(latest);
            throw new Error("계획 상태를 다시 확인하세요.");
        }
        if (!response.ok) throw new Error("계획 결정을 기록할 수 없습니다.");
        const result = await response.json();
        if (activePlan === active) showPlan(active.jobId, {...active.plan, ...result}, active.devices);
    } catch (error) {
        if (activePlan === active) decisionError.textContent = error.message;
    } finally {
        for (const button of buttons) button.disabled = false;
    }
});

function addReleaseComparison(card, jobId, device, simulation) {
    const before = device.verified_inventory?.current_version || simulation?.version;
    if (!(device.family || ["PT8200", "IR1101"].includes(device.model)) || !before) {
        addText(card, "p", "릴리스 비교에는 지원 제품군과 확인된 기준 버전이 필요합니다.");
        return;
    }

    const compareForm = document.createElement("form");
    compareForm.className = "release-compare";
    const baseline = device.verified_inventory?.current_version ? "인벤토리 운영 버전" : ".pkt 부팅 버전";
    addText(compareForm, "p", `비교 기준 · ${baseline} ${before}`);
    const label = addText(compareForm, "label", "비교할 릴리스");
    const input = document.createElement("input");
    input.required = true;
    input.maxLength = 40;
    input.autocomplete = "off";
    label.append(input);
    const options = document.createElement("datalist");
    options.id = `release-options-${device.device_id}`;
    input.setAttribute("list", options.id);
    for (const comparison of simulation?.comparisons ?? []) {
        if (comparison.release === before) continue;
        const option = document.createElement("option");
        option.value = comparison.release;
        if (comparison.recommendation) option.label = "Cisco 제품군 권장 후보";
        options.append(option);
    }
    compareForm.append(options);
    const button = addText(compareForm, "button", "비교");
    button.type = "submit";
    const status = document.createElement("p");
    status.setAttribute("role", "status");
    const content = document.createElement("div");
    card.append(compareForm, status, content);
    compareForm.addEventListener("submit", async event => {
        event.preventDefault();
        button.disabled = input.disabled = true;
        status.textContent = "Cisco 릴리스 노트 비교 중…";
        content.replaceChildren();
        const query = new URLSearchParams({target: input.value.trim()});
        const url = `/api/analyses/${encodeURIComponent(jobId)}/devices/${encodeURIComponent(device.device_id)}/compare?${query}`;
        try {
            const response = await fetch(url, {signal: AbortSignal.timeout(90000)});
            if (!response.ok) {
                const error = await response.json().catch(() => null);
                throw new Error(error?.detail || "릴리스 비교 결과를 불러오지 못했습니다.");
            }
            content.innerHTML = await response.text();
            const diff = content.querySelector("details.diff");
            if (diff) diff.open = false;
            status.textContent = "릴리스 비교 완료";
        } catch (error) {
            status.textContent = error.name === "TimeoutError"
                ? "비교 시간이 초과됐습니다. 다시 시도하세요." : error.message;
        } finally {
            button.disabled = input.disabled = false;
        }
    });
}

function showResults(job) {
    const topology = job.stages.load_topology?.topology;
    const devices = job.stages.identify_devices?.identified;
    const assessments = job.stages.assess_devices?.assessments;
    const collected = job.stages.collect_firmware_evidence?.firmware_evidence ?? [];
    if (!Array.isArray(devices) || !Array.isArray(assessments) ||
        !Array.isArray(topology?.links) || devices.length !== assessments.length) {
        throw new Error("서버의 장비별 결과를 읽을 수 없습니다.");
    }

    const deviceById = new Map(devices.map(device => [device?.device_id, device]));
    const collectedById = new Map(collected.map(row => [row.device_id, row]));
    const cards = document.createDocumentFragment();
    const priorities = {recommended_upgrade_review: 0, newer_release_review: 0,
        product_retired: 1, not_applicable: 3};
    const priority = row => priorities[row.simulation_assessment?.status] ?? 2;
    const simulationReport = assessments.some(row => row.simulation_assessment?.version);
    const summary = ["업데이트 검토", "지원 종료", "추가 근거 필요", "IOS 적용 대상 외"]
        .map((label, index) => [label, assessments.filter(row => priority(row) === index).length])
        .filter(([, count]) => count > 0)
        .map(([label, count]) => `${label} ${count}대`);
    const metrics = document.querySelector("#analysis-summary");
    metrics.replaceChildren();
    if (simulationReport) {
        for (const item of summary) addText(metrics, "span", item).className = "metric";
    }
    const report = job.stages.write_change_plan?.change_document;
    const productionPlan = job.stages.assess_devices?.update_plan;
    planContent.replaceChildren();
    if (report?.status !== "no_candidates" || !productionPlan?.changes.length) {
        showChangeDocument(planContent, report);
    }
    showSimulationPlan(planContent, job.stages.assess_devices?.simulation_plan);
    const inventoryIssues = job.stages.identify_devices?.lab_inventory_issues ?? [];
    const inventoryReasons = {
        device_not_found: ".pkt에서 장비 이름을 찾지 못했습니다.",
        ambiguous_device_name: ".pkt에 같은 이름의 장비가 여러 대 있습니다.",
        model_mismatch: ".pkt의 장비 모델과 인벤토리 모델이 다릅니다.",
        product_id_not_supported: "이 가상 모델과 제품 ID를 연결할 검증된 근거가 없습니다.",
    };
    for (const issue of inventoryIssues) {
        addText(cards, "p", `인벤토리 · ${issue.device_name} · ${inventoryReasons[issue.reason] ?? issue.reason}`);
    }
    for (const assessment of [...assessments].sort((left, right) => priority(left) - priority(right))) {
        const device = deviceById.get(assessment?.device_id);
        if (typeof device?.simulation?.name !== "string" || typeof device.model !== "string" ||
            typeof assessment?.grade !== "string") {
            throw new Error("서버의 장비별 결과를 읽을 수 없습니다.");
        }
        const card = document.createElement("article");
        card.className = "device";
        addText(card, "h3", `${device.simulation.name} · ${device.model}`);
        if (device.lab_identity) addText(card, "p", `실습에서 지정한 제품 ID · ${device.lab_identity.product_id}`);
        const collectedEvidence = collectedById.get(assessment.device_id);
        const archiveFacts = collectedEvidence?.archive_facts ?? [];
        const assist = collectedEvidence?.archive_assist;
        const citations = assist?.citations ?? [];
        const simulatedEndpoint = collectedEvidence?.firmware_applicability === "not_applicable";
        const simulation = assessment.simulation_assessment;
        if (!simulatedEndpoint && simulation?.boot_file) {
            addText(card, "h4", "시뮬레이션 버전 비교");
            addText(card, "p", `.pkt 부팅 이미지 · ${simulation.boot_file}`);
            if (simulation.version) {
                addText(card, "p", `파일명에서 해석한 IOS 버전 · ${simulation.version}`);
                const relations = {
                    older: "샘플보다 이전", same: "샘플과 같은 버전", newer: "샘플보다 이후",
                    different_train: "다른 릴리스 계열", incomparable_release: "버전 순서 비교 불가",
                };
                for (const comparison of simulation.comparisons) {
                    const label = comparison.recommendation ? "Cisco 제품군 권장 후보" : "Cisco 문서";
                    addText(card, "p", `${label} ${comparison.release} · ${relations[comparison.relation]}`);
                    addSource(card, comparison.source);
                }
                const decisions = {
                    product_retired: "Cisco 지원 종료 · 검증된 업데이트 목표 없음",
                    recommended_upgrade_review: "업데이트 검토 필요 · 더 높은 Cisco 제품군 권장 후보 확인",
                    newer_release_review: "업데이트 검토 필요 · 새 릴리스 확인, 권장 목표 미확정",
                    no_newer_documented_recommendation: "확인한 Cisco 권장 후보 중 더 높은 버전 없음",
                    recommended_target_unverified: "Cisco 권장 업데이트 목표 미확인",
                };
                addText(card, "p", decisions[simulation.status]).className = "finding";
            } else {
                addText(card, "p", "이 부팅 이미지에서 모델과 버전을 확인하지 못했습니다.");
            }
        }
        if (!simulatedEndpoint) addReleaseComparison(card, job.id, device, simulation);
        const evidenceDetails = document.createElement("details");
        evidenceDetails.className = "evidence";
        addText(evidenceDetails, "summary", "Cisco 문서 근거");
        for (const citation of citations) {
            addText(evidenceDetails, "p", `Groq 문서 추출 · 릴리스 ${citation.release}`);
            if (citation.images.length) addText(evidenceDetails, "p", `이미지 · ${citation.images.join(", ")}`);
            const excerpt = document.createElement("details");
            addText(excerpt, "summary", "문서 발췌");
            addText(excerpt, "p", citation.excerpt);
            evidenceDetails.append(excerpt);
            addSource(evidenceDetails, citation.source);
        }
        for (const fact of archiveFacts) {
            const labels = {lifecycle: "Cisco 지원 종료 자료", release: "Cisco 릴리스 문서",
                recommendation: "Cisco 권장 릴리스 자료", upgrade_condition: "Cisco 업그레이드 조건",
                release_change: "업데이트 내용", software_lifecycle: "Cisco IOS XE 지원 상태",
                security_change: "보안·호환성 변경", restart: "재시작 근거"};
            const label = labels[fact.kind];
            addText(evidenceDetails, "p", `${label} · ${fact.text}`);
            if (fact.images.length) addText(evidenceDetails, "p", `문서에 기재된 이미지 · ${fact.images.join(", ")}`);
            addSource(evidenceDetails, fact.source);
        }
        if (assist && !["ok", "no_selection"].includes(assist.status)) {
            addText(evidenceDetails, "small", "Groq 문서 추출 결과를 사용할 수 없어 검토된 Cisco 자료를 표시합니다.");
        }
        if (archiveFacts.length || citations.length || assist) card.append(evidenceDetails);
        if (simulatedEndpoint) {
            addText(card, "p", device.model === "PC-PT" ? reasonLabels.simulated_endpoint_no_cisco_firmware
                : "Packet Tracer의 가상 구성요소로, 이 분석에서 Cisco IOS 업데이트 대상이 아닙니다.");
        } else if (!simulationReport || device.verified_inventory) {
            const production = document.createElement("details");
            production.open = !assessment.reason || !simulation?.version;
            addText(production, "summary", "실제 장비 업데이트 판단");
            const current = device.verified_inventory?.current_version;
            addText(production, "p", `실제 장비 운영 버전 · ${current ?? "미확인"}`);
            addText(production, "p", `판정 · ${assessment.grade}`);
            if (assessment.reason) {
                addText(production, "p", `사유 · ${reasonLabels[assessment.reason] ?? assessment.reason}`);
            }
            if (assessment.target_version) addText(production, "p", `목표 버전 · ${assessment.target_version}`);
            if (assessment.evidence) {
                addText(production, "p", `업데이트 적용 근거 · ${assessment.evidence.text}`);
                if (assessment.evidence.source) addText(production, "small", assessment.evidence.source);
            }
            if (!assessment.reason) addText(production, "p", assessment.action);
            card.append(production);
        }
        cards.append(card);
    }
    document.querySelector("#topology").textContent =
        `장비 ${devices.length}대 · 링크 ${topology.links.length}개 · 토폴로지 출처 ${topology.source}`;
    const links = document.createDocumentFragment();
    for (const link of topology.links) {
        const source = deviceById.get(link.from_device)?.simulation.name ?? link.from_device;
        const target = deviceById.get(link.to_device)?.simulation.name ?? link.to_device;
        addText(links, "li", `${source} ${link.from_port} ↔ ${target} ${link.to_port}`);
    }
    document.querySelector("#topology-links").replaceChildren(links);
    document.querySelector("#devices").replaceChildren(cards);
    results.hidden = false;
    showPlan(job.id, job.stages.assess_devices?.update_plan, deviceById, simulationReport);
}

async function track(job, refresh = false) {
    resume.hidden = true;
    errorLine.textContent = "";
    try {
        while (true) {
            if (!refresh) {
                showProgress(job);
                if (job.status === "completed") {
                    showResults(job);
                    tabs[0].focus();
                    break;
                }
                if (job.status === "failed") {
                    errorLine.textContent = `분석 오류 · ${job.error ?? "assessment_failed"}`;
                    break;
                }
                await new Promise(resolve => setTimeout(resolve, 400));
            }
            refresh = false;
            const next = await requestJob(`/api/analyses/${encodeURIComponent(job.id)}`);
            if (next.id !== job.id) throw new Error("요청한 분석의 상태를 확인할 수 없습니다.");
            job = next;
            currentJob = job;
        }
    } catch (error) {
        errorLine.textContent = `결과 조회 오류 · ${error.message}`;
        if (error.status !== 404) {
            resume.hidden = false;
            return;
        }
        statusLine.textContent = "분석 기록을 찾을 수 없습니다.";
    }
    currentJob = null;
    submit.textContent = results.hidden ? "분석 다시 시도" : "새 분석 시작";
    lockUpload(false);
}

resume.addEventListener("click", () => {
    if (currentJob && !resume.hidden) void track(currentJob, true);
});

form.addEventListener("submit", async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const packet = fileInput.files[0];
    if (!packet) return;
    const body = new FormData(form);
    if (!inventoryInput.files.length) body.delete("inventory");
    filename = packet.name;
    lockUpload(true);
    errorLine.textContent = "";
    results.hidden = true;
    selectResultTab(tabs[0]);
    review.hidden = true;
    activePlan = null;
    decisionError.textContent = "";
    checksConfirmed.checked = false;
    approvalToken.value = "";
    showProgress(null);
    try {
        currentJob = await requestJob(form.action, {method: "POST", body});
    } catch (error) {
        statusLine.textContent = "업로드 실패";
        errorLine.textContent = `업로드 오류 · ${error.message}`;
        submit.textContent = "업로드 다시 시도";
        lockUpload(false);
        return;
    }
    void track(currentJob);
});
