"use strict";

const form = document.querySelector("#upload");
const fileInput = document.querySelector("#packet");
const submit = document.querySelector("#submit");
const resume = document.querySelector("#resume");
const statusLine = document.querySelector("#status");
const errorLine = document.querySelector("#error");
const stages = document.querySelectorAll("[data-stage]");
const results = document.querySelector("#results");
const statusLabels = {queued: "대기열에 등록됨", running: "분석 중", completed: "분석 완료", failed: "분석 실패"};
const reasonLabels = {
    inventory_not_configured: "실제 장비 인벤토리가 설정되지 않아 운영 버전을 확인할 수 없습니다.",
    inventory_missing: "이 토폴로지의 인벤토리가 없어 운영 버전을 확인할 수 없습니다.",
    inventory_device_missing: "이 장비의 인벤토리가 없어 운영 버전을 확인할 수 없습니다.",
    missing_current_version: "인벤토리에 운영 버전이 없습니다.",
    archive_compatibility_unverified: "검토된 업데이트 대상과 장비별 이미지 호환성을 확인할 수 없습니다.",
    simulated_endpoint_no_cisco_firmware: "Packet Tracer의 모의 PC로, Cisco 장비 펌웨어 적용 대상이 아닙니다.",
};
let currentJob = null;
let filename = "";

function lockUpload(locked) {
    fileInput.disabled = locked;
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
        const error = new Error(typeof job?.detail === "string" ? job.detail : `HTTP ${response.status}`);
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
        row.dataset.state = active ? job.status : "";
        row.querySelector("strong").textContent = completed ? "완료" :
            active ? (job.status === "failed" ? "실패" : "진행 중") : "대기";
    }
}

function addText(parent, tag, text) {
    const element = document.createElement(tag);
    element.textContent = text;
    parent.append(element);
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
    for (const assessment of assessments) {
        const device = deviceById.get(assessment?.device_id);
        if (typeof device?.simulation?.name !== "string" || typeof device.model !== "string" ||
            typeof assessment?.grade !== "string") {
            throw new Error("서버의 장비별 결과를 읽을 수 없습니다.");
        }
        const card = document.createElement("article");
        card.className = "device";
        addText(card, "h3", `${device.simulation.name} · ${device.model}`);
        addText(card, "p", assessment.grade);
        if (assessment.reason) {
            addText(card, "p", `사유 · ${reasonLabels[assessment.reason] ?? assessment.reason}`);
        }
        if (assessment.target_version) addText(card, "p", `목표 버전 · ${assessment.target_version}`);
        addText(card, "p", assessment.action);
        const evidence = assessment.evidence;
        addText(card, "p", evidence ? `근거 · ${evidence.text}` : "펌웨어 판정 근거 없음");
        if (evidence?.source) addText(card, "small", evidence.source);
        for (const fact of collectedById.get(assessment.device_id)?.archive_facts ?? []) {
            const label = fact.kind === "lifecycle" ? "Cisco 지원 종료 자료" : "Cisco 과거 릴리스 자료";
            addText(card, "p", `${label} · ${fact.text}`);
            if (fact.images.length) addText(card, "p", `문서에 기재된 이미지 · ${fact.images.join(", ")}`);
            addText(card, "small", fact.source);
        }
        cards.append(card);
    }
    document.querySelector("#topology").textContent =
        `장비 ${devices.length}대 · 링크 ${topology.links.length}개 · 토폴로지 출처 ${topology.source}`;
    document.querySelector("#devices").replaceChildren(cards);
    results.hidden = false;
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
    filename = packet.name;
    lockUpload(true);
    errorLine.textContent = "";
    results.hidden = true;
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
