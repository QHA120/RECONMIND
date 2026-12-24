"use strict";

(() => {
  const SEVERITY_META = {
    critical: { icon: "●", label: "Critical", cls: "v1-sev-critical" },
    high: { icon: "●", label: "High", cls: "v1-sev-high" },
    medium: { icon: "●", label: "Medium", cls: "v1-sev-medium" },
    low: { icon: "●", label: "Low", cls: "v1-sev-low" },
    info: { icon: "●", label: "Info", cls: "v1-sev-info" },
  };

  const state = {
    v1Available: false,
    activeView: "overview",
    orgs: [],
    orgId: sessionStorage.getItem("rm_v1_org_id") || "",
    projects: [],
    projectId: sessionStorage.getItem("rm_v1_project_id") || "",
    findings: [],
    assets: [],
    attackTactics: [],
    copilotThreads: [],
    copilotMessages: [],
    copilotThreadId: "",
    copilotScopeKey: "",
    copilotInput: "",
    copilotBusy: false,
    reports: [],
    activeReport: null,
    postureShares: [],
    selectedFindingIdx: -1,
    inspectedFinding: null,
    findingDetailId: "",
    findingDetailObservations: [],
    findingDetailSourceStates: [],
    findingDetailBusy: false,
    severityFilter: "",
    statusFilter: "open",
    attackTechniqueFilter: "",
    searchQuery: "",
    timelineAssetId: "",
    timelineEvents: [],
    bannerText: "",
    bannerTone: "info",
    openDropdown: "",
    scans: [],
    selectedScanId: "all",
    activeModal: null,
    uploadBusy: false,
    mapFilter: "all",
    mapShowPorts: true,
    mapShowVulns: true,
    mapAutoOrbit: false,
    mapFullscreen: false,
    mapSelectedNode: null,
    mapCamera: { yaw: -0.22, pitch: 0.42, zoom: 0.92, panX: 0, panY: 0 },
  };

  const prefersReducedMotion = () =>
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function readCsrfCookie() {
    for (const name of ["__Host-reconmind_csrf", "reconmind_csrf"]) {
      const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
      if (match) return decodeURIComponent(match[1]);
    }
    return "";
  }

  async function apiV1(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (state.orgId) {
      headers.set("X-Org-Id", state.orgId);
    }
    const csrf = readCsrfCookie();
    if (csrf && !headers.has("X-CSRF-Token")) {
      headers.set("X-CSRF-Token", csrf);
    }
    if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg =
        (data && data.error && data.error.message) ||
        `Request failed (${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      err.code = data && data.error && data.error.code;
      throw err;
    }
    return data;
  }

  function setBanner(text, tone = "info") {
    state.bannerText = text;
    state.bannerTone = tone;
    render();
  }

  function normalizeCloudView(viewName) {
    if (viewName === "services") return "hosts";
    if (viewName === "evidence") return "surface";
    return viewName || "overview";
  }

  function detectActiveView() {
    const activeBtn = document.querySelector(".nav-item.is-active[data-view]");
    if (activeBtn && activeBtn.dataset.view) {
      state.activeView = normalizeCloudView(activeBtn.dataset.view);
    } else {
      state.activeView = normalizeCloudView(state.activeView);
    }
  }

  function resetCloudWorkspaceState() {
    state.v1Available = false;
    state.orgs = [];
    state.projects = [];
    state.findings = [];
    state.assets = [];
    state.attackTactics = [];
    state.copilotThreads = [];
    state.copilotMessages = [];
    state.copilotThreadId = "";
    state.copilotScopeKey = "";
    state.reports = [];
    state.activeReport = null;
    state.postureShares = [];
    state.scans = [];
    state.activeModal = null;
    state.openDropdown = "";
    state.bannerText = "";
    render();
  }

  async function loadOrgsAndProjects() {
    try {
      const orgData = await apiV1("/api/v1/orgs");
      state.v1Available = true;
      state.orgs = Array.isArray(orgData.organizations) ? orgData.organizations : [];
      if (!state.orgs.some((o) => o.id === state.orgId)) {
        state.orgId = state.orgs.length ? state.orgs[0].id : "";
        sessionStorage.setItem("rm_v1_org_id", state.orgId);
      }
      if (!state.orgId) {
        state.projects = [];
        state.projectId = "";
        state.findings = [];
        state.assets = [];
        state.attackTactics = [];
        render();
        return;
      }
      const projData = await apiV1("/api/v1/projects");
      state.projects = Array.isArray(projData.projects) ? projData.projects : [];
      if (!state.projects.some((p) => p.id === state.projectId)) {
        state.projectId = state.projects.length ? state.projects[0].id : "";
        sessionStorage.setItem("rm_v1_project_id", state.projectId);
      }
      await refreshWorkspaceData();
    } catch (err) {
      if (err.status === 401 || err.status === 404) {
        state.v1Available = false;
        state.orgs = [];
        render();
      } else {
        state.v1Available = true;
        setBanner(err.message, "error");
      }
    }
  }

  async function loadCopilotThreads(preferredThreadId = "") {
    if (!state.orgId) {
      state.copilotThreads = [];
      state.copilotThreadId = "";
      state.copilotMessages = [];
      return;
    }
    const tParams = new URLSearchParams({ limit: "20" });
    if (state.projectId) tParams.set("project_id", state.projectId);

    try {
      const res = await apiV1(`/api/v1/ai/threads?${tParams.toString()}`);
      const threads = Array.isArray(res.threads) ? res.threads : [];
      state.copilotThreads = threads;

      const targetId =
        preferredThreadId && threads.some((t) => t.id === preferredThreadId)
          ? preferredThreadId
          : threads.length
            ? threads[0].id
            : "";

      if (!targetId) {
        state.copilotThreadId = "";
        state.copilotMessages = [];
        return;
      }

      state.copilotThreadId = targetId;
      const detail = await apiV1(`/api/v1/ai/threads/${targetId}`);
      state.copilotMessages = Array.isArray(detail.messages) ? detail.messages : [];
    } catch {
      // Keep current chat state if thread history cannot be fetched
    }
  }

  function jumpToFindingTag(tagText, citations) {
    const cleanTag = tagText.replace(/^\[|\]$/g, "");
    const numMatch = cleanTag.match(/^F-(\d+)$/i);
    const idxOneBased = numMatch ? parseInt(numMatch[1], 10) : 0;

    let target = null;
    if (Array.isArray(citations)) {
      const hit = citations.find(
        (c) =>
          c &&
          typeof c === "object" &&
          String(c.ref || c.tag || "").toUpperCase() === cleanTag.toUpperCase()
      );
      if (hit && hit.finding_id) {
        target = state.findings.find((f) => f.id === hit.finding_id) || null;
      }
    }
    if (!target && idxOneBased > 0 && idxOneBased <= state.findings.length) {
      target = state.findings[idxOneBased - 1];
    }

    navigateToView("surface");
    if (target) {
      state.inspectedFinding = target;
      const filtered = getFilteredFindings();
      const foundIdx = filtered.findIndex((f) => f.id === target.id);
      state.selectedFindingIdx = foundIdx >= 0 ? foundIdx : -1;
      state.activeModal = { type: "finding", id: target.id };
    } else {
      setBanner(
        `Switched to Security Issues — clear filters if ${tagText} is hidden.`,
        "info"
      );
    }
    render();
  }

  function appendInlineRichNodes(parent, text, citations) {
    const tokenRe = /(\[F-\d+\]|`[^`]+`|\*\*[^*]+\*\*)/g;
    let lastIdx = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > lastIdx) {
        parent.appendChild(document.createTextNode(text.slice(lastIdx, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith("[F-") && tok.endsWith("]")) {
        const pill = el("button", "v1-finding-pill", tok);
        pill.type = "button";
        pill.title = `Inspect ${tok} on Attack Surface`;
        pill.addEventListener("click", () => jumpToFindingTag(tok, citations));
        parent.appendChild(pill);
      } else if (tok.startsWith("`") && tok.endsWith("`")) {
        parent.appendChild(el("code", "v1-md-code", tok.slice(1, -1)));
      } else if (tok.startsWith("**") && tok.endsWith("**")) {
        const strong = el("strong");
        appendInlineRichNodes(strong, tok.slice(2, -2), citations);
        parent.appendChild(strong);
      }
      lastIdx = match.index + tok.length;
    }
    if (lastIdx < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIdx)));
    }
  }

  function renderCopilotMarkdown(content, citations) {
    const wrap = el("div", "v1-copilot-rich");
    const lines = String(content || "").split(/\r?\n/);
    let listEl = null;
    let listType = "";

    const flushList = () => {
      if (listEl) {
        wrap.appendChild(listEl);
        listEl = null;
        listType = "";
      }
    };

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        flushList();
        continue;
      }

      const headingMatch = line.match(/^#{1,3}\s+(.*)$/);
      if (headingMatch) {
        flushList();
        const h = el("div", "v1-md-heading");
        appendInlineRichNodes(h, headingMatch[1], citations);
        wrap.appendChild(h);
        continue;
      }

      const ulMatch = line.match(/^[-*]\s+(.*)$/);
      if (ulMatch) {
        if (listType !== "ul") {
          flushList();
          listEl = el("ul", "v1-md-list");
          listType = "ul";
        }
        const li = el("li");
        appendInlineRichNodes(li, ulMatch[1], citations);
        listEl.appendChild(li);
        continue;
      }

      const olMatch = line.match(/^\d+\.\s+(.*)$/);
      if (olMatch) {
        if (listType !== "ol") {
          flushList();
          listEl = el("ol", "v1-md-list");
          listType = "ol";
        }
        const li = el("li");
        appendInlineRichNodes(li, olMatch[1], citations);
        listEl.appendChild(li);
        continue;
      }

      flushList();
      const p = el("p", "v1-md-p");
      appendInlineRichNodes(p, line, citations);
      wrap.appendChild(p);
    }
    flushList();
    return wrap;
  }

  async function refreshWorkspaceData() {
    if (!state.orgId) {
      render();
      return;
    }
    const fParams = new URLSearchParams();
    const aParams = new URLSearchParams();
    if (state.projectId) {
      fParams.set("project_id", state.projectId);
      aParams.set("project_id", state.projectId);
    }
    if (state.severityFilter) fParams.set("severity", state.severityFilter);
    if (state.statusFilter) fParams.set("status", state.statusFilter);

    const settled = await Promise.allSettled([
      apiV1(`/api/v1/findings?${fParams.toString()}`),
      apiV1("/api/v1/assets"),
      apiV1(`/api/v1/attack/matrix?${aParams.toString()}`),
      apiV1(`/api/v1/reports?${aParams.toString()}`),
      apiV1("/api/v1/posture/shares"),
      apiV1(`/api/v1/scans?${aParams.toString()}`),
    ]);
    const pick = (idx) => (settled[idx].status === "fulfilled" ? settled[idx].value : {});
    const findingsRes = pick(0);
    const assetsRes = pick(1);
    const attackRes = pick(2);
    const reportsRes = pick(3);
    const sharesRes = pick(4);
    const scansRes = pick(5);

    const firstRejected = settled.find((r) => r.status === "rejected");
    if (firstRejected && settled.every((r) => r.status === "rejected")) {
      state.bannerText = (firstRejected.reason && firstRejected.reason.message) || "Unable to load workspace telemetry.";
      state.bannerTone = "error";
    }

    state.findings = Array.isArray(findingsRes.findings) ? findingsRes.findings : [];
    state.assets = Array.isArray(assetsRes.assets) ? assetsRes.assets : [];
    state.attackTactics = Array.isArray(attackRes.tactics) ? attackRes.tactics : [];
    state.reports = Array.isArray(reportsRes.reports) ? reportsRes.reports : [];
    state.postureShares = Array.isArray(sharesRes.shares) ? sharesRes.shares : [];
    state.scans = Array.isArray(scansRes.scans) ? scansRes.scans : [];
    if (
      state.selectedScanId !== "all" &&
      !state.scans.some((s) => s.id === state.selectedScanId)
    ) {
      state.selectedScanId = state.scans.length ? state.scans[0].id : "all";
    }
    if (state.selectedFindingIdx >= state.findings.length) {
      state.selectedFindingIdx = state.findings.length ? 0 : -1;
    }
    if (state.inspectedFinding) {
      const updated = state.findings.find((item) => item.id === state.inspectedFinding.id);
      if (updated) state.inspectedFinding = updated;
    }
    const scopeKey = `${state.orgId}:${state.projectId || ""}`;
    if (state.copilotScopeKey !== scopeKey) {
      state.copilotScopeKey = scopeKey;
      await loadCopilotThreads();
    }
    render();
  }

  function closeHudModal() {
    const existing = document.getElementById("v1-hud-modal");
    if (existing) existing.remove();
  }

  function openHudModal({ eyebrow, title, subtitle, fields, submitLabel, onSubmit }) {
    closeHudModal();
    state.openDropdown = "";

    const backdrop = el("div", "v1-modal-backdrop");
    backdrop.id = "v1-hud-modal";
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-labelledby", "v1-modal-title");

    const card = el("div", "v1-modal-card");
    const head = el("div", "v1-modal-head");
    const titleBox = el("div");
    if (eyebrow) titleBox.appendChild(el("div", "v1-modal-eyebrow", eyebrow));
    const h3 = el("h3", "v1-modal-title", title);
    h3.id = "v1-modal-title";
    titleBox.appendChild(h3);
    head.appendChild(titleBox);

    const closeBtn = el("button", "v1-modal-close", "✕");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close dialog");
    closeBtn.addEventListener("click", closeHudModal);
    head.appendChild(closeBtn);
    card.appendChild(head);

    if (subtitle) {
      card.appendChild(el("p", "v1-modal-subtitle", subtitle));
    }

    const form = el("form", "v1-modal-form");
    const inputs = {};

    fields.forEach((field, idx) => {
      const wrap = el("div", "v1-modal-field");
      const label = el("label", "v1-modal-label", field.label);
      const inputId = `v1-modal-input-${field.name}`;
      label.setAttribute("for", inputId);
      const input = el("input", "v1-modal-input");
      input.id = inputId;
      input.type = "text";
      input.name = field.name;
      input.placeholder = field.placeholder || "";
      if (field.defaultValue) input.value = field.defaultValue;
      if (field.required) input.required = true;
      if (field.maxLength) input.maxLength = field.maxLength;
      wrap.appendChild(label);
      wrap.appendChild(input);
      form.appendChild(wrap);
      inputs[field.name] = input;
      if (idx === 0) {
        setTimeout(() => input.focus(), 10);
      }
    });

    const errorBox = el("div", "v1-modal-error");
    errorBox.hidden = true;
    form.appendChild(errorBox);

    const actions = el("div", "v1-modal-actions");
    const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", closeHudModal);

    const submitBtn = el("button", "btn btn-primary btn-sm", submitLabel || "Create");
    submitBtn.type = "submit";

    actions.appendChild(cancelBtn);
    actions.appendChild(submitBtn);
    form.appendChild(actions);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.hidden = true;
      const values = {};
      for (const [k, inp] of Object.entries(inputs)) {
        values[k] = inp.value.trim();
      }
      submitBtn.disabled = true;
      const origLabel = submitBtn.textContent;
      submitBtn.textContent = "Saving...";
      try {
        await onSubmit(values);
        closeHudModal();
      } catch (err) {
        errorBox.textContent = (err && err.message) || "Operation failed.";
        errorBox.hidden = false;
        submitBtn.disabled = false;
        submitBtn.textContent = origLabel;
      }
    });

    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeHudModal();
    });

    card.appendChild(form);
    backdrop.appendChild(card);
    document.body.appendChild(backdrop);
  }

  function createOrgPrompt() {
    openHudModal({
      eyebrow: "WORKSPACE // TENANT",
      title: "Create Organization",
      subtitle: "Isolate projects, assets, findings, and team members inside a dedicated workspace.",
      fields: [
        {
          name: "name",
          label: "Organization Name",
          placeholder: "e.g. Acme Security Ops",
          required: true,
          maxLength: 80,
        },
      ],
      submitLabel: "Create Organization",
      onSubmit: async ({ name }) => {
        if (!name) throw new Error("Please enter an organization name.");
        const res = await apiV1("/api/v1/orgs", {
          method: "POST",
          body: JSON.stringify({ name }),
        });
        state.orgId = res.organization.id;
        sessionStorage.setItem("rm_v1_org_id", state.orgId);
        setBanner(`Created organization "${res.organization.name}".`, "success");
        await loadOrgsAndProjects();
      },
    });
  }

  function createProjectPrompt() {
    if (!state.orgId) {
      setBanner("Create or select an organization first.", "error");
      return;
    }
    const activeOrg = state.orgs.find((o) => o.id === state.orgId);
    openHudModal({
      eyebrow: activeOrg ? `ORG // ${activeOrg.name.toUpperCase()}` : "WORKSPACE // PROJECT",
      title: "Create Project",
      subtitle: "Group related network scans, targets, and remediation reports under one project.",
      fields: [
        {
          name: "name",
          label: "Project Name",
          placeholder: "e.g. External Perimeter Q4",
          required: true,
          maxLength: 100,
        },
        {
          name: "description",
          label: "Description (optional)",
          placeholder: "e.g. Production edge hosts and public APIs",
          required: false,
          maxLength: 240,
        },
      ],
      submitLabel: "Create Project",
      onSubmit: async ({ name, description }) => {
        if (!name) throw new Error("Please enter a project name.");
        const payload = { name };
        if (description) payload.description = description;
        const res = await apiV1("/api/v1/projects", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.projectId = res.project.id;
        sessionStorage.setItem("rm_v1_project_id", state.projectId);
        setBanner(`Created project "${res.project.name}".`, "success");
        await loadOrgsAndProjects();
      },
    });
  }

  async function uploadScanFile(file) {
    if (!file) return;
    if (!state.orgId || !state.projectId) {
      setBanner("Select an organization and project before uploading a scan.", "error");
      return;
    }
    setBanner(`Uploading and analyzing ${file.name}...`, "info");
    const form = new FormData();
    form.append("project_id", state.projectId);
    form.append("file", file);

    try {
      const res = await apiV1("/api/v1/scans/upload", {
        method: "POST",
        body: form,
      });
      const tool = (res.scan && res.scan.source_tool) || "scan";
      const count = (res.scan && res.scan.finding_count) || 0;
      if (res.scan && res.scan.id) {
        state.selectedScanId = res.scan.id;
        state.mapSelectedNode = null;
        state.mapShowSatellites = true;
      }
      if (res.duplicate) {
        setBanner(`Loaded existing ${tool} scan in 3D Map (${count} issues).`, "info");
      } else {
        setBanner(
          `Uploaded ${tool} scan: ${count} issue(s) across ${res.scan.asset_count} device(s) — viewing 3D Map.`,
          "success"
        );
      }
      navigateToView("graph");
      await refreshWorkspaceData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function submitFindingStatusUpdate(findingId, nextStatus, note = null) {
    await apiV1(`/api/v1/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify({ status: nextStatus, note }),
    });
    setBanner(`Issue status updated to ${nextStatus.replace("_", " ")}.`, "success");
    await refreshWorkspaceData();
    if (state.activeModal && state.activeModal.type === "finding" && state.activeModal.id === findingId) {
      await loadFindingDetail(findingId);
    }
  }

  async function updateFindingStatus(findingId, nextStatus) {
    if (nextStatus === "accepted_risk" || nextStatus === "false_positive") {
      const label = nextStatus === "accepted_risk" ? "Accept Risk" : "Mark as False Positive";
      openHudModal({
        eyebrow: "FINDING TRIAGE // AUDIT NOTE",
        title: label,
        subtitle: "Workspace audit policy requires a brief justification before changing this issue's status.",
        fields: [
          {
            name: "note",
            label: "Justification Reason",
            placeholder: "e.g. Compensating WAF rule enforced on edge gateway",
            required: true,
            maxLength: 300,
          },
        ],
        submitLabel: "Save Status",
        onSubmit: async ({ note }) => {
          if (!note) throw new Error("Please enter a short justification note.");
          await submitFindingStatusUpdate(findingId, nextStatus, note);
        },
      });
      return;
    }
    try {
      await submitFindingStatusUpdate(findingId, nextStatus, null);
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function reEnrichFinding(findingId) {
    try {
      const res = await apiV1(`/api/v1/findings/${findingId}/enrich`, {
        method: "POST",
      });
      state.inspectedFinding = res.finding;
      setBanner(
        `Threat data refreshed (risk score ${Number(res.finding.priority_score || 0).toFixed(1)} / 100).`,
        "success"
      );
      await refreshWorkspaceData();
      if (state.activeModal && state.activeModal.type === "finding" && state.activeModal.id === findingId) {
        await loadFindingDetail(findingId);
      }
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function patchAsset(assetId, patch) {
    try {
      const res = await apiV1(`/api/v1/assets/${assetId}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      const rescored = res.rescored_findings || 0;
      setBanner(`Device updated (${rescored} issue(s) recalculated).`, "success");
      await refreshWorkspaceData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function openAssetTimeline(assetId) {
    try {
      const res = await apiV1(`/api/v1/assets/${assetId}/timeline`);
      state.timelineAssetId = assetId;
      state.timelineEvents = Array.isArray(res.timeline) ? res.timeline : [];
      render();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  function formatObsTimestamp(raw) {
    if (!raw) return "Unknown time";
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return String(raw);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function formatMatchReason(reason) {
    const r = String(reason || "").trim();
    if (!r) return "new";
    return r.replace(/_/g, " ");
  }

  function getFindingTools(f) {
    if (Array.isArray(f.source_tools) && f.source_tools.length) {
      return f.source_tools.map((t) => String(t).trim()).filter(Boolean);
    }
    return f.source_tool ? [String(f.source_tool).trim()] : [];
  }

  async function loadFindingDetail(findingId) {
    if (!findingId) return;
    state.findingDetailId = findingId;
    state.findingDetailObservations = [];
    state.findingDetailSourceStates = [];
    state.findingDetailBusy = true;
    if (state.activeModal && state.activeModal.type === "finding" && state.activeModal.id === findingId) {
      render();
    }
    try {
      const res = await apiV1(`/api/v1/findings/${findingId}`);
      if (state.findingDetailId !== findingId) return;
      if (res.finding) {
        state.inspectedFinding = res.finding;
      }
      state.findingDetailObservations = Array.isArray(res.observations) ? res.observations : [];
      state.findingDetailSourceStates = Array.isArray(res.source_states) ? res.source_states : [];
    } catch (err) {
      if (state.findingDetailId === findingId) {
        state.findingDetailObservations = [];
        state.findingDetailSourceStates = [];
        setBanner((err && err.message) || "Could not load finding observation history.", "error");
      }
    } finally {
      if (state.findingDetailId === findingId) {
        state.findingDetailBusy = false;
        if (state.activeModal && state.activeModal.type === "finding" && state.activeModal.id === findingId) {
          render();
        }
      }
    }
  }

  async function sendCopilotMessage(promptText) {
    const msg = (promptText || state.copilotInput || "").trim();
    if (!msg || !state.orgId || state.copilotBusy) return;
    state.copilotBusy = true;
    state.copilotInput = "";
    render();
    try {
      const payload = { message: msg };
      if (state.copilotThreadId) payload.thread_id = state.copilotThreadId;
      if (state.projectId) payload.project_id = state.projectId;
      const res = await apiV1("/api/v1/ai/chat", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (res.thread && res.thread.id) {
        state.copilotThreadId = res.thread.id;
      }
      if (res.user_message) state.copilotMessages.push(res.user_message);
      if (res.assistant_message) state.copilotMessages.push(res.assistant_message);
      if (res.thread && res.thread.id) {
        const others = state.copilotThreads.filter((t) => t.id !== res.thread.id);
        state.copilotThreads = [res.thread, ...others];
      }
      setBanner("Assistant response ready.", "success");
    } catch (err) {
      setBanner(err.message, "error");
    } finally {
      state.copilotBusy = false;
      render();
    }
  }

  async function generateWorkspaceReport(reportType, format) {
    if (!state.orgId) return;
    try {
      const payload = { report_type: reportType, format };
      if (state.projectId) payload.project_id = state.projectId;
      const res = await apiV1("/api/v1/reports/generate", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.activeReport = res.report || null;
      setBanner(`Created report: ${res.report.title}`, "success");
      await refreshWorkspaceData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  function createPostureSnapshot() {
    if (!state.orgId) return;
    openHudModal({
      eyebrow: "GOVERNANCE // LOCAL SNAPSHOT",
      title: "Save Posture Snapshot",
      subtitle: "Saves a sanitized security posture summary in local SQLite (valid 14 days). Public share URLs are disabled in local mode.",
      fields: [
        {
          name: "title",
          label: "Snapshot Title",
          placeholder: "Security Status Summary",
          defaultValue: "Security Status Summary",
          required: true,
          maxLength: 120,
        },
      ],
      submitLabel: "Save Snapshot",
      onSubmit: async ({ title }) => {
        if (!title) throw new Error("Please enter a title for the posture snapshot.");
        const res = await apiV1("/api/v1/posture/shares", {
          method: "POST",
          body: JSON.stringify({ title, expires_in_days: 14 }),
        });
        const savedTitle = (res.share && res.share.title) || title;
        setBanner(`Saved local posture snapshot: ${savedTitle}`, "success");
        await refreshWorkspaceData();
      },
    });
  }

  async function runOrgRetentionSweep() {
    if (!state.orgId) return;
    try {
      const res = await apiV1(
        `/api/v1/orgs/${encodeURIComponent(state.orgId)}/retention/sweep`,
        { method: "POST" }
      );
      setBanner(
        `Cleanup complete: removed ${res.scans_purged ?? 0} old scan(s), ${res.threads_purged ?? 0} AI thread(s), and ${res.reports_purged ?? 0} old report(s).`,
        "success"
      );
      await refreshWorkspaceData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  function getFilteredFindings() {
    const q = state.searchQuery.trim().toLowerCase();
    if (!q) return state.findings;
    return state.findings.filter((f) => {
      const assetStr =
        (f.asset && `${f.asset.ip || ""} ${f.asset.hostname || ""}`) || "";
      const cves = Array.isArray(f.cve_ids) ? f.cve_ids.join(" ") : "";
      const techs = Array.isArray(f.techniques) ? f.techniques.join(" ") : "";
      return (
        String(f.title || "").toLowerCase().includes(q) ||
        String(f.category || "").toLowerCase().includes(q) ||
        assetStr.toLowerCase().includes(q) ||
        cves.toLowerCase().includes(q) ||
        techs.toLowerCase().includes(q)
      );
    });
  }

  function createHudDropdown({
    id,
    tag = "",
    value,
    options,
    compact = false,
    alignLeft = false,
    headerText = "",
    onSelect,
  }) {
    const isOpen = state.openDropdown === id;
    const wrap = el("div", `v1-dropdown${isOpen ? " is-open" : ""}`);
    const selectedOpt = options.find((o) => String(o.value) === String(value)) || options[0] || null;

    const trigger = el(
      "button",
      `v1-dropdown-trigger${compact ? " v1-dropdown-trigger--compact" : ""}`
    );
    trigger.type = "button";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", String(isOpen));
    if (tag) {
      trigger.appendChild(el("span", "v1-dropdown-tag", tag));
    }
    trigger.appendChild(
      el("span", "v1-dropdown-value", selectedOpt ? selectedOpt.label : "Select")
    );
    trigger.appendChild(el("span", "v1-dropdown-chevron", "▾"));
    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      state.openDropdown = isOpen ? "" : id;
      render();
    });
    wrap.appendChild(trigger);

    const menuCls = [
      "v1-dropdown-menu",
      compact ? "v1-dropdown-menu--compact" : "",
      alignLeft ? "v1-dropdown-menu--left" : "",
    ]
      .filter(Boolean)
      .join(" ");
    const menu = el("div", menuCls);
    menu.setAttribute("role", "listbox");
    menu.hidden = !isOpen;
    if (headerText) {
      menu.appendChild(el("div", "v1-dropdown-header", headerText));
    }

    const list = el("div", "v1-dropdown-list");
    for (const opt of options) {
      const active = String(opt.value) === String(value);
      const item = el("button", `v1-dropdown-item${active ? " is-selected" : ""}`);
      item.type = "button";
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(active));

      const main = el("div", "v1-dropdown-item-main");
      main.appendChild(el("span", "v1-dropdown-item-title", opt.label));
      if (opt.sublabel) {
        main.appendChild(el("span", "v1-dropdown-item-sub", opt.sublabel));
      }
      item.appendChild(main);

      if (active) {
        const right = el("div", "v1-dropdown-item-right");
        right.appendChild(el("span", "v1-dropdown-check", "✓"));
        item.appendChild(right);
      }

      item.addEventListener("click", async (e) => {
        e.stopPropagation();
        state.openDropdown = "";
        if (String(opt.value) === String(value)) {
          render();
          return;
        }
        await onSelect(opt.value);
      });
      list.appendChild(item);
    }
    menu.appendChild(list);
    wrap.appendChild(menu);
    return wrap;
  }

  function navigateToView(viewKey) {
    if (viewKey !== "graph") stop3DAnimation();
    state.openDropdown = "";
    state.activeView = viewKey;
    const navBtn = document.querySelector(`.nav-item[data-view="${viewKey}"]`);
    if (navBtn) {
      navBtn.click();
    }
    render();
  }

  function syncSidebarBadges() {
    const openCount = state.findings.filter((f) => (f.status || "open") === "open").length;
    const surfBadge = document.getElementById("nav-badge-surface");
    if (surfBadge) {
      surfBadge.textContent = String(openCount);
      surfBadge.hidden = openCount === 0;
    }
    const hostsBadge = document.getElementById("nav-badge-hosts");
    if (hostsBadge) {
      hostsBadge.textContent = String(state.assets.length);
      hostsBadge.hidden = state.assets.length === 0;
    }
  }

  function openUploadDialog() {
    state.openDropdown = "";
    state.activeModal = { type: "upload" };
    render();
  }

  function openFindingDialog(finding) {
    if (!finding) return;
    state.openDropdown = "";
    state.inspectedFinding = finding;
    state.activeModal = { type: "finding", id: finding.id };
    render();
    loadFindingDetail(finding.id);
  }

  function openAssetDialog(asset) {
    if (!asset) return;
    state.openDropdown = "";
    state.activeModal = { type: "asset", id: asset.id };
    render();
    openAssetTimeline(asset.id);
  }

  function openReportDialog(report) {
    if (!report) return;
    state.openDropdown = "";
    state.activeReport = report;
    state.activeModal = { type: "report", id: report.id };
    render();
  }

  function renderWorkspaceHeader(container) {
    const ribbon = el("div", "v1-ribbon");
    const left = el("div", "v1-ribbon-left");

    // Organization Dropdown
    const activeOrg = state.orgs.find((o) => o.id === state.orgId) || null;
    const orgDrop = el("div", `v1-dropdown${state.openDropdown === "org" ? " is-open" : ""}`);
    const orgTrigger = el("button", "v1-dropdown-trigger");
    orgTrigger.type = "button";
    orgTrigger.setAttribute("aria-haspopup", "listbox");
    orgTrigger.setAttribute("aria-expanded", String(state.openDropdown === "org"));
    orgTrigger.appendChild(el("span", "v1-dropdown-tag", "WORKSPACE"));
    orgTrigger.appendChild(
      el("span", "v1-dropdown-value", activeOrg ? activeOrg.name : "Select Workspace")
    );
    if (activeOrg && activeOrg.plan) {
      orgTrigger.appendChild(el("span", "v1-plan-pill", String(activeOrg.plan).toLowerCase() === "team" ? "OSS" : activeOrg.plan));
    }
    orgTrigger.appendChild(el("span", "v1-dropdown-chevron", "▾"));
    orgTrigger.addEventListener("click", (e) => {
      e.stopPropagation();
      state.openDropdown = state.openDropdown === "org" ? "" : "org";
      render();
    });
    orgDrop.appendChild(orgTrigger);

    const orgMenu = el("div", "v1-dropdown-menu v1-dropdown-menu--left");
    orgMenu.setAttribute("role", "listbox");
    orgMenu.hidden = state.openDropdown !== "org";
    orgMenu.appendChild(el("div", "v1-dropdown-header", "Organizations"));

    const orgList = el("div", "v1-dropdown-list");
    if (!state.orgs.length) {
      orgList.appendChild(el("div", "v1-dropdown-empty", "No organizations yet."));
    } else {
      for (const org of state.orgs) {
        const isSelected = org.id === state.orgId;
        const item = el("button", `v1-dropdown-item${isSelected ? " is-selected" : ""}`);
        item.type = "button";
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", String(isSelected));

        const main = el("div", "v1-dropdown-item-main");
        main.appendChild(el("span", "v1-dropdown-item-title", org.name));
        main.appendChild(
          el("span", "v1-dropdown-item-sub", `Role: ${(org.role || "member").toUpperCase()}`)
        );
        item.appendChild(main);

        const right = el("div", "v1-dropdown-item-right");
        if (org.plan) right.appendChild(el("span", "v1-plan-pill", String(org.plan).toLowerCase() === "team" ? "OSS" : org.plan));
        if (isSelected) right.appendChild(el("span", "v1-dropdown-check", "✓"));
        item.appendChild(right);

        item.addEventListener("click", async (e) => {
          e.stopPropagation();
          state.openDropdown = "";
          if (org.id === state.orgId) {
            render();
            return;
          }
          state.orgId = org.id;
          sessionStorage.setItem("rm_v1_org_id", state.orgId);
          await loadOrgsAndProjects();
        });
        orgList.appendChild(item);
      }
    }
    orgMenu.appendChild(orgList);
    orgMenu.appendChild(el("div", "v1-dropdown-divider"));

    const orgMenuCreate = el("button", "v1-dropdown-action", "+ New Organization");
    orgMenuCreate.type = "button";
    orgMenuCreate.addEventListener("click", (e) => {
      e.stopPropagation();
      createOrgPrompt();
    });
    orgMenu.appendChild(orgMenuCreate);
    orgDrop.appendChild(orgMenu);
    left.appendChild(orgDrop);

    left.appendChild(el("span", "v1-ribbon-sep", "/"));

    // Project Dropdown
    const activeProj = state.projects.find((p) => p.id === state.projectId) || null;
    const projDrop = el("div", `v1-dropdown${state.openDropdown === "project" ? " is-open" : ""}`);
    const projTrigger = el("button", "v1-dropdown-trigger");
    projTrigger.type = "button";
    projTrigger.setAttribute("aria-haspopup", "listbox");
    projTrigger.setAttribute("aria-expanded", String(state.openDropdown === "project"));
    projTrigger.appendChild(el("span", "v1-dropdown-tag", "PROJECT"));
    projTrigger.appendChild(
      el("span", "v1-dropdown-value", activeProj ? activeProj.name : "Select Project")
    );
    projTrigger.appendChild(el("span", "v1-dropdown-chevron", "▾"));
    projTrigger.addEventListener("click", (e) => {
      e.stopPropagation();
      state.openDropdown = state.openDropdown === "project" ? "" : "project";
      render();
    });
    projDrop.appendChild(projTrigger);

    const projMenu = el("div", "v1-dropdown-menu v1-dropdown-menu--left");
    projMenu.setAttribute("role", "listbox");
    projMenu.hidden = state.openDropdown !== "project";
    projMenu.appendChild(el("div", "v1-dropdown-header", "Target Projects"));

    const projList = el("div", "v1-dropdown-list");
    if (!state.projects.length) {
      projList.appendChild(el("div", "v1-dropdown-empty", "No projects yet."));
    } else {
      for (const proj of state.projects) {
        const isSelected = proj.id === state.projectId;
        const item = el("button", `v1-dropdown-item${isSelected ? " is-selected" : ""}`);
        item.type = "button";
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", String(isSelected));

        const main = el("div", "v1-dropdown-item-main");
        main.appendChild(el("span", "v1-dropdown-item-title", proj.name));
        main.appendChild(
          el(
            "span",
            "v1-dropdown-item-sub",
            proj.description ? proj.description : "Active target environment"
          )
        );
        item.appendChild(main);

        const right = el("div", "v1-dropdown-item-right");
        if (isSelected) right.appendChild(el("span", "v1-dropdown-check", "✓"));
        item.appendChild(right);

        item.addEventListener("click", async (e) => {
          e.stopPropagation();
          state.openDropdown = "";
          if (proj.id === state.projectId) {
            render();
            return;
          }
          state.projectId = proj.id;
          sessionStorage.setItem("rm_v1_project_id", state.projectId);
          await refreshWorkspaceData();
        });
        projList.appendChild(item);
      }
    }
    projMenu.appendChild(projList);
    projMenu.appendChild(el("div", "v1-dropdown-divider"));

    const projMenuCreate = el("button", "v1-dropdown-action", "+ New Project");
    projMenuCreate.type = "button";
    projMenuCreate.addEventListener("click", (e) => {
      e.stopPropagation();
      createProjectPrompt();
    });
    projMenu.appendChild(projMenuCreate);
    projDrop.appendChild(projMenu);
    left.appendChild(projDrop);

    ribbon.appendChild(left);

    const right = el("div", "v1-ribbon-right");
    const uploadModalBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "+ Upload Scan");
    uploadModalBtn.type = "button";
    uploadModalBtn.addEventListener("click", openUploadDialog);
    right.appendChild(uploadModalBtn);

    ribbon.appendChild(right);
    container.appendChild(ribbon);

    if (state.bannerText) {
      const banner = el("p", `v1-banner v1-banner-${state.bannerTone}`, state.bannerText);
      banner.setAttribute("role", "status");
      container.appendChild(banner);
    }
  }

  function renderUploadAndCopilot(container) {
    const activeProj = state.projects.find((p) => p.id === state.projectId);
    const intro = el("div", "v1-page-intro");
    const introText = el("div");
    introText.appendChild(el("div", "v1-page-kicker", "COMMAND OVERVIEW"));
    introText.appendChild(
      el("h2", "v1-page-heading", activeProj ? `${activeProj.name} Security Posture` : "Security Posture")
    );
    introText.appendChild(
      el("p", "v1-page-lead", "Click any metric card to jump straight to filtered findings, devices, or workspace settings.")
    );
    intro.appendChild(introText);
    container.appendChild(intro);

    // 1. 4 Interactive Navigation KPI Cards
    const openFindings = state.findings.filter((f) => (f.status || "open") === "open");
    const critHighCount = openFindings.filter((f) =>
      ["critical", "high"].includes(String(f.severity || "").toLowerCase())
    ).length;
    const kevCount = openFindings.filter((f) => Boolean(f.in_kev)).length;
    const maxRisk = openFindings.reduce((m, f) => Math.max(m, Number(f.priority_score || 0)), 0);
    const totalServices = state.assets.reduce(
      (sum, a) => sum + (Array.isArray(a.services) ? a.services.length : 0),
      0
    );
    const curPlan = "OSS";
    const scanCount = Array.isArray(state.scans) ? state.scans.length : 0;
    const threadCount = Array.isArray(state.copilotThreads) ? state.copilotThreads.length : 0;

    const kpiGrid = el("div", "v1-kpi-grid");
    const kpis = [
      {
        mod: "risk",
        label: "Urgent Risks",
        val: String(critHighCount),
        sub: `${openFindings.length} open • Peak ${maxRisk.toFixed(0)}/100`,
        onClick: async () => {
          state.severityFilter = critHighCount ? "critical" : "";
          state.statusFilter = "open";
          navigateToView("surface");
          await refreshWorkspaceData();
        },
      },
      {
        mod: "kev",
        label: "Known Exploits (KEV)",
        val: String(kevCount),
        sub: kevCount ? "Active CISA KEV threats" : "Zero known exploited CVEs",
        onClick: async () => {
          state.severityFilter = "";
          state.statusFilter = "open";
          navigateToView("surface");
          await refreshWorkspaceData();
        },
      },
      {
        mod: "assets",
        label: "Discovered Devices",
        val: String(state.assets.length),
        sub: `${totalServices} open network services`,
        onClick: () => navigateToView("hosts"),
      },
      {
        mod: "plan",
        label: "Workspace Edition",
        val: curPlan,
        sub: `${scanCount} ${scanCount === 1 ? "scan" : "scans"} • ${threadCount} ${threadCount === 1 ? "AI thread" : "AI threads"}`,
        onClick: () => navigateToView("settings"),
      },
    ];

    for (const item of kpis) {
      const card = el("button", `v1-kpi-card v1-kpi-card--${item.mod}`);
      card.type = "button";
      const top = el("div", "v1-kpi-top");
      top.appendChild(el("span", "v1-kpi-label", item.label));
      top.appendChild(el("span", "v1-kpi-arrow", "→"));
      card.appendChild(top);
      card.appendChild(el("div", "v1-kpi-value", item.val));
      card.appendChild(el("div", "v1-kpi-sub", item.sub));
      card.addEventListener("click", item.onClick);
      kpiGrid.appendChild(card);
    }
    container.appendChild(kpiGrid);

    // 2. AI Security Assistant
    const copilotHead = el("div", "v1-section-head");
    const cTitleWrap = el("div");
    cTitleWrap.appendChild(el("h3", "v1-section-title", "Security Assistant"));
    cTitleWrap.appendChild(
      el("p", "v1-section-sub", "Ask plain-English questions—click any [F-1] tag in answers to open its full dossier")
    );
    copilotHead.appendChild(cTitleWrap);

    const quickBar = el("div", "v1-filter-bar");
    for (const qText of [
      "What should we fix first?",
      "Summarize urgent internet-facing risks",
    ]) {
      const qBtn = el("button", "v1-btn v1-btn-ai v1-btn-sm", qText);
      qBtn.type = "button";
      qBtn.addEventListener("click", () => sendCopilotMessage(qText));
      quickBar.appendChild(qBtn);
    }
    copilotHead.appendChild(quickBar);
    container.appendChild(copilotHead);

    const copilotBox = el("div", "v1-copilot-box");

    const statusBar = el("div", "v1-copilot-statusbar");
    const statusLeft = el("div", "v1-copilot-status-left");
    statusLeft.appendChild(el("span", "v1-copilot-dot"));
    const lastAssistant = [...state.copilotMessages].reverse().find((m) => m.role === "assistant");
    const engineLabel = lastAssistant && lastAssistant.model_provider ? String(lastAssistant.model_provider) : "";
    statusLeft.appendChild(
      el(
        "span",
        "",
        state.copilotBusy
          ? "ANALYZING WORKSPACE..."
          : engineLabel
            ? `READY • ${engineLabel}`
            : "READY"
      )
    );
    statusBar.appendChild(statusLeft);

    const statusActions = el("div", "v1-copilot-status-actions");
    if (state.copilotThreads.length) {
      const activeThread = state.copilotThreads.find((t) => t.id === state.copilotThreadId) || null;
      const threadDrop = el("div", `v1-dropdown${state.openDropdown === "thread" ? " is-open" : ""}`);
      const threadTrigger = el("button", "v1-dropdown-trigger v1-thread-trigger");
      threadTrigger.type = "button";
      threadTrigger.setAttribute("aria-haspopup", "listbox");
      threadTrigger.setAttribute("aria-expanded", String(state.openDropdown === "thread"));
      threadTrigger.appendChild(el("span", "v1-dropdown-tag", "THREAD"));
      threadTrigger.appendChild(
        el(
          "span",
          "v1-dropdown-value",
          activeThread ? activeThread.title : "New Conversation"
        )
      );
      threadTrigger.appendChild(el("span", "v1-dropdown-chevron", "▾"));
      threadTrigger.addEventListener("click", (e) => {
        e.stopPropagation();
        state.openDropdown = state.openDropdown === "thread" ? "" : "thread";
        render();
      });
      threadDrop.appendChild(threadTrigger);

      const threadMenu = el("div", "v1-dropdown-menu");
      threadMenu.setAttribute("role", "listbox");
      threadMenu.hidden = state.openDropdown !== "thread";
      threadMenu.appendChild(el("div", "v1-dropdown-header", "Saved Threads"));
      const threadList = el("div", "v1-dropdown-list");
      for (const th of state.copilotThreads) {
        const isSelected = th.id === state.copilotThreadId;
        const item = el("button", `v1-dropdown-item${isSelected ? " is-selected" : ""}`);
        item.type = "button";
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", String(isSelected));
        const main = el("div", "v1-dropdown-item-main");
        main.appendChild(el("span", "v1-dropdown-item-title", th.title || "Untitled Thread"));
        const stamp = th.updated_at ? new Date(th.updated_at).toLocaleDateString() : "Saved";
        main.appendChild(el("span", "v1-dropdown-item-sub", stamp));
        item.appendChild(main);
        if (isSelected) {
          const right = el("div", "v1-dropdown-item-right");
          right.appendChild(el("span", "v1-dropdown-check", "✓"));
          item.appendChild(right);
        }
        item.addEventListener("click", async (e) => {
          e.stopPropagation();
          state.openDropdown = "";
          await loadCopilotThreads(th.id);
          render();
        });
        threadList.appendChild(item);
      }
      threadMenu.appendChild(threadList);
      threadDrop.appendChild(threadMenu);
      statusActions.appendChild(threadDrop);
    }

    if (state.copilotMessages.length || state.copilotThreadId) {
      const newChatBtn = el("button", "v1-btn v1-btn-util v1-btn-sm", "+ New Chat");
      newChatBtn.type = "button";
      newChatBtn.addEventListener("click", () => {
        state.copilotMessages = [];
        state.copilotThreadId = "";
        render();
      });
      statusActions.appendChild(newChatBtn);
    }
    statusBar.appendChild(statusActions);
    copilotBox.appendChild(statusBar);

    const msgList = el("div", "v1-copilot-messages");
    msgList.setAttribute("role", "log");
    msgList.setAttribute("aria-live", "polite");
    if (!state.copilotMessages.length) {
      const empty = el("div", "v1-copilot-empty");
      empty.appendChild(el("span", "v1-copilot-empty-title", "Ask Anything About Your Findings"));
      empty.appendChild(
        document.createTextNode(
          "Choose a quick prompt above or ask a question below to prioritize CVEs and generate fix steps."
        )
      );
      msgList.appendChild(empty);
    } else {
      for (const m of state.copilotMessages) {
        const isUser = m.role === "user";
        const card = el("div", `v1-copilot-msg v1-copilot-${isUser ? "user" : "assistant"}`);
        const msgHead = el("div", "v1-copilot-msg-head");
        msgHead.appendChild(el("span", "v1-copilot-role", isUser ? "You" : "Security Assistant"));
        if (!isUser && m.model_provider) {
          msgHead.appendChild(el("span", "v1-copilot-engine", m.model_provider));
        }
        card.appendChild(msgHead);
        if (isUser) {
          card.appendChild(el("pre", "v1-copilot-pre", m.content));
        } else {
          card.appendChild(renderCopilotMarkdown(m.content, m.citations));
        }
        msgList.appendChild(card);
      }
      if (state.copilotBusy) {
        const typing = el("div", "v1-copilot-msg v1-copilot-assistant");
        const typingHead = el("div", "v1-copilot-msg-head");
        typingHead.appendChild(el("span", "v1-copilot-role", "Security Assistant"));
        typing.appendChild(typingHead);
        typing.appendChild(el("pre", "v1-copilot-pre", "Evaluating grounded scan evidence..."));
        msgList.appendChild(typing);
      }
    }
    copilotBox.appendChild(msgList);

    const chatForm = el("div", "v1-copilot-composer");
    const chatInput = el("input", "v1-input");
    chatInput.type = "text";
    chatInput.placeholder = "Ask about scan findings, CVEs, or remediation steps...";
    chatInput.value = state.copilotInput;
    chatInput.addEventListener("input", () => {
      state.copilotInput = chatInput.value;
    });
    chatInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        sendCopilotMessage();
      }
    });
    chatForm.appendChild(chatInput);

    const askBtn = el(
      "button",
      "v1-btn v1-btn-primary v1-btn-sm",
      state.copilotBusy ? "Analyzing..." : "Send"
    );
    askBtn.type = "button";
    askBtn.disabled = state.copilotBusy;
    askBtn.addEventListener("click", () => sendCopilotMessage());
    chatForm.appendChild(askBtn);
    copilotBox.appendChild(chatForm);

    container.appendChild(copilotBox);
    requestAnimationFrame(() => {
      msgList.scrollTop = msgList.scrollHeight;
    });
  }

  function renderFindingsSection(container) {
    const intro = el("div", "v1-page-intro");
    const introText = el("div");
    introText.appendChild(el("div", "v1-page-kicker", "VULNERABILITY TRIAGE"));
    introText.appendChild(el("h2", "v1-page-heading", `Security Issues (${state.findings.length})`));
    introText.appendChild(
      el("p", "v1-page-lead", "Click any issue row to open its full threat dossier, MITRE mapping, and remediation controls.")
    );
    intro.appendChild(introText);

    const filterBar = el("div", "v1-filter-bar");
    const searchInput = el("input", "v1-input");
    searchInput.id = "v1-findings-search";
    searchInput.type = "search";
    searchInput.placeholder = "Search CVE, issue, or host...";
    searchInput.value = state.searchQuery;
    searchInput.addEventListener("input", () => {
      state.searchQuery = searchInput.value;
      render();
      const restored = document.getElementById("v1-findings-search");
      if (restored) {
        restored.focus();
        restored.setSelectionRange(restored.value.length, restored.value.length);
      }
    });
    filterBar.appendChild(searchInput);

    filterBar.appendChild(
      createHudDropdown({
        id: "filter-severity",
        tag: "RISK",
        value: state.severityFilter,
        headerText: "Filter by Severity",
        options: [
          { value: "", label: "All risk levels" },
          { value: "critical", label: "Critical", sublabel: "Immediate exploitation risk" },
          { value: "high", label: "High", sublabel: "High business impact" },
          { value: "medium", label: "Medium", sublabel: "Moderate exposure" },
          { value: "low", label: "Low", sublabel: "Minor hardening" },
          { value: "info", label: "Info", sublabel: "Informational telemetry" },
        ],
        onSelect: async (val) => {
          state.severityFilter = val;
          await refreshWorkspaceData();
        },
      })
    );

    filterBar.appendChild(
      createHudDropdown({
        id: "filter-status",
        tag: "STATUS",
        value: state.statusFilter,
        headerText: "Filter by Status",
        options: [
          { value: "open", label: "Open" },
          { value: "", label: "All statuses" },
          { value: "fixed", label: "Fixed" },
          { value: "accepted_risk", label: "Accepted risk" },
          { value: "false_positive", label: "False positive" },
        ],
        onSelect: async (val) => {
          state.statusFilter = val;
          await refreshWorkspaceData();
        },
      })
    );
    intro.appendChild(filterBar);
    container.appendChild(intro);

    const baseFindings = getFilteredFindings();
    const visibleFindings = state.attackTechniqueFilter
      ? baseFindings.filter(
          (f) =>
            Array.isArray(f.techniques) &&
            f.techniques.some(
              (t) => String(t).toUpperCase() === state.attackTechniqueFilter.toUpperCase()
            )
        )
      : baseFindings;

    if (!visibleFindings.length) {
      const emptyBox = el("div", "v1-empty-card");
      emptyBox.appendChild(el("h4", "", "No matching security issues"));
      emptyBox.appendChild(
        el("p", "", "Upload a scanner export or reset your active filters to view all issues.")
      );
      const upBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "+ Upload Scan");
      upBtn.type = "button";
      upBtn.addEventListener("click", openUploadDialog);
      emptyBox.appendChild(upBtn);
      container.appendChild(emptyBox);
    } else {
      const surfaceCard = el("div", "v1-surface-card");
      const tableWrap = el("div", "v1-table-wrap");
      const table = el("table", "v1-table");
      const thead = el("thead");
      const headRow = el("tr");
      for (const col of ["Score", "Severity", "Issue", "Host", "Port", "Status", ""]) {
        headRow.appendChild(el("th", "", col));
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = el("tbody");
      visibleFindings.forEach((f, idx) => {
        const tr = el("tr", idx === state.selectedFindingIdx ? "is-selected" : "");
        tr.addEventListener("click", () => {
          state.selectedFindingIdx = idx;
          openFindingDialog(f);
        });

        const scoreVal = Number(f.priority_score || 0);
        const scoreCls =
          scoreVal >= 80 ? "v1-score-crit" : scoreVal >= 50 ? "v1-score-warn" : "v1-score-low";
        const scoreTd = el("td");
        scoreTd.appendChild(el("span", `v1-score-pill ${scoreCls}`, scoreVal.toFixed(1)));
        tr.appendChild(scoreTd);

        const sevInfo = SEVERITY_META[f.severity] || SEVERITY_META.info;
        const sevCell = el("td");
        sevCell.appendChild(
          el("span", `v1-sev-badge ${sevInfo.cls}`, `${sevInfo.icon} ${sevInfo.label}`)
        );
        const effInfo = SEVERITY_META[f.effective_severity] || null;
        if (
          f.severity_source === "cvss" &&
          effInfo &&
          String(f.effective_severity).toLowerCase() !== String(f.severity || "info").toLowerCase()
        ) {
          const effBadge = el(
            "span",
            `v1-eff-sev-badge ${effInfo.cls}`,
            `↑ ${effInfo.label.toUpperCase()}`
          );
          const cvssText =
            f.cvss !== null && f.cvss !== undefined ? `CVSS ${f.cvss}` : "CVSS";
          effBadge.title = `${cvssText} suggests ${effInfo.label.toUpperCase()} (scanner reported ${sevInfo.label.toUpperCase()})`;
          sevCell.appendChild(effBadge);
        }
        if (f.in_kev) {
          sevCell.appendChild(el("span", "v1-kev-badge", "KEV"));
        }
        tr.appendChild(sevCell);

        const titleCell = el("td");
        titleCell.appendChild(el("strong", "", f.title));
        const metaParts = [f.category];
        if (Array.isArray(f.cve_ids) && f.cve_ids.length) {
          metaParts.push(f.cve_ids.join(", "));
        }
        titleCell.appendChild(el("div", "v1-subline", metaParts.join(" • ")));
        const tools = getFindingTools(f);
        const obsCount = Number(f.observation_count || 0);
        const dupIds = Array.isArray(f.possible_duplicate_ids) ? f.possible_duplicate_ids : [];
        if (tools.length || obsCount > 0 || dupIds.length) {
          const tagRow = el("div", "v1-finding-meta-tags");
          for (const t of tools) {
            tagRow.appendChild(el("span", "v1-obs-pill", t));
          }
          if (obsCount > 0) {
            tagRow.appendChild(el("span", "v1-obs-pill is-count", `${obsCount} obs`));
          }
          if (dupIds.length) {
            tagRow.appendChild(
              el("span", "v1-dup-badge", `Possible duplicate (${dupIds.length})`)
            );
          }
          titleCell.appendChild(tagRow);
        }
        tr.appendChild(titleCell);

        const assetLabel =
          (f.asset && (f.asset.hostname || f.asset.ip)) || f.asset_id || "-";
        tr.appendChild(el("td", "v1-mono", assetLabel));

        const portLabel = f.port ? `${f.port}/${f.protocol || "tcp"}` : (f.service || "-");
        tr.appendChild(el("td", "v1-mono", portLabel.trim()));

        const statusCell = el("td");
        statusCell.addEventListener("click", (e) => e.stopPropagation());
        statusCell.appendChild(
          createHudDropdown({
            id: `finding-status-${f.id}`,
            value: f.status || "open",
            compact: true,
            headerText: "Triage Status",
            options: [
              { value: "open", label: "Open" },
              { value: "fixed", label: "Fixed", sublabel: "Verified remediated" },
              { value: "accepted_risk", label: "Accepted risk", sublabel: "Requires audit note" },
              { value: "false_positive", label: "False positive", sublabel: "Requires audit note" },
            ],
            onSelect: async (nextVal) => {
              await updateFindingStatus(f.id, nextVal);
            },
          })
        );
        if (f.status_source) {
          const isManual = f.status_source === "manual";
          const srcTag = el(
            "div",
            `v1-status-src-tag ${isManual ? "is-manual" : "is-auto"}`,
            isManual ? "Manual" : "Auto"
          );
          srcTag.title = isManual
            ? "Manually set — rescans will respect this triage decision"
            : "Automatically derived from scanner coverage state";
          statusCell.appendChild(srcTag);
        }
        tr.appendChild(statusCell);

        const inspectTd = el("td");
        const inspectBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "Inspect");
        inspectBtn.type = "button";
        inspectBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          state.selectedFindingIdx = idx;
          openFindingDialog(f);
        });
        inspectTd.appendChild(inspectBtn);
        tr.appendChild(inspectTd);

        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      surfaceCard.appendChild(tableWrap);
      container.appendChild(surfaceCard);
    }

    if (Array.isArray(state.attackTactics) && state.attackTactics.length) {
      const attackSection = el("div", "v1-attack-section");
      const attackHead = el("div", "v1-section-head");
      const aTitle = el("div");
      aTitle.appendChild(
        el("h3", "v1-section-title", `MITRE ATT&CK Coverage (${state.attackTactics.length} tactics)`)
      );
      aTitle.appendChild(
        el("p", "v1-section-sub", "Click any technique pill to isolate matching security issues above")
      );
      attackHead.appendChild(aTitle);

      if (state.attackTechniqueFilter) {
        const clearTechBtn = el(
          "button",
          "v1-btn v1-btn-danger v1-btn-sm",
          `Clear Filter: ${state.attackTechniqueFilter} ✕`
        );
        clearTechBtn.type = "button";
        clearTechBtn.addEventListener("click", () => {
          state.attackTechniqueFilter = "";
          render();
        });
        attackHead.appendChild(clearTechBtn);
      }
      attackSection.appendChild(attackHead);

      const grid = el("div", "v1-attack-grid");
      for (const group of state.attackTactics) {
        const card = el("div", "v1-attack-card");
        const cHead = el("div", "v1-attack-card-head");
        cHead.appendChild(el("span", "v1-attack-tactic-title", group.tactic || "Other"));
        const techs = Array.isArray(group.techniques) ? group.techniques : [];
        cHead.appendChild(el("span", "v1-attack-tactic-count", `${techs.length} tech`));
        card.appendChild(cHead);

        const list = el("div", "v1-attack-tech-list");
        for (const tech of techs) {
          const isActive =
            state.attackTechniqueFilter.toUpperCase() ===
            String(tech.technique_id || "").toUpperCase();
          const pill = el("button", `v1-attack-tech-pill${isActive ? " is-active" : ""}`);
          pill.type = "button";
          pill.title = "Filter issues by this MITRE ATT&CK technique";

          const main = el("div", "v1-attack-tech-main");
          main.appendChild(el("span", "v1-attack-tech-id", tech.technique_id || ""));
          main.appendChild(el("span", "v1-attack-tech-name", tech.technique_name || ""));
          pill.appendChild(main);

          pill.appendChild(
            el(
              "span",
              "v1-attack-tech-meta",
              `${tech.finding_count || 0}× • ${Number(tech.max_priority_score || 0).toFixed(0)}`
            )
          );

          pill.addEventListener("click", () => {
            state.attackTechniqueFilter = isActive ? "" : String(tech.technique_id || "");
            render();
          });
          list.appendChild(pill);
        }
        card.appendChild(list);
        grid.appendChild(card);
      }
      attackSection.appendChild(grid);
      container.appendChild(attackSection);
    }
  }

  function renderAssetsSection(container) {
    const intro = el("div", "v1-page-intro");
    const introText = el("div");
    introText.appendChild(el("div", "v1-page-kicker", "ASSET INVENTORY"));
    introText.appendChild(el("h2", "v1-page-heading", `Devices & Hosts (${state.assets.length})`));
    introText.appendChild(
      el("p", "v1-page-lead", "Click any device row to inspect open ports, change exposure context, or review activity history.")
    );
    intro.appendChild(introText);
    container.appendChild(intro);

    if (!state.assets.length) {
      const emptyBox = el("div", "v1-empty-card");
      emptyBox.appendChild(el("h4", "", "No devices discovered yet"));
      emptyBox.appendChild(
        el("p", "", "Ingest an Nmap, Nessus, Nuclei, or Trivy scan to populate your asset inventory.")
      );
      const upBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "+ Upload Scan");
      upBtn.type = "button";
      upBtn.addEventListener("click", openUploadDialog);
      emptyBox.appendChild(upBtn);
      container.appendChild(emptyBox);
      return;
    }

    const surfaceCard = el("div", "v1-surface-card");
    const assetWrap = el("div", "v1-table-wrap");
    const assetTable = el("table", "v1-table");
    const aHead = el("thead");
    const aHeadRow = el("tr");
    for (const col of ["IP Address", "Hostname", "Operating System", "Ports", "Importance", "Exposure", ""]) {
      aHeadRow.appendChild(el("th", "", col));
    }
    aHead.appendChild(aHeadRow);
    assetTable.appendChild(aHead);

    const aBody = el("tbody");
    for (const asset of state.assets) {
      const tr = el("tr");
      tr.addEventListener("click", () => openAssetDialog(asset));
      tr.appendChild(el("td", "v1-mono", asset.ip || "-"));
      tr.appendChild(el("td", "v1-mono", asset.hostname || "-"));
      tr.appendChild(el("td", "", asset.os || "-"));
      const svcCount = Array.isArray(asset.services) ? asset.services.length : 0;
      const svcTd = el("td");
      svcTd.appendChild(el("span", "v1-format-pill", `${svcCount} ports`));
      tr.appendChild(svcTd);

      const critCell = el("td");
      critCell.addEventListener("click", (e) => e.stopPropagation());
      critCell.appendChild(
        createHudDropdown({
          id: `asset-crit-${asset.id}`,
          value: String(asset.criticality || 3),
          compact: true,
          headerText: "Business Importance",
          options: [
            { value: "5", label: "Level 5", sublabel: "Mission-critical core" },
            { value: "4", label: "Level 4", sublabel: "High business value" },
            { value: "3", label: "Level 3", sublabel: "Standard production" },
            { value: "2", label: "Level 2", sublabel: "Low priority / staging" },
            { value: "1", label: "Level 1", sublabel: "Minimal impact" },
          ],
          onSelect: async (val) => {
            await patchAsset(asset.id, { criticality: Number(val) });
          },
        })
      );
      tr.appendChild(critCell);

      const expCell = el("td");
      expCell.addEventListener("click", (e) => e.stopPropagation());
      expCell.appendChild(
        createHudDropdown({
          id: `asset-exp-${asset.id}`,
          value: asset.exposure || "unknown",
          compact: true,
          headerText: "Network Exposure",
          options: [
            { value: "internet", label: "Public Internet", sublabel: "Externally reachable" },
            { value: "internal", label: "Internal Network", sublabel: "Private subnet / VPN" },
            { value: "unknown", label: "Unknown", sublabel: "Unclassified segment" },
          ],
          onSelect: async (val) => {
            await patchAsset(asset.id, { exposure: val });
          },
        })
      );
      tr.appendChild(expCell);

      const tlCell = el("td");
      const tlBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "Details");
      tlBtn.type = "button";
      tlBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        openAssetDialog(asset);
      });
      tlCell.appendChild(tlBtn);
      tr.appendChild(tlCell);

      aBody.appendChild(tr);
    }
    assetTable.appendChild(aBody);
    assetWrap.appendChild(assetTable);
    surfaceCard.appendChild(assetWrap);
    container.appendChild(surfaceCard);
  }

  function renderReportsSection(container) {
    const intro = el("div", "v1-page-intro");
    const introText = el("div");
    introText.appendChild(el("div", "v1-page-kicker", "EXECUTIVE & TECHNICAL EXPORTS"));
    introText.appendChild(el("h2", "v1-page-heading", `Reports (${state.reports.length})`));
    introText.appendChild(
      el("p", "v1-page-lead", "Generate stakeholder-ready briefings or click any saved report below to open the reader window.")
    );
    intro.appendChild(introText);

    const repBtns = el("div", "v1-filter-bar");
    for (const [label, btnCls, rType, fmt] of [
      ["Executive Summary (MD)", "v1-btn v1-btn-primary v1-btn-sm", "executive", "markdown"],
      ["Executive Brief (HTML)", "v1-btn v1-btn-cyan v1-btn-sm", "executive", "html"],
      ["Technical Deep-Dive", "v1-btn v1-btn-ai v1-btn-sm", "technical", "markdown"],
    ]) {
      const b = el("button", btnCls, label);
      b.type = "button";
      b.addEventListener("click", async () => {
        await generateWorkspaceReport(rType, fmt);
        if (state.activeReport) {
          openReportDialog(state.activeReport);
        }
      });
      repBtns.appendChild(b);
    }
    intro.appendChild(repBtns);
    container.appendChild(intro);

    if (!state.reports.length) {
      const emptyBox = el("div", "v1-empty-card");
      emptyBox.appendChild(el("h4", "", "No reports generated yet"));
      emptyBox.appendChild(
        el("p", "", "Choose one of the report formats above to compile an executive or technical brief.")
      );
      container.appendChild(emptyBox);
      return;
    }

    const surfaceCard = el("div", "v1-surface-card");
    const tableWrap = el("div", "v1-table-wrap");
    const table = el("table", "v1-table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const col of ["Report Title", "Type", "Format", "Created", ""]) {
      headRow.appendChild(el("th", "", col));
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const rep of state.reports) {
      const tr = el("tr");
      tr.addEventListener("click", () => openReportDialog(rep));
      const titleTd = el("td");
      titleTd.appendChild(el("strong", "", rep.title || "Security Report"));
      if (rep.summary) {
        titleTd.appendChild(el("div", "v1-subline", rep.summary));
      }
      tr.appendChild(titleTd);
      tr.appendChild(el("td", "v1-mono", String(rep.report_type || "executive").toUpperCase()));
      const fmtTd = el("td");
      fmtTd.appendChild(el("span", "v1-format-pill", String(rep.format || "markdown").toUpperCase()));
      tr.appendChild(fmtTd);
      const stamp = rep.created_at ? new Date(rep.created_at).toLocaleString() : "-";
      tr.appendChild(el("td", "v1-mono", stamp));

      const actTd = el("td");
      const openBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "Read");
      openBtn.type = "button";
      openBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        openReportDialog(rep);
      });
      actTd.appendChild(openBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    surfaceCard.appendChild(tableWrap);
    container.appendChild(surfaceCard);
  }

  function renderSettingsSection(container) {
    const intro = el("div", "v1-page-intro");
    const introText = el("div");
    introText.appendChild(el("div", "v1-page-kicker", "WORKSPACE & GOVERNANCE"));
    introText.appendChild(el("h2", "v1-page-heading", "Workspace Settings"));
    introText.appendChild(
      el("p", "v1-page-lead", "Manage local workspace settings, posture snapshots, and retention cleanup.")
    );
    intro.appendChild(introText);
    container.appendChild(intro);

    const grid = el("div", "v1-settings-grid");

    // Card 1: Local Open-Source Edition
    const planCard = el("div", "v1-settings-card");
    const planTop = el("div");
    planTop.appendChild(
      el("h4", "v1-settings-card-title", "Open-Source Edition • Local SQLite")
    );
    planTop.appendChild(
      el(
        "p",
        "v1-settings-card-sub",
        "All scanning, enrichment, reporting, and copilot features run locally with no quotas or billing."
      )
    );
    planCard.appendChild(planTop);
    grid.appendChild(planCard);

    // Card 2: Local Posture Snapshots & Retention Governance
    const govCard = el("div", "v1-settings-card");
    const govTop = el("div");
    govTop.appendChild(el("h4", "v1-settings-card-title", "Snapshots & Data Governance"));
    govTop.appendChild(
      el(
        "p",
        "v1-settings-card-sub",
        "Save a sanitized local posture snapshot or purge expired scan artifacts. Public share URLs are disabled."
      )
    );
    govCard.appendChild(govTop);

    const govBtns = el("div", "v1-filter-bar");
    const shareBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "Save Posture Snapshot");
    shareBtn.type = "button";
    shareBtn.addEventListener("click", () => createPostureSnapshot());
    govBtns.appendChild(shareBtn);

    const sweepBtn = el("button", "v1-btn v1-btn-danger v1-btn-sm", "Clean Up Old Data");
    sweepBtn.type = "button";
    sweepBtn.addEventListener("click", () => {
      state.activeModal = { type: "confirm_sweep" };
      render();
    });
    govBtns.appendChild(sweepBtn);
    govCard.appendChild(govBtns);

    if (Array.isArray(state.postureShares) && state.postureShares.length) {
      const pillList = el("div", "v1-share-pill-list");
      for (const sh of state.postureShares) {
        const row = el("div", "v1-share-pill");
        const statusText = sh.revoked_at ? "Revoked" : "Local snapshot";
        const expiresDate = sh.expires_at ? String(sh.expires_at).slice(0, 10) : "";
        const label = expiresDate && !sh.revoked_at
          ? `${sh.title || "Posture"} • ${statusText} (expires ${expiresDate})`
          : `${sh.title || "Posture"} • ${statusText}`;
        row.appendChild(el("span", "", label));
        if (!sh.revoked_at && sh.id) {
          const revokeBtn = el("button", "v1-btn v1-btn-util v1-btn-sm", "Revoke");
          revokeBtn.type = "button";
          revokeBtn.addEventListener("click", async () => {
            try {
              await apiV1(`/api/v1/posture/shares/${sh.id}`, { method: "DELETE" });
              setBanner("Revoked local posture snapshot.", "success");
              await refreshWorkspaceData();
            } catch (err) {
              setBanner(err.message, "error");
            }
          });
          row.appendChild(revokeBtn);
        }
        pillList.appendChild(row);
      }
      govCard.appendChild(pillList);
    }

    grid.appendChild(govCard);
    container.appendChild(grid);
  }

  function closeActiveDialog() {
    state.activeModal = null;
    state.findingDetailId = "";
    state.findingDetailBusy = false;
    const existing = document.getElementById("v1-detail-modal");
    if (existing) existing.remove();
  }

  function renderActiveDialog() {
    const existing = document.getElementById("v1-detail-modal");
    if (!state.activeModal) {
      if (existing) existing.remove();
      return;
    }

    const modal = state.activeModal;
    const backdrop = existing || el("div", "v1-dialog-backdrop");
    backdrop.id = "v1-detail-modal";
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.replaceChildren();
    backdrop.onclick = (e) => {
      if (e.target === backdrop) closeActiveDialog();
    };

    const win = el(
      "div",
      `v1-dialog-window${modal.type === "report" ? " v1-dialog-window--wide" : ""}`
    );

    if (modal.type === "upload") {
      const head = el("div", "v1-dialog-header");
      const titleBox = el("div");
      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "MULTI-SCANNER INGESTION"));
      titleBox.appendChild(el("h3", "v1-dialog-title", "Upload Security Scan"));
      head.appendChild(titleBox);
      const closeBtn = el("button", "v1-modal-close", "✕");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", closeActiveDialog);
      head.appendChild(closeBtn);
      win.appendChild(head);

      const body = el("div", "v1-dialog-body");
      const dz = el("div", "v1-dialog-dropzone");
      dz.setAttribute("role", "button");
      dz.setAttribute("tabindex", "0");
      dz.appendChild(el("div", "v1-dropzone-icon", "⬆"));
      dz.appendChild(el("p", "v1-dropzone-title", "Drag & drop scan file here, or click to browse"));
      dz.appendChild(
        el(
          "p",
          "v1-dropzone-sub",
          "Automatically parses & enriches Nmap, Nessus, OpenVAS, Burp, Nuclei (.jsonl), and Trivy (.json) up to 50 MB."
        )
      );
      const pickBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "Choose Scan File");
      pickBtn.type = "button";
      pickBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInp.click();
      });
      dz.appendChild(pickBtn);

      const fileInp = el("input", "v1-file-input");
      fileInp.type = "file";
      fileInp.addEventListener("click", (e) => e.stopPropagation());
      fileInp.addEventListener("change", async () => {
        if (fileInp.files && fileInp.files[0]) {
          const chosen = fileInp.files[0];
          fileInp.value = "";
          closeActiveDialog();
          await uploadScanFile(chosen);
        }
      });
      dz.appendChild(fileInp);

      dz.addEventListener("click", () => fileInp.click());
      dz.addEventListener("dragover", (e) => {
        e.preventDefault();
        dz.classList.add("is-dragover");
      });
      dz.addEventListener("dragleave", () => dz.classList.remove("is-dragover"));
      dz.addEventListener("drop", async (e) => {
        e.preventDefault();
        dz.classList.remove("is-dragover");
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
          const dropped = e.dataTransfer.files[0];
          closeActiveDialog();
          await uploadScanFile(dropped);
        }
      });
      body.appendChild(dz);
      win.appendChild(body);
    } else if (modal.type === "finding") {
      const listFinding = state.findings.find((item) => item.id === modal.id);
      const inspectedMatch =
        state.inspectedFinding && state.inspectedFinding.id === modal.id
          ? state.inspectedFinding
          : null;
      const f = inspectedMatch ? { ...(listFinding || {}), ...inspectedMatch } : listFinding;
      if (!f) {
        closeActiveDialog();
        return;
      }
      const head = el("div", "v1-dialog-header");
      const titleBox = el("div");
      titleBox.appendChild(
        el("div", "v1-dialog-eyebrow", `SECURITY ISSUE DOSSIER • ${String(f.category || "FINDING").toUpperCase()}`)
      );
      titleBox.appendChild(el("h3", "v1-dialog-title", f.title));
      head.appendChild(titleBox);
      const closeBtn = el("button", "v1-modal-close", "✕");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", closeActiveDialog);
      head.appendChild(closeBtn);
      win.appendChild(head);

      const body = el("div", "v1-dialog-body");
      const metaGrid = el("div", "v1-dialog-meta-grid");
      const assetLabel = (f.asset && (f.asset.hostname || f.asset.ip)) || f.asset_id || "-";
      const portLabel = f.port ? `${f.port}/${f.protocol || "tcp"}` : (f.service || "-");
      const cveLabel = Array.isArray(f.cve_ids) && f.cve_ids.length ? f.cve_ids.join(", ") : "None mapped";
      const rawSevLabel = String(f.severity || "info").toUpperCase();
      const effSevLabel = String(f.effective_severity || rawSevLabel).toUpperCase();
      const isCvssPromoted =
        f.severity_source === "cvss" && effSevLabel !== rawSevLabel;
      const cvssPart =
        f.cvss !== null && f.cvss !== undefined ? ` • CVSS ${f.cvss}` : "";
      const sevStatVal = `${rawSevLabel}${
        isCvssPromoted ? `${cvssPart} (eff. ${effSevLabel})` : ""
      }${f.in_kev ? " • CISA KEV" : ""}`;
      for (const [lbl, val] of [
        ["Risk Score", `${Number(f.priority_score || 0).toFixed(1)} / 100`],
        ["Severity", sevStatVal],
        ["Target Host", `${assetLabel} (${portLabel})`],
        ["CVE IDs", cveLabel],
        [
          "Observations",
          `${Number(f.observation_count || 0)} (${getFindingTools(f).join(", ") || "unknown"})`,
        ],
        [
          "Status Source",
          `${f.status_source === "manual" ? "Manual override" : "Automated"} • ${formatMatchReason(f.match_reason)}`,
        ],
      ]) {
        const st = el("div", "v1-dialog-stat");
        st.appendChild(el("div", "v1-dialog-stat-label", lbl));
        st.appendChild(el("div", "v1-dialog-stat-val", val));
        metaGrid.appendChild(st);
      }
      body.appendChild(metaGrid);

      if (f.description) {
        const descWrap = el("div");
        descWrap.appendChild(el("div", "v1-dialog-stat-label", "Technical & Business Context"));
        descWrap.appendChild(el("p", "v1-copilot-pre", f.description));
        body.appendChild(descWrap);
      }

      if (Array.isArray(f.techniques) && f.techniques.length) {
        const techWrap = el("div");
        techWrap.appendChild(el("div", "v1-dialog-stat-label", "MITRE ATT&CK Techniques"));
        const row = el("div", "v1-filter-bar");
        for (const t of f.techniques) {
          row.appendChild(el("span", "v1-format-pill", String(t)));
        }
        techWrap.appendChild(row);
        body.appendChild(techWrap);
      }

      const statusWrap = el("div");
      statusWrap.appendChild(el("div", "v1-dialog-stat-label", "Triage Decision"));
      const pillRow = el("div", "v1-status-pills");
      for (const [sVal, sLbl] of [
        ["open", "Open"],
        ["fixed", "Fixed"],
        ["accepted_risk", "Accepted Risk"],
        ["false_positive", "False Positive"],
      ]) {
        const active = (f.status || "open") === sVal;
        const pBtn = el("button", `v1-status-pill-btn${active ? " is-active" : ""}`, sLbl);
        pBtn.type = "button";
        pBtn.addEventListener("click", () => updateFindingStatus(f.id, sVal));
        pillRow.appendChild(pBtn);
      }
      statusWrap.appendChild(pillRow);
      if (f.status_updated_at) {
        statusWrap.appendChild(
          el(
            "div",
            "v1-subline",
            `Status source: ${f.status_source === "manual" ? "manual override" : "auto-derived"} • updated ${formatObsTimestamp(f.status_updated_at)}`
          )
        );
      }
      body.appendChild(statusWrap);

      const dupIds = Array.isArray(f.possible_duplicate_ids) ? f.possible_duplicate_ids : [];
      if (dupIds.length) {
        const dupWrap = el("div", "v1-dup-panel");
        dupWrap.appendChild(
          el("div", "v1-dialog-stat-label", `Possible Duplicates (${dupIds.length})`)
        );
        dupWrap.appendChild(
          el(
            "div",
            "v1-subline",
            "Kept separate conservatively due to partial CVE, CWE, or location overlap. Click to inspect:"
          )
        );
        const dupRow = el("div", "v1-dup-list");
        for (const dupId of dupIds) {
          const linked = state.findings.find((item) => item.id === dupId);
          const label = linked
            ? `${linked.title} (${linked.port ? `${linked.port}/${linked.protocol || "tcp"}` : "host"})`
            : `Finding ${String(dupId).slice(0, 8)}`;
          const dBtn = el("button", "v1-dup-link-btn", label);
          dBtn.type = "button";
          dBtn.addEventListener("click", () => {
            openFindingDialog(linked || { id: dupId, title: label });
          });
          dupRow.appendChild(dBtn);
        }
        dupWrap.appendChild(dupRow);
        body.appendChild(dupWrap);
      }

      const isDetailReady = state.findingDetailId === f.id && !state.findingDetailBusy;
      const srcStates = isDetailReady ? state.findingDetailSourceStates : [];
      const obsRows = isDetailReady ? state.findingDetailObservations : [];

      const srcStateWrap = el("div", "v1-obs-section");
      srcStateWrap.appendChild(
        el("div", "v1-dialog-stat-label", `Per-Scanner State (${srcStates.length})`)
      );
      if (!isDetailReady) {
        srcStateWrap.appendChild(el("div", "v1-subline", "Loading scanner state..."));
      } else if (!srcStates.length) {
        srcStateWrap.appendChild(el("div", "v1-subline", "No per-scanner state recorded yet."));
      } else {
        const stRow = el("div", "v1-src-state-row");
        for (const st of srcStates) {
          const stState = String(st.state || "open").toLowerCase();
          const card = el("div", `v1-src-state-pill is-${stState}`);
          card.appendChild(el("strong", "", String(st.source_tool || "unknown").toUpperCase()));
          card.appendChild(el("span", "v1-src-state-val", stState.replace("_", " ")));
          if (st.last_checked_at) {
            card.title = `Last seen: ${formatObsTimestamp(st.last_seen_at)} • Last checked: ${formatObsTimestamp(st.last_checked_at)}`;
          }
          stRow.appendChild(card);
        }
        srcStateWrap.appendChild(stRow);
      }
      body.appendChild(srcStateWrap);

      const obsWrap = el("div", "v1-obs-section");
      obsWrap.appendChild(
        el("div", "v1-dialog-stat-label", `Observations History (${isDetailReady ? obsRows.length : "..."})`)
      );
      if (!isDetailReady) {
        obsWrap.appendChild(el("div", "v1-subline", "Loading observation history..."));
      } else if (!obsRows.length) {
        obsWrap.appendChild(el("div", "v1-subline", "No observations recorded for this finding."));
      } else {
        const obsList = el("div", "v1-obs-list");
        for (const obs of obsRows) {
          const card = el("div", "v1-obs-card");
          const headRow = el("div", "v1-obs-head");
          headRow.appendChild(el("span", "v1-obs-pill", String(obs.source_tool || "unknown")));
          if (obs.rule_id) {
            headRow.appendChild(el("span", "v1-mono v1-obs-rule", String(obs.rule_id)));
          }
          if (obs.match_reason) {
            headRow.appendChild(el("span", "v1-obs-reason", formatMatchReason(obs.match_reason)));
          }
          headRow.appendChild(el("span", "v1-obs-time", formatObsTimestamp(obs.observed_at)));
          card.appendChild(headRow);

          const metaBits = [];
          if (obs.severity) metaBits.push(String(obs.severity).toUpperCase());
          if (obs.cvss !== null && obs.cvss !== undefined) metaBits.push(`CVSS ${obs.cvss}`);
          if (obs.port !== null && obs.port !== undefined) metaBits.push(`${obs.port}/${obs.protocol || "tcp"}`);
          if (obs.location) metaBits.push(`loc: ${obs.location}`);
          if (Array.isArray(obs.cve_ids) && obs.cve_ids.length) {
            metaBits.push(obs.cve_ids.join(", "));
          }
          if (obs.title) {
            card.appendChild(el("div", "v1-obs-title", String(obs.title)));
          }
          if (metaBits.length) {
            card.appendChild(el("div", "v1-subline", metaBits.join(" • ")));
          }
          if (obs.evidence) {
            card.appendChild(el("pre", "v1-obs-evidence", String(obs.evidence)));
          }
          obsList.appendChild(card);
        }
        obsWrap.appendChild(obsList);
      }
      body.appendChild(obsWrap);
      win.appendChild(body);

      const foot = el("div", "v1-dialog-footer");
      const enrichBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "↻ Refresh Threat Data");
      enrichBtn.type = "button";
      enrichBtn.addEventListener("click", () => reEnrichFinding(f.id));
      foot.appendChild(enrichBtn);

      const doneBtn = el("button", "v1-btn v1-btn-util v1-btn-sm", "Close");
      doneBtn.type = "button";
      doneBtn.addEventListener("click", closeActiveDialog);
      foot.appendChild(doneBtn);
      win.appendChild(foot);
    } else if (modal.type === "asset") {
      const asset = state.assets.find((a) => a.id === modal.id);
      if (!asset) {
        closeActiveDialog();
        return;
      }
      const head = el("div", "v1-dialog-header");
      const titleBox = el("div");
      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "DEVICE PROFILE & TIMELINE"));
      titleBox.appendChild(el("h3", "v1-dialog-title", asset.hostname || asset.ip || "Device"));
      head.appendChild(titleBox);
      const closeBtn = el("button", "v1-modal-close", "✕");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", closeActiveDialog);
      head.appendChild(closeBtn);
      win.appendChild(head);

      const body = el("div", "v1-dialog-body");
      const metaGrid = el("div", "v1-dialog-meta-grid");
      const services = Array.isArray(asset.services) ? asset.services : [];
      for (const [lbl, val] of [
        ["IP Address", asset.ip || "-"],
        ["Operating System", asset.os || "Unknown"],
        ["Open Services", `${services.length} detected`],
        ["Exposure", String(asset.exposure || "unknown").toUpperCase()],
      ]) {
        const st = el("div", "v1-dialog-stat");
        st.appendChild(el("div", "v1-dialog-stat-label", lbl));
        st.appendChild(el("div", "v1-dialog-stat-val", val));
        metaGrid.appendChild(st);
      }
      body.appendChild(metaGrid);

      if (services.length) {
        const svcWrap = el("div");
        svcWrap.appendChild(el("div", "v1-dialog-stat-label", "Exposed Ports & Services"));
        const row = el("div", "v1-filter-bar");
        for (const s of services) {
          const pLabel = typeof s === "object"
            ? `${s.port || ""}/${s.protocol || "tcp"} ${s.service || s.name || ""}`.trim()
            : String(s);
          row.appendChild(el("span", "v1-format-pill", pLabel));
        }
        svcWrap.appendChild(row);
        body.appendChild(svcWrap);
      }

      const tlWrap = el("div");
      tlWrap.appendChild(
        el("div", "v1-dialog-stat-label", `Chronological Activity (${state.timelineEvents.length} events)`)
      );
      if (!state.timelineEvents.length) {
        tlWrap.appendChild(el("p", "v1-section-sub", "Loading or no timeline events recorded yet."));
      } else {
        const list = el("ul", "v1-timeline-list");
        for (const ev of state.timelineEvents) {
          const line = `${ev.at || ""} — ${ev.type}${ev.note ? `: ${ev.note}` : ""}`;
          list.appendChild(el("li", "v1-mono", line));
        }
        tlWrap.appendChild(list);
      }
      body.appendChild(tlWrap);
      win.appendChild(body);

      const foot = el("div", "v1-dialog-footer");
      foot.appendChild(el("span", "v1-section-sub", "Adjust importance or exposure directly in the table."));
      const doneBtn = el("button", "v1-btn v1-btn-util v1-btn-sm", "Close");
      doneBtn.type = "button";
      doneBtn.addEventListener("click", closeActiveDialog);
      foot.appendChild(doneBtn);
      win.appendChild(foot);
    } else if (modal.type === "report") {
      const rep = state.reports.find((r) => r.id === modal.id) || state.activeReport;
      if (!rep) {
        closeActiveDialog();
        return;
      }
      const head = el("div", "v1-dialog-header");
      const titleBox = el("div");
      titleBox.appendChild(
        el("div", "v1-dialog-eyebrow", `${String(rep.report_type || "REPORT").toUpperCase()} • ${String(rep.format || "MARKDOWN").toUpperCase()}`)
      );
      titleBox.appendChild(el("h3", "v1-dialog-title", rep.title || "Security Report"));
      head.appendChild(titleBox);
      const closeBtn = el("button", "v1-modal-close", "✕");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", closeActiveDialog);
      head.appendChild(closeBtn);
      win.appendChild(head);

      const body = el("div", "v1-dialog-body");
      if (rep.summary) {
        body.appendChild(el("p", "v1-section-sub", rep.summary));
      }
      body.appendChild(el("pre", "v1-copilot-pre", rep.content || ""));
      win.appendChild(body);

      const foot = el("div", "v1-dialog-footer");
      const copyBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "Copy Content");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(rep.content || "");
          setBanner("Report content copied to clipboard.", "success");
        } catch (_) {}
      });
      foot.appendChild(copyBtn);

      const rightBtns = el("div", "v1-filter-bar");
      const dlLink = el("a", "v1-btn v1-btn-primary v1-btn-sm", "⬇ Download File");
      dlLink.href = `/api/v1/reports/${rep.id}/download`;
      rightBtns.appendChild(dlLink);

      const doneBtn = el("button", "v1-btn v1-btn-util v1-btn-sm", "Close");
      doneBtn.type = "button";
      doneBtn.addEventListener("click", closeActiveDialog);
      rightBtns.appendChild(doneBtn);
      foot.appendChild(rightBtns);
      win.appendChild(foot);
    } else if (modal.type === "confirm_sweep") {
      const head = el("div", "v1-dialog-header");
      const titleBox = el("div");
      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "RETENTION POLICY"));
      titleBox.appendChild(el("h3", "v1-dialog-title", "Clean Up Expired Data?"));
      head.appendChild(titleBox);
      const closeBtn = el("button", "v1-modal-close", "✕");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", closeActiveDialog);
      head.appendChild(closeBtn);
      win.appendChild(head);

      const body = el("div", "v1-dialog-body");
      body.appendChild(
        el(
          "p",
          "v1-settings-card-sub",
          "This runs your workspace retention sweep, permanently removing scans, AI threads, and reports older than the configured local retention window."
        )
      );
      win.appendChild(body);

      const foot = el("div", "v1-dialog-footer");
      const cancelBtn = el("button", "v1-btn v1-btn-util v1-btn-sm", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeActiveDialog);
      foot.appendChild(cancelBtn);

      const confirmBtn = el("button", "v1-btn v1-btn-danger v1-btn-sm", "Run Retention Cleanup");
      confirmBtn.type = "button";
      confirmBtn.addEventListener("click", async () => {
        closeActiveDialog();
        await runOrgRetentionSweep();
      });
      foot.appendChild(confirmBtn);
      win.appendChild(foot);
    }

    backdrop.appendChild(win);
    if (!existing) {
      document.body.appendChild(backdrop);
    }
  }

  const legacyScanInput = document.getElementById("scan-file");
  if (legacyScanInput && !legacyScanInput.dataset.v1Bound) {
    legacyScanInput.dataset.v1Bound = "1";
    legacyScanInput.addEventListener(
      "change",
      (e) => {
        if (state.v1Available && legacyScanInput.files && legacyScanInput.files[0]) {
          e.stopImmediatePropagation();
          const chosen = legacyScanInput.files[0];
          legacyScanInput.value = "";
          uploadScanFile(chosen);
        }
      },
      true
    );
  }

  const legacyDropzone = document.getElementById("dropzone");
  if (legacyDropzone && !legacyDropzone.dataset.v1Bound) {
    legacyDropzone.dataset.v1Bound = "1";
    legacyDropzone.addEventListener(
      "drop",
      (e) => {
        if (state.v1Available && e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
          e.preventDefault();
          e.stopImmediatePropagation();
          legacyDropzone.classList.remove("is-dragover");
          uploadScanFile(e.dataTransfer.files[0]);
        }
      },
      true
    );
  }

  let active3DAnimFrame = 0;

  function stop3DAnimation() {
    if (active3DAnimFrame) {
      cancelAnimationFrame(active3DAnimFrame);
      active3DAnimFrame = 0;
    }
  }

  function getScanScopedData() {
    const activeScan =
      state.selectedScanId !== "all"
        ? state.scans.find((s) => s.id === state.selectedScanId) || null
        : null;

    if (!activeScan) {
      return {
        activeScan: null,
        findings: state.findings,
        assets: state.assets,
      };
    }

    const scanFindings = state.findings.filter(
      (f) => f.first_scan_id === activeScan.id || f.last_scan_id === activeScan.id
    );
    const assetIdsInScan = new Set(
      scanFindings
        .map((f) => f.asset_id || (f.asset && f.asset.id))
        .filter(Boolean)
    );

    let scanAssets = state.assets.filter(
      (a) =>
        assetIdsInScan.has(a.id) ||
        a.first_scan_id === activeScan.id ||
        a.last_scan_id === activeScan.id
    );
    if (!scanAssets.length && activeScan.asset_count > 0) {
      scanAssets = state.assets;
    }

    return {
      activeScan,
      findings: scanFindings,
      assets: scanAssets,
    };
  }

  function buildScanTopologyGraph(scopedAssets, scopedFindings) {
    const worldNodes = [];
    const worldEdges = [];
    const adj = new Map();

    const addEdge = (fromId, toId, tone = "cyan", speed = 0.005, offset = 0) => {
      worldEdges.push({ fromId, toId, tone, speed, offset });
      if (!adj.has(fromId)) adj.set(fromId, new Set());
      if (!adj.has(toId)) adj.set(toId, new Set());
      adj.get(fromId).add(toId);
      adj.get(toId).add(fromId);
    };

    const openFindings = scopedFindings.filter((f) => (f.status || "open") === "open");
    const findingsByAsset = new Map();
    for (const f of openFindings) {
      const aid = f.asset_id || (f.asset && f.asset.id);
      if (!aid) continue;
      if (!findingsByAsset.has(aid)) findingsByAsset.set(aid, []);
      findingsByAsset.get(aid).push(f);
    }

    // Stage 1: Real Exposure Entry Boundaries (Z-lanes)
    const expZones = [
      { key: "internet", tag: "STAGE 1 // ENTRY", title: "Public Internet", z: -205, color: 0xff3b5c },
      { key: "internal", tag: "STAGE 1 // MESH", title: "Internal Network", z: 0, color: 0x00f0ff },
      { key: "unknown", tag: "STAGE 1 // UNTAGGED", title: "Unmapped Segment", z: 205, color: 0x8b5cf6 },
    ];

    const byExp = { internet: [], internal: [], unknown: [] };
    for (const a of scopedAssets) {
      const k = byExp[a.exposure] ? a.exposure : "unknown";
      byExp[k].push(a);
    }

    const activeGateways = new Map();
    for (const zone of expZones) {
      const zoneHosts = byExp[zone.key];
      if (!zoneHosts.length && state.mapFilter !== "all") continue;
      const zoneThreatCount = zoneHosts.reduce(
        (sum, a) => sum + (findingsByAsset.get(a.id) || []).length,
        0
      );
      const gwNode = {
        id: `gw-${zone.key}`,
        kind: "gateway",
        zoneKey: zone.key,
        zoneColor: zone.color,
        data: { ...zone, hostCount: zoneHosts.length, threatCount: zoneThreatCount },
        x: -360,
        y: 52,
        z: zone.z,
        dom: null,
      };
      activeGateways.set(zone.key, gwNode);
      worldNodes.push(gwNode);
    }

    // Stage 2: Discovered Target Hosts (Y elevation = Peak Risk Score, Ring = Criticality)
    const serviceNodesToPlace = [];
    const vulnNodesToPlace = [];

    for (const zone of expZones) {
      const list = byExp[zone.key];
      list.forEach((asset, idx) => {
        const hostFindings = (findingsByAsset.get(asset.id) || []).sort(
          (a, b) => Number(b.priority_score || 0) - Number(a.priority_score || 0)
        );
        const peakScore = hostFindings.reduce(
          (m, f) => Math.max(m, Number(f.priority_score || 0)),
          0
        );
        const zSpread = (idx - (list.length - 1) / 2) * 86;
        const xJitter = (idx % 2) * 44;
        const hx = -115 + xJitter;
        const hz = zone.z + zSpread;
        const hy = 30 + Math.min(98, peakScore * 0.85);
        const hostId = `host-${asset.id}`;

        const hNode = {
          id: hostId,
          kind: "host",
          zoneKey: zone.key,
          data: { asset, findings: hostFindings, peakScore },
          x: hx,
          y: hy,
          z: hz,
          dom: null,
        };
        worldNodes.push(hNode);

        const gw = activeGateways.get(zone.key);
        if (gw) {
          const isCrit = hostFindings.some((f) =>
            ["critical", "high"].includes(String(f.severity || "").toLowerCase())
          );
          addEdge(
            gw.id,
            hostId,
            isCrit ? "crit" : zone.key === "internet" ? "warn" : "cyan",
            isCrit ? 0.0075 : 0.0045,
            (idx * 0.21) % 1
          );
        }

        // Collect unique open ports/services from both asset.services and hostFindings
        const portMap = new Map();
        const rawServices = Array.isArray(asset.services) ? asset.services : [];
        for (const s of rawServices) {
          const pNum = typeof s === "object" ? s.port : null;
          const proto = typeof s === "object" ? s.protocol || "tcp" : "tcp";
          const svcName =
            typeof s === "object" ? s.service || s.name || "" : String(s);
          const key = pNum ? `${pNum}/${proto}` : svcName;
          if (!key) continue;
          if (!portMap.has(key)) {
            portMap.set(key, {
              key,
              port: pNum,
              protocol: proto,
              service: svcName,
              raw: s,
              vulns: [],
            });
          }
        }
        for (const f of hostFindings) {
          if (f.port || f.service) {
            const key = f.port ? `${f.port}/${f.protocol || "tcp"}` : String(f.service);
            if (!portMap.has(key)) {
              portMap.set(key, {
                key,
                port: f.port,
                protocol: f.protocol || "tcp",
                service: f.service || "",
                raw: { port: f.port, protocol: f.protocol || "tcp", service: f.service || "" },
                vulns: [],
              });
            }
            portMap.get(key).vulns.push(f);
          }
        }

        const portList = Array.from(portMap.values()).slice(0, 6);
        const portNodeByKey = new Map();

        if (state.mapShowPorts) {
          portList.forEach((pInfo, pIdx) => {
            const svcId = `svc-${asset.id}-${pInfo.key}`;
            portNodeByKey.set(pInfo.key, svcId);
            serviceNodesToPlace.push({
              id: svcId,
              kind: "service",
              parentHostId: hostId,
              baseZ: hz + (pIdx - (portList.length - 1) / 2) * 34,
              baseY: hy + 10,
              data: { ...pInfo, asset },
            });
            addEdge(
              hostId,
              svcId,
              pInfo.vulns.length ? "warn" : "green",
              0.0055,
              (pIdx * 0.29) % 1
            );
          });
        }

        if (state.mapShowVulns) {
          hostFindings.slice(0, 5).forEach((f, vIdx) => {
            const vulnId = `vuln-${f.id}`;
            const pKey = f.port ? `${f.port}/${f.protocol || "tcp"}` : f.service ? String(f.service) : "";
            const sourceId =
              state.mapShowPorts && pKey && portNodeByKey.has(pKey)
                ? portNodeByKey.get(pKey)
                : hostId;

            vulnNodesToPlace.push({
              id: vulnId,
              kind: "vuln",
              sourceId,
              baseZ: hz + (vIdx - 1) * 42,
              baseY: 36 + Math.min(95, Number(f.priority_score || 0) * 0.85),
              data: { finding: f, asset },
            });
            addEdge(
              sourceId,
              vulnId,
              ["critical", "high"].includes(String(f.severity || "").toLowerCase())
                ? "crit"
                : "warn",
              0.007,
              (vIdx * 0.33) % 1
            );
          });
        }
      });
    }

    // Distribute Stage 3 (Ports/Services) cleanly along X = +145
    serviceNodesToPlace.sort((a, b) => a.baseZ - b.baseZ);
    serviceNodesToPlace.forEach((sNode, idx) => {
      const zSpread = (idx - (serviceNodesToPlace.length - 1) / 2) * 58;
      worldNodes.push({
        ...sNode,
        x: 145 + (idx % 2) * 32,
        y: sNode.baseY,
        z: zSpread,
        dom: null,
      });
    });

    // Distribute Stage 4 (CVEs & Threats) cleanly along X = +395
    vulnNodesToPlace.sort((a, b) => a.baseZ - b.baseZ);
    vulnNodesToPlace.forEach((vNode, idx) => {
      const zSpread = (idx - (vulnNodesToPlace.length - 1) / 2) * 68;
      worldNodes.push({
        ...vNode,
        x: 395 + (idx % 2) * 36,
        y: vNode.baseY,
        z: zSpread,
        dom: null,
      });
    });

    const nodeById = new Map(worldNodes.map((n) => [n.id, n]));
    return { worldNodes, worldEdges, nodeById, adj };
  }

  function computeHighlightedChain(selectedId, adj) {
    if (!selectedId || !adj.has(selectedId)) return null;
    const visited = new Set([selectedId]);
    const queue = [selectedId];
    while (queue.length) {
      const cur = queue.shift();
      const neighbors = adj.get(cur);
      if (!neighbors) continue;
      for (const nxt of neighbors) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    return visited;
  }

  function mount3DScene(viewport, telemetryEl, scopedAssets, scopedFindings) {
    if (typeof window.__v1Cleanup3D === "function") {
      window.__v1Cleanup3D();
      window.__v1Cleanup3D = null;
    }
    stop3DAnimation();

    const layer = viewport.querySelector(".v1-3d-layer");
    if (!layer) return;

    const reduceMotion = prefersReducedMotion();
    if (reduceMotion) state.mapAutoOrbit = false;

    const oldWebgl = viewport.querySelector(".v1-3d-webgl");
    if (oldWebgl) oldWebgl.remove();
    const oldCanvas = viewport.querySelector(".v1-3d-canvas");
    if (oldCanvas) oldCanvas.remove();

    const { worldNodes, worldEdges, nodeById, adj } = buildScanTopologyGraph(
      scopedAssets,
      scopedFindings
    );

    const selectedNodeId = state.mapSelectedNode ? state.mapSelectedNode.nodeId : null;
    const activeChain = computeHighlightedChain(selectedNodeId, adj);

    let useThree = false;
    let renderer = null;
    let scene = null;
    let camera = null;
    const threePackets = [];
    let targetReticleGroup = null;
    let isDisposed = false;
    let cameraDirty = true;

    if (window.THREE) {
      try {
        const THREE = window.THREE;
        renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
        renderer.domElement.className = "v1-3d-webgl";
        viewport.prepend(renderer.domElement);

        scene = new THREE.Scene();
        camera = new THREE.PerspectiveCamera(45, 1, 1, 3600);

        const grid = new THREE.GridHelper(1160, 20, 0x00f0ff, 0x0e223d);
        grid.position.y = -2;
        grid.material.transparent = true;
        grid.material.opacity = 0.2;
        scene.add(grid);

        for (const [zPos, hex] of [
          [-205, 0xff3b5c],
          [0, 0x00f0ff],
          [205, 0x8b5cf6],
        ]) {
          const lanePlane = new THREE.Mesh(
            new THREE.PlaneGeometry(980, 165),
            new THREE.MeshBasicMaterial({
              color: hex,
              side: THREE.DoubleSide,
              transparent: true,
              opacity: 0.045,
            })
          );
          lanePlane.rotation.x = -Math.PI / 2;
          lanePlane.position.set(15, -1, zPos);
          scene.add(lanePlane);
        }

        for (const n of worldNodes) {
          if (n.kind === "host" || n.kind === "gateway") {
            const isCrit =
              n.kind === "host" &&
              n.data.findings.some((f) =>
                ["critical", "high"].includes(String(f.severity || "").toLowerCase())
              );
            const hex = isCrit ? 0xff3b5c : n.kind === "gateway" ? n.zoneColor : 0x00f0ff;
            const critTier = n.kind === "host" ? Number(n.data.asset.criticality || 3) : 3;
            const ringOuter = 10 + critTier * 3.5;

            scene.add(
              new THREE.Line(
                new THREE.BufferGeometry().setFromPoints([
                  new THREE.Vector3(n.x, 0, n.z),
                  new THREE.Vector3(n.x, n.y, n.z),
                ]),
                new THREE.LineBasicMaterial({ color: hex, transparent: true, opacity: 0.48 })
              )
            );

            const ring = new THREE.Mesh(
              new THREE.RingGeometry(ringOuter - 3, ringOuter, 32),
              new THREE.MeshBasicMaterial({
                color: hex,
                side: THREE.DoubleSide,
                transparent: true,
                opacity: 0.55,
              })
            );
            ring.rotation.x = -Math.PI / 2;
            ring.position.set(n.x, 0.5, n.z);
            scene.add(ring);
          }
        }

        for (const edge of worldEdges) {
          const fromN = nodeById.get(edge.fromId);
          const toN = nodeById.get(edge.toId);
          if (!fromN || !toN) continue;

          const inChain =
            !activeChain || (activeChain.has(fromN.id) && activeChain.has(toN.id));
          const hex =
            edge.tone === "crit"
              ? 0xff3b5c
              : edge.tone === "warn"
                ? 0x8b5cf6
                : edge.tone === "green"
                  ? 0x39ff88
                  : 0x00f0ff;

          const pStart = new THREE.Vector3(fromN.x, fromN.y, fromN.z);
          const pEnd = new THREE.Vector3(toN.x, toN.y, toN.z);
          const pMid = new THREE.Vector3(
            (pStart.x + pEnd.x) * 0.5,
            Math.max(pStart.y, pEnd.y) + 34,
            (pStart.z + pEnd.z) * 0.5
          );
          const curve = new THREE.QuadraticBezierCurve3(pStart, pMid, pEnd);
          scene.add(
            new THREE.Line(
              new THREE.BufferGeometry().setFromPoints(curve.getPoints(28)),
              new THREE.LineBasicMaterial({
                color: hex,
                transparent: true,
                opacity: inChain ? 0.72 : 0.1,
              })
            )
          );

          if (inChain && threePackets.length < 40) {
            const pkt = new THREE.Mesh(
              new THREE.SphereGeometry(edge.tone === "crit" ? 3.8 : 3.0, 8, 8),
              new THREE.MeshBasicMaterial({ color: hex })
            );
            scene.add(pkt);
            threePackets.push({ curve, mesh: pkt, speed: edge.speed, offset: edge.offset });
          }
        }

        targetReticleGroup = new THREE.Group();
        const lockRing = new THREE.Mesh(
          new THREE.RingGeometry(34, 39, 32),
          new THREE.MeshBasicMaterial({
            color: 0x39ff88,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.9,
          })
        );
        lockRing.rotation.x = -Math.PI / 2;
        targetReticleGroup.add(lockRing);
        targetReticleGroup.visible = false;
        scene.add(targetReticleGroup);

        useThree = true;
      } catch (_) {
        useThree = false;
        if (renderer && renderer.domElement) renderer.domElement.remove();
        renderer = null;
      }
    }

    let canvas2d = null;
    let ctx2d = null;
    if (!useThree) {
      canvas2d = document.createElement("canvas");
      canvas2d.className = "v1-3d-canvas";
      viewport.prepend(canvas2d);
      ctx2d = canvas2d.getContext("2d");
    }

    window.__v1Cleanup3D = () => {
      isDisposed = true;
      stop3DAnimation();
      if (renderer) {
        try {
          renderer.dispose();
          renderer.forceContextLoss();
        } catch (_) {}
        if (renderer.domElement) renderer.domElement.remove();
        renderer = null;
      }
    };

    layer.replaceChildren();
    for (const node of worldNodes) {
      const isSelected = selectedNodeId === node.id;
      const inChain = !activeChain || activeChain.has(node.id);
      const stateCls = `${isSelected ? " is-selected" : ""}${
        activeChain ? (inChain ? " is-path-highlight" : " is-dimmed") : ""
      }`;

      let dom;
      if (node.kind === "gateway") {
        const g = node.data;
        dom = el("div", `v1-3d-node v1-3d-gw v1-3d-gw--${g.key}${stateCls}`);
        dom.appendChild(el("div", "v1-3d-gw-tag", g.tag));
        dom.appendChild(el("div", "v1-3d-gw-title", g.title));
        dom.appendChild(
          el("div", "v1-3d-gw-sub", `${g.hostCount} host(s) • ${g.threatCount} open threat(s)`)
        );
        dom.addEventListener("click", (e) => {
          e.stopPropagation();
          state.mapSelectedNode = { kind: "gateway", id: g.key, nodeId: node.id };
          render();
        });
      } else if (node.kind === "host") {
        const { asset, findings, peakScore } = node.data;
        const hasCrit =
          findings.some((f) =>
            ["critical", "high"].includes(String(f.severity || "").toLowerCase())
          ) || peakScore >= 75;
        const hasWarn = findings.length > 0 && !hasCrit;

        dom = el(
          "div",
          `v1-3d-node v1-3d-host${hasCrit ? " v1-3d-host--crit" : hasWarn ? " v1-3d-host--warn" : ""}${stateCls}`
        );
        const top = el("div", "v1-3d-host-top");
        const ipWrap = el("span", "v1-3d-host-ip");
        ipWrap.appendChild(
          el(
            "span",
            `v1-3d-pulse${hasCrit ? " v1-3d-pulse--crit" : hasWarn ? " v1-3d-pulse--warn" : ""}`
          )
        );
        ipWrap.appendChild(document.createTextNode(asset.ip || asset.hostname || "Host"));
        top.appendChild(ipWrap);
        top.appendChild(el("span", "v1-format-pill", `T${asset.criticality || 3}`));
        dom.appendChild(top);

        dom.appendChild(
          el("div", "v1-3d-host-sub", asset.hostname || asset.os || "Discovered Host")
        );

        const foot = el("div", "v1-3d-host-foot");
        foot.appendChild(
          el(
            "span",
            "",
            findings.length
              ? `${findings.length} ISSUE${findings.length > 1 ? "S" : ""}`
              : "0 ISSUES"
          )
        );
        foot.appendChild(
          el("span", "", findings.length ? `RISK ${peakScore.toFixed(0)}` : "CLEAN")
        );
        dom.appendChild(foot);

        dom.addEventListener("click", (e) => {
          e.stopPropagation();
          state.mapSelectedNode = { kind: "host", id: asset.id, nodeId: node.id };
          render();
        });
      } else if (node.kind === "service") {
        const { key, service, vulns } = node.data;
        const label = service && !key.includes(service) ? `${key} ${service}` : key;
        dom = el(
          "div",
          `v1-3d-node v1-3d-service${vulns.length ? " v1-3d-service--exposed" : ""}${stateCls}`
        );
        dom.appendChild(document.createTextNode(label));
        if (vulns.length) {
          dom.appendChild(el("span", "v1-format-pill", `${vulns.length} CVE`));
        }
        dom.addEventListener("click", (e) => {
          e.stopPropagation();
          state.mapSelectedNode = {
            kind: "port",
            id: node.id,
            nodeId: node.id,
            payload: { service: node.data.raw, asset: node.data.asset, vulns },
          };
          render();
        });
      } else if (node.kind === "vuln") {
        const { finding, asset } = node.data;
        const isCrit = ["critical", "high"].includes(
          String(finding.severity || "").toLowerCase()
        );
        const cveTag =
          Array.isArray(finding.cve_ids) && finding.cve_ids.length
            ? finding.cve_ids[0]
            : String(finding.severity || "ISSUE").toUpperCase();

        dom = el(
          "div",
          `v1-3d-node v1-3d-vuln${isCrit ? " v1-3d-vuln--crit" : ""}${stateCls}`
        );
        const vTop = el("div", "v1-3d-vuln-top");
        vTop.appendChild(el("span", "", finding.in_kev ? `${cveTag} • KEV` : cveTag));
        vTop.appendChild(
          el("span", "v1-format-pill", `${Number(finding.priority_score || 0).toFixed(0)}`)
        );
        dom.appendChild(vTop);
        dom.appendChild(el("div", "v1-3d-vuln-title", finding.title));

        dom.addEventListener("click", (e) => {
          e.stopPropagation();
          state.mapSelectedNode = {
            kind: "vuln",
            id: finding.id,
            nodeId: node.id,
            payload: { finding, asset },
          };
          render();
        });
      }

      if (dom) {
        node.dom = dom;
        layer.appendChild(dom);
      }
    }

    let dragging = false;
    let panMode = false;
    let lastX = 0;
    let lastY = 0;

    viewport.onpointerdown = (e) => {
      if (e.target.closest(".v1-3d-node") || e.target.closest(".v1-3d-hud-group")) return;
      dragging = true;
      panMode = e.shiftKey || e.button === 2;
      lastX = e.clientX;
      lastY = e.clientY;
      viewport.setPointerCapture(e.pointerId);
    };

    viewport.onpointermove = (e) => {
      if (!dragging) return;
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;
      if (panMode) {
        state.mapCamera.panX += dx;
        state.mapCamera.panY += dy;
      } else {
        state.mapCamera.yaw += dx * 0.0065;
        state.mapCamera.pitch = Math.max(
          0.14,
          Math.min(1.36, state.mapCamera.pitch + dy * 0.0055)
        );
      }
      cameraDirty = true;
    };

    viewport.onpointerup = (e) => {
      dragging = false;
      try {
        viewport.releasePointerCapture(e.pointerId);
      } catch (_) {}
    };

    viewport.onwheel = (e) => {
      e.preventDefault();
      const factor = e.deltaY > 0 ? 0.92 : 1.08;
      state.mapCamera.zoom = Math.max(
        0.5,
        Math.min(2.3, state.mapCamera.zoom * factor)
      );
      cameraDirty = true;
    };

    function projectFallback3D(x, y, z, w, h) {
      const { yaw, pitch, zoom, panX, panY } = state.mapCamera;
      const cosY = Math.cos(yaw);
      const sinY = Math.sin(yaw);
      const x1 = x * cosY - z * sinY;
      const z1 = x * sinY + z * cosY;

      const cosP = Math.cos(pitch);
      const sinP = Math.sin(pitch);
      const y2 = y * cosP - z1 * sinP;
      const z2 = y * sinP + z1 * cosP;

      const fov = 920;
      const depth = Math.max(240, fov + z2);
      const scale = (fov / depth) * zoom;

      return {
        sx: w * 0.5 + panX + x1 * scale,
        sy: h * 0.54 + panY - y2 * scale,
        scale,
        zDepth: z2,
      };
    }

    let tick = 0;
    let lastW = 0;
    let lastH = 0;
    let lastCamSig = "";

    function frame() {
      if (isDisposed || !document.body.contains(viewport)) {
        if (typeof window.__v1Cleanup3D === "function") window.__v1Cleanup3D();
        return;
      }
      if (document.hidden) {
        active3DAnimFrame = requestAnimationFrame(frame);
        return;
      }

      tick += 1;
      // Throttle non-dragging idle loop to ~30fps so CPU stays cool
      if (!dragging && tick % 2 !== 0) {
        active3DAnimFrame = requestAnimationFrame(frame);
        return;
      }

      const rect = viewport.getBoundingClientRect();
      const w = Math.max(300, Math.round(rect.width));
      const h = Math.max(300, Math.round(rect.height));

      if (state.mapAutoOrbit && !dragging && !reduceMotion) {
        state.mapCamera.yaw += 0.0044;
        cameraDirty = true;
      }

      const camSig = `${w}x${h}:${state.mapCamera.yaw.toFixed(4)}:${state.mapCamera.pitch.toFixed(4)}:${state.mapCamera.zoom.toFixed(3)}:${state.mapCamera.panX.toFixed(1)}:${state.mapCamera.panY.toFixed(1)}`;
      const needsDomProjection = cameraDirty || w !== lastW || h !== lastH || camSig !== lastCamSig;
      lastW = w;
      lastH = h;
      lastCamSig = camSig;
      cameraDirty = false;

      if (needsDomProjection && telemetryEl) {
        const yawDeg = Math.round(((state.mapCamera.yaw * 180) / Math.PI) % 360);
        const pitchDeg = Math.round((state.mapCamera.pitch * 180) / Math.PI);
        telemetryEl.textContent = `KILL-CHAIN 3D • AZ ${yawDeg}° • EL ${pitchDeg}° • ${state.mapCamera.zoom.toFixed(2)}x`;
      }

      if (useThree && renderer && scene && camera) {
        const THREE = window.THREE;
        if (needsDomProjection) {
          renderer.setSize(w, h, false);
          camera.aspect = w / h;

          const dist = 940 / state.mapCamera.zoom;
          const camX =
            Math.sin(state.mapCamera.yaw) * Math.cos(state.mapCamera.pitch) * dist -
            state.mapCamera.panX * 0.85;
          const camY =
            Math.sin(state.mapCamera.pitch) * dist + 55 + state.mapCamera.panY * 0.85;
          const camZ =
            Math.cos(state.mapCamera.yaw) * Math.cos(state.mapCamera.pitch) * dist;
          camera.position.set(camX, camY, camZ);
          camera.lookAt(15 - state.mapCamera.panX * 0.4, 42 - state.mapCamera.panY * 0.4, 0);
          camera.updateProjectionMatrix();

          const vec = new THREE.Vector3();
          for (const n of worldNodes) {
            if (!n.dom) continue;
            vec.set(n.x, n.y, n.z);
            const camDist = camera.position.distanceTo(vec);
            vec.project(camera);
            const sx = (vec.x * 0.5 + 0.5) * w;
            const sy = (-vec.y * 0.5 + 0.5) * h;
            const scale = Math.max(0.54, Math.min(1.32, 840 / Math.max(280, camDist)));
            n.dom.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -50%) scale(${scale.toFixed(3)})`;
            n.dom.style.zIndex = String(Math.round(2000 - camDist));
            if (!activeChain) {
              n.dom.style.opacity = vec.z > 1 ? "0" : "1";
            }
          }
        }

        for (const pk of threePackets) {
          const t = reduceMotion ? 0.5 : (tick * pk.speed + pk.offset) % 1;
          pk.mesh.position.copy(pk.curve.getPoint(t));
        }

        if (targetReticleGroup) {
          const locked = selectedNodeId ? nodeById.get(selectedNodeId) || null : null;
          if (locked) {
            targetReticleGroup.visible = true;
            targetReticleGroup.position.set(locked.x, 1.5, locked.z);
            targetReticleGroup.rotation.y += 0.05;
          } else {
            targetReticleGroup.visible = false;
          }
        }

        renderer.render(scene, camera);
      } else if (canvas2d && ctx2d) {
        const dpr = Math.min(window.devicePixelRatio || 1, 1.75);
        if (canvas2d.width !== Math.round(w * dpr) || canvas2d.height !== Math.round(h * dpr)) {
          canvas2d.width = Math.round(w * dpr);
          canvas2d.height = Math.round(h * dpr);
        }

        ctx2d.save();
        ctx2d.scale(dpr, dpr);
        ctx2d.clearRect(0, 0, w, h);

        ctx2d.strokeStyle = "rgba(0, 240, 255, 0.08)";
        ctx2d.lineWidth = 1;
        for (let g = -480; g <= 480; g += 96) {
          const a = projectFallback3D(g, 0, -480, w, h);
          const b = projectFallback3D(g, 0, 480, w, h);
          ctx2d.beginPath();
          ctx2d.moveTo(a.sx, a.sy);
          ctx2d.lineTo(b.sx, b.sy);
          ctx2d.stroke();

          const c = projectFallback3D(-480, 0, g, w, h);
          const d = projectFallback3D(480, 0, g, w, h);
          ctx2d.beginPath();
          ctx2d.moveTo(c.sx, c.sy);
          ctx2d.lineTo(d.sx, d.sy);
          ctx2d.stroke();
        }

        const projected = new Map();
        for (const n of worldNodes) {
          const p = projectFallback3D(n.x, n.y, n.z, w, h);
          const floorP = projectFallback3D(n.x, 0, n.z, w, h);
          projected.set(n.id, { ...p, floorP });

          if (n.kind === "host" || n.kind === "gateway") {
            ctx2d.strokeStyle = "rgba(0, 240, 255, 0.28)";
            ctx2d.setLineDash([3, 3]);
            ctx2d.beginPath();
            ctx2d.moveTo(floorP.sx, floorP.sy);
            ctx2d.lineTo(p.sx, p.sy);
            ctx2d.stroke();
            ctx2d.setLineDash([]);
          }
        }

        for (const edge of worldEdges) {
          const a = projected.get(edge.fromId);
          const b = projected.get(edge.toId);
          if (!a || !b) continue;
          const inChain =
            !activeChain || (activeChain.has(edge.fromId) && activeChain.has(edge.toId));
          const isCrit = edge.tone === "crit";
          const cx = (a.sx + b.sx) * 0.5;
          const cy = Math.min(a.sy, b.sy) - 26 * a.scale;

          ctx2d.strokeStyle = !inChain
            ? "rgba(148, 163, 184, 0.08)"
            : isCrit
              ? "rgba(255, 59, 92, 0.65)"
              : edge.tone === "green"
                ? "rgba(57, 255, 136, 0.45)"
                : "rgba(0, 240, 255, 0.45)";
          ctx2d.lineWidth = inChain ? (isCrit ? 2.2 : 1.6) : 1;
          ctx2d.beginPath();
          ctx2d.moveTo(a.sx, a.sy);
          ctx2d.quadraticCurveTo(cx, cy, b.sx, b.sy);
          ctx2d.stroke();

          if (inChain) {
            const t = reduceMotion ? 0.5 : (tick * edge.speed + edge.offset) % 1;
            const inv = 1 - t;
            const px = inv * inv * a.sx + 2 * inv * t * cx + t * t * b.sx;
            const py = inv * inv * a.sy + 2 * inv * t * cy + t * t * b.sy;
            ctx2d.fillStyle = isCrit ? "#FF3B5C" : edge.tone === "green" ? "#39FF88" : "#00F0FF";
            ctx2d.beginPath();
            ctx2d.arc(px, py, 3.2, 0, Math.PI * 2);
            ctx2d.fill();
          }
        }

        ctx2d.restore();

        if (needsDomProjection) {
          for (const n of worldNodes) {
            const p = projected.get(n.id);
            if (!p || !n.dom) continue;
            const clampedScale = Math.max(0.54, Math.min(1.32, p.scale));
            n.dom.style.transform = `translate3d(${p.sx.toFixed(1)}px, ${p.sy.toFixed(1)}px, 0) translate(-50%, -50%) scale(${clampedScale.toFixed(3)})`;
            n.dom.style.zIndex = String(Math.round(1000 - p.zDepth));
          }
        }
      }

      active3DAnimFrame = requestAnimationFrame(frame);
    }

    active3DAnimFrame = requestAnimationFrame(frame);
  }

  function render3DInspectorDrawer(scopedAssets, scopedFindings) {
    const sel = state.mapSelectedNode;
    if (!sel) return null;

    const drawer = el("aside", "v1-3d-inspector");
    const head = el("div", "v1-3d-inspector-head");
    const titleBox = el("div");

    const closeBtn = el("button", "v1-modal-close", "✕");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", () => {
      state.mapSelectedNode = null;
      render();
    });

    const body = el("div", "v1-3d-inspector-body");

    if (sel.kind === "host") {
      const asset = scopedAssets.find((a) => a.id === sel.id);
      if (!asset) return null;
      const hostFindings = scopedFindings.filter(
        (f) => (f.asset_id || (f.asset && f.asset.id)) === asset.id
      );

      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "STAGE 2 // TARGET HOST"));
      titleBox.appendChild(el("h4", "v1-dialog-title", asset.ip || asset.hostname || "Device"));
      head.appendChild(titleBox);
      head.appendChild(closeBtn);
      drawer.appendChild(head);

      const meta = el("div", "v1-dialog-meta-grid");
      for (const [k, v] of [
        ["Hostname", asset.hostname || "Unresolved"],
        ["OS", asset.os || "Unknown"],
        ["Exposure", String(asset.exposure || "unknown").toUpperCase()],
        ["Importance", `Tier ${asset.criticality || 3}`],
      ]) {
        const st = el("div", "v1-dialog-stat");
        st.appendChild(el("div", "v1-dialog-stat-label", k));
        st.appendChild(el("div", "v1-dialog-stat-val", v));
        meta.appendChild(st);
      }
      body.appendChild(meta);

      const services = Array.isArray(asset.services) ? asset.services : [];
      if (services.length) {
        const svcSec = el("div");
        svcSec.appendChild(el("div", "v1-dialog-stat-label", `Exposed Ports (${services.length})`));
        const list = el("div", "v1-share-pill-list");
        for (const s of services) {
          const label =
            typeof s === "object"
              ? `${s.port || ""}/${s.protocol || "tcp"} — ${s.service || s.name || "service"} ${s.version || ""}`.trim()
              : String(s);
          list.appendChild(el("div", "v1-3d-list-item v1-mono", label));
        }
        svcSec.appendChild(list);
        body.appendChild(svcSec);
      }

      const issSec = el("div");
      issSec.appendChild(
        el("div", "v1-dialog-stat-label", `Vulnerabilities on Host (${hostFindings.length})`)
      );
      if (!hostFindings.length) {
        issSec.appendChild(el("p", "v1-section-sub", "No open issues detected on this host."));
      } else {
        const list = el("div", "v1-share-pill-list");
        for (const f of hostFindings) {
          const row = el("button", "v1-3d-list-item");
          row.type = "button";
          row.appendChild(el("span", "", f.title));
          row.appendChild(
            el("span", "v1-format-pill", `${Number(f.priority_score || 0).toFixed(0)}`)
          );
          row.addEventListener("click", () => openFindingDialog(f));
          list.appendChild(row);
        }
        issSec.appendChild(list);
      }
      body.appendChild(issSec);

      const tlBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "Open Full Device Timeline");
      tlBtn.type = "button";
      tlBtn.addEventListener("click", () => openAssetDialog(asset));
      body.appendChild(tlBtn);
    } else if (sel.kind === "vuln" && sel.payload && sel.payload.finding) {
      const f = sel.payload.finding;
      const asset = sel.payload.asset;
      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "STAGE 4 // EXPLOITABLE VULNERABILITY"));
      titleBox.appendChild(el("h4", "v1-dialog-title", f.title));
      head.appendChild(titleBox);
      head.appendChild(closeBtn);
      drawer.appendChild(head);

      const meta = el("div", "v1-dialog-meta-grid");
      const drawerRawSev = String(f.severity || "info").toUpperCase();
      const drawerEffSev = String(f.effective_severity || drawerRawSev).toUpperCase();
      const drawerPromoted =
        f.severity_source === "cvss" && drawerEffSev !== drawerRawSev;
      const drawerCvssPart =
        f.cvss !== null && f.cvss !== undefined ? ` • CVSS ${f.cvss}` : "";
      const drawerSevVal = `${drawerRawSev}${
        drawerPromoted ? `${drawerCvssPart} (eff. ${drawerEffSev})` : ""
      }${f.in_kev ? " • KEV" : ""}`;
      for (const [k, v] of [
        ["Risk Score", `${Number(f.priority_score || 0).toFixed(1)} / 100`],
        ["Severity", drawerSevVal],
        ["Host", (asset && (asset.ip || asset.hostname)) || "-"],
        ["Port", f.port ? `${f.port}/${f.protocol || "tcp"}` : f.service || "-"],
      ]) {
        const st = el("div", "v1-dialog-stat");
        st.appendChild(el("div", "v1-dialog-stat-label", k));
        st.appendChild(el("div", "v1-dialog-stat-val", v));
        meta.appendChild(st);
      }
      body.appendChild(meta);

      const openFullBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "Open Full Issue Dossier");
      openFullBtn.type = "button";
      openFullBtn.addEventListener("click", () => openFindingDialog(f));
      body.appendChild(openFullBtn);
    } else if (sel.kind === "port" && sel.payload) {
      const { service, asset, vulns } = sel.payload;
      const portLabel =
        typeof service === "object"
          ? `${service.port || ""}/${service.protocol || "tcp"} ${service.service || service.name || ""}`.trim()
          : String(service);
      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "STAGE 3 // EXPOSED PORT & SERVICE"));
      titleBox.appendChild(el("h4", "v1-dialog-title", portLabel));
      head.appendChild(titleBox);
      head.appendChild(closeBtn);
      drawer.appendChild(head);

      body.appendChild(
        el(
          "p",
          "v1-settings-card-sub",
          `Running on ${asset.ip || asset.hostname || "host"} (${String(asset.exposure || "unknown").toUpperCase()}).`
        )
      );
      if (typeof service === "object" && (service.product || service.version)) {
        body.appendChild(
          el("div", "v1-format-pill", `Service Banner: ${service.product || ""} ${service.version || ""}`.trim())
        );
      }
      if (Array.isArray(vulns) && vulns.length) {
        const vSec = el("div");
        vSec.appendChild(el("div", "v1-dialog-stat-label", `Linked CVEs on Port (${vulns.length})`));
        const list = el("div", "v1-share-pill-list");
        for (const v of vulns) {
          const row = el("button", "v1-3d-list-item");
          row.type = "button";
          row.appendChild(el("span", "", v.title));
          row.appendChild(el("span", "v1-format-pill", `${Number(v.priority_score || 0).toFixed(0)}`));
          row.addEventListener("click", () => openFindingDialog(v));
          list.appendChild(row);
        }
        vSec.appendChild(list);
        body.appendChild(vSec);
      }
      const hostBtn = el("button", "v1-btn v1-btn-cyan v1-btn-sm", "Inspect Parent Host");
      hostBtn.type = "button";
      hostBtn.addEventListener("click", () => {
        state.mapSelectedNode = { kind: "host", id: asset.id, nodeId: `host-${asset.id}` };
        render();
      });
      body.appendChild(hostBtn);
    } else if (sel.kind === "gateway") {
      const zoneHosts = scopedAssets.filter((a) => (a.exposure || "unknown") === sel.id);
      titleBox.appendChild(el("div", "v1-dialog-eyebrow", "STAGE 1 // EXPOSURE BOUNDARY"));
      titleBox.appendChild(el("h4", "v1-dialog-title", `${sel.id.toUpperCase()} (${zoneHosts.length} hosts)`));
      head.appendChild(titleBox);
      head.appendChild(closeBtn);
      drawer.appendChild(head);

      const list = el("div", "v1-share-pill-list");
      for (const h of zoneHosts) {
        const btn = el("button", "v1-3d-list-item");
        btn.type = "button";
        btn.appendChild(el("span", "v1-mono", h.ip || h.hostname || "Host"));
        btn.appendChild(el("span", "v1-format-pill", `${(h.services || []).length} ports`));
        btn.addEventListener("click", () => {
          state.mapSelectedNode = { kind: "host", id: h.id, nodeId: `host-${h.id}` };
          render();
        });
        list.appendChild(btn);
      }
      body.appendChild(list);
    }

    drawer.appendChild(body);
    return drawer;
  }

  function renderNetworkMapSection(container) {
    const { activeScan, findings: scopedFindings, assets: scopedAssets } = getScanScopedData();

    const intro = el("div", "v1-page-intro");
    const introText = el("div");
    introText.appendChild(el("div", "v1-page-kicker", "3D ATTACK-SURFACE & KILL-CHAIN MAP"));
    introText.appendChild(
      el(
        "h2",
        "v1-page-heading",
        activeScan
          ? `Scan Topology • ${activeScan.original_filename || activeScan.source_tool}`
          : `Project Attack Surface (${scopedAssets.length} hosts)`
      )
    );
    introText.appendChild(
      el(
        "p",
        "v1-page-lead",
        "Trace real attack paths from Entry Boundaries → Hosts (height = risk score) → Open Ports → Exploitable CVEs."
      )
    );
    intro.appendChild(introText);

    const filterBar = el("div", "v1-filter-bar");
    const scanOptions = [
      {
        value: "all",
        label: `All Scans (${state.scans.length})`,
        sublabel: "Combined project attack surface",
      },
      ...state.scans.map((s) => ({
        value: s.id,
        label: `${String(s.source_tool || "scan").toUpperCase()} • ${s.original_filename || s.id.slice(0, 8)}`,
        sublabel: `${s.asset_count || 0} hosts • ${s.finding_count || 0} issues`,
      })),
    ];

    filterBar.appendChild(
      createHudDropdown({
        id: "map-scan-select",
        tag: "SCAN",
        value: state.selectedScanId,
        headerText: "Select Uploaded Scan",
        options: scanOptions,
        onSelect: async (val) => {
          state.selectedScanId = val;
          state.mapSelectedNode = null;
          render();
        },
      })
    );

    for (const [fKey, fLabel] of [
      ["all", "All"],
      ["internet", "Internet"],
      ["vulnerable", "At Risk"],
    ]) {
      const active = state.mapFilter === fKey;
      const btn = el(
        "button",
        `v1-btn ${active ? "v1-btn-cyan" : "v1-btn-util"} v1-btn-sm`,
        fLabel
      );
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.mapFilter = fKey;
        render();
      });
      filterBar.appendChild(btn);
    }
    intro.appendChild(filterBar);
    container.appendChild(intro);

    if (activeScan) {
      const scanBar = el("div", "v1-scan-bar");
      const leftChips = el("div", "v1-scan-bar-left");
      const metrics = el("div", "v1-scan-metrics");
      metrics.appendChild(
        el("span", "v1-scan-chip v1-scan-chip--accent", `SCANNER // ${String(activeScan.source_tool || "").toUpperCase()}`)
      );
      metrics.appendChild(el("span", "v1-scan-chip", `HOSTS // ${scopedAssets.length}`));
      metrics.appendChild(
        el(
          "span",
          `v1-scan-chip${scopedFindings.length ? " v1-scan-chip--danger" : ""}`,
          `ISSUES // ${scopedFindings.length}`
        )
      );
      if (activeScan.created_at) {
        metrics.appendChild(
          el("span", "v1-scan-chip", new Date(activeScan.created_at).toLocaleString())
        );
      }
      leftChips.appendChild(metrics);
      scanBar.appendChild(leftChips);

      const upAnother = el("button", "v1-btn v1-btn-primary v1-btn-sm", "+ Upload Scan");
      upAnother.type = "button";
      upAnother.addEventListener("click", openUploadDialog);
      scanBar.appendChild(upAnother);
      container.appendChild(scanBar);
    }

    if (!scopedAssets.length) {
      stop3DAnimation();
      const emptyBox = el("div", "v1-empty-card");
      emptyBox.appendChild(el("h4", "", "No hosts in this scan view yet"));
      emptyBox.appendChild(
        el("p", "", "Upload an Nmap, Nessus, Nuclei, or Trivy scan to map its hosts, ports, and CVEs in 3D.")
      );
      const upBtn = el("button", "v1-btn v1-btn-primary v1-btn-sm", "+ Upload Scan");
      upBtn.type = "button";
      upBtn.addEventListener("click", openUploadDialog);
      emptyBox.appendChild(upBtn);
      container.appendChild(emptyBox);
      return;
    }

    const openByAsset = new Map();
    for (const f of scopedFindings) {
      if ((f.status || "open") !== "open") continue;
      const aid = f.asset_id || (f.asset && f.asset.id);
      if (!aid) continue;
      if (!openByAsset.has(aid)) openByAsset.set(aid, []);
      openByAsset.get(aid).push(f);
    }

    const visibleAssets = scopedAssets.filter((a) => {
      if (state.mapFilter === "internet") return (a.exposure || "unknown") === "internet";
      if (state.mapFilter === "vulnerable") return (openByAsset.get(a.id) || []).length > 0;
      return true;
    });

    const drawer = render3DInspectorDrawer(visibleAssets, scopedFindings);
    const shell = el(
      "div",
      `v1-3d-shell${drawer ? " has-inspector" : ""}${state.mapFullscreen ? " is-fullscreen" : ""}`
    );
    const viewport = el("div", "v1-3d-viewport");

    const layer = el("div", "v1-3d-layer");
    viewport.appendChild(layer);

    const hudTop = el("div", "v1-3d-hud-top");
    const leftHud = el("div", "v1-3d-hud-group");
    for (const [label, fn, active] of [
      [
        "Kill-Chain 3D",
        () => {
          state.mapCamera = { yaw: -0.22, pitch: 0.42, zoom: 0.92, panX: 0, panY: 0 };
        },
        false,
      ],
      [
        "Top Blueprint",
        () => {
          state.mapCamera = { yaw: 0, pitch: 1.34, zoom: 0.88, panX: 0, panY: 0 };
        },
        false,
      ],
      [
        state.mapShowPorts ? "Ports: ON" : "Ports: OFF",
        () => {
          state.mapShowPorts = !state.mapShowPorts;
          render();
        },
        state.mapShowPorts,
      ],
      [
        state.mapShowVulns ? "CVEs: ON" : "CVEs: OFF",
        () => {
          state.mapShowVulns = !state.mapShowVulns;
          render();
        },
        state.mapShowVulns,
      ],
      [
        state.mapAutoOrbit ? "Orbit: ON" : "Orbit: OFF",
        () => {
          state.mapAutoOrbit = !state.mapAutoOrbit;
          render();
        },
        state.mapAutoOrbit,
      ],
    ]) {
      const b = el("button", `v1-3d-hud-btn${active ? " is-active" : ""}`, label);
      b.type = "button";
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        fn();
      });
      leftHud.appendChild(b);
    }
    hudTop.appendChild(leftHud);

    const rightHud = el("div", "v1-3d-hud-group");
    for (const [label, fn, active] of [
      ["+", () => { state.mapCamera.zoom = Math.min(2.3, state.mapCamera.zoom * 1.18); }, false],
      ["−", () => { state.mapCamera.zoom = Math.max(0.5, state.mapCamera.zoom * 0.85); }, false],
      [
        state.mapFullscreen ? "Exit Fullscreen" : "⛶ Fullscreen",
        () => {
          state.mapFullscreen = !state.mapFullscreen;
          render();
        },
        state.mapFullscreen,
      ],
    ]) {
      const b = el("button", `v1-3d-hud-btn${active ? " is-active" : ""}`, label);
      b.type = "button";
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        fn();
      });
      rightHud.appendChild(b);
    }
    hudTop.appendChild(rightHud);
    viewport.appendChild(hudTop);

    const hudBottom = el("div", "v1-3d-hud-bottom");
    hudBottom.appendChild(
      el("span", "", "CLICK ANY NODE TO HIGHLIGHT FULL ATTACK PATH • DRAG TO ROTATE • SCROLL TO ZOOM")
    );
    const telemetrySpan = el("span", "v1-3d-telemetry-live", "KILL-CHAIN 3D • AZ -13° • EL 24° • 0.92x");
    hudBottom.appendChild(telemetrySpan);
    viewport.appendChild(hudBottom);

    shell.appendChild(viewport);
    if (drawer) shell.appendChild(drawer);
    container.appendChild(shell);

    requestAnimationFrame(() =>
      mount3DScene(viewport, telemetrySpan, visibleAssets, scopedFindings)
    );
  }

  function render() {
    detectActiveView();
    document.body.classList.toggle("v1-cloud-active", Boolean(state.v1Available));
    let root = document.getElementById("v1-workspace-root");
    if (!state.v1Available) {
      if (root) root.remove();
      closeActiveDialog();
      return;
    }
    const dashEl = document.getElementById("dashboard");
    if (dashEl) dashEl.hidden = false;

    const viewHosts = {
      overview: document.getElementById("view-overview"),
      surface: document.getElementById("view-surface"),
      hosts: document.getElementById("view-hosts"),
      graph: document.getElementById("view-graph"),
      reports: document.getElementById("view-reports"),
      settings: document.getElementById("view-settings"),
    };
    const targetPanel = viewHosts[state.activeView] || null;
    if (!targetPanel) {
      if (root) root.hidden = true;
      return;
    }
    targetPanel.hidden = false;

    if (!root) {
      root = el("section", "glass-card panel-padded v1-workspace");
      root.id = "v1-workspace-root";
      root.setAttribute("aria-label", "Project workspace");
    }
    root.hidden = false;
    if (root.parentElement !== targetPanel) {
      targetPanel.prepend(root);
    }
    root.replaceChildren();

    syncSidebarBadges();
    renderWorkspaceHeader(root);

    if (state.activeView === "overview") {
      renderUploadAndCopilot(root);
    } else if (state.activeView === "surface") {
      renderFindingsSection(root);
    } else if (state.activeView === "hosts") {
      renderAssetsSection(root);
    } else if (state.activeView === "graph") {
      renderNetworkMapSection(root);
    } else if (state.activeView === "reports") {
      renderReportsSection(root);
    } else if (state.activeView === "settings") {
      renderSettingsSection(root);
    }

    renderActiveDialog();
  }

  document.addEventListener("click", (event) => {
    const target = event.target;
    if (state.openDropdown && !(target && target.closest && target.closest(".v1-dropdown"))) {
      state.openDropdown = "";
      render();
    }
    const navBtn = target && target.closest && target.closest("[data-view]");
    if (navBtn && navBtn.dataset.view) {
      state.activeView = navBtn.dataset.view;
      setTimeout(render, 0);
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (document.getElementById("v1-hud-modal")) {
        closeHudModal();
      } else if (state.activeModal) {
        closeActiveDialog();
      } else if (state.openDropdown) {
        state.openDropdown = "";
        render();
      }
    }
  });

  window.__v1SyncAuthState = async (authenticated) => {
    if (authenticated) {
      await loadOrgsAndProjects();
    } else {
      resetCloudWorkspaceState();
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", loadOrgsAndProjects);
  } else {
    loadOrgsAndProjects();
  }
})();

/* Stage 7 Auto-Fade Fullscreen Sidebar Controller */
(function initDualPaneCyberMenu() {
  if (window.__v1SidebarBooted) return;
  window.__v1SidebarBooted = true;

  const NAV_ITEMS = [
    {
      view: "overview",
      label: "Overview",
      svg: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V20h14V9.5"/></svg>',
    },
    {
      view: "surface",
      label: "Attack Surface",
      svg: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18"/><path d="M9 4v16"/></svg>',
    },
    {
      view: "hosts",
      label: "Hosts",
      svg: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3"/><path d="M13 15h4"/></svg>',
    },
    {
      view: "graph",
      label: "Network Map",
      svg: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="m6.7 7.3 3.4 3.1"/><path d="m17.3 7.3-3.4 3.1"/><path d="m6.7 16.7 3.4-3.1"/><path d="m17.3 16.7-3.4-3.1"/></svg>',
    },
    {
      view: "reports",
      label: "Reports",
      svg: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/></svg>',
    },
  ];

  const SETTINGS_SVG =
    '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>';

  const UPLOAD_SVG =
    '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>';

  const AI_SVG =
    '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18h6"/><path d="M10 22h4"/><path d="M15.09 14c.18-.98.65-1.74 1.41-2.5A4.65 4.65 0 0 0 18 8 6 6 0 0 0 6 8c0 1 .23 2.23 1.5 3.5A4.61 4.61 0 0 1 8.91 14"/></svg>';

  function getActiveView() {
    const activeNav = document.querySelector(".sidebar-nav .nav-item.is-active");
    return (activeNav && activeNav.dataset.view) || "overview";
  }

  function activateView(viewName) {
    const targetNav = document.querySelector(`.sidebar-nav .nav-item[data-view="${viewName}"]`);
    if (targetNav) targetNav.click();
  }

  function triggerUpload() {
    const uploadBtn =
      document.querySelector("#v1-workspace-root .v1-btn-primary") ||
      document.querySelector('label[for="scan-file"]');
    if (uploadBtn) uploadBtn.click();
  }

  function boot() {
    // Remove old single-pill elements if present
    for (const oldId of ["v1-sidebar-edge-sensor", "v1-sidebar-edge-pill"]) {
      const oldEl = document.getElementById(oldId);
      if (oldEl) oldEl.remove();
    }

    let rail = document.getElementById("v1-cyber-rail");
    if (!rail) {
      rail = document.createElement("nav");
      rail.id = "v1-cyber-rail";
      rail.setAttribute("aria-label", "Primary Icon Rail");
      document.body.appendChild(rail);
    }

    let drawer = document.getElementById("v1-cyber-drawer");
    if (!drawer) {
      drawer = document.createElement("aside");
      drawer.id = "v1-cyber-drawer";
      drawer.setAttribute("aria-label", "Navigation Drawer");
      document.body.appendChild(drawer);
    }

    let hideTimer = null;
    let pointerInRail = false;
    let pointerInDrawer = false;
    let lastAuthState = null;
    let lastActiveView = "";

    function showDrawer() {
      if (!lastAuthState) return;
      clearTimeout(hideTimer);
      document.body.classList.remove("is-sidebar-faded");
    }

    function scheduleFade(delayMs = 320) {
      clearTimeout(hideTimer);
      hideTimer = setTimeout(() => {
        if (pointerInRail || pointerInDrawer) return;
        document.body.classList.add("is-sidebar-faded");
      }, delayMs);
    }

    function buildMenuDOM(activeView) {
      const allViews = [
        ...NAV_ITEMS,
        { view: "settings", label: "Settings", svg: SETTINGS_SVG },
      ];
      const currentMeta = allViews.find((v) => v.view === activeView) || NAV_ITEMS[0];

      // 1. Build Slim Left Icon Rail
      const topGroup = document.createElement("div");
      topGroup.className = "v1-rail-top";

      const brandBtn = document.createElement("button");
      brandBtn.type = "button";
      brandBtn.className = "v1-rail-brand";
      brandBtn.title = "RECONMIND SOC";
      brandBtn.innerHTML =
        '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>';
      brandBtn.addEventListener("click", () => {
        activateView("overview");
        syncMenuHighlight();
      });
      topGroup.appendChild(brandBtn);

      for (const item of NAV_ITEMS) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `v1-rail-btn${item.view === activeView ? " is-active" : ""}`;
        btn.title = item.label;
        btn.innerHTML = item.svg;
        btn.addEventListener("click", () => {
          activateView(item.view);
          syncMenuHighlight();
        });
        topGroup.appendChild(btn);
      }

      const divLine = document.createElement("div");
      divLine.className = "v1-rail-divider";
      topGroup.appendChild(divLine);

      const upIconBtn = document.createElement("button");
      upIconBtn.type = "button";
      upIconBtn.className = "v1-rail-btn";
      upIconBtn.title = "Upload Scan";
      upIconBtn.innerHTML = UPLOAD_SVG;
      upIconBtn.addEventListener("click", () => {
        triggerUpload();
        scheduleFade(120);
      });
      topGroup.appendChild(upIconBtn);

      const aiIconBtn = document.createElement("button");
      aiIconBtn.type = "button";
      aiIconBtn.className = "v1-rail-btn";
      aiIconBtn.title = "Top Priority Triage";
      aiIconBtn.innerHTML = `${AI_SVG}<span class="v1-rail-badge-dot" aria-hidden="true"></span>`;
      aiIconBtn.addEventListener("click", () => {
        activateView("surface");
        syncMenuHighlight();
      });
      topGroup.appendChild(aiIconBtn);

      const botGroup = document.createElement("div");
      botGroup.className = "v1-rail-bottom";
      const setBtn = document.createElement("button");
      setBtn.type = "button";
      setBtn.className = `v1-rail-btn${activeView === "settings" ? " is-active" : ""}`;
      setBtn.title = "Settings";
      setBtn.innerHTML = SETTINGS_SVG;
      setBtn.addEventListener("click", () => {
        activateView("settings");
        syncMenuHighlight();
      });
      botGroup.appendChild(setBtn);

      rail.replaceChildren(topGroup, botGroup);

      // 2. Build Auto-Fading Secondary Context Drawer
      const head = document.createElement("div");
      head.className = "v1-drawer-head";
      head.textContent = currentMeta.label;

      const body = document.createElement("div");
      body.className = "v1-drawer-body";

      const exploreBtn = document.createElement("button");
      exploreBtn.type = "button";
      exploreBtn.className = "v1-drawer-item";
      exploreBtn.innerHTML =
        '<span class="v1-drawer-item-left"><span class="v1-drawer-icon-tile">⊞</span><span>Explore all views</span></span>';
      exploreBtn.addEventListener("click", () => {
        activateView("overview");
        syncMenuHighlight();
      });
      body.appendChild(exploreBtn);

      const sec1 = document.createElement("div");
      sec1.className = "v1-drawer-section-label";
      sec1.textContent = `WORKSPACES • ${NAV_ITEMS.length}`;
      body.appendChild(sec1);

      for (const item of NAV_ITEMS) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = `v1-drawer-item${item.view === activeView ? " is-active" : ""}`;
        row.innerHTML = `<span class="v1-drawer-item-left"><span class="v1-drawer-icon-tile">${item.svg}</span><span>${item.label}</span></span>`;
        row.addEventListener("click", () => {
          activateView(item.view);
          syncMenuHighlight();
        });
        body.appendChild(row);
      }

      const sec2 = document.createElement("div");
      sec2.className = "v1-drawer-section-label";
      sec2.textContent = "ACTIONS & SYSTEM";
      body.appendChild(sec2);

      for (const [label, iconHtml, actionFn] of [
        ["Upload Scan", UPLOAD_SVG, () => { triggerUpload(); scheduleFade(120); }],
        ["Settings", SETTINGS_SVG, () => { activateView("settings"); syncMenuHighlight(); }],
      ]) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "v1-drawer-item";
        row.innerHTML = `<span class="v1-drawer-item-left"><span class="v1-drawer-icon-tile">${iconHtml}</span><span>${label}</span></span><span class="v1-drawer-ext">↗</span>`;
        row.addEventListener("click", actionFn);
        body.appendChild(row);
      }

      drawer.replaceChildren(head, body);
    }

    function syncMenuHighlight() {
      const current = getActiveView();
      if (current !== lastActiveView) {
        lastActiveView = current;
        buildMenuDOM(current);
      }
    }

    function syncAuthState() {
      const signedIn = document.body.classList.contains("v1-cloud-active");
      if (signedIn !== lastAuthState) {
        lastAuthState = signedIn;
        if (signedIn) {
          document.body.classList.add("v1-auto-sidebar", "is-sidebar-faded");
          lastActiveView = "";
          syncMenuHighlight();
        } else {
          clearTimeout(hideTimer);
          pointerInRail = false;
          pointerInDrawer = false;
          document.body.classList.remove("v1-auto-sidebar");
          document.body.classList.add("is-sidebar-faded");
        }
      } else if (signedIn) {
        syncMenuHighlight();
      }
    }

    syncAuthState();
    setInterval(syncAuthState, 400);

    rail.addEventListener("pointerenter", () => {
      pointerInRail = true;
      showDrawer();
    });
    rail.addEventListener("pointerleave", () => {
      pointerInRail = false;
      scheduleFade(320);
    });

    drawer.addEventListener("pointerenter", () => {
      pointerInDrawer = true;
      showDrawer();
    });
    drawer.addEventListener("pointerleave", () => {
      pointerInDrawer = false;
      scheduleFade(320);
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !document.body.classList.contains("is-sidebar-faded")) {
        pointerInRail = false;
        pointerInDrawer = false;
        document.body.classList.add("is-sidebar-faded");
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();


/* Stage 8 Active-Tab Workspace Mounting & Tailored Upload Callouts */
(function initTabInsightPlaceholders() {
  if (window.__v1TabPlaceholdersBooted) return;
  window.__v1TabPlaceholdersBooted = true;

  const TAB_CONTENT = {
    surface: {
      badge: "ATTACK SURFACE TRIAGE",
      title: "Prioritize Exploitable Exposures & CVEs",
      desc: "Upload vulnerability or port scan output to automatically rank findings by CVSS severity, CISA KEV active exploitation status, and internet exposure.",
      bullets: [
        "Automated risk scoring (0–100) across Critical, High, Medium & Low findings",
        "CISA Known Exploited Vulnerabilities (KEV) correlation & remediation guidance",
        "Filterable triage queue by asset, protocol, port, and remediation status",
      ],
      cta: "Upload Vulnerability Scan",
    },
    hosts: {
      badge: "HOST & ASSET INVENTORY",
      title: "Discover Live Hosts, Operating Systems & Open Ports",
      desc: "Import network discovery or service enumeration scans to fingerprint every discovered IP address, hostname, OS banner, and exposed TCP/UDP service.",
      bullets: [
        "Unified host timeline tracking newly opened or closed ports across scans",
        "Automatic network zone classification (Public Internet vs. Internal Core)",
        "Business criticality tiering (Tier 1–5) for accurate blast-radius context",
      ],
      cta: "Upload Host Discovery Scan",
    },
    graph: {
      badge: "3D KILL-CHAIN TOPOLOGY",
      title: "Visualize End-to-End Attack Paths in 3D",
      desc: "Upload scan results to map how external entry boundaries connect through target hosts and open ports to exploitable vulnerabilities.",
      bullets: [
        "4-stage interactive 3D graph: Entry Zone → Host → Open Port → CVE",
        "Click any node to isolate and trace its full connected attack path",
        "Live elevation scaling based on each host's peak priority risk score",
      ],
      cta: "Upload Scan to Generate 3D Map",
    },
    reports: {
      badge: "SOC REPORTING & EXPORTS",
      title: "Generate Executive & Technical Security Reports",
      desc: "Upload scan material to compile audit-ready summaries, prioritized remediation checklists, and shareable read-only stakeholder snapshots.",
      bullets: [
        "Executive risk posture breakdown with critical finding highlights",
        "Technical remediation action plan grouped by affected host and service",
        "One-click JSON / Markdown / printable briefing export",
      ],
      cta: "Upload Scan for Reporting",
    },
    settings: {
      badge: "WORKSPACE CONFIGURATION",
      title: "Manage Scan Retention, Sharing & Project Scope",
      desc: "Configure workspace preferences, manage uploaded scan artifacts, and generate read-only share links for your security team.",
      bullets: [
        "Control project scan history and artifact retention",
        "Create or revoke read-only stakeholder review tokens",
        "Verify local API & scanner parser availability",
      ],
      cta: "Upload New Scan Artifact",
    },
  };

  function openUploadModalOrInput() {
    const modalBtn = Array.from(document.querySelectorAll("#v1-workspace-root button")).find(
      (b) => /upload scan/i.test(b.textContent || "")
    );
    if (modalBtn) {
      modalBtn.click();
      return;
    }
    const fileInput = document.getElementById("scan-file");
    if (fileInput) fileInput.click();
  }

  function ensureWorkspaceInActiveTab() {
    if (!document.body.classList.contains("v1-cloud-active")) return;

    const activeNav = document.querySelector(".sidebar-nav .nav-item.is-active");
    const viewName = (activeNav && activeNav.dataset.view) || "overview";
    const targetSection = document.getElementById(`view-${viewName}`);
    if (!targetSection) return;
    targetSection.hidden = false;

    let root = document.getElementById("v1-workspace-root");
    if (root && root.parentElement !== targetSection) {
      targetSection.appendChild(root);
    }

    if (!root) return;

    // Check if the active tab currently has meaningful body content beyond the top ribbon
    const hasCardsOrTables = Boolean(
      root.querySelector(
        ".v1-kpi-grid, .v1-surface-card, .v1-3d-shell, .v1-settings-grid, .v1-empty-card, .v1-tab-hero-upload"
      )
    );

    const existingHero = root.querySelector(".v1-tab-hero-upload");
    if (hasCardsOrTables && !existingHero) return;

    const meta = TAB_CONTENT[viewName];
    if (!meta) return;

    if (existingHero && existingHero.dataset.forView === viewName) return;
    if (existingHero) existingHero.remove();

    const hero = document.createElement("section");
    hero.className = "v1-tab-hero-upload";
    hero.dataset.forView = viewName;

    const left = document.createElement("div");
    const badge = document.createElement("div");
    badge.className = "v1-tab-hero-badge";
    badge.textContent = meta.badge;
    left.appendChild(badge);

    const h3 = document.createElement("h3");
    h3.className = "v1-tab-hero-title";
    h3.textContent = meta.title;
    left.appendChild(h3);

    const p = document.createElement("p");
    p.className = "v1-tab-hero-desc";
    p.textContent = meta.desc;
    left.appendChild(p);

    const ul = document.createElement("ul");
    ul.className = "v1-tab-hero-highlights";
    for (const item of meta.bullets) {
      const li = document.createElement("li");
      li.textContent = item;
      ul.appendChild(li);
    }
    left.appendChild(ul);

    const right = document.createElement("div");
    right.className = "v1-tab-upload-box";
    right.setAttribute("role", "button");
    right.setAttribute("tabindex", "0");
    right.innerHTML = `
      <div class="v1-tab-upload-icon" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
          <polyline points="17 8 12 3 7 8"/>
          <line x1="12" y1="3" x2="12" y2="15"/>
        </svg>
      </div>
      <div class="v1-tab-upload-box-title">${meta.cta}</div>
      <div class="v1-tab-upload-box-sub">
        Click to select or drop scan output files to unlock real-time insights in this tab.
      </div>
      <div class="v1-tab-formats">
        <span class="v1-format-pill">Nmap .xml</span>
        <span class="v1-format-pill">Nessus .nessus</span>
        <span class="v1-format-pill">Nuclei .json</span>
        <span class="v1-format-pill">Trivy .json</span>
      </div>
    `;

    const launchBtn = document.createElement("button");
    launchBtn.type = "button";
    launchBtn.className = "v1-btn v1-btn-primary v1-btn-sm";
    launchBtn.textContent = `+ ${meta.cta}`;
    right.appendChild(launchBtn);

    right.addEventListener("click", (e) => {
      e.stopPropagation();
      openUploadModalOrInput();
    });
    right.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openUploadModalOrInput();
      }
    });

    hero.appendChild(left);
    hero.appendChild(right);
    root.appendChild(hero);
  }

  function boot() {
    ensureWorkspaceInActiveTab();
    setInterval(ensureWorkspaceInActiveTab, 350);

    document.addEventListener("click", (e) => {
      if (e.target.closest(".nav-item, .v1-rail-btn, .v1-drawer-item")) {
        setTimeout(ensureWorkspaceInActiveTab, 40);
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
