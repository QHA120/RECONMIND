"use strict";

(() => {
  const SEVERITY_META = {
    critical: { icon: "[!!]", label: "CRITICAL", cls: "v1-sev-critical" },
    high: { icon: "[!]", label: "HIGH", cls: "v1-sev-high" },
    medium: { icon: "[~]", label: "MEDIUM", cls: "v1-sev-medium" },
    low: { icon: "[-]", label: "LOW", cls: "v1-sev-low" },
    info: { icon: "[i]", label: "INFO", cls: "v1-sev-info" },
  };

  const state = {
    orgs: [],
    orgId: sessionStorage.getItem("rm_v1_org_id") || "",
    projects: [],
    projectId: sessionStorage.getItem("rm_v1_project_id") || "",
    findings: [],
    assets: [],
    selectedFindingIdx: -1,
    severityFilter: "",
    statusFilter: "open",
    searchQuery: "",
    timelineAssetId: "",
    timelineEvents: [],
    bannerText: "",
    bannerTone: "info",
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function apiV1(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (state.orgId) {
      headers.set("X-Org-Id", state.orgId);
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

  async function loadOrgsAndProjects() {
    try {
      const orgData = await apiV1("/api/v1/orgs");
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
        state.orgs = [];
        render();
      } else {
        setBanner(err.message, "error");
      }
    }
  }

  async function refreshWorkspaceData() {
    if (!state.orgId) {
      render();
      return;
    }
    const fParams = new URLSearchParams();
    if (state.projectId) fParams.set("project_id", state.projectId);
    if (state.severityFilter) fParams.set("severity", state.severityFilter);
    if (state.statusFilter) fParams.set("status", state.statusFilter);

    const [findingsRes, assetsRes] = await Promise.all([
      apiV1(`/api/v1/findings?${fParams.toString()}`),
      apiV1("/api/v1/assets"),
    ]);
    state.findings = Array.isArray(findingsRes.findings) ? findingsRes.findings : [];
    state.assets = Array.isArray(assetsRes.assets) ? assetsRes.assets : [];
    if (state.selectedFindingIdx >= state.findings.length) {
      state.selectedFindingIdx = state.findings.length ? 0 : -1;
    }
    render();
  }

  async function createOrgPrompt() {
    const name = window.prompt("New organization name:");
    if (!name || !name.trim()) return;
    try {
      const res = await apiV1("/api/v1/orgs", {
        method: "POST",
        body: JSON.stringify({ name: name.trim() }),
      });
      state.orgId = res.organization.id;
      sessionStorage.setItem("rm_v1_org_id", state.orgId);
      setBanner(`Created organization "${res.organization.name}".`, "success");
      await loadOrgsAndProjects();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function createProjectPrompt() {
    if (!state.orgId) {
      setBanner("Create or select an organization first.", "error");
      return;
    }
    const name = window.prompt("New project name:");
    if (!name || !name.trim()) return;
    try {
      const res = await apiV1("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name: name.trim() }),
      });
      state.projectId = res.project.id;
      sessionStorage.setItem("rm_v1_project_id", state.projectId);
      setBanner(`Created project "${res.project.name}".`, "success");
      await loadOrgsAndProjects();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function uploadScanFile(file) {
    if (!file) return;
    if (!state.orgId || !state.projectId) {
      setBanner("Select an organization and project before uploading a scan.", "error");
      return;
    }
    setBanner(`Uploading ${file.name}...`, "info");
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
      if (res.duplicate) {
        setBanner(
          `Duplicate ${tool} artifact detected (${count} findings already ingested).`,
          "info"
        );
      } else {
        setBanner(
          `Imported ${tool} scan: ${count} normalized finding(s) across ${res.scan.asset_count} asset(s).`,
          "success"
        );
      }
      await refreshWorkspaceData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  }

  async function updateFindingStatus(findingId, nextStatus) {
    let note = null;
    if (nextStatus === "accepted_risk" || nextStatus === "false_positive") {
      note = window.prompt(`Mandatory rationale note for "${nextStatus}":`);
      if (!note || !note.trim()) {
        setBanner(`Status change cancelled: note is required for ${nextStatus}.`, "error");
        render();
        return;
      }
    }
    try {
      await apiV1(`/api/v1/findings/${findingId}`, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus, note }),
      });
      setBanner(`Finding status updated to ${nextStatus}.`, "success");
      await refreshWorkspaceData();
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
      setBanner(
        `Asset updated (${rescored} finding(s) re-scored).`,
        "success"
      );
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

  function getFilteredFindings() {
    const q = state.searchQuery.trim().toLowerCase();
    if (!q) return state.findings;
    return state.findings.filter((f) => {
      const assetStr = `${(f.asset && f.asset.ip) || ""} ${(f.asset && f.asset.hostname) || ""}`;
      const cves = Array.isArray(f.cve_ids) ? f.cve_ids.join(" ") : "";
      return (
        String(f.title || "").toLowerCase().includes(q) ||
        String(f.service || "").toLowerCase().includes(q) ||
        String(f.category || "").toLowerCase().includes(q) ||
        assetStr.toLowerCase().includes(q) ||
        cves.toLowerCase().includes(q)
      );
    });
  }

  function render() {
    const main = document.getElementById("main-content") || document.querySelector("main");
    if (!main) return;

    let root = document.getElementById("v1-workspace-root");
    if (!root) {
      root = el("section", "glass-card panel-padded v1-workspace");
      root.id = "v1-workspace-root";
      root.setAttribute("aria-label", "Multi-tenant attack surface workspace");
      main.prepend(root);
    }
    root.replaceChildren();

    // Header & Org/Project Context Bar
    const header = el("div", "v1-header");
    const titleWrap = el("div");
    titleWrap.appendChild(el("p", "eyebrow", "PHASE 1 // MULTI-SCANNER WORKSPACE"));
    titleWrap.appendChild(el("h2", "v1-title", "Organizations, Ingestion & Triage"));
    header.appendChild(titleWrap);

    const controls = el("div", "v1-context-controls");

    const orgSelect = el("select", "v1-select");
    orgSelect.setAttribute("aria-label", "Select organization");
    if (!state.orgs.length) {
      orgSelect.appendChild(el("option", "", "No organizations (sign in or create)"));
    } else {
      for (const org of state.orgs) {
        const opt = el("option", "", `${org.name} (${org.plan.toUpperCase()})`);
        opt.value = org.id;
        if (org.id === state.orgId) opt.selected = true;
        orgSelect.appendChild(opt);
      }
    }
    orgSelect.addEventListener("change", async () => {
      state.orgId = orgSelect.value;
      sessionStorage.setItem("rm_v1_org_id", state.orgId);
      await loadOrgsAndProjects();
    });
    controls.appendChild(orgSelect);

    const newOrgBtn = el("button", "btn btn-secondary btn-sm", "+ Org");
    newOrgBtn.type = "button";
    newOrgBtn.addEventListener("click", createOrgPrompt);
    controls.appendChild(newOrgBtn);

    const projSelect = el("select", "v1-select");
    projSelect.setAttribute("aria-label", "Select project");
    if (!state.projects.length) {
      projSelect.appendChild(el("option", "", "No projects"));
    } else {
      for (const proj of state.projects) {
        const opt = el("option", "", proj.name);
        opt.value = proj.id;
        if (proj.id === state.projectId) opt.selected = true;
        projSelect.appendChild(opt);
      }
    }
    projSelect.addEventListener("change", async () => {
      state.projectId = projSelect.value;
      sessionStorage.setItem("rm_v1_project_id", state.projectId);
      await refreshWorkspaceData();
    });
    controls.appendChild(projSelect);

    const newProjBtn = el("button", "btn btn-secondary btn-sm", "+ Project");
    newProjBtn.type = "button";
    newProjBtn.addEventListener("click", createProjectPrompt);
    controls.appendChild(newProjBtn);

    header.appendChild(controls);
    root.appendChild(header);

    if (state.bannerText) {
      const banner = el("p", `v1-banner v1-banner-${state.bannerTone}`, state.bannerText);
      banner.setAttribute("role", "status");
      root.appendChild(banner);
    }

    // Universal Multi-Scanner Dropzone
    const dropzone = el("div", "v1-dropzone");
    dropzone.appendChild(
      el(
        "p",
        "v1-dropzone-label",
        "Drop or select scan file (Nmap XML/JSON, Nessus .nessus, OpenVAS XML, Burp XML, Nuclei JSONL, Trivy JSON — max 50 MB)"
      )
    );
    const fileInput = el("input", "v1-file-input");
    fileInput.type = "file";
    fileInput.accept = ".xml,.nessus,.json,.jsonl,.txt";
    fileInput.setAttribute("aria-label", "Upload scanner artifact");
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        uploadScanFile(fileInput.files[0]);
      }
    });
    dropzone.appendChild(fileInput);
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        uploadScanFile(e.dataTransfer.files[0]);
      }
    });
    root.appendChild(dropzone);

    // Findings Triage Section
    const findingsHead = el("div", "v1-section-head");
    findingsHead.appendChild(
      el("h3", "", `Prioritized Findings (${state.findings.length}) — shortcuts: / search, j/k navigate`)
    );
    const filterBar = el("div", "v1-filter-bar");

    const searchInput = el("input", "v1-input");
    searchInput.id = "v1-findings-search";
    searchInput.type = "search";
    searchInput.placeholder = "Filter by CVE, host, port, category...";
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

    const sevSelect = el("select", "v1-select");
    for (const [val, label] of [
      ["", "All severities"],
      ["critical", "Critical"],
      ["high", "High"],
      ["medium", "Medium"],
      ["low", "Low"],
      ["info", "Info"],
    ]) {
      const opt = el("option", "", label);
      opt.value = val;
      if (state.severityFilter === val) opt.selected = true;
      sevSelect.appendChild(opt);
    }
    sevSelect.addEventListener("change", async () => {
      state.severityFilter = sevSelect.value;
      await refreshWorkspaceData();
    });
    filterBar.appendChild(sevSelect);

    const stSelect = el("select", "v1-select");
    for (const [val, label] of [
      ["open", "Open"],
      ["", "All statuses"],
      ["fixed", "Fixed"],
      ["accepted_risk", "Accepted risk"],
      ["false_positive", "False positive"],
      ["not_seen", "Not seen"],
    ]) {
      const opt = el("option", "", label);
      opt.value = val;
      if (state.statusFilter === val) opt.selected = true;
      stSelect.appendChild(opt);
    }
    stSelect.addEventListener("change", async () => {
      state.statusFilter = stSelect.value;
      await refreshWorkspaceData();
    });
    filterBar.appendChild(stSelect);

    findingsHead.appendChild(filterBar);
    root.appendChild(findingsHead);

    const visibleFindings = getFilteredFindings();
    if (!visibleFindings.length) {
      root.appendChild(el("p", "muted-copy", "No findings match the current workspace filters."));
    } else {
      const tableWrap = el("div", "v1-table-wrap");
      const table = el("table", "v1-table");
      const thead = el("thead");
      const headRow = el("tr");
      for (const col of ["Score", "Severity", "Finding", "Asset", "Port/Svc", "Tool", "Status"]) {
        headRow.appendChild(el("th", "", col));
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = el("tbody");
      visibleFindings.forEach((f, idx) => {
        const tr = el("tr", idx === state.selectedFindingIdx ? "is-selected" : "");
        tr.addEventListener("click", () => {
          state.selectedFindingIdx = idx;
          render();
        });

        tr.appendChild(el("td", "v1-mono", Number(f.priority_score || 0).toFixed(1)));

        const sevInfo = SEVERITY_META[f.severity] || SEVERITY_META.info;
        const sevCell = el("td");
        sevCell.appendChild(
          el("span", `v1-sev-badge ${sevInfo.cls}`, `${sevInfo.icon} ${sevInfo.label}`)
        );
        tr.appendChild(sevCell);

        const titleCell = el("td");
        titleCell.appendChild(el("strong", "", f.title));
        const metaParts = [f.category];
        if (Array.isArray(f.cve_ids) && f.cve_ids.length) {
          metaParts.push(f.cve_ids.join(", "));
        }
        titleCell.appendChild(el("div", "v1-subline", metaParts.join(" • ")));
        tr.appendChild(titleCell);

        const assetLabel =
          (f.asset && (f.asset.hostname || f.asset.ip)) || f.asset_id || "-";
        tr.appendChild(el("td", "v1-mono", assetLabel));

        const portLabel = f.port ? `${f.port}/${f.protocol || "tcp"} ${f.service || ""}` : (f.service || "-");
        tr.appendChild(el("td", "v1-mono", portLabel.trim()));
        tr.appendChild(el("td", "v1-mono", f.source_tool || "-"));

        const statusCell = el("td");
        const rowStatus = el("select", "v1-select v1-select-compact");
        for (const st of ["open", "fixed", "accepted_risk", "false_positive"]) {
          const opt = el("option", "", st);
          opt.value = st;
          if (f.status === st) opt.selected = true;
          rowStatus.appendChild(opt);
        }
        rowStatus.addEventListener("click", (e) => e.stopPropagation());
        rowStatus.addEventListener("change", () => updateFindingStatus(f.id, rowStatus.value));
        statusCell.appendChild(rowStatus);
        tr.appendChild(statusCell);

        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      root.appendChild(tableWrap);
    }

    // Asset Inventory & Timeline Section
    const assetsHead = el("div", "v1-section-head");
    assetsHead.appendChild(el("h3", "", `Asset Inventory (${state.assets.length})`));
    root.appendChild(assetsHead);

    if (!state.assets.length) {
      root.appendChild(el("p", "muted-copy", "No assets discovered in this organization yet."));
    } else {
      const assetWrap = el("div", "v1-table-wrap");
      const assetTable = el("table", "v1-table");
      const aHead = el("thead");
      const aHeadRow = el("tr");
      for (const col of ["IP", "Hostname", "OS", "Open Ports", "Criticality", "Exposure", "History"]) {
        aHeadRow.appendChild(el("th", "", col));
      }
      aHead.appendChild(aHeadRow);
      assetTable.appendChild(aHead);

      const aBody = el("tbody");
      for (const asset of state.assets) {
        const tr = el("tr");
        tr.appendChild(el("td", "v1-mono", asset.ip || "-"));
        tr.appendChild(el("td", "v1-mono", asset.hostname || "-"));
        tr.appendChild(el("td", "", asset.os || "-"));
        const svcCount = Array.isArray(asset.services) ? asset.services.length : 0;
        tr.appendChild(el("td", "v1-mono", String(svcCount)));

        const critCell = el("td");
        const critSel = el("select", "v1-select v1-select-compact");
        for (let c = 1; c <= 5; c += 1) {
          const opt = el("option", "", `Crit ${c}`);
          opt.value = String(c);
          if (Number(asset.criticality) === c) opt.selected = true;
          critSel.appendChild(opt);
        }
        critSel.addEventListener("change", () =>
          patchAsset(asset.id, { criticality: Number(critSel.value) })
        );
        critCell.appendChild(critSel);
        tr.appendChild(critCell);

        const expCell = el("td");
        const expSel = el("select", "v1-select v1-select-compact");
        for (const exp of ["internet", "internal", "unknown"]) {
          const opt = el("option", "", exp);
          opt.value = exp;
          if (asset.exposure === exp) opt.selected = true;
          expSel.appendChild(opt);
        }
        expSel.addEventListener("change", () =>
          patchAsset(asset.id, { exposure: expSel.value })
        );
        expCell.appendChild(expSel);
        tr.appendChild(expCell);

        const tlCell = el("td");
        const tlBtn = el("button", "btn btn-secondary btn-sm", "Timeline");
        tlBtn.type = "button";
        tlBtn.addEventListener("click", () => openAssetTimeline(asset.id));
        tlCell.appendChild(tlBtn);
        tr.appendChild(tlCell);

        aBody.appendChild(tr);
      }
      assetTable.appendChild(aBody);
      assetWrap.appendChild(assetTable);
      root.appendChild(assetWrap);
    }

    if (state.timelineAssetId) {
      const tlBox = el("div", "v1-timeline-box");
      tlBox.appendChild(
        el("h4", "", `Asset Timeline (${state.timelineEvents.length} events)`)
      );
      const list = el("ul", "v1-timeline-list");
      for (const ev of state.timelineEvents) {
        const line = `[${ev.at || ""}] ${ev.type}${ev.note ? ` — ${ev.note}` : ""}`;
        list.appendChild(el("li", "v1-mono", line));
      }
      tlBox.appendChild(list);
      root.appendChild(tlBox);
    }
  }

  document.addEventListener("keydown", (event) => {
    const tag = event.target && event.target.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
      return;
    }
    if (event.key === "/") {
      const searchBox = document.getElementById("v1-findings-search");
      if (searchBox) {
        event.preventDefault();
        searchBox.focus();
      }
    } else if (event.key === "j") {
      const list = getFilteredFindings();
      if (list.length) {
        state.selectedFindingIdx = Math.min(list.length - 1, state.selectedFindingIdx + 1);
        render();
      }
    } else if (event.key === "k") {
      const list = getFilteredFindings();
      if (list.length) {
        state.selectedFindingIdx = Math.max(0, state.selectedFindingIdx - 1);
        render();
      }
    }
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", loadOrgsAndProjects);
  } else {
    loadOrgsAndProjects();
  }
})();
