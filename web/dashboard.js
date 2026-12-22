"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
const KNOWN_UNIX_TIMESTAMP_KEYS = new Set(["start", "finished_time"]);

const VIEW_TITLES = {
  overview: "Overview",
  surface: "Attack Surface",
  hosts: "Host Inventory",
  services: "Services",
  graph: "Network Graph",
  evidence: "Evidence",
  reports: "Reports",
  settings: "Settings",
};

const METADATA_LABELS = {
  args: "Scan command",
  evidence_host_count: "Evidence host count",
  evidence_root_tag: "Evidence format",
  exit: "Scan exit",
  finished_time: "Finished time",
  hosts_down: "Hosts down",
  hosts_total: "Hosts scanned",
  hosts_up: "Hosts up",
  imported_at: "Imported at",
  scanner: "Scanner",
  source_type: "Source type",
  start: "Started",
  start_human: "Started (scanner label)",
  summary: "Scan result",
  version: "Scanner version",
  xml_output_version: "XML format version",
};

const PASSIVE_SURFACE_RULES = [
  {
    id: "legacy-service-observed",
    services: new Set(["ftp", "telnet"]),
    priority: "review",
    title: "FTP or Telnet service observed",
    observation:
      "The imported scan labels this service as FTP or Telnet. This observation alone does not establish the authentication method, exposure, or deployment risk.",
  },
  {
    id: "remote-admin-service-observed",
    services: new Set(["ssh", "rdp", "vnc"]),
    priority: "info",
    title: "Remote administration service observed",
    observation:
      "The imported scan labels this as a remote administration service. Confirm that access is authorized and appropriately restricted for this environment.",
  },
  {
    id: "web-service-observed",
    services: new Set(["http"]),
    priority: "info",
    title: "HTTP service observed",
    observation:
      "The imported scan labels this service as HTTP. A scan label alone does not establish whether application traffic is protected elsewhere.",
  },
];

let graphAnimatedArtifact = null;
let graphModelCache = null;
let graphPaginationArtifact = null;
let graphVisibleNodeLimit = 600;
let graphTextNodeLimit = 100;
let graphTextEdgeLimit = 100;
let graphInspectorNodeId = null;
let graphInspectorEdgeLimit = 50;
const GRAPH_NODE_BATCH_SIZE = 500;

const HOST_CARD_BATCH_SIZE = 40;
const SERVICE_ROW_BATCH_SIZE = 100;
let hostVisibleLimit = HOST_CARD_BATCH_SIZE;
let hostFilterSignature = "";
let servicesVisibleLimit = SERVICE_ROW_BATCH_SIZE;
let servicesFilterSignature = "";
let lazyRenderedArtifact = null;
const lazyRenderedViews = new Set();
let protocolOptionsArtifact = null;
let graphHostFilterArtifact = null;
const GRAPH_TEXT_BATCH_SIZE = 100;
const GRAPH_INSPECTOR_EDGE_BATCH_SIZE = 50;

const els = {
  sidebar: document.querySelector("#sidebar"),
  sidebarBackdrop: document.querySelector("#sidebar-backdrop"),
  sidebarToggle: document.querySelector("#sidebar-toggle"),
  sidebarClose: document.querySelector("#sidebar-close"),
  navItems: Array.from(document.querySelectorAll(".nav-item[data-view]")),
  viewPanels: Array.from(document.querySelectorAll(".view-panel[data-view-panel]")),
  viewHeading: document.querySelector("#view-heading"),
  navBadgeSurface: document.querySelector("#nav-badge-surface"),
  navBadgeHosts: document.querySelector("#nav-badge-hosts"),
  navBadgeServices: document.querySelector("#nav-badge-services"),

  importBanner: document.querySelector("#import-banner"),
  dropzone: document.querySelector("#dropzone"),
  fileInput: document.querySelector("#scan-file"),
  fileName: document.querySelector("#file-name"),
  loadSpinner: document.querySelector("#load-spinner"),
  loadStatus: document.querySelector("#load-status"),
  importPipeline: document.querySelector("#import-pipeline"),
  importPipelineStatus: document.querySelector("#import-pipeline-status"),
  importPipelineStages: Array.from(document.querySelectorAll("[data-import-stage]")),
  artifactName: document.querySelector("#artifact-name"),
  clearArtifactBtn: document.querySelector("#clear-artifact"),
  saveHistoryBtn: document.querySelector("#save-history-btn"),
  localApiBadge: document.querySelector("#local-api-badge"),
  localApiBadgeText: document.querySelector("#local-api-badge-text"),

  historyPanel: document.querySelector("#history-panel"),
  apiStatusBadge: document.querySelector("#api-status-badge"),
  refreshHistoryBtn: document.querySelector("#refresh-history-btn"),
  historyStatus: document.querySelector("#history-status"),
  historyList: document.querySelector("#history-list"),

  emptyState: document.querySelector("#empty-state"),
  dashboard: document.querySelector("#dashboard"),
  noArtifactNotice: document.querySelector("#no-artifact-view-notice"),
  noArtifactTitle: document.querySelector("#no-artifact-title"),
  noArtifactDescription: document.querySelector("#no-artifact-description"),

  hostTotal: document.querySelector("#host-total"),
  hostTotalSub: document.querySelector("#host-total-sub"),
  metricHostsUp: document.querySelector("#metric-hosts-up"),
  metricHostsUpSub: document.querySelector("#metric-hosts-up-sub"),
  metricHostsDown: document.querySelector("#metric-hosts-down"),
  metricHostsDownSub: document.querySelector("#metric-hosts-down-sub"),
  metricObservedServices: document.querySelector("#metric-observed-services"),
  metricObservedServicesSub: document.querySelector("#metric-observed-services-sub"),
  metricOpenPorts: document.querySelector("#metric-open-ports"),
  metricOpenPortsSub: document.querySelector("#metric-open-ports-sub"),
  metricObservations: document.querySelector("#metric-observations"),
  metricObservationsSub: document.querySelector("#metric-observations-sub"),
  aiAnalysisPanel: document.querySelector("#ai-analysis-panel"),
  aiProviderStatus: document.querySelector("#ai-provider-status"),
  aiProviderName: document.querySelector("#ai-provider-name"),
  aiProviderDetail: document.querySelector("#ai-provider-detail"),
  aiConsentProvider: document.querySelector("#ai-consent-provider"),
  aiConsent: document.querySelector("#ai-external-consent"),
  aiRunButton: document.querySelector("#ai-run-btn"),
  aiStatusLine: document.querySelector("#ai-status-line"),
  aiResult: document.querySelector("#ai-result"),
  aiHistorySection: document.querySelector("#ai-history-section"),
  aiHistoryList: document.querySelector("#ai-history-list"),
  aiResultModel: document.querySelector("#ai-result-model"),
  aiResultCounts: document.querySelector("#ai-result-counts"),
  aiResultSummary: document.querySelector("#ai-result-summary"),
  aiObservations: document.querySelector("#ai-observations"),
  aiRecommendations: document.querySelector("#ai-recommendations"),
  aiLimitations: document.querySelector("#ai-limitations"),

  chartServices: document.querySelector("#chart-services"),
  chartPorts: document.querySelector("#chart-ports"),
  chartStatus: document.querySelector("#chart-status"),
  chartProtocols: document.querySelector("#chart-protocols"),
  metadataList: document.querySelector("#metadata-list"),

  surfaceSummary: document.querySelector("#surface-summary"),
  surfaceFindings: document.querySelector("#surface-findings"),

  hostVisible: document.querySelector("#host-visible"),
  serviceTotal: document.querySelector("#service-total"),
  hostFilter: document.querySelector("#host-filter"),
  portFilter: document.querySelector("#port-filter"),
  serviceFilter: document.querySelector("#service-filter"),
  statusFilter: document.querySelector("#status-filter"),
  protocolFilter: document.querySelector("#protocol-filter"),
  hostSort: document.querySelector("#host-sort"),
  clearFilters: document.querySelector("#clear-filters"),
  activeFilterChips: document.querySelector("#active-filter-chips"),
  filterStatus: document.querySelector("#filter-status"),
  hostList: document.querySelector("#host-list"),

  servicesCountLabel: document.querySelector("#services-count-label"),
  servicesSearch: document.querySelector("#services-search"),
  servicesProtocolFilter: document.querySelector("#services-protocol-filter"),
  servicesSort: document.querySelector("#services-sort"),
  servicesTableBody: document.querySelector("#services-table-body"),
  servicesEmpty: document.querySelector("#services-empty"),

  graphHostFilter: document.querySelector("#graph-host-filter"),
  graphShowAddresses: document.querySelector("#graph-show-addresses"),
  graphShowServices: document.querySelector("#graph-show-services"),
  graphZoomIn: document.querySelector("#graph-zoom-in"),
  graphZoomOut: document.querySelector("#graph-zoom-out"),
  graphReset: document.querySelector("#graph-reset"),
  networkGraphSvg: document.querySelector("#network-graph-svg"),
  graphRenderStatus: document.querySelector("#graph-render-status"),
  graphRenderMore: document.querySelector("#graph-render-more"),
  graphInspectorBody: document.querySelector("#graph-inspector-body"),
  graphTextAlternative: document.querySelector(".graph-text-alternative"),
  graphTextAlternativeBody: document.querySelector("#graph-text-alternative-body"),

  evidenceProvenance: document.querySelector("#evidence-provenance"),
  validationOverallBadge: document.querySelector("#validation-overall-badge"),
  validationChecksList: document.querySelector("#validation-checks-list"),
  validationSummary: document.querySelector("#validation-summary"),

  reportFormatSelect: document.querySelector("#report-format-select"),
  copyReportBtn: document.querySelector("#copy-report-btn"),
  downloadReportBtn: document.querySelector("#download-report-btn"),
  reportPreview: document.querySelector("#report-preview"),
  reportPreviewMeta: document.querySelector("#report-preview-meta"),

  settingDensity: document.querySelector("#setting-density"),
  settingTimezone: document.querySelector("#setting-timezone"),
  settingsClearArtifact: document.querySelector("#settings-clear-artifact"),

  drawerBackdrop: document.querySelector("#host-drawer-backdrop"),
  hostDrawer: document.querySelector("#host-drawer"),
  drawerHostTitle: document.querySelector("#drawer-host-title"),
  drawerBody: document.querySelector("#drawer-body"),
  drawerClose: document.querySelector("#drawer-close"),

  toastRegion: document.querySelector("#toast-region"),
  authScreen: document.querySelector("#auth-screen"),
  authForm: document.querySelector("#auth-form"),
  authEmail: document.querySelector("#auth-email"),
  authPassword: document.querySelector("#auth-password"),
  authSubmit: document.querySelector("#auth-submit"),
  authModeToggle: document.querySelector("#auth-mode-toggle"),
  authTitle: document.querySelector("#auth-title"),
  authEyebrow: document.querySelector("#auth-eyebrow"),
  authDescription: document.querySelector("#auth-description"),
  authStatus: document.querySelector("#auth-status"),
  cloudAccount: document.querySelector("#cloud-account"),
  cloudUserEmail: document.querySelector("#cloud-user-email"),
  cloudLogout: document.querySelector("#cloud-logout"),
  brandVersion: document.querySelector("#brand-version"),
  boundaryTitle: document.querySelector("#boundary-title"),
  boundaryDescription: document.querySelector(".boundary-card p"),
  introCopy: document.querySelector("#intro-copy"),
  storageHint: document.querySelector("#storage-hint"),
  historyTitle: document.querySelector("#history-title"),
};

const state = {
  cloudMode: false,
  isAuthenticated: false,
  csrfToken: null,
  authMode: "login",
  loadedArtifact: null,
  rawPayload: null,
  loadedScanId: null,
  apiAvailable: false,
  isSaving: false,
  historyScans: [],
  activeView: "overview",
  timezone: "utc",
  density: "comfortable",
  graphZoom: 1,
  selectedGraphNodeId: null,
  drawerReturnFocus: null,
  aiStatus: null,
  aiResultData: null,
  isAiAnalyzing: false,
  aiMessage: "",
  aiMessageTone: "info",
  aiHistory: [],
  selectedAiAnalysisId: null,
};


function readCookie(name) {
  const prefix = `${name}=`;

  for (const item of document.cookie.split(";")) {
    const cookie = item.trim();

    if (cookie.startsWith(prefix)) {
      try {
        return decodeURIComponent(cookie.slice(prefix.length));
      } catch {
        return "";
      }
    }
  }

  return "";
}

function setAuthStatus(message, tone = "") {
  els.authStatus.textContent = message;
  els.authStatus.dataset.state = tone;
}

function applyModeBranding() {
  if (!state.cloudMode) {
    els.brandVersion.textContent = "2.0 LOCAL";
    els.boundaryTitle.textContent = "Local-Only Boundary";
    els.historyTitle.textContent = "Stored local scans";
    updateCloudAccountUi(null);
    return;
  }

  els.brandVersion.textContent = "2.0 CLOUD";
  els.boundaryTitle.textContent = "Cloud Security Boundary";
  els.boundaryDescription.textContent =
    "Browser preview remains in memory. Saved records are stored in your authenticated cloud workspace.";
  els.introCopy.textContent =
    "Analyze imported Nmap scan JSON and RECONMIND summary artifacts in your private cloud workspace.";
  els.storageHint.textContent =
    "Browser preview remains local until you choose Save to Cloud History. Saved artifacts are sent to your authenticated workspace.";
  els.historyTitle.textContent = "Your cloud scans";
}

async function apiFetch(url, options = {}) {
  const method = String(options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});
  const authEndpoint =
    url === "/api/auth/login" || url === "/api/auth/signup";

  if (
    state.cloudMode &&
    state.isAuthenticated &&
    ["POST", "PUT", "PATCH", "DELETE"].includes(method) &&
    !authEndpoint
  ) {
    const csrf = (readCookie("__Host-reconmind_csrf") || readCookie("reconmind_csrf"));

    if (!csrf) {
      throw new Error(
        "The secure CSRF cookie is missing. Please sign in again."
      );
    }

    headers.set("X-CSRF-Token", csrf);
    state.csrfToken = csrf;
  }

  const response = await fetch(url, {
    ...options,
    headers,
    credentials: "same-origin",
  });

  if (
    response.status === 401 &&
    state.cloudMode &&
    state.isAuthenticated &&
    url !== "/api/auth/logout"
  ) {
    handleCloudLoggedOut(
      "Your session has expired. Please sign in again."
    );
  }

  return response;
}

function updateAuthModeUi() {
  const signup = state.authMode === "signup";

  els.authTitle.textContent = signup
    ? "Create your account."
    : "Welcome back.";

  els.authEyebrow.textContent = signup
    ? "CREATE YOUR SECURE WORKSPACE"
    : "SECURE WORKSPACE ACCESS";

  els.authDescription.textContent = signup
    ? "Create an account to keep your scan history and security analysis in your private workspace."
    : "Sign in to access your private scan history and security analysis workspace.";

  els.authSubmit.textContent = signup
    ? "Create account"
    : "Sign in";

  els.authModeToggle.textContent = signup
    ? "Already have an account? Sign in"
    : "Need an account? Create one";

  els.authPassword.autocomplete = signup
    ? "new-password"
    : "current-password";

  setAuthStatus("");
}

function updateCloudAccountUi(user) {
  if (!state.cloudMode) {
    els.cloudUserEmail.textContent = "OP // LOCAL-SQLITE";
    if (els.cloudLogout) {
      els.cloudLogout.hidden = true;
    }
    els.cloudAccount.hidden = false;
    return;
  }

  if (els.cloudLogout) {
    els.cloudLogout.hidden = false;
  }
  els.cloudUserEmail.textContent =
    typeof user?.email === "string" && user.email.trim()
      ? user.email.trim()
      : "Cloud account";

  els.cloudAccount.hidden = !state.isAuthenticated;
}

function handleCloudLoggedOut(message = "") {
  state.isAuthenticated = false;
  state.csrfToken = null;
  state.historyScans = [];
  state.aiStatus = null;
  state.aiHistory = [];
  state.selectedAiAnalysisId = null;
  state.aiResultData = null;
  state.isAiAnalyzing = false;
  state.isSaving = false;

  els.authScreen.hidden = false;
  els.cloudAccount.hidden = true;
  document.body.classList.add("cloud-auth-locked");

  clearDashboard();
  updateCloudAccountUi(null);
  updateApiConnectionUi(false);
  if (typeof window.__v1SyncAuthState === "function") {
    window.__v1SyncAuthState(false);
  }

  if (message) {
    setAuthStatus(message, "info");
  }
}

async function submitCloudAuth(event) {
  event.preventDefault();

  if (!state.cloudMode) {
    return;
  }

  const email = els.authEmail.value.trim();
  const password = els.authPassword.value;

  els.authSubmit.disabled = true;

  setAuthStatus(
    state.authMode === "signup"
      ? "Creating account..."
      : "Signing in..."
  );

  try {
    const response = await apiFetch(
      `/api/auth/${state.authMode}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      }
    );

    const data = await response.json().catch(() => null);

    if (response.status === 202 && data?.confirmation_required) {
      state.authMode = "login";
      updateAuthModeUi();

      setAuthStatus(
        "Account created. Check your email for the confirmation link before signing in.",
        "success"
      );
      return;
    }

    if (!response.ok || data?.authenticated !== true) {
      throw new Error(
        text(data?.detail, "Authentication failed. Please try again.")
      );
    }

    const csrf = (readCookie("__Host-reconmind_csrf") || readCookie("reconmind_csrf"));

    if (!csrf) {
      throw new Error(
        "The secure session cookie is unavailable. Cloud access requires HTTPS."
      );
    }

    state.isAuthenticated = true;
    state.csrfToken = csrf;

    els.authScreen.hidden = true;
    document.body.classList.remove("cloud-auth-locked");

    updateCloudAccountUi(data.user);
    els.authForm.reset();
    setAuthStatus("");

    if (typeof window.__v1SyncAuthState === "function") {
      await window.__v1SyncAuthState(true);
    }
    await refreshScanHistory();
    showToast("Signed in to your cloud workspace.", "success");
  } catch (error) {
    setAuthStatus(
      text(error?.message, "Authentication failed."),
      "error"
    );
  } finally {
    els.authSubmit.disabled = false;
  }
}

async function signOutCloudAccount() {
  if (!state.cloudMode || !state.isAuthenticated) {
    return;
  }

  els.cloudLogout.disabled = true;

  try {
    const response = await apiFetch("/api/auth/logout", {
      method: "POST",
    });

    if (!response.ok) {
      const data = await response.json().catch(() => null);
      throw new Error(
        text(data?.detail, "Could not sign out.")
      );
    }

    handleCloudLoggedOut("You have signed out.");
    els.authForm.reset();
    showToast("Signed out of your cloud workspace.", "success");
  } catch (error) {
    showToast(
      text(error?.message, "Could not sign out."),
      "error"
    );
  } finally {
    els.cloudLogout.disabled = false;
  }
}

/* ---------- Utility Helpers ---------- */

function text(value, fallback = "") {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

function array(value) {
  return Array.isArray(value) ? value : [];
}

function getValidationSummary(validation = {}) {
  const checks = array(validation?.checks);
  const count = (status) =>
    checks.filter((check) => check?.status === status).length;
  const safeCount = (value) =>
    Number.isSafeInteger(value) && value >= 0 ? value : 0;

  return {
    totalChecks: checks.length,
    passed: count("pass"),
    warnings: count("warning"),
    errors: count("error"),
    hostsChecked: safeCount(validation?.hostsChecked),
    servicesChecked: safeCount(validation?.servicesChecked),
  };
}

function escapeMarkdownInline(value) {
  return String(value ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(/\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/([`*_{}\[\]()#+.!|>~-])/g, "\\$1")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function buildImportProvenanceMarkdown(artifact) {
  const source = artifact.sourceMeta || {};
  const importedAt = source.importedAt
    ? formatMetadataDisplay("imported_at", source.importedAt).primary
    : "Not recorded";

  return [
    "## Import provenance",
    "",
    `- Source type: ${escapeMarkdownInline(text(source.type, "Not recorded"))}`,
    `- Imported at: ${escapeMarkdownInline(importedAt)}`,
    `- Original input path: ${source.inputPath ? "Recorded; local path omitted from export" : "Not recorded"}`,
    `- Authorization note: ${escapeMarkdownInline(text(source.authorizationRequired, "Not recorded"))}`,
  ];
}

function buildValidationSummaryMarkdown(artifact) {
  const validation = artifact.validation || {};
  const summary = getValidationSummary(validation);
  const status = escapeMarkdownInline(
    text(validation.status, "unknown").toUpperCase(),
  );

  return [
    "## Passive structure validation",
    "",
    `- Overall status: **${status}**`,
    `- Checks recorded: ${summary.totalChecks}`,
    `- Passed: ${summary.passed}`,
    `- Warnings: ${summary.warnings}`,
    `- Errors: ${summary.errors}`,
    `- Host records checked: ${summary.hostsChecked}`,
    `- Open service records checked: ${summary.servicesChecked}`,
    "",
    "These checks examine imported JSON structure and selected field consistency only. A PASS does not establish host security, vulnerability absence, exploitability, or service reachability.",
  ];
}

function buildValidationMarkdown(artifact) {
  const checks = array(artifact.validation?.checks);
  const lines = buildValidationSummaryMarkdown(artifact);

  if (!checks.length) {
    lines.push("", "No passive validation checks were recorded.");
    return lines;
  }

  lines.push(
    "",
    "### Individual checks",
    "",
    "| Check ID | Status | Detail |",
    "| --- | --- | --- |",
  );

  checks.forEach((check) => {
    lines.push(
      `| ${escapeMarkdownInline(text(check?.checkId, "unknown"))} | ` +
      `${escapeMarkdownInline(text(check?.status, "unknown"))} | ` +
      `${escapeMarkdownInline(text(check?.message, "Not recorded"))} |`,
    );
  });

  return lines;
}


function appendText(parent, tagName, className, value) {
  const element = document.createElement(tagName);
  if (className) {
    element.className = className;
  }
  element.textContent = value;
  parent.append(element);
  return element;
}

function createSvgElement(tagName, attributes = {}) {
  const element = document.createElementNS(SVG_NS, tagName);
  for (const [key, value] of Object.entries(attributes)) {
    if (value !== undefined && value !== null) {
      element.setAttribute(key, String(value));
    }
  }
  return element;
}

function showToast(message, tone = "success") {
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.dataset.tone = tone;
  toast.setAttribute("role", "status");
  toast.textContent = message;
  els.toastRegion.append(toast);
  window.setTimeout(() => {
    toast.remove();
  }, 4200);
}

function parseConfirmedUnixSeconds(key, rawValue) {
  if (!KNOWN_UNIX_TIMESTAMP_KEYS.has(key)) {
    return null;
  }
  const str = String(rawValue ?? "").trim();
  if (!/^\d{10}$/.test(str)) {
    return null;
  }
  const epochSeconds = Number(str);
  if (!Number.isSafeInteger(epochSeconds) || epochSeconds < 631152000 || epochSeconds > 4102444800) {
    return null;
  }
  return epochSeconds;
}

function formatDateFromMs(ms) {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) {
    return null;
  }
  const options = {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    ...(state.timezone === "utc" ? { timeZone: "UTC", timeZoneName: "short" } : { timeZoneName: "short" }),
  };
  return new Intl.DateTimeFormat("en-US", options).format(date);
}

function formatMetadataDisplay(key, value) {
  const raw = String(value);
  const unixSeconds = parseConfirmedUnixSeconds(key, raw);
  if (unixSeconds !== null) {
    const formatted = formatDateFromMs(unixSeconds * 1000);
    if (formatted) {
      return { primary: formatted, secondary: `epoch ${raw}` };
    }
  }

  if (key === "imported_at" && /^\d{4}-\d{2}-\d{2}T/.test(raw)) {
    const parsedMs = Date.parse(raw);
    if (!Number.isNaN(parsedMs)) {
      const formatted = formatDateFromMs(parsedMs);
      if (formatted) {
        return { primary: formatted, secondary: raw };
      }
    }
  }

  return { primary: raw, secondary: "" };
}

function compareIpOrText(left, right) {
  const ipv4Pattern = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const leftMatch = left.match(ipv4Pattern);
  const rightMatch = right.match(ipv4Pattern);
  if (leftMatch && rightMatch) {
    for (let i = 1; i <= 4; i += 1) {
      const diff = Number(leftMatch[i]) - Number(rightMatch[i]);
      if (diff !== 0) {
        return diff;
      }
    }
    return 0;
  }
  return left.localeCompare(right, undefined, { sensitivity: "base" });
}

/* ---------- Normalization & Local Analysis ---------- */

function normalizeMetadata(payload) {
  if (payload.scan_metadata && typeof payload.scan_metadata === "object") {
    return payload.scan_metadata;
  }

  const scan = payload.scan && typeof payload.scan === "object" ? payload.scan : {};
  const runstats = scan.runstats && typeof scan.runstats === "object" ? scan.runstats : {};
  const source = payload.source && typeof payload.source === "object" ? payload.source : {};
  const evidence = source.evidence && typeof source.evidence === "object" ? source.evidence : {};

  return {
    source_type: source.type,
    evidence_root_tag: evidence.root_tag,
    evidence_host_count: evidence.host_count,
    scanner: scan.scanner,
    args: scan.args,
    start: scan.start,
    start_human: scan.start_human,
    version: scan.version,
    xml_output_version: scan.xml_output_version,
    finished_time: runstats.finished_time,
    summary: runstats.summary,
    exit: runstats.exit,
    hosts_up: runstats.hosts_up,
    hosts_down: runstats.hosts_down,
    hosts_total: runstats.hosts_total,
    imported_at: source.imported_at,
  };
}

function normalizeAddresses(host) {
  return array(host.addresses)
    .map((address) => {
      if (typeof address === "string") {
        return { address: text(address), type: "ip", vendor: "" };
      }
      if (!address || typeof address !== "object") {
        return null;
      }
      return {
        address: text(address.address),
        type: text(address.type, "unknown").toLowerCase(),
        vendor: text(address.vendor),
      };
    })
    .filter((address) => address && address.address);
}

function normalizeHostnames(host) {
  return array(host.hostnames)
    .map((hostname) => (typeof hostname === "string" ? text(hostname) : text(hostname?.name)))
    .filter(Boolean);
}

function normalizeService(service, stateValue = "open", reason = "") {
  const port = Number.isInteger(service?.port) ? service.port : null;
  return {
    port,
    protocol: text(service?.protocol, "unknown").toLowerCase(),
    name: text(service?.service ?? service?.service_name ?? service?.name, "unknown"),
    product: text(service?.product),
    version: text(service?.version),
    extraInfo: text(service?.extra_info ?? service?.extrainfo),
    state: text(stateValue, "open").toLowerCase(),
    reason: text(reason),
  };
}

function parseLegacyService(entry) {
  const match = text(entry).match(/^(\d+)\/([^:]+):\s*([^(\r\n]+?)(?:\s+\((.+)\))?$/);
  if (!match) {
    return {
      port: null,
      protocol: "unknown",
      name: text(entry, "unknown"),
      product: "",
      version: "",
      extraInfo: "",
      state: "open",
      reason: "",
    };
  }
  return {
    port: Number(match[1]),
    protocol: match[2].trim().toLowerCase(),
    name: match[3].trim(),
    product: match[4] || "",
    version: "",
    extraInfo: "",
    state: "open",
    reason: "",
  };
}

function normalizeHostPorts(host) {
  if (Array.isArray(host.ports)) {
    const allPorts = host.ports
      .filter((port) => port && typeof port === "object")
      .map((port) =>
        normalizeService(
          {
            port: port.port,
            protocol: port.protocol,
            name: port.service?.name,
            product: port.service?.product,
            version: port.service?.version,
            extra_info: port.service?.extra_info ?? port.service?.extrainfo,
          },
          text(port.state, "unknown"),
          text(port.reason),
        ),
      );
    return {
      allPorts,
      services: allPorts.filter((port) => port.state === "open"),
    };
  }

  if (Array.isArray(host.open_services)) {
    const open = host.open_services.map((service) => normalizeService(service, "open"));
    return { allPorts: open, services: open };
  }

  const legacy = array(host.open_ports).map(parseLegacyService);
  return { allPorts: legacy, services: legacy };
}

function normalizeHost(host, index) {
  const addresses = normalizeAddresses(host);
  const normalAddresses = addresses
    .filter((address) => address.type !== "mac")
    .map((address) => address.address);
  const macAddresses = [
    ...array(host.mac_addresses).map((mac) => ({
      address: text(mac?.address),
      vendor: text(mac?.vendor),
    })),
    ...addresses
      .filter((address) => address.type === "mac")
      .map((address) => ({ address: address.address, vendor: address.vendor })),
  ].filter((mac) => mac.address);

  const hostnames = normalizeHostnames(host);
  const rawStatus = text(host.status).toLowerCase();
  const status = rawStatus === "up" || rawStatus === "down" ? rawStatus : "unknown";
  const { allPorts, services } = normalizeHostPorts(host);
  const identity = normalAddresses[0] || hostnames[0] || `Host ${index + 1}`;

  return {
    index,
    identity,
    status,
    rawAddresses: addresses,
    addresses: normalAddresses,
    hostnames,
    macAddresses,
    allPorts,
    services,
  };
}

function detectArtifactFormat(payload) {
  if (payload.scan_metadata && typeof payload.scan_metadata === "object") {
    return "RECONMIND Summary JSON";
  }
  if (payload.scan && typeof payload.scan === "object") {
    return "Imported Nmap JSON";
  }
  return "Generic Host JSON";
}

function runPassiveValidation(payload) {
  const checks = [];
  let servicesChecked = 0;

  if (!payload || typeof payload !== "object" || Array.isArray(payload) || !Array.isArray(payload.hosts)) {
    return {
      hostsChecked: 0,
      servicesChecked: 0,
      status: "error",
      checks: [
        {
          checkId: "root-schema",
          status: "error",
          message: "Imported JSON must contain a top-level hosts array.",
        },
      ],
    };
  }

  const scan = payload.scan && typeof payload.scan === "object" ? payload.scan : null;
  const scanMeta = payload.scan_metadata && typeof payload.scan_metadata === "object" ? payload.scan_metadata : null;
  const scanner = text(scan?.scanner ?? scanMeta?.scanner);
  if (!scanner) {
    checks.push({
      checkId: "scan-metadata",
      status: "warning",
      message: "Scanner metadata is absent; the artifact source cannot be confirmed.",
    });
  } else {
    checks.push({
      checkId: "scan-metadata",
      status: "pass",
      message: `Scanner metadata is present (${scanner}).`,
    });
  }

  let validHostCount = 0;
  payload.hosts.forEach((host, idx) => {
    const hostIndex = idx + 1;
    if (!host || typeof host !== "object") {
      checks.push({
        checkId: "host-record",
        status: "error",
        message: `Host record ${hostIndex} is not a JSON object.`,
      });
      return;
    }
    validHostCount += 1;

    const addrs = normalizeAddresses(host).filter((entry) => entry.type !== "mac");
    const names = normalizeHostnames(host);
    if (!addrs.length && !names.length) {
      checks.push({
        checkId: "host-identity",
        status: "warning",
        message: `Host record ${hostIndex} has no address or hostname.`,
      });
    }

    const ports = Array.isArray(host.ports)
      ? host.ports
      : Array.isArray(host.open_services)
        ? host.open_services.map((svc) => ({
            port: svc?.port,
            protocol: svc?.protocol,
            state: "open",
            service: { name: svc?.service ?? svc?.service_name ?? svc?.name },
          }))
        : null;

    if (!ports) {
      if (!Array.isArray(host.open_ports)) {
        checks.push({
          checkId: "host-ports",
          status: "warning",
          message: `Host record ${hostIndex} has no ports array.`,
        });
      }
      return;
    }

    ports.forEach((port, pIdx) => {
      const portIndex = pIdx + 1;
      if (!port || typeof port !== "object") {
        checks.push({
          checkId: "port-record",
          status: "warning",
          message: `Port record ${portIndex} on host ${hostIndex} is not an object.`,
        });
        return;
      }
      if (port.state !== undefined && port.state !== "open") {
        return;
      }
      servicesChecked += 1;
      if (!Number.isInteger(port.port) || port.port < 1 || port.port > 65535) {
        checks.push({
          checkId: "open-port-range",
          status: "error",
          message: `Open service #${portIndex} on host ${hostIndex} has a missing or invalid port number.`,
        });
      }
      if (!text(port.protocol)) {
        checks.push({
          checkId: "open-service-protocol",
          status: "warning",
          message: `Open service #${portIndex} on host ${hostIndex} has no protocol label.`,
        });
      }
      const svcName = text(port.service?.name ?? port.service);
      if (!svcName) {
        checks.push({
          checkId: "open-service-name",
          status: "warning",
          message: `Open service #${portIndex} on host ${hostIndex} has no service-name label.`,
        });
      }
    });
  });

  if (checks.every((check) => check.status === "pass")) {
    checks.push({
      checkId: "structure-integrity",
      status: "pass",
      message: `Validated ${validHostCount} host(s) and ${servicesChecked} open service record(s) with no structural errors.`,
    });
  }

  const overallStatus = checks.some((check) => check.status === "error")
    ? "error"
    : checks.some((check) => check.status === "warning")
      ? "warning"
      : "pass";

  return {
    hostsChecked: validHostCount,
    servicesChecked,
    status: overallStatus,
    checks,
  };
}

function buildSurfaceObservations(hosts) {
  const allEndpoints = [];
  hosts.forEach((host) => {
    host.services.forEach((service) => {
      allEndpoints.push({
        hostIndex: host.index,
        hostIdentity: host.identity,
        ...service,
      });
    });
  });

  const findings = [];
  for (const rule of PASSIVE_SURFACE_RULES) {
    const evidence = allEndpoints.filter((item) => rule.services.has(item.name.toLowerCase()));
    if (evidence.length) {
      findings.push({
        ruleId: rule.id,
        priority: rule.priority,
        title: rule.title,
        observation: rule.observation,
        evidence,
      });
    }
  }
  return findings;
}

function buildMetrics(artifact) {
  const { hosts, metadata } = artifact;
  const totalHosts = hosts.length;
  const hasExplicitHostStatus = hosts.some((host) => host.status !== "unknown");

  let hostsUp = null;
  let hostsUpSource = "Not recorded in artifact";
  let hostsDown = null;
  let hostsDownSource = "Not recorded in artifact";

  if (hasExplicitHostStatus) {
    hostsUp = hosts.filter((host) => host.status === "up").length;
    hostsUpSource = "From host status records";
    hostsDown = hosts.filter((host) => host.status === "down").length;
    hostsDownSource = "From host status records";
  } else {
    const metaUp = Number(metadata.hosts_up);
    const metaDown = Number(metadata.hosts_down);
    if (metadata.hosts_up !== undefined && metadata.hosts_up !== "" && Number.isInteger(metaUp) && metaUp >= 0) {
      hostsUp = metaUp;
      hostsUpSource = "From scan runstats";
    }
    if (metadata.hosts_down !== undefined && metadata.hosts_down !== "" && Number.isInteger(metaDown) && metaDown >= 0) {
      hostsDown = metaDown;
      hostsDownSource = "From scan runstats";
    }
  }

  let openServiceCount = 0;
  let totalPortRecords = 0;
  const uniqueServices = new Set();
  const uniquePorts = new Set();

  hosts.forEach((host) => {
    totalPortRecords += host.allPorts.length;
    host.services.forEach((service) => {
      openServiceCount += 1;
      uniqueServices.add(service.name.toLowerCase());
      if (service.port !== null) {
        uniquePorts.add(`${service.port}/${service.protocol}`);
      }
    });
  });

  return {
    totalHosts,
    hostsUp,
    hostsUpSource,
    hostsDown,
    hostsDownSource,
    openServiceCount,
    uniqueServiceCount: uniqueServices.size,
    openPortCount: hosts.reduce(
      (sum, host) => sum + host.services.filter((service) => service.port !== null).length,
      0,
    ),
    uniquePortCount: uniquePorts.size,
    totalPortRecords,
    totalObservations: totalHosts + totalPortRecords,
  };
}

function normalizeArtifact(payload, name, fileSize, sha256) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload) || !Array.isArray(payload.hosts)) {
    throw new Error("The JSON file must contain a hosts array.");
  }

  const metadata = normalizeMetadata(payload);
  const hosts = payload.hosts
    .filter((host) => host && typeof host === "object")
    .map((host, index) => normalizeHost(host, index));

  const source = payload.source && typeof payload.source === "object" ? payload.source : {};

  const artifact = {
    name,
    fileSize,
    sha256,
    format: detectArtifactFormat(payload),
    metadata,
    sourceMeta: {
      authorizationRequired: text(source.authorization_required),
      inputPath: text(source.input_path),
      importedAt: text(source.imported_at),
      type: text(source.type),
    },
    hosts,
    validation: runPassiveValidation(payload),
    findings: buildSurfaceObservations(hosts),
  };
  artifact.metrics = buildMetrics(artifact);
  return artifact;
}

async function computeSha256(buffer) {
  if (!window.crypto?.subtle) {
    return "Unavailable (requires localhost or HTTPS secure context)";
  }
  try {
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", buffer);
    return Array.from(new Uint8Array(hashBuffer))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  } catch {
    return "Unavailable in this browser context";
  }
}

const MAX_ARTIFACT_FILE_BYTES = 10 * 1024 * 1024;
const IMPORT_PIPELINE_MIN_ACTIVE_MS = 1250;
const IMPORT_PIPELINE_TERMINAL_HOLD_MS = 1100;
const IMPORT_PIPELINE_MIN_STAGE_MS = 620;
let importInProgress = false;
let importPipelineFinishing = false;
let importPipelineStageStartedAt = 0;
const IMPORT_PIPELINE_ORDER = ["read", "decode", "hash", "normalize", "render"];

function updateImportPipelineVisibility() {
  if (!els.importPipeline) {
    return;
  }

  const shouldShow =
    importInProgress &&
    !importPipelineFinishing &&
    state.activeView === "overview";

  if (!shouldShow) {
    els.importPipeline.hidden = true;
    els.importPipeline.dataset.motion = "hidden";
    return;
  }

  if (els.importPipeline.hidden) {
    els.importPipeline.hidden = false;
    els.importPipeline.dataset.motion = "entering";
    window.requestAnimationFrame(() => {
      if (
        !els.importPipeline.hidden &&
        importInProgress &&
        !importPipelineFinishing &&
        state.activeView === "overview"
      ) {
        els.importPipeline.dataset.motion = "visible";
      }
    });
  }
}

function resetImportPipeline() {
  if (!els.importPipeline) {
    return;
  }

  els.importPipeline.hidden = true;
  els.importPipeline.dataset.motion = "hidden";
  els.importPipeline.dataset.state = "idle";
  els.importPipelineStatus.textContent = "AWAITING FILE";

  els.importPipelineStages.forEach((stage) => {
    stage.dataset.state = "pending";
    delete stage.dataset.outcome;
    delete stage.dataset.outcomeLabel;
    stage.removeAttribute("aria-current");
    const status = stage.querySelector(".import-stage-state");
    if (status) {
      status.textContent = "Pending";
    }
  });
}

function waitForNextPaint() {
  return new Promise((resolve) => window.requestAnimationFrame(() => resolve()));
}

async function waitForMinimumImportPipelineTime(startedAt) {
  const remaining = IMPORT_PIPELINE_MIN_ACTIVE_MS - (performance.now() - startedAt);
  if (remaining > 0) {
    await new Promise((resolve) => window.setTimeout(resolve, remaining));
  }
}

async function waitForMinimumImportPipelineStageTime() {
  const elapsed = performance.now() - importPipelineStageStartedAt;
  const remaining = IMPORT_PIPELINE_MIN_STAGE_MS - elapsed;
  if (remaining > 0) {
    await new Promise((resolve) => window.setTimeout(resolve, remaining));
  }
}

function setImportPipelineStage(activeKey, message) {
  if (!els.importPipeline) {
    return;
  }

  const activeIndex = IMPORT_PIPELINE_ORDER.indexOf(activeKey);
  if (activeIndex < 0) {
    return;
  }

  importPipelineStageStartedAt = performance.now();
  updateImportPipelineVisibility();
  els.importPipeline.dataset.state = "processing";
  els.importPipelineStatus.textContent = message;

  els.importPipelineStages.forEach((stage, index) => {
    const status = stage.querySelector(".import-stage-state");
    stage.removeAttribute("aria-current");

    if (index < activeIndex) {
      const outcome = stage.dataset.outcome === "warning" ? "warning" : "complete";
      stage.dataset.state = outcome;
      if (status) {
        status.textContent = stage.dataset.outcomeLabel || "Done";
      }
    } else if (index === activeIndex) {
      stage.dataset.state = "active";
      stage.setAttribute("aria-current", "step");
      if (status) {
        status.textContent = "Running";
      }
    } else {
      stage.dataset.state = "pending";
      if (status) {
        status.textContent = "Pending";
      }
    }
  });
}

function markImportPipelineWarning(stageKey, label) {
  const stage = els.importPipelineStages.find(
    (item) => item.dataset.importStage === stageKey,
  );
  if (!stage) {
    return;
  }

  stage.dataset.outcome = "warning";
  stage.dataset.outcomeLabel = label;
  stage.dataset.state = "warning";
  const status = stage.querySelector(".import-stage-state");
  if (status) {
    status.textContent = label;
  }
}

function completeImportPipeline() {
  if (!els.importPipeline) {
    return;
  }

  let hasWarning = false;
  els.importPipeline.dataset.state = "complete";

  els.importPipelineStages.forEach((stage) => {
    const warning = stage.dataset.outcome === "warning";
    hasWarning ||= warning;
    stage.dataset.state = warning ? "warning" : "complete";
    stage.removeAttribute("aria-current");
    const status = stage.querySelector(".import-stage-state");
    if (status) {
      status.textContent = stage.dataset.outcomeLabel || "Done";
    }
  });

  els.importPipelineStatus.textContent = hasWarning
    ? "COMPLETE · HASH UNAVAILABLE"
    : "COMPLETE · ARTIFACT READY";
  els.importPipeline.dataset.state = hasWarning ? "complete-warning" : "complete";
}

function failImportPipeline(failedKey) {
  if (!els.importPipeline) {
    return;
  }

  const failedIndex = IMPORT_PIPELINE_ORDER.indexOf(failedKey);
  updateImportPipelineVisibility();
  els.importPipeline.dataset.state = "error";

  els.importPipelineStages.forEach((stage, index) => {
    const status = stage.querySelector(".import-stage-state");
    stage.removeAttribute("aria-current");

    if (index < failedIndex) {
      const warning = stage.dataset.outcome === "warning";
      stage.dataset.state = warning ? "warning" : "complete";
      if (status) {
        status.textContent = stage.dataset.outcomeLabel || "Done";
      }
    } else if (index === failedIndex) {
      stage.dataset.state = "error";
      if (status) {
        status.textContent = "Failed";
      }
    } else {
      stage.dataset.state = "pending";
      if (status) {
        status.textContent = "Not run";
      }
    }
  });

  els.importPipelineStatus.textContent = "PROCESS HALTED · REVIEW STATUS";
}

/* ---------- Navigation & Drawer Controls ---------- */

function closeMobileSidebar() {
  els.sidebar.classList.remove("is-open");
  els.sidebarBackdrop.hidden = true;
  els.sidebarToggle.setAttribute("aria-expanded", "false");
}

function openMobileSidebar() {
  els.sidebar.classList.add("is-open");
  els.sidebarBackdrop.hidden = false;
  els.sidebarToggle.setAttribute("aria-expanded", "true");
  els.sidebarClose.focus();
}

function switchView(viewName) {
  const isCloudModeActive = document.body.classList.contains("v1-cloud-active");
  if (isCloudModeActive) {
    if (viewName === "services") viewName = "hosts";
    if (viewName === "evidence") viewName = "surface";
  }
  if (!VIEW_TITLES[viewName]) {
    return;
  }

  state.activeView = viewName;
  updateImportPipelineVisibility();
  els.viewHeading.textContent = VIEW_TITLES[viewName];

  els.navItems.forEach((button) => {
    const isActive = button.dataset.view === viewName;
    button.classList.toggle("is-active", isActive);
    if (isActive) {
      button.setAttribute("aria-current", "page");
    } else {
      button.removeAttribute("aria-current");
    }
  });

  const isCloudWorkspace = document.body.classList.contains("v1-cloud-active");
  const hasArtifact = Boolean(state.loadedArtifact);
  const canShowWorkspace = hasArtifact || isCloudWorkspace;
  const needsArtifact = !canShowWorkspace &&
    viewName !== "overview" &&
    viewName !== "settings";

  const guidance = {
    surface: "Review passive service observations and their supporting scan evidence.",
    hosts: "Search hosts, addresses, hostnames, port states and recorded service details.",
    services: "Inspect observed service endpoints, ports, protocols and product versions.",
    graph: "Explore host, address and service relationships recorded in the artifact.",
    evidence: "Review import provenance, validation results and recorded evidence.",
    reports: "Generate a report using information from the loaded scan artifact.",
  };

  els.emptyState.hidden = canShowWorkspace || viewName !== "overview";
  els.noArtifactNotice.hidden = !needsArtifact;

  if (needsArtifact) {
    els.noArtifactTitle.textContent =
      `Load a scan to open ${VIEW_TITLES[viewName]}.`;

    const moduleGuidance = guidance[viewName] ||
      "Load a scan artifact to inspect this module.";

    els.noArtifactDescription.textContent =
      `${moduleGuidance} Import an authorized Nmap scan JSON or RECONMIND summary JSON, or return to Overview to load a saved scan.`;
  }

  els.historyPanel.hidden = viewName !== "overview";

  // Settings remains accessible without a scan. All data views require one.
  els.dashboard.hidden = !canShowWorkspace && viewName !== "settings";

  if (hasArtifact && viewName === "overview") {
    renderCharts(state.loadedArtifact);
  }

  els.viewPanels.forEach((panel) => {
    const panelView = panel.dataset.viewPanel;

    if (panelView === "settings") {
      panel.hidden = viewName !== "settings";
    } else {
      panel.hidden = !canShowWorkspace || panelView !== viewName;
    }
  });

  renderActiveView(viewName);
  closeMobileSidebar();
}

function openHostDrawer(hostIndex, triggerElement = null) {
  if (!state.loadedArtifact) {
    return;
  }
  const host = state.loadedArtifact.hosts.find((item) => item.index === hostIndex);
  if (!host) {
    return;
  }

  state.drawerReturnFocus = triggerElement || document.activeElement;
  els.drawerHostTitle.textContent = host.identity;
  els.drawerBody.replaceChildren();

  // Section 1: Identities & Status
  const identitySection = document.createElement("section");
  identitySection.className = "drawer-section";
  appendText(identitySection, "h3", "", "Host identity & status");

  const dl = document.createElement("dl");
  dl.className = "kv-list";
  const pairs = [
    ["Status", host.status.toUpperCase()],
    ["Addresses", host.addresses.length ? host.addresses.join(", ") : "None recorded"],
    ["Hostnames", host.hostnames.length ? host.hostnames.join(", ") : "None recorded"],
    [
      "MAC addresses",
      host.macAddresses.length
        ? host.macAddresses.map((m) => (m.vendor ? `${m.address} (${m.vendor})` : m.address)).join(", ")
        : "None recorded",
    ],
  ];
  pairs.forEach(([label, val]) => {
    const wrap = document.createElement("div");
    appendText(wrap, "dt", "", label);
    appendText(wrap, "dd", "mono", val);
    dl.append(wrap);
  });
  identitySection.append(dl);
  els.drawerBody.append(identitySection);

  // Section 2: Port Observations
  const portsSection = document.createElement("section");
  portsSection.className = "drawer-section";
  appendText(portsSection, "h3", "", `Recorded ports (${host.allPorts.length})`);

  if (!host.allPorts.length) {
    appendText(portsSection, "p", "muted-copy", "No port observations recorded for this host.");
  } else {
    const tableWrap = document.createElement("div");
    tableWrap.className = "table-scroll";
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hRow = document.createElement("tr");
    ["Port", "Proto", "State", "Service", "Product / Version", "Reason"].forEach((col) =>
      appendText(hRow, "th", "", col),
    );
    thead.append(hRow);
    table.append(thead);

    const tbody = document.createElement("tbody");
    host.allPorts.forEach((port) => {
      const tr = document.createElement("tr");
      appendText(tr, "td", "port-cell", port.port === null ? "unknown" : String(port.port));
      appendText(tr, "td", "", port.protocol);
      const stateTd = document.createElement("td");
      appendText(stateTd, "span", `status-badge status-${port.state === "open" ? "open" : "closed"}`, port.state);
      tr.append(stateTd);
      appendText(tr, "td", "", port.name);
      const detail = [port.product, port.version, port.extraInfo].filter(Boolean).join(" ") || "-";
      appendText(tr, "td", "", detail);
      appendText(tr, "td", "", port.reason || "-");
      tbody.append(tr);
    });
    table.append(tbody);
    tableWrap.append(table);
    portsSection.append(tableWrap);
  }
  els.drawerBody.append(portsSection);

  // Section 3: Matching Passive Observations
  const hostFindings = state.loadedArtifact.findings
    .map((finding) => ({
      ...finding,
      matchingEvidence: finding.evidence.filter((ev) => ev.hostIndex === host.index),
    }))
    .filter((finding) => finding.matchingEvidence.length > 0);

  const notesSection = document.createElement("section");
  notesSection.className = "drawer-section";
  appendText(notesSection, "h3", "", `Passive surface observations (${hostFindings.length})`);
  if (!hostFindings.length) {
    appendText(notesSection, "p", "muted-copy", "No passive surface rule prompts matched this host.");
  } else {
    hostFindings.forEach((item) => {
      const box = document.createElement("div");
      box.className = "validation-item";
      const top = document.createElement("div");
      top.className = "validation-item-top";
      appendText(top, "strong", "", item.title);
      appendText(top, "span", `status-badge status-${item.priority}`, item.priority);
      box.append(top);
      appendText(box, "p", "", item.observation);
      notesSection.append(box);
    });
  }
  els.drawerBody.append(notesSection);

  els.drawerBackdrop.hidden = false;
  els.hostDrawer.hidden = false;
  els.drawerClose.focus();
}

function closeHostDrawer() {
  if (els.hostDrawer.hidden) {
    return;
  }
  els.hostDrawer.hidden = true;
  els.drawerBackdrop.hidden = true;
  if (state.drawerReturnFocus && typeof state.drawerReturnFocus.focus === "function") {
    state.drawerReturnFocus.focus();
  }
  state.drawerReturnFocus = null;
}

/* ---------- Rendering: Overview & Charts ---------- */

function renderMetrics(artifact) {
  const { metrics } = artifact;
  els.hostTotal.textContent = String(metrics.totalHosts);
  els.hostTotalSub.textContent =
    artifact.metadata.hosts_total !== undefined && artifact.metadata.hosts_total !== ""
      ? `Scan total reported: ${artifact.metadata.hosts_total}`
      : "In loaded artifact";

  els.metricHostsUp.textContent = metrics.hostsUp === null ? "N/A" : String(metrics.hostsUp);
  els.metricHostsUpSub.textContent = metrics.hostsUpSource;

  els.metricHostsDown.textContent = metrics.hostsDown === null ? "N/A" : String(metrics.hostsDown);
  els.metricHostsDownSub.textContent = metrics.hostsDownSource;

  els.metricObservedServices.textContent = String(metrics.openServiceCount);
  els.metricObservedServicesSub.textContent = `${metrics.uniqueServiceCount} unique service label(s)`;

  els.metricOpenPorts.textContent = String(metrics.openPortCount);
  els.metricOpenPortsSub.textContent = `${metrics.uniquePortCount} unique port/protocol pair(s)`;

  els.metricObservations.textContent = String(metrics.totalObservations);
  els.metricObservationsSub.textContent = `${metrics.totalHosts} host(s) · ${metrics.totalPortRecords} port record(s)`;

  els.navBadgeHosts.textContent = String(metrics.totalHosts);
  els.navBadgeHosts.hidden = false;
  els.navBadgeServices.textContent = String(metrics.openServiceCount);
  els.navBadgeServices.hidden = false;
  els.navBadgeSurface.textContent = String(artifact.findings.length);
  els.navBadgeSurface.hidden = false;
}

function renderBarChart(container, items, fillColor, activeValue, onSelect) {
  container.replaceChildren();
  if (!items.length) {
    appendText(container, "div", "chart-empty", "No matching observations in this artifact.");
    return;
  }

  const maxCount = Math.max(...items.map((item) => item.count), 1);
  const totalCount = items.reduce((sum, item) => sum + item.count, 0);
  const list = document.createElement("div");
  list.className = "chart-bars";

  items.slice(0, 8).forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "chart-bar-btn";
    const isSelected = Boolean(
      activeValue &&
        String(activeValue).toLowerCase() === String(item.filterValue).toLowerCase(),
    );
    if (isSelected) {
      button.classList.add("is-selected");
    }
    button.setAttribute("aria-pressed", String(isSelected));
    button.setAttribute("aria-label", `Filter hosts by ${item.label}: ${item.count} observation(s)`);

    appendText(button, "span", "chart-bar-label", item.label);

    const track = document.createElement("span");
    track.className = "chart-bar-track";
    const svg = createSvgElement("svg", {
      class: "chart-bar-svg",
      viewBox: "0 0 100 10",
      preserveAspectRatio: "none",
      "aria-hidden": "true",
    });
    const pct = Math.max(4, Math.round((item.count / maxCount) * 100));
    svg.append(
      createSvgElement("rect", {
        x: "0",
        y: "0",
        width: String(pct),
        height: "10",
        rx: "5",
        fill: fillColor,
      }),
    );
    track.append(svg);
    button.append(track);

    const share = totalCount > 0 ? Math.round((item.count / totalCount) * 100) : 0;
    appendText(button, "span", "chart-bar-value", `${item.count} (${share}%)`);

    button.addEventListener("click", () => onSelect(item));
    list.append(button);
  });

  container.append(list);
}

function renderStatusDonut(container, hosts) {
  container.replaceChildren();
  if (!hosts.length) {
    appendText(container, "div", "chart-empty", "No host records in this artifact.");
    return;
  }

  const counts = {
    up: hosts.filter((h) => h.status === "up").length,
    down: hosts.filter((h) => h.status === "down").length,
    unknown: hosts.filter((h) => h.status === "unknown").length,
  };

  const segments = [
    { key: "up", label: "Up", count: counts.up, color: "#c4f06b" },
    { key: "down", label: "Down", count: counts.down, color: "#fb7185" },
    { key: "unknown", label: "Unknown", count: counts.unknown, color: "#64748b" },
  ].filter((segment) => segment.count > 0);

  const svg = createSvgElement("svg", {
    viewBox: "0 0 140 140",
    width: "140",
    height: "140",
    role: "img",
    "aria-label": `Host status chart: ${counts.up} up, ${counts.down} down, ${counts.unknown} unknown`,
  });

  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  svg.append(
    createSvgElement("circle", {
      cx: "70",
      cy: "70",
      r: String(radius),
      fill: "none",
      stroke: "rgba(148,163,184,0.14)",
      "stroke-width": "14",
    }),
  );

  let offset = 0;
  segments.forEach((segment) => {
    const fraction = segment.count / hosts.length;
    const length = fraction * circumference;
    const circle = createSvgElement("circle", {
      cx: "70",
      cy: "70",
      r: String(radius),
      fill: "none",
      stroke: segment.color,
      "stroke-width": "14",
      "stroke-dasharray": `${length} ${circumference - length}`,
      "stroke-dashoffset": String(-offset),
      transform: "rotate(-90 70 70)",
    });
    svg.append(circle);
    offset += length;
  });

  const centerCount = createSvgElement("text", {
    x: "70",
    y: "68",
    "text-anchor": "middle",
    fill: "#eef3f8",
    "font-size": "24",
    "font-weight": "700",
  });
  centerCount.textContent = String(hosts.length);
  svg.append(centerCount);

  const centerSub = createSvgElement("text", {
    x: "70",
    y: "86",
    "text-anchor": "middle",
    fill: "#8492a6",
    "font-size": "10",
    "font-weight": "600",
  });
  centerSub.textContent = hosts.length === 1 ? "HOST" : "HOSTS";
  svg.append(centerSub);

  container.append(svg);

  const legend = document.createElement("div");
  legend.className = "donut-legend";
  segments.forEach((segment) => {
    const pct = Math.round((segment.count / hosts.length) * 100);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "donut-legend-item";
    const isSelected = els.statusFilter.value === segment.key;
    if (isSelected) {
      btn.classList.add("is-selected");
    }
    btn.setAttribute("aria-pressed", String(isSelected));
    btn.setAttribute("aria-label", `Filter hosts by status ${segment.label}`);

    const left = document.createElement("span");
    left.className = "donut-legend-left";
    const dot = createSvgElement("svg", { width: "10", height: "10", viewBox: "0 0 10 10", "aria-hidden": "true" });
    dot.append(createSvgElement("circle", { cx: "5", cy: "5", r: "5", fill: segment.color }));
    left.append(dot);
    appendText(left, "span", "", segment.label);

    btn.append(left);
    appendText(btn, "span", "donut-legend-count", `${segment.count} (${pct}%)`);
    btn.addEventListener("click", () => {
      els.statusFilter.value = segment.key;
      renderResults();
      switchView("hosts");
      showToast(`Filtered Host Inventory by status: ${segment.label}`, "info");
    });
    legend.append(btn);
  });

  container.append(legend);
}

function renderCharts(artifact) {
  const serviceCounts = new Map();
  const portCounts = new Map();
  const protocolCounts = new Map();

  artifact.hosts.forEach((host) => {
    host.services.forEach((service) => {
      const svcKey = service.name || "unknown";
      serviceCounts.set(svcKey, (serviceCounts.get(svcKey) || 0) + 1);

      if (service.port !== null) {
        const portKey = String(service.port);
        const existing = portCounts.get(portKey) || { port: service.port, count: 0 };
        existing.count += 1;
        portCounts.set(portKey, existing);
      }

      const protoKey = (service.protocol || "unknown").toUpperCase();
      protocolCounts.set(protoKey, (protocolCounts.get(protoKey) || 0) + 1);
    });
  });

  const serviceItems = Array.from(serviceCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([name, count]) => ({ label: name, count, filterValue: name }));

  const portItems = Array.from(portCounts.entries())
    .sort((a, b) => b[1].count - a[1].count || a[1].port - b[1].port)
    .map(([, info]) => ({
      label: String(info.port),
      count: info.count,
      filterValue: String(info.port),
    }));

  const protocolItems = Array.from(protocolCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([label, count]) => ({ label, count, filterValue: label.toLowerCase() }));

  renderBarChart(els.chartServices, serviceItems, "#c4f06b", els.serviceFilter.value, (item) => {
    els.serviceFilter.value = item.filterValue;
    renderResults();
    switchView("hosts");
    showToast(`Filtered Host Inventory by service: ${item.label}`, "info");
  });

  renderBarChart(els.chartPorts, portItems, "#22d3ee", els.portFilter.value, (item) => {
    els.portFilter.value = item.filterValue;
    renderResults();
    switchView("hosts");
    showToast(`Filtered Host Inventory by port: ${item.filterValue}`, "info");
  });

  renderStatusDonut(els.chartStatus, artifact.hosts);

  renderBarChart(els.chartProtocols, protocolItems, "#a855f7", els.protocolFilter.value, (item) => {
    els.protocolFilter.value = item.filterValue;
    renderResults();
    switchView("hosts");
    showToast(`Filtered Host Inventory by protocol: ${item.label}`, "info");
  });
}

function renderMetadata(metadata) {
  els.metadataList.replaceChildren();
  const entries = Object.entries(metadata).sort(([left], [right]) => left.localeCompare(right));
  let rendered = 0;

  for (const [key, value] of entries) {
    if (value === null || value === undefined || String(value).trim() === "") {
      continue;
    }
    rendered += 1;
    const item = document.createElement("div");
    const label = METADATA_LABELS[key] || key.replaceAll("_", " ");
    appendText(item, "dt", "", label);

    const dd = document.createElement("dd");
    const formatted = formatMetadataDisplay(key, value);
    appendText(dd, "span", key === "args" ? "mono" : "", formatted.primary);
    if (formatted.secondary) {
      appendText(dd, "span", "meta-sub", formatted.secondary);
    }
    item.append(dd);
    els.metadataList.append(item);
  }

  if (rendered === 0) {
    appendText(els.metadataList, "p", "muted-copy", "No scan metadata fields were included in this artifact.");
  }
}

/* ---------- Rendering: Attack Surface View ---------- */

function renderSurfaceView(artifact) {
  els.surfaceSummary.replaceChildren();
  els.surfaceFindings.replaceChildren();

  const uniqueHostsAffected = new Set();
  let totalRuleEvidence = 0;
  artifact.findings.forEach((finding) => {
    finding.evidence.forEach((item) => {
      totalRuleEvidence += 1;
      uniqueHostsAffected.add(item.hostIndex);
    });
  });

  const summaryCards = [
    { label: "Rule prompts matched", value: String(artifact.findings.length), dot: "dot-purple" },
    { label: "Service evidence records", value: String(totalRuleEvidence), dot: "dot-cyan" },
    { label: "Hosts referenced", value: String(uniqueHostsAffected.size), dot: "dot-lime" },
  ];

  summaryCards.forEach((cardData) => {
    const card = document.createElement("article");
    card.className = "metric-card";
    const head = document.createElement("div");
    head.className = "metric-header";
    appendText(head, "span", "metric-label", cardData.label);
    appendText(head, "span", `metric-accent-dot ${cardData.dot}`, "");
    card.append(head);
    appendText(card, "strong", "", cardData.value);
    els.surfaceSummary.append(card);
  });

  if (!artifact.findings.length) {
    const empty = document.createElement("div");
    empty.className = "glass-card panel-padded";
    appendText(
      empty,
      "p",
      "muted-copy",
      "No passive surface rules matched the observed services in this artifact (checked: ftp, telnet, ssh, rdp, vnc, http).",
    );
    els.surfaceFindings.append(empty);
    return;
  }

  artifact.findings.forEach((finding) => {
    const card = document.createElement("article");
    card.className = "finding-card";

    const header = document.createElement("div");
    header.className = "finding-header";
    const titleWrap = document.createElement("div");
    appendText(titleWrap, "h3", "", finding.title);
    appendText(titleWrap, "span", "finding-rule-id", `Rule: ${finding.ruleId}`);
    header.append(titleWrap);
    appendText(
      header,
      "span",
      `status-badge status-${finding.priority} finding-priority-badge`,
      `Rule priority: ${finding.priority}`,
    );
    card.append(header);

    appendText(card, "p", "finding-observation", finding.observation);

    const evidenceHeading = document.createElement("div");
    evidenceHeading.className = "finding-evidence-heading";
    appendText(
      evidenceHeading,
      "span",
      "evidence-chip evidence-chip--observed",
      "Observed service evidence",
    );
    card.append(evidenceHeading);

    const tableWrap = document.createElement("div");
    tableWrap.className = "table-scroll";
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hRow = document.createElement("tr");
    ["Host", "Port", "Protocol", "Service", "Product", "Version", "Action"].forEach((col) =>
      appendText(hRow, "th", "", col),
    );
    thead.append(hRow);
    table.append(thead);

    const tbody = document.createElement("tbody");
    finding.evidence.forEach((ev) => {
      const tr = document.createElement("tr");
      appendText(tr, "td", "mono", ev.hostIdentity);
      appendText(tr, "td", "port-cell", ev.port === null ? "-" : String(ev.port));
      const protoTd = document.createElement("td");
      appendText(protoTd, "span", "proto-pill", ev.protocol);
      tr.append(protoTd);
      appendText(tr, "td", "", ev.name);
      appendText(tr, "td", "", ev.product || "-");
      appendText(tr, "td", "", ev.version || "-");

      const actionTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-xs";
      btn.textContent = "Inspect host";
      btn.addEventListener("click", (event) => openHostDrawer(ev.hostIndex, event.currentTarget));
      actionTd.append(btn);
      tr.append(actionTd);

      tbody.append(tr);
    });
    table.append(tbody);
    tableWrap.append(table);
    card.append(tableWrap);
    els.surfaceFindings.append(card);
  });
}

/* ---------- Rendering: Host Inventory ---------- */

function populateProtocolOptions(artifact) {
  const protocols = new Set();
  artifact.hosts.forEach((host) => {
    host.services.forEach((service) => {
      if (service.protocol) {
        protocols.add(service.protocol.toLowerCase());
      }
    });
  });

  const sorted = Array.from(protocols).sort((a, b) => a.localeCompare(b));
  [els.protocolFilter, els.servicesProtocolFilter].forEach((select) => {
    const previous = select.value;
    select.replaceChildren();
    const defaultOpt = document.createElement("option");
    defaultOpt.value = "";
    defaultOpt.textContent = select === els.protocolFilter ? "All protocols" : "All";
    select.append(defaultOpt);

    sorted.forEach((proto) => {
      const opt = document.createElement("option");
      opt.value = proto;
      opt.textContent = proto.toUpperCase();
      select.append(opt);
    });

    if (sorted.includes(previous)) {
      select.value = previous;
    }
  });
}

function currentFilters() {
  return {
    host: els.hostFilter.value.trim().toLocaleLowerCase(),
    port: els.portFilter.value.trim(),
    service: els.serviceFilter.value.trim().toLocaleLowerCase(),
    status: els.statusFilter.value,
    protocol: els.protocolFilter.value.toLowerCase(),
    sort: els.hostSort.value,
  };
}

function filterHosts() {
  if (!state.loadedArtifact) {
    return [];
  }
  const filters = currentFilters();

  const filtered = state.loadedArtifact.hosts
    .map((host) => {
      const macValues = host.macAddresses.flatMap((mac) => [mac.address, mac.vendor].filter(Boolean));
      const hostMatches =
        !filters.host ||
        [...host.addresses, ...host.hostnames, ...macValues].some((value) =>
          value.toLocaleLowerCase().includes(filters.host),
        );

      const statusMatches = !filters.status || host.status === filters.status;

      const services = host.services.filter((service) => {
        const portMatches = !filters.port || String(service.port) === filters.port;
        const serviceMatches =
          !filters.service ||
          service.name.toLocaleLowerCase().includes(filters.service) ||
          service.product.toLocaleLowerCase().includes(filters.service) ||
          service.version.toLocaleLowerCase().includes(filters.service);
        const protocolMatches = !filters.protocol || service.protocol.toLowerCase() === filters.protocol;
        return portMatches && serviceMatches && protocolMatches;
      });

      const serviceFilterActive = Boolean(filters.port || filters.service || filters.protocol);
      return {
        ...host,
        services: serviceFilterActive ? services : host.services,
        matches: hostMatches && statusMatches && (!serviceFilterActive || services.length > 0),
      };
    })
    .filter((host) => host.matches);

  filtered.sort((left, right) => {
    switch (filters.sort) {
      case "ports-desc":
        return right.services.length - left.services.length || compareIpOrText(left.identity, right.identity);
      case "ports-asc":
        return left.services.length - right.services.length || compareIpOrText(left.identity, right.identity);
      case "hostname-asc": {
        const leftName = left.hostnames[0] || left.identity;
        const rightName = right.hostnames[0] || right.identity;
        return leftName.localeCompare(rightName, undefined, { sensitivity: "base" });
      }
      case "status":
        return left.status.localeCompare(right.status) || compareIpOrText(left.identity, right.identity);
      case "ip-asc":
      default:
        return compareIpOrText(left.identity, right.identity);
    }
  });

  return filtered;
}

function renderActiveFilterChips(filters) {
  els.activeFilterChips.replaceChildren();
  const chips = [
    { key: "host", label: `Host: ${filters.host}`, clear: () => { els.hostFilter.value = ""; } },
    { key: "port", label: `Port: ${filters.port}`, clear: () => { els.portFilter.value = ""; } },
    { key: "service", label: `Service: ${filters.service}`, clear: () => { els.serviceFilter.value = ""; } },
    { key: "status", label: `Status: ${filters.status}`, clear: () => { els.statusFilter.value = ""; } },
    { key: "protocol", label: `Protocol: ${filters.protocol.toUpperCase()}`, clear: () => { els.protocolFilter.value = ""; } },
  ].filter((chip) => Boolean(filters[chip.key]));

  els.activeFilterChips.hidden = chips.length === 0;
  chips.forEach((chip) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "filter-chip";
    button.textContent = `${chip.label} ×`;
    button.setAttribute("aria-label", `Remove filter ${chip.label}`);
    button.addEventListener("click", () => {
      chip.clear();
      renderResults();
    });
    els.activeFilterChips.append(button);
  });
}

function renderHost(host, index) {
  const card = document.createElement("article");
  card.className = "host-card";

  const heading = document.createElement("div");
  heading.className = "host-heading";

  const headingMain = document.createElement("div");
  headingMain.className = "host-heading-main";
  appendText(
    headingMain,
    "h3",
    "",
    host.addresses.join(", ") || host.hostnames[0] || `Host ${index + 1}`,
  );
  appendText(headingMain, "span", `status-badge status-${host.status}`, host.status);
  heading.append(headingMain);

  const actions = document.createElement("div");
  actions.className = "host-heading-actions";

  const toggleBtn = document.createElement("button");
  toggleBtn.type = "button";
  toggleBtn.className = "btn btn-ghost btn-xs";
  toggleBtn.setAttribute("aria-expanded", "true");
  toggleBtn.textContent = "Collapse";

  const detailBtn = document.createElement("button");
  detailBtn.type = "button";
  detailBtn.className = "btn btn-secondary btn-xs";
  detailBtn.textContent = "Inspect host";
  detailBtn.addEventListener("click", (event) => openHostDrawer(host.index, event.currentTarget));

  actions.append(toggleBtn, detailBtn);
  heading.append(actions);
  card.append(heading);

  const identities = [];
  if (host.hostnames.length) {
    identities.push(`Hostnames: ${host.hostnames.join(", ")}`);
  }
  if (host.macAddresses.length) {
    identities.push(
      `MAC: ${host.macAddresses
        .map((mac) => (mac.vendor ? `${mac.address} (${mac.vendor})` : mac.address))
        .join(", ")}`,
    );
  }
  if (identities.length) {
    const identityList = document.createElement("div");
    identityList.className = "host-identities";
    identities.forEach((identity) => appendText(identityList, "span", "", identity));
    card.append(identityList);
  }

  if (host.services.length) {
    const pills = document.createElement("div");
    pills.className = "host-summary-pills";
    host.services.slice(0, 12).forEach((service) => {
      const portLabel = service.port === null ? "unknown" : String(service.port);
      appendText(pills, "span", "port-pill", `${portLabel}/${service.protocol} ${service.name}`);
    });
    if (host.services.length > 12) {
      appendText(pills, "span", "port-pill", `+${host.services.length - 12} more`);
    }
    card.append(pills);
  }

  const bodyWrap = document.createElement("div");
  bodyWrap.className = "host-table-wrap";

  if (!host.services.length) {
    appendText(bodyWrap, "p", "empty-results", "No matching open services.");
  } else {
    const table = document.createElement("table");
    const header = document.createElement("thead");
    const headerRow = document.createElement("tr");
    ["Port", "Protocol", "Service", "Product", "Version"].forEach((label) =>
      appendText(headerRow, "th", "", label),
    );
    header.append(headerRow);
    table.append(header);

    const body = document.createElement("tbody");
    host.services.forEach((service) => {
      const row = document.createElement("tr");
      appendText(row, "td", "port-cell", service.port === null ? "unknown" : String(service.port));
      const protoTd = document.createElement("td");
      appendText(protoTd, "span", "proto-pill", service.protocol);
      row.append(protoTd);
      appendText(row, "td", "", service.name);
      appendText(row, "td", "", service.product || "-");
      appendText(row, "td", "", service.version || "-");
      body.append(row);
    });
    table.append(body);
    bodyWrap.append(table);
  }

  toggleBtn.addEventListener("click", () => {
    const expanded = toggleBtn.getAttribute("aria-expanded") === "true";
    toggleBtn.setAttribute("aria-expanded", String(!expanded));
    toggleBtn.textContent = expanded ? "Expand" : "Collapse";
    bodyWrap.hidden = expanded;
  });

  card.append(bodyWrap);
  return card;
}


function renderHostPagination(total, visible) {
  if (visible >= total) {
    return;
  }

  const pagination = document.createElement("div");
  pagination.className = "render-pagination";
  pagination.setAttribute("aria-label", "Host list pagination");

  const status = document.createElement("p");
  status.className = "render-pagination-note";
  status.setAttribute("role", "status");
  status.textContent = `Showing ${visible.toLocaleString()} of ${total.toLocaleString()} matching hosts`;

  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-secondary btn-xs";
  button.textContent = `Show ${Math.min(HOST_CARD_BATCH_SIZE, total - visible).toLocaleString()} more hosts`;
  button.addEventListener("click", () => {
    hostVisibleLimit = Math.min(total, hostVisibleLimit + HOST_CARD_BATCH_SIZE);
    renderResults();
  });

  pagination.append(status, button);
  els.hostList.append(pagination);
}

function renderResults() {
  if (!state.loadedArtifact) {
    return;
  }
  const filters = currentFilters();
  const filterSignature = JSON.stringify(filters);
  if (filterSignature !== hostFilterSignature) {
    hostVisibleLimit = HOST_CARD_BATCH_SIZE;
    hostFilterSignature = filterSignature;
  }
  renderActiveFilterChips(filters);

  const hosts = filterHosts();
  const services = hosts.reduce((total, host) => total + host.services.length, 0);
  els.hostTotal.textContent = String(state.loadedArtifact.hosts.length);
  els.hostVisible.textContent = String(hosts.length);
  els.serviceTotal.textContent = String(services);
  els.filterStatus.textContent = `Showing ${Math.min(hosts.length, hostVisibleLimit)} of ${hosts.length} matching hosts (${services} open service observation${services === 1 ? "" : "s"})`;
  els.hostList.replaceChildren();
  const visibleHosts = hosts.slice(0, hostVisibleLimit);

  if (!hosts.length) {
    appendText(els.hostList, "p", "empty-results", "No hosts match these filters.");
  } else {
    visibleHosts.forEach((host, index) => els.hostList.append(renderHost(host, index)));
    renderHostPagination(hosts.length, visibleHosts.length);
  }

  renderCharts(state.loadedArtifact);
}

/* ---------- Rendering: Services Catalog View ---------- */


function renderServicesPagination(total, visible) {
  let pagination = document.getElementById("services-pagination");
  if (!pagination) {
    pagination = document.createElement("div");
    pagination.id = "services-pagination";
    els.servicesEmpty.before(pagination);
  }

  pagination.className = "render-pagination";
  pagination.replaceChildren();

  if (visible >= total) {
    pagination.hidden = true;
    return;
  }

  pagination.hidden = false;

  const status = document.createElement("p");
  status.className = "render-pagination-note";
  status.setAttribute("role", "status");
  status.textContent = `Showing ${visible.toLocaleString()} of ${total.toLocaleString()} matching endpoints`;

  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-secondary btn-xs";
  button.textContent = `Show ${Math.min(SERVICE_ROW_BATCH_SIZE, total - visible).toLocaleString()} more endpoints`;
  button.addEventListener("click", () => {
    servicesVisibleLimit = Math.min(total, servicesVisibleLimit + SERVICE_ROW_BATCH_SIZE);
    renderServicesView();
  });

  pagination.append(status, button);
}

function renderServicesView() {
  if (!state.loadedArtifact) {
    return;
  }
  const query = els.servicesSearch.value.trim().toLowerCase();
  const proto = els.servicesProtocolFilter.value.toLowerCase();
  const sortMode = els.servicesSort.value;
  const filterSignature = JSON.stringify([query, proto, sortMode]);
  if (filterSignature !== servicesFilterSignature) {
    servicesVisibleLimit = SERVICE_ROW_BATCH_SIZE;
    servicesFilterSignature = filterSignature;
  }

  const rows = [];
  state.loadedArtifact.hosts.forEach((host) => {
    host.services.forEach((service) => {
      rows.push({
        hostIndex: host.index,
        hostIdentity: host.identity,
        ...service,
      });
    });
  });

  const filtered = rows.filter((row) => {
    const matchesProto = !proto || row.protocol.toLowerCase() === proto;
    if (!matchesProto) {
      return false;
    }
    if (!query) {
      return true;
    }
    const haystack = [
      row.hostIdentity,
      row.port === null ? "" : String(row.port),
      row.protocol,
      row.name,
      row.product,
      row.version,
      row.reason,
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });

  filtered.sort((a, b) => {
    switch (sortMode) {
      case "port-desc":
        return (b.port ?? -1) - (a.port ?? -1) || a.name.localeCompare(b.name);
      case "service-asc":
        return a.name.localeCompare(b.name) || (a.port ?? 0) - (b.port ?? 0);
      case "host-asc":
        return compareIpOrText(a.hostIdentity, b.hostIdentity) || (a.port ?? 0) - (b.port ?? 0);
      case "port-asc":
      default:
        return (a.port ?? 999999) - (b.port ?? 999999) || a.name.localeCompare(b.name);
    }
  });

  els.servicesCountLabel.textContent = `${filtered.length} endpoint${filtered.length === 1 ? "" : "s"}`;
  els.servicesTableBody.replaceChildren();
  els.servicesEmpty.hidden = filtered.length > 0;

  const visibleRows = filtered.slice(0, servicesVisibleLimit);
  renderServicesPagination(filtered.length, visibleRows.length);
  visibleRows.forEach((row) => {
    const tr = document.createElement("tr");
    tr.setAttribute("role", "row");
    const hostCell = appendText(tr, "td", "mono", row.hostIdentity);
    hostCell.dataset.label = "Host";
    hostCell.setAttribute("role", "cell");
    const portCell = appendText(
      tr,
      "td",
      "port-cell",
      row.port === null ? "unknown" : String(row.port),
    );
    portCell.dataset.label = "Port";
    portCell.setAttribute("role", "cell");
    const protoTd = document.createElement("td");
    protoTd.dataset.label = "Protocol";
    protoTd.setAttribute("role", "cell");
    appendText(protoTd, "span", "proto-pill", row.protocol);
    tr.append(protoTd);
    const serviceCell = appendText(tr, "td", "", row.name);
    serviceCell.dataset.label = "Service";
    serviceCell.setAttribute("role", "cell");
    const productCell = appendText(tr, "td", "", row.product || "-");
    productCell.dataset.label = "Product";
    productCell.setAttribute("role", "cell");
    const versionCell = appendText(tr, "td", "", row.version || "-");
    versionCell.dataset.label = "Version";
    versionCell.setAttribute("role", "cell");
    const reasonCell = appendText(tr, "td", "", row.reason || "-");
    reasonCell.dataset.label = "Reason";
    reasonCell.setAttribute("role", "cell");

    const actionTd = document.createElement("td");
    actionTd.dataset.label = "Action";
    actionTd.setAttribute("role", "cell");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-secondary btn-xs";
    btn.textContent = "Host";
    btn.addEventListener("click", (event) => openHostDrawer(row.hostIndex, event.currentTarget));
    actionTd.append(btn);
    tr.append(actionTd);

    els.servicesTableBody.append(tr);
  });
}

/* ---------- Rendering: Network Graph View ---------- */

function populateGraphHostFilter(artifact) {
  const prev = els.graphHostFilter.value;
  els.graphHostFilter.replaceChildren();
  const allOpt = document.createElement("option");
  allOpt.value = "";
  allOpt.textContent = "All hosts";
  els.graphHostFilter.append(allOpt);

  artifact.hosts.forEach((host) => {
    const opt = document.createElement("option");
    opt.value = String(host.index);
    opt.textContent = host.identity;
    els.graphHostFilter.append(opt);
  });

  if (prev && artifact.hosts.some((h) => String(h.index) === prev)) {
    els.graphHostFilter.value = prev;
  }
}

function buildGraphModel(artifact) {
  const focusHostIndex = els.graphHostFilter.value ? Number(els.graphHostFilter.value) : null;
  const showAddresses = els.graphShowAddresses.checked;
  const showServices = els.graphShowServices.checked;

  if (
    graphModelCache &&
    graphModelCache.artifact === artifact &&
    graphModelCache.focusHostIndex === focusHostIndex &&
    graphModelCache.showAddresses === showAddresses &&
    graphModelCache.showServices === showServices
  ) {
    return graphModelCache.model;
  }

  const hosts = focusHostIndex === null
    ? artifact.hosts
    : artifact.hosts.filter((h) => h.index === focusHostIndex);

  const nodes = new Map();
  const edges = [];

  hosts.forEach((host) => {
    const hostId = `host-${host.index}`;
    nodes.set(hostId, {
      id: hostId,
      type: "host",
      label: host.identity,
      hostIndex: host.index,
      properties: {
        status: host.status,
        hostnames: host.hostnames.join(", ") || "none",
        open_services: String(host.services.length),
      },
    });

    if (showAddresses) {
      host.rawAddresses.forEach((addr, addrIdx) => {
        const addrKey = `addr-${addr.type}-${addr.address}`;
        if (!nodes.has(addrKey)) {
          nodes.set(addrKey, {
            id: addrKey,
            type: "address",
            label: addr.address,
            hostIndex: host.index,
            properties: {
              address_type: addr.type || "unknown",
              ...(addr.vendor ? { vendor: addr.vendor } : {}),
            },
          });
        }
        edges.push({
          id: `edge-${hostId}-${addrKey}-${addrIdx}`,
          source: hostId,
          target: addrKey,
          relationship: "has_address",
        });
      });
    }

    if (showServices) {
      host.services.forEach((service, svcIdx) => {
        const portLabel = service.port === null ? "unknown" : String(service.port);
        const svcId = `svc-${host.index}-${svcIdx}-${portLabel}-${service.protocol}`;
        nodes.set(svcId, {
          id: svcId,
          type: "service",
          label: `${portLabel}/${service.protocol} ${service.name}`,
          hostIndex: host.index,
          properties: {
            port: portLabel,
            protocol: service.protocol,
            service: service.name,
            ...(service.product ? { product: service.product } : {}),
            ...(service.version ? { version: service.version } : {}),
          },
        });
        edges.push({
          id: `edge-${hostId}-${svcId}`,
          source: hostId,
          target: svcId,
          relationship: "observed_service",
        });
      });
    }
  });

  const nodeList = Array.from(nodes.values());
  const nodeById = new Map(nodeList.map((node) => [node.id, node]));
  const edgesByNodeId = new Map(nodeList.map((node) => [node.id, []]));

  edges.forEach((edge) => {
    edgesByNodeId.get(edge.source)?.push(edge);
    if (edge.target !== edge.source) {
      edgesByNodeId.get(edge.target)?.push(edge);
    }
  });

  const model = { nodes: nodeList, edges, nodeById, edgesByNodeId };
  graphModelCache = {
    artifact,
    focusHostIndex,
    showAddresses,
    showServices,
    model,
  };
  return model;
}

function renderGraphInspector(node, model) {
  els.graphInspectorBody.replaceChildren();
  if (!node) {
    graphInspectorNodeId = null;
    graphInspectorEdgeLimit = GRAPH_INSPECTOR_EDGE_BATCH_SIZE;
    appendText(
      els.graphInspectorBody,
      "p",
      "muted-copy",
      "Select any host, address, or service node in the graph to inspect its observed properties and connections.",
    );
    return;
  }

  if (graphInspectorNodeId !== node.id) {
    graphInspectorNodeId = node.id;
    graphInspectorEdgeLimit = GRAPH_INSPECTOR_EDGE_BATCH_SIZE;
  }

  const badgeClass = `graph-node-type graph-node-type--${node.type}`;
  const top = document.createElement("div");
  appendText(top, "span", badgeClass, node.type.toUpperCase());
  els.graphInspectorBody.append(top);

  const dl = document.createElement("dl");
  dl.className = "inspector-kv";
  const entries = [["Label", node.label], ...Object.entries(node.properties)];
  entries.forEach(([key, val]) => {
    const row = document.createElement("div");
    appendText(row, "dt", "", key.replaceAll("_", " "));
    appendText(row, "dd", "", String(val));
    dl.append(row);
  });
  els.graphInspectorBody.append(dl);

  const connected = model.edgesByNodeId.get(node.id) || [];
  const connHeading = document.createElement("strong");
  connHeading.textContent = `Connected relationships (${connected.length.toLocaleString()})`;
  els.graphInspectorBody.append(connHeading);

  const ul = document.createElement("ul");
  ul.className = "inspector-edge-list";
  connected.slice(0, graphInspectorEdgeLimit).forEach((edge) => {
    const otherId = edge.source === node.id ? edge.target : edge.source;
    const other = model.nodeById.get(otherId);
    appendText(ul, "li", "", `${edge.relationship} → ${other ? other.label : otherId}`);
  });
  els.graphInspectorBody.append(ul);

  if (connected.length > graphInspectorEdgeLimit) {
    const more = document.createElement("button");
    more.type = "button";
    more.className = "btn btn-secondary btn-xs graph-text-more";
    more.textContent = `Show next ${Math.min(GRAPH_INSPECTOR_EDGE_BATCH_SIZE, connected.length - graphInspectorEdgeLimit)} relationships`;
    more.addEventListener("click", () => {
      graphInspectorEdgeLimit = Math.min(
        connected.length,
        graphInspectorEdgeLimit + GRAPH_INSPECTOR_EDGE_BATCH_SIZE,
      );
      renderGraphInspector(node, model);
    });
    els.graphInspectorBody.append(more);
  }

  if (Number.isInteger(node.hostIndex)) {
    const inspectBtn = document.createElement("button");
    inspectBtn.type = "button";
    inspectBtn.className = "btn btn-secondary btn-sm";
    inspectBtn.textContent = "Open host inspector";
    inspectBtn.addEventListener("click", (event) => openHostDrawer(node.hostIndex, event.currentTarget));
    els.graphInspectorBody.append(inspectBtn);
  }
}

function renderGraphTextAlternative(model) {
  const container = els.graphTextAlternativeBody;
  container.replaceChildren();

  if (!model.nodes.length) {
    appendText(
      container,
      "p",
      "muted-copy",
      "No graph nodes or recorded relationships are available in this artifact.",
    );
    return;
  }

  const nodeSection = document.createElement("section");
  nodeSection.className = "graph-text-section";
  const visibleNodeCount = Math.min(graphTextNodeLimit, model.nodes.length);
  appendText(
    nodeSection,
    "h4",
    "",
    `Nodes (${visibleNodeCount.toLocaleString()} of ${model.nodes.length.toLocaleString()})`,
  );

  const nodeList = document.createElement("ul");
  nodeList.className = "graph-text-node-list";
  model.nodes.slice(0, visibleNodeCount).forEach((node) => {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "graph-text-node";
    button.dataset.graphNodeId = node.id;
    button.setAttribute("aria-pressed", String(state.selectedGraphNodeId === node.id));
    button.setAttribute("aria-label", `Select ${node.type} node ${node.label}`);
    appendText(button, "span", `graph-text-node-type graph-node-type--${node.type}`, node.type);
    appendText(button, "span", "graph-text-node-label", node.label);
    button.addEventListener("click", () => {
      const restoreListFocus = container.contains(document.activeElement);
      selectGraphNode(node, model);
      if (restoreListFocus) {
        container.querySelector(`button[data-graph-node-id="${CSS.escape(node.id)}"]`)?.focus();
      }
    });
    item.append(button);
    nodeList.append(item);
  });
  nodeSection.append(nodeList);

  if (model.nodes.length > visibleNodeCount) {
    const moreNodes = document.createElement("button");
    moreNodes.type = "button";
    moreNodes.className = "btn btn-secondary btn-xs graph-text-more";
    moreNodes.textContent = `Show next ${Math.min(GRAPH_TEXT_BATCH_SIZE, model.nodes.length - visibleNodeCount)} nodes`;
    moreNodes.addEventListener("click", () => {
      graphTextNodeLimit = Math.min(
        model.nodes.length,
        graphTextNodeLimit + GRAPH_TEXT_BATCH_SIZE,
      );
      renderGraphTextAlternative(model);
    });
    nodeSection.append(moreNodes);
  }
  container.append(nodeSection);

  const relationshipSection = document.createElement("section");
  relationshipSection.className = "graph-text-section";
  const visibleEdgeCount = Math.min(graphTextEdgeLimit, model.edges.length);
  appendText(
    relationshipSection,
    "h4",
    "",
    `Recorded relationships (${visibleEdgeCount.toLocaleString()} of ${model.edges.length.toLocaleString()})`,
  );

  if (!model.edges.length) {
    appendText(
      relationshipSection,
      "p",
      "muted-copy",
      "No address or service relationships are currently visible.",
    );
  } else {
    const relationshipList = document.createElement("ul");
    relationshipList.className = "graph-text-relationship-list";
    model.edges.slice(0, visibleEdgeCount).forEach((edge) => {
      const source = model.nodeById.get(edge.source);
      const target = model.nodeById.get(edge.target);
      const item = document.createElement("li");
      item.textContent =
        `${source ? source.label : edge.source} — ` +
        `${edge.relationship} → ${target ? target.label : edge.target}`;
      relationshipList.append(item);
    });
    relationshipSection.append(relationshipList);

    if (model.edges.length > visibleEdgeCount) {
      const moreEdges = document.createElement("button");
      moreEdges.type = "button";
      moreEdges.className = "btn btn-secondary btn-xs graph-text-more";
      moreEdges.textContent = `Show next ${Math.min(GRAPH_TEXT_BATCH_SIZE, model.edges.length - visibleEdgeCount)} relationships`;
      moreEdges.addEventListener("click", () => {
        graphTextEdgeLimit = Math.min(
          model.edges.length,
          graphTextEdgeLimit + GRAPH_TEXT_BATCH_SIZE,
        );
        renderGraphTextAlternative(model);
      });
      relationshipSection.append(moreEdges);
    }
  }
  container.append(relationshipSection);
}

function selectGraphNode(node, model) {
  state.selectedGraphNodeId = node.id;
  const nodeIndex = model.nodes.findIndex((item) => item.id === node.id);
  if (nodeIndex >= graphVisibleNodeLimit) {
    graphVisibleNodeLimit = Math.min(
      model.nodes.length,
      Math.ceil((nodeIndex + 1) / GRAPH_NODE_BATCH_SIZE) * GRAPH_NODE_BATCH_SIZE,
    );
    renderGraph();
    return;
  }

  els.networkGraphSvg.querySelectorAll(".graph-node").forEach((group) => {
    const selected = group.dataset.graphNodeId === node.id;
    group.classList.toggle("is-selected", selected);
    group.setAttribute("aria-pressed", String(selected));
    group.setAttribute(
      "aria-label",
      `${group.dataset.nodeType} node ${group.dataset.nodeLabel}${selected ? ", selected" : ""}`,
    );
  });

  els.networkGraphSvg.querySelectorAll(".graph-edge").forEach((edge) => {
    const highlighted =
      edge.dataset.sourceId === node.id || edge.dataset.targetId === node.id;
    edge.classList.toggle("is-highlighted", highlighted);
  });

  containerUpdateGraphTextSelection(node.id);
  renderGraphInspector(node, model);
}

function containerUpdateGraphTextSelection(nodeId) {
  els.graphTextAlternativeBody.querySelectorAll("button[data-graph-node-id]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.graphNodeId === nodeId));
  });
}

function renderGraph() {
  if (!state.loadedArtifact) {
    return;
  }

  const artifact = state.loadedArtifact;
  if (graphPaginationArtifact !== artifact) {
    graphPaginationArtifact = artifact;
    graphVisibleNodeLimit = 600;
    graphTextNodeLimit = GRAPH_TEXT_BATCH_SIZE;
    graphTextEdgeLimit = GRAPH_TEXT_BATCH_SIZE;
    graphInspectorNodeId = null;
    graphInspectorEdgeLimit = GRAPH_INSPECTOR_EDGE_BATCH_SIZE;
  }

  const svg = els.networkGraphSvg;
  svg.replaceChildren();
  const model = buildGraphModel(artifact);
  const animateGraphEntrance =
    graphAnimatedArtifact !== artifact &&
    model.nodes.length <= 120 &&
    model.edges.length <= 240;
  graphAnimatedArtifact = artifact;

  if (!model.nodes.length) {
    svg.setAttribute("viewBox", "0 0 800 420");
    const emptyText = createSvgElement("text", {
      x: "400",
      y: "210",
      "text-anchor": "middle",
      fill: "#8492a6",
      "font-size": "14",
    });
    emptyText.textContent = "No hosts or observed relationships available in this artifact.";
    svg.append(emptyText);
    els.graphRenderStatus.textContent = "No graph nodes or recorded relationships are available.";
    els.graphRenderMore.hidden = true;
    renderGraphInspector(null, model);
    if (els.graphTextAlternative.open) {
      renderGraphTextAlternative(model);
    }
    return;
  }

  const selectedId =
    state.selectedGraphNodeId && model.nodeById.has(state.selectedGraphNodeId)
      ? state.selectedGraphNodeId
      : model.nodes.find((node) => node.type === "host")?.id || model.nodes[0]?.id;
  state.selectedGraphNodeId = selectedId;

  if (selectedId) {
    const selectedIndex = model.nodes.findIndex((node) => node.id === selectedId);
    if (selectedIndex >= graphVisibleNodeLimit) {
      graphVisibleNodeLimit = Math.min(
        model.nodes.length,
        Math.ceil((selectedIndex + 1) / GRAPH_NODE_BATCH_SIZE) * GRAPH_NODE_BATCH_SIZE,
      );
    }
  }

  const visibleNodes = model.nodes.slice(0, graphVisibleNodeLimit);
  const visibleNodeIds = new Set(visibleNodes.map((node) => node.id));
  const addrNodes = visibleNodes.filter((node) => node.type === "address");
  const hostNodes = visibleNodes.filter((node) => node.type === "host");
  const svcNodes = visibleNodes.filter((node) => node.type === "service");

  const visibleEdgesById = new Map();
  visibleNodes.forEach((node) => {
    (model.edgesByNodeId.get(node.id) || []).forEach((edge) => {
      if (visibleNodeIds.has(edge.source) && visibleNodeIds.has(edge.target)) {
        visibleEdgesById.set(edge.id, edge);
      }
    });
  });
  const visibleEdges = Array.from(visibleEdgesById.values());

  const maxRows = Math.max(addrNodes.length, hostNodes.length, svcNodes.length, 1);
  const rowHeight = 68;
  const baseWidth = 920;
  const baseHeight = Math.max(420, maxRows * rowHeight + 80);
  const zoom = state.graphZoom;
  const vbWidth = baseWidth / zoom;
  const vbHeight = baseHeight / zoom;
  const vbX = (baseWidth - vbWidth) / 2;
  const vbY = (baseHeight - vbHeight) / 2;
  svg.setAttribute("viewBox", `${vbX} ${vbY} ${vbWidth} ${vbHeight}`);

  const positions = new Map();
  const layoutColumn = (list, x) => {
    const step = baseHeight / (list.length + 1);
    list.forEach((node, index) => {
      positions.set(node.id, { x, y: step * (index + 1) });
    });
  };
  layoutColumn(addrNodes, 175);
  layoutColumn(hostNodes, 460);
  layoutColumn(svcNodes, 745);

  const edgeLayer = createSvgElement("g");
  visibleEdges.forEach((edge, edgeIndex) => {
    const from = positions.get(edge.source);
    const to = positions.get(edge.target);
    if (!from || !to) {
      return;
    }
    const isHighlighted = edge.source === selectedId || edge.target === selectedId;
    const line = createSvgElement("line", {
      x1: String(from.x),
      y1: String(from.y),
      x2: String(to.x),
      y2: String(to.y),
      "data-source-id": edge.source,
      "data-target-id": edge.target,
      class: `${isHighlighted ? "graph-edge is-highlighted" : "graph-edge"}${
        animateGraphEntrance
          ? ` graph-edge--entering graph-delay-${Math.min(7, Math.floor((edgeIndex / Math.max(1, visibleEdges.length)) * 8))}`
          : ""
      }`,
    });
    edgeLayer.append(line);
  });
  svg.append(edgeLayer);

  const nodeColors = {
    host: { fill: "#0c1820", stroke: "#22d3ee", r: 19 },
    address: { fill: "#171f30", stroke: "#8492a6", r: 13 },
    service: { fill: "#1d142c", stroke: "#a855f7", r: 14 },
  };

  const nodeLayer = createSvgElement("g");
  visibleNodes.forEach((node, nodeIndex) => {
    const pos = positions.get(node.id);
    if (!pos) {
      return;
    }
    const style = nodeColors[node.type] || nodeColors.host;
    const isSelected = node.id === selectedId;
    const group = createSvgElement("g", {
      class: `graph-node graph-node--${node.type}${isSelected ? " is-selected" : ""}${
        animateGraphEntrance
          ? ` graph-node--entering graph-delay-${Math.min(7, Math.floor((nodeIndex / Math.max(1, visibleNodes.length)) * 8))}`
          : ""
      }`,
      "data-graph-node-id": node.id,
      "data-node-type": node.type,
      "data-node-label": node.label,
      tabindex: "0",
      role: "button",
      "aria-pressed": String(isSelected),
      "aria-label": `${node.type} node ${node.label}${isSelected ? ", selected" : ""}`,
    });

    const nodeStroke = isSelected ? "#c4f06b" : style.stroke;
    const nodeShape = node.type === "address"
      ? createSvgElement("rect", {
          x: String(pos.x - style.r * 0.72),
          y: String(pos.y - style.r * 0.72),
          width: String(style.r * 1.44),
          height: String(style.r * 1.44),
          rx: "2",
          transform: `rotate(45 ${pos.x} ${pos.y})`,
          fill: style.fill,
          stroke: nodeStroke,
          "stroke-width": isSelected ? "3" : "1.8",
        })
      : createSvgElement("circle", {
          cx: String(pos.x),
          cy: String(pos.y),
          r: String(style.r),
          fill: style.fill,
          stroke: nodeStroke,
          "stroke-width": isSelected ? "3" : "1.8",
        });
    group.append(nodeShape);

    const textEl = createSvgElement("text", {
      x: String(pos.x),
      y: String(pos.y + style.r + 15),
      "text-anchor": "middle",
      class: "graph-node-label",
    });
    textEl.textContent = node.label.length > 26 ? `${node.label.slice(0, 24)}…` : node.label;
    group.append(textEl);

    const selectNode = () => {
      const restoreSvgFocus = svg.contains(document.activeElement);
      selectGraphNode(node, model);
      if (restoreSvgFocus) {
        svg.querySelector(".graph-node.is-selected")?.focus();
      }
    };
    group.addEventListener("click", selectNode);
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectNode();
      }
    });
    nodeLayer.append(group);
  });
  svg.append(nodeLayer);

  const remainingNodes = Math.max(0, model.nodes.length - graphVisibleNodeLimit);
  els.graphRenderMore.hidden = remainingNodes === 0;
  els.graphRenderMore.textContent = remainingNodes
    ? `Render next ${Math.min(GRAPH_NODE_BATCH_SIZE, remainingNodes).toLocaleString()} nodes`
    : "All graph nodes rendered";
  els.graphRenderStatus.textContent = remainingNodes
    ? `Showing ${visibleNodes.length.toLocaleString()} of ${model.nodes.length.toLocaleString()} nodes and ${visibleEdges.length.toLocaleString()} of ${model.edges.length.toLocaleString()} relationships. Render more to expand the topology.`
    : `All ${model.nodes.length.toLocaleString()} nodes and ${model.edges.length.toLocaleString()} relationships are rendered.`;

  renderGraphInspector(model.nodeById.get(selectedId) || null, model);
  if (els.graphTextAlternative.open) {
    renderGraphTextAlternative(model);
  }
}

/* ---------- Rendering: Evidence & Reports ---------- */

function renderEvidenceView(artifact) {
  els.evidenceProvenance.replaceChildren();
  const pairs = [
    ["Filename", artifact.name],
    ["Detected format", artifact.format],
    ["Size", `${artifact.fileSize.toLocaleString()} bytes`],
    ["Local SHA-256", artifact.sha256],
    ["Source type", artifact.sourceMeta.type || "Not recorded"],
    ["Input path recorded", artifact.sourceMeta.inputPath || "Not recorded"],
    [
      "Imported at",
      artifact.sourceMeta.importedAt
        ? formatMetadataDisplay("imported_at", artifact.sourceMeta.importedAt).primary
        : "Not recorded",
    ],
    ["Authorization note", artifact.sourceMeta.authorizationRequired || "Not recorded"],
  ];

  pairs.forEach(([label, val]) => {
    const row = document.createElement("div");
    appendText(row, "dt", "", label);
    appendText(row, "dd", label === "Local SHA-256" ? "mono" : "", val);
    els.evidenceProvenance.append(row);
  });

  const { validation } = artifact;
  els.validationOverallBadge.textContent = validation.status.toUpperCase();
  els.validationOverallBadge.className = `status-badge status-${validation.status}`;

  const summary = getValidationSummary(validation);
  els.validationSummary.replaceChildren();

  const summaryItems = [
    ["Checks recorded", summary.totalChecks, "neutral"],
    ["Passed", summary.passed, "pass"],
    ["Warnings", summary.warnings, "warning"],
    ["Errors", summary.errors, "error"],
    ["Hosts checked", summary.hostsChecked, "neutral"],
    ["Services checked", summary.servicesChecked, "neutral"],
  ];

  summaryItems.forEach(([label, value, tone]) => {
    const item = document.createElement("div");
    item.className = "validation-stat";
    item.dataset.tone = tone;
    appendText(item, "span", "validation-stat-label", label);
    appendText(
      item,
      "strong",
      "validation-stat-value",
      value.toLocaleString(),
    );
    els.validationSummary.append(item);
  });

  els.validationChecksList.replaceChildren();
  validation.checks.forEach((check) => {
    const item = document.createElement("div");
    item.className = "validation-item";
    item.dataset.status = check.status;
    const top = document.createElement("div");
    top.className = "validation-item-top";
    appendText(top, "code", "", check.checkId);
    appendText(top, "span", `status-badge status-${check.status}`, check.status);
    item.append(top);
    appendText(item, "p", "", check.message);
    els.validationChecksList.append(item);
  });
}

function getCurrentAiAssessment() {
  const result = state.aiResultData;

  if (
    !result ||
    result.scan_id !== state.loadedScanId ||
    !result.ai ||
    typeof result.ai.summary !== "string"
  ) {
    return null;
  }

  return result;
}

function appendAiAssessmentMarkdown(lines) {
  const assessment = getCurrentAiAssessment();

  lines.push("", "## Cyber AI Assessment", "");

  if (!assessment) {
    lines.push(
      "No saved Cyber AI assessment is attached to this scan.",
      "Run an AI analysis and save its result before exporting an AI-assisted report.",
    );
    return;
  }

  const ai = assessment.ai;
  const assessmentId = Number.isInteger(assessment.ai_analysis_id)
    ? assessment.ai_analysis_id
    : "Not recorded";

  lines.push(
    `- Assessment ID: ${assessmentId}`,
    `- Generated: ${formatHistoryTimestamp(assessment.created_at)}`,
    `- Provider: ${text(ai.provider, "Not recorded")}`,
    `- Model: ${text(ai.model, "Not recorded")}`,
    "",
    "### Executive summary",
    "",
    ai.summary,
    "",
  );

  const sections = [
    ["Observations", ai.observations, "No observations were returned."],
    [
      "Recommendations",
      ai.recommendations,
      "No specific recommendations were returned.",
    ],
    ["Limitations", ai.limitations, "No limitations were returned."],
  ];

  sections.forEach(([heading, items, emptyMessage]) => {
    lines.push(`### ${heading}`, "");

    const safeItems = array(items).filter(
      (item) => typeof item === "string" && item.trim(),
    );

    if (!safeItems.length) {
      lines.push(emptyMessage);
    } else {
      safeItems.forEach((item) => lines.push(`- ${item}`));
    }

    lines.push("");
  });

  lines.push(
    "AI-generated content is advisory. Observations are not independently verified vulnerabilities. ",
    "Validate recommendations and findings before making security decisions.",
  );
}

function buildExportMarkdown(artifact) {
  const lines = [
    "# RECONMIND Technical Security Report",
    "",
    `- Artifact: ${artifact.name}`,
    `- Format: ${artifact.format}`,
    `- Scan ID: ${state.loadedScanId ?? "Not saved locally"}`,
    `- SHA-256: ${artifact.sha256}`,
    `- Hosts found: ${artifact.hosts.length}`,
    "",
    "## Scan metadata",
  ];

  Object.entries(artifact.metadata)
    .sort(([a], [b]) => a.localeCompare(b))
    .forEach(([key, value]) => {
      if (value !== null && value !== undefined && String(value).trim() !== "") {
        lines.push(`- **${key}**: ${formatMetadataDisplay(key, value).primary}`);
      }
    });

  lines.push(
    "",
    ...buildImportProvenanceMarkdown(artifact),
    "",
    ...buildValidationMarkdown(artifact),
    "",
  );

  artifact.hosts.forEach((host, idx) => {
    lines.push(
      "",
      `### Host ${idx + 1}: ${host.addresses.join(", ") || host.identity} (${host.status})`,
    );

    if (host.hostnames.length) {
      lines.push(`- Hostnames: ${host.hostnames.join(", ")}`);
    }

    if (host.services.length) {
      lines.push(
        "",
        "| Port | Protocol | Service | Product | Version |",
        "| --- | --- | --- | --- | --- |",
      );

      host.services.forEach((svc) => {
        const cell = (value) => String(value ?? "-").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");

        lines.push(
          `| ${cell(svc.port ?? "unknown")} | ${cell(svc.protocol)} | ${cell(svc.name)} | ${cell(svc.product)} | ${cell(svc.version)} |`,
        );
      });
    } else {
      lines.push("- No open services recorded.");
    }
  });

  appendAiAssessmentMarkdown(lines);

  lines.push(
    "",
    "## Evidence interpretation",
    "",
    "These records represent observations from imported scan evidence. They are not independently verified vulnerabilities, confirmed exploit paths, or proof of compromise.",
  );

  return lines.join("\n");
}

function buildExecutiveMarkdown(artifact) {
  const assessment = getCurrentAiAssessment();
  const ai = assessment?.ai || {};

  const serviceCount = artifact.hosts.reduce(
    (total, host) => total + host.services.length,
    0,
  );

  const lines = [
    "# RECONMIND Executive Security Report",
    "",
    `- Artifact: ${artifact.name}`,
    `- Scan ID: ${state.loadedScanId ?? "Not saved locally"}`,
    `- Hosts observed: ${artifact.hosts.length}`,
    `- Services observed: ${serviceCount}`,
    "",
    "## Executive summary",
    "",
    assessment
      ? ai.summary
      : "No saved Cyber AI assessment is available. This report contains only locally derived scan observations.",
    "",
    "## Key observations",
    "",
  ];

  const observations = array(ai.observations).filter(
    (item) => typeof item === "string" && item.trim(),
  );

  if (observations.length) {
    observations.forEach((item) => lines.push(`- ${item}`));
  } else if (artifact.findings.length) {
    artifact.findings.forEach((finding) => {
      lines.push(`- ${finding.title}: ${finding.observation}`);
    });
  } else {
    lines.push("- No passive surface observations were identified.");
  }

  lines.push("", "## Recommended actions", "");

  const recommendations = array(ai.recommendations).filter(
    (item) => typeof item === "string" && item.trim(),
  );

  if (recommendations.length) {
    recommendations.forEach((item) => lines.push(`- ${item}`));
  } else {
    lines.push(
      "No saved Cyber AI recommendations are available. Review the technical evidence and validate the environment independently.",
    );
  }

  lines.push(
    "",
    ...buildImportProvenanceMarkdown(artifact),
    "",
    ...buildValidationSummaryMarkdown(artifact),
    "",
    "## Scope and limitations",
    "",
  );

  const limitations = array(ai.limitations).filter(
    (item) => typeof item === "string" && item.trim(),
  );

  if (limitations.length) {
    limitations.forEach((item) => lines.push(`- ${item}`));
  } else {
    lines.push(
      "- Imported service observations do not establish vulnerabilities or exploitability.",
      "- No independent verification or exploitation is represented by this report.",
    );
  }

  if (assessment) {
    lines.push(
      "",
      "## Assessment provenance",
      "",
      `- Cyber AI assessment: #${assessment.ai_analysis_id ?? "Not recorded"}`,
      `- Generated: ${formatHistoryTimestamp(assessment.created_at)}`,
      `- Model: ${text(ai.model, "Not recorded")}`,
    );
  }

  lines.push(
    "",
    "This report is advisory. Validate its contents and confirm authorization before taking security actions.",
  );

  return lines.join("\n");
}

function buildExportJson(artifact) {
  const cleanMeta = {};

  Object.entries(artifact.metadata).forEach(([key, value]) => {
    if (value !== null && value !== undefined && String(value).trim() !== "") {
      cleanMeta[key] = String(value);
    }
  });

  const validationSummary = getValidationSummary(artifact.validation);
  const source = artifact.sourceMeta || {};

  const payload = {
    report_type: "reconmind-security-report",
    generated_at: new Date().toISOString(),
    scan_id: state.loadedScanId,
    hosts_found: artifact.hosts.length,
    scan_metadata: cleanMeta,
    artifact_provenance: {
      source_type: text(source.type) || null,
      imported_at: text(source.importedAt) || null,
      input_path_recorded: Boolean(source.inputPath),
      authorization_note: text(source.authorizationRequired) || null,
    },
    passive_validation: {
      overall_status: text(artifact.validation?.status, "unknown"),
      hosts_checked: validationSummary.hostsChecked,
      services_checked: validationSummary.servicesChecked,
      summary: {
        checks_recorded: validationSummary.totalChecks,
        passed: validationSummary.passed,
        warnings: validationSummary.warnings,
        errors: validationSummary.errors,
      },
      checks: array(artifact.validation?.checks).map((check) => ({
        check_id: text(check?.checkId, "unknown"),
        status: text(check?.status, "unknown"),
        message: text(check?.message, ""),
      })),
    },
    hosts: artifact.hosts.map((host, idx) => ({
      index: idx + 1,
      status: host.status,
      addresses: host.addresses,
      hostnames: host.hostnames,
      mac_addresses: host.macAddresses.map((m) =>
        m.vendor
          ? { address: m.address, vendor: m.vendor }
          : { address: m.address },
      ),
      open_services: host.services.map((s) => ({
        port: s.port,
        protocol: s.protocol,
        service: s.name,
        ...(s.product ? { product: s.product } : {}),
        ...(s.version ? { version: s.version } : {}),
      })),
    })),
    note: "Observed scan evidence is not proof of confirmed vulnerabilities.",
  };

  const assessment = getCurrentAiAssessment();

  payload.ai_analysis = assessment
    ? {
        assessment_id: assessment.ai_analysis_id ?? null,
        created_at: assessment.created_at ?? null,
        analysis_sha256: assessment.analysis_sha256 ?? null,
        provider: assessment.ai.provider ?? null,
        model: assessment.ai.model ?? null,
        summary: assessment.ai.summary,
        observations: array(assessment.ai.observations),
        recommendations: array(assessment.ai.recommendations),
        limitations: array(assessment.ai.limitations),
        advisory: true,
      }
    : null;

  return JSON.stringify(payload, null, 2);
}

function renderReportPreview() {
  if (!state.loadedArtifact) {
    els.reportPreview.textContent = "";
    els.reportPreviewMeta.textContent =
      "Load an artifact to generate a report preview.";
    els.copyReportBtn.disabled = true;
    els.downloadReportBtn.disabled = true;
    return;
  }

  const format = els.reportFormatSelect.value;
  let content;

  if (format === "json") {
    content = buildExportJson(state.loadedArtifact);
  } else if (format === "executive") {
    content = buildExecutiveMarkdown(state.loadedArtifact);
  } else {
    content = buildExportMarkdown(state.loadedArtifact);
  }

  els.reportPreview.textContent = content;
  els.copyReportBtn.disabled = false;
  els.downloadReportBtn.disabled = false;

  const formatLabel =
    format === "json"
      ? "Structured JSON"
      : format === "executive"
        ? "Executive Markdown"
        : "Technical Markdown";
  const summary = getValidationSummary(state.loadedArtifact.validation);

  els.reportPreviewMeta.textContent =
    `${formatLabel} · ${content.length.toLocaleString()} characters · ` +
    `${summary.totalChecks} structural checks included · Generated locally`;
}

/* ---------- Persistent Scan History (Same-Origin Local API) ---------- */

function updateSaveButtonState() {
  const hasArtifact = Boolean(state.loadedArtifact && state.rawPayload);
  els.saveHistoryBtn.hidden = !hasArtifact;
  if (!hasArtifact) {
    return;
  }
  if (state.isSaving) {
    els.saveHistoryBtn.disabled = true;
    els.saveHistoryBtn.textContent = "Saving...";
    return;
  }
  if (state.loadedScanId !== null) {
    els.saveHistoryBtn.disabled = true;
    els.saveHistoryBtn.textContent = `Saved (ID #${state.loadedScanId})`;
    return;
  }
  if (!state.apiAvailable) {
    els.saveHistoryBtn.disabled = true;
    els.saveHistoryBtn.textContent = "API Disconnected";
    return;
  }
  els.saveHistoryBtn.disabled = false;
  els.saveHistoryBtn.textContent = state.cloudMode ? "Save to Cloud History" : "Save to Local History";
}

function updateApiConnectionUi(available) {
  state.apiAvailable = available;

  if (available) {
    els.localApiBadgeText.textContent = state.cloudMode
      ? "CLOUD WORKSPACE · CONNECTED"
      : "LOCAL VIEWER · API CONNECTED";

    els.apiStatusBadge.textContent = state.cloudMode
      ? "Cloud Connected"
      : "API Connected";

    els.apiStatusBadge.className = "status-badge status-pass";
  } else {
    els.localApiBadgeText.textContent = state.cloudMode
      ? "CLOUD WORKSPACE · DISCONNECTED"
      : "LOCAL VIEWER · BROWSER-ONLY";

    els.apiStatusBadge.textContent = state.cloudMode
      ? "Cloud Disconnected"
      : "API Disconnected";

    els.apiStatusBadge.className = "status-badge status-warning";
  }

  updateSaveButtonState();
}

function formatHistoryTimestamp(rawTimestamp) {
  if (!rawTimestamp) {
    return "Not recorded";
  }
  const parsedMs = Date.parse(rawTimestamp);
  if (!Number.isNaN(parsedMs)) {
    return formatDateFromMs(parsedMs) || rawTimestamp;
  }
  return rawTimestamp;
}

function renderHistoryList() {
  els.historyList.replaceChildren();
  const scans = state.historyScans;

  if (!state.apiAvailable) {
    els.historyList.hidden = true;
    els.historyStatus.textContent = state.cloudMode
      ? "Cloud API disconnected. Check the server connection and sign in again if your session expired."
      : "Local API disconnected — browser-only preview remains active. Start the server with python -m reconmind serve to enable persistent SQLite history.";
    return;
  }

  if (!scans.length) {
    els.historyList.hidden = true;
    els.historyStatus.textContent = state.cloudMode
      ? "Your cloud workspace is ready. Import a JSON file above and choose Save to Cloud History."
      : "Connected to local SQLite store. No saved scans yet — import a JSON file above and click Save to Local History.";
    return;
  }

  els.historyStatus.textContent = state.cloudMode
    ? `${scans.length} scan${scans.length === 1 ? "" : "s"} stored in your cloud workspace. Select a scan to load it.`
    : `${scans.length} scan${scans.length === 1 ? "" : "s"} stored in local SQLite database. Select a scan to load it.`;
  els.historyList.hidden = false;

  scans.forEach((scan) => {
    const row = document.createElement("div");
    row.className = state.loadedScanId === scan.id ? "history-row is-active" : "history-row";

    const main = document.createElement("div");
    main.className = "history-row-main";

    const title = document.createElement("div");
    title.className = "history-row-title";
    appendText(title, "strong", "", scan.original_filename || `Stored scan #${scan.id}`);
    appendText(title, "span", "status-badge status-info", `ID #${scan.id}`);
    if (scan.scanner || scan.source_type) {
      appendText(title, "span", "proto-pill", scan.scanner || scan.source_type);
    }
    main.append(title);

    const meta = document.createElement("div");
    meta.className = "history-row-meta";
    const timeLabel = scan.imported_at
      ? `Imported: ${formatHistoryTimestamp(scan.imported_at)}`
      : `Stored: ${formatHistoryTimestamp(scan.stored_at)}`;
    appendText(meta, "span", "", timeLabel);
    appendText(meta, "span", "", `Hosts: ${scan.host_count}`);
    appendText(meta, "span", "", `Services: ${scan.service_count}`);
    if (scan.artifact_sha256) {
      appendText(meta, "span", "mono", `SHA-256: ${scan.artifact_sha256.slice(0, 12)}…`);
    }
    main.append(meta);

    const actions = document.createElement("div");
    actions.className = "history-row-actions";
    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.className =
      state.loadedScanId === scan.id ? "btn btn-secondary btn-xs" : "btn btn-primary btn-xs";
    loadBtn.textContent = state.loadedScanId === scan.id ? "Loaded" : "Load scan";
    loadBtn.disabled = state.loadedScanId === scan.id;
    loadBtn.addEventListener("click", () => loadStoredScan(scan.id, loadBtn));
    actions.append(loadBtn);

    row.append(main, actions);
    els.historyList.append(row);
  });
}

/* ---------- AI Security Analysis ---------- */

function formatAiProviderName(provider) {
  const value = text(provider, "Configured provider");
  const normalized = value.toLowerCase();

  const knownProviders = {
    openrouter: "OpenRouter",
    gemini: "Google Gemini",
    google: "Google",
  };

  return knownProviders[normalized] || value.replace(/[-_]+/g, " ");
}

function renderAiItems(container, items, emptyMessage) {
  container.replaceChildren();

  const safeItems = Array.isArray(items)
    ? items.filter((item) => typeof item === "string" && item.trim())
    : [];

  if (!safeItems.length) {
    appendText(container, "p", "ai-result-empty", emptyMessage);
    return;
  }

  const list = document.createElement("ul");
  list.className = "ai-result-list";

  safeItems.forEach((item) => {
    appendText(list, "li", "", item);
  });

  container.append(list);
}

function renderAiHistory() {
  const savedScan =
    Number.isInteger(state.loadedScanId) && state.loadedScanId > 0;

  els.aiHistorySection.hidden = !savedScan;
  els.aiHistoryList.replaceChildren();

  if (!savedScan) {
    return;
  }

  if (!state.aiHistory.length) {
    appendText(
      els.aiHistoryList,
      "p",
      "ai-result-empty",
      "No saved assessments for this scan yet. Your next successful analysis will appear here.",
    );
    return;
  }

  state.aiHistory.forEach((entry) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ai-history-item";
    button.dataset.aiAnalysisId = String(entry.id);

    const isSelected = entry.id === state.selectedAiAnalysisId;
    button.classList.toggle("is-active", isSelected);
    button.setAttribute("aria-pressed", String(isSelected));

    const timestamp = Date.parse(entry.created_at || "");
    const dateLabel = Number.isNaN(timestamp)
      ? "Date unavailable"
      : formatDateFromMs(timestamp);

    appendText(
      button,
      "span",
      "ai-history-title",
      `Assessment #${entry.id} · ${dateLabel || "Date unavailable"}`,
    );

    appendText(
      button,
      "span",
      "ai-history-meta",
      `${formatAiProviderName(entry.ai?.provider)} · ${text(entry.ai?.model, "Model unavailable")}`,
    );

    const summary = text(entry.ai?.summary, "No saved summary.");

    appendText(
      button,
      "span",
      "ai-history-summary",
      summary.length > 180 ? `${summary.slice(0, 177)}...` : summary,
    );

    els.aiHistoryList.append(button);
  });
}


async function refreshAiHistory() {
  const scanId = state.loadedScanId;

  if (!Number.isInteger(scanId) || scanId < 1) {
    state.aiHistory = [];
    state.selectedAiAnalysisId = null;
    renderAiHistory();
    return;
  }

  try {
    const response = await apiFetch(
      `/api/scans/${encodeURIComponent(String(scanId))}/ai-analyses`,
      {
        credentials: "same-origin",
        cache: "no-store",
      },
    );

    const data = await response.json().catch(() => null);

    if (!response.ok || !Array.isArray(data?.analyses)) {
      throw new Error("Could not retrieve saved AI analysis history.");
    }

    state.aiHistory = data.analyses.filter(
      (entry) =>
        entry &&
        Number.isInteger(entry.id) &&
        entry.scan_id === scanId &&
        entry.ai &&
        typeof entry.ai.summary === "string",
    );

    const selected = state.aiHistory.find(
      (entry) => entry.id === state.selectedAiAnalysisId,
    ) || state.aiHistory[0] || null;

    state.selectedAiAnalysisId = selected?.id ?? null;

    if (selected) {
      const currentMatches =
        state.aiResultData?.scan_id === scanId &&
        state.aiResultData?.ai_analysis_id === selected.id;

      if (!currentMatches) {
        state.aiResultData = {
          scan_id: selected.scan_id,
          artifact_sha256: selected.artifact_sha256,
          analysis_sha256: selected.analysis_sha256,
          analysis: selected.analysis,
          ai: selected.ai,
          ai_analysis_id: selected.id,
          created_at: selected.created_at,
          cached: true,
        };
      }
    } else {
      state.aiResultData = null;
    }
  } catch (error) {
    state.aiMessage = text(
      error?.message,
      "Could not load saved AI analysis history.",
    );
    state.aiMessageTone = "error";
  }

  renderAiPanel();
}


function renderAiPanel() {
  if (!els.aiRunButton) {
    return;
  }

  renderAiHistory();

  const status = state.aiStatus;
  const savedScan = Number.isInteger(state.loadedScanId) && state.loadedScanId > 0;
  const providerReady = Boolean(status?.available);
  const providerName = status
    ? formatAiProviderName(status.provider)
    : "External AI provider";

  els.aiProviderName.textContent = providerName;
  els.aiConsentProvider.textContent = providerName;

  const providerStatusLabel = !status
    ? "Status unavailable"
    : providerReady
      ? "Ready"
      : !status.external_analysis_enabled
        ? "External analysis disabled"
        : !status.api_key_configured
          ? "Provider key missing"
          : "Provider unavailable";

  els.aiProviderStatus.textContent = providerStatusLabel;
  els.aiProviderStatus.dataset.state = providerReady ? "ready" : "offline";

  els.aiProviderDetail.textContent = !status
    ? "The local API did not return external-provider status. No external analysis can be started."
    : !status.external_analysis_enabled
      ? "External analysis is disabled by server configuration. The provider cannot receive a request."
      : !status.api_key_configured
        ? "The configured provider API key is not available to the server."
        : !providerReady
          ? "The provider is configured but is not currently available."
          : "Server configuration allows external analysis. Each request still requires your explicit consent.";

  els.aiConsent.disabled = !savedScan || !providerReady || state.isAiAnalyzing;
  els.aiRunButton.disabled =
    !savedScan ||
    !providerReady ||
    !els.aiConsent.checked ||
    state.isAiAnalyzing;

  els.aiRunButton.textContent = state.isAiAnalyzing
    ? "Analyzing..."
    : "Run AI Analysis";

  const defaultMessage = state.isAiAnalyzing
    ? "Analyzing the saved scan. Please keep this page open."
    : !state.loadedArtifact
      ? "Import or load an artifact to begin."
      : !savedScan
        ? state.cloudMode ? "Save this artifact to Cloud History before using AI analysis." : "Save this artifact to Local History before using AI analysis."
        : !status
          ? "AI provider status could not be retrieved. Check the local API server."
          : !status.api_key_configured
            ? "The selected provider API key is not configured on the server."
            : !status.external_analysis_enabled
              ? "External AI analysis is disabled in the server configuration."
              : !els.aiConsent.checked
                ? "Review the external-sharing notice and check the consent box to continue."
                : `Ready. You can submit this saved scan to ${providerName} after one-time consent.`;

  els.aiStatusLine.textContent = state.aiMessage || defaultMessage;
  els.aiStatusLine.dataset.state = state.aiMessage
    ? state.aiMessageTone
    : state.isAiAnalyzing
      ? "info"
      : "default";

  const result = state.aiResultData &&
    state.aiResultData.scan_id === state.loadedScanId
    ? state.aiResultData
    : null;

  els.aiResult.hidden = !result;

  if (result) {
    const ai = result.ai || {};
    const analysis = result.analysis || {};

    const cacheLabel = result.cached ? "Saved result" : "New analysis";
    const assessmentLabel = Number.isInteger(result.ai_analysis_id)
      ? ` · Assessment #${result.ai_analysis_id}`
      : "";

    els.aiResultModel.textContent =
      `Provider: ${formatAiProviderName(ai.provider)} · Model: ${text(ai.model, "Model unavailable")}${assessmentLabel} · ${cacheLabel}`;

    els.aiResultCounts.textContent =
      `${Number(analysis.hosts_analyzed) || 0} hosts · ` +
      `${Number(analysis.services_observed) || 0} services · ` +
      `${Number(analysis.findings_analyzed) || 0} findings`;

    els.aiResultSummary.textContent = text(ai.summary, "No summary was returned.");

    renderAiItems(
      els.aiObservations,
      ai.observations,
      "No observations were returned.",
    );

    renderAiItems(
      els.aiRecommendations,
      ai.recommendations,
      "No specific recommendations were returned for the supplied evidence.",
    );

    renderAiItems(
      els.aiLimitations,
      ai.limitations,
      "No limitations were returned.",
    );
  }

  els.aiAnalysisPanel.setAttribute("aria-busy", String(state.isAiAnalyzing));
}

async function refreshAiStatus() {
  try {
    const response = await apiFetch("/api/ai/status", {
      credentials: "same-origin",
      cache: "no-store",
    });

    const data = await response.json().catch(() => null);

    if (!response.ok || !data || typeof data.provider !== "string") {
      throw new Error("AI provider status is unavailable.");
    }

    state.aiStatus = data;
    state.aiMessage = "";
    state.aiMessageTone = "info";
  } catch {
    state.aiStatus = null;
    state.aiMessage = "Could not retrieve AI provider status. Check the API server.";
    state.aiMessageTone = "error";
  }

  renderAiPanel();
}

async function runAiAnalysis() {
  if (
    !state.loadedScanId ||
    !state.aiStatus?.available ||
    !els.aiConsent.checked ||
    state.isAiAnalyzing
  ) {
    return;
  }

  state.isAiAnalyzing = true;
  state.aiResultData = null;
  state.aiMessage = "";
  state.aiMessageTone = "info";
  renderAiPanel();

  try {
    const response = await apiFetch(
      `/api/scans/${encodeURIComponent(String(state.loadedScanId))}/ai-analysis`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          confirm_external_analysis: true,
        }),
      },
    );

    const data = await response.json().catch(() => null);

    if (!response.ok) {
      let message = text(data?.detail, "AI analysis request failed.");

      if (response.status === 429) {
        message = "The AI provider rate limit was reached. Please try again later.";
      } else if (response.status === 504) {
        message = "The AI provider timed out. Please try again later.";
      } else if (response.status === 503) {
        message = text(
          data?.detail,
          "External AI analysis is currently unavailable.",
        );
      }

      throw new Error(message);
    }

    if (
      !data ||
      data.scan_id !== state.loadedScanId ||
      !data.ai ||
      typeof data.ai.summary !== "string"
    ) {
      throw new Error("The AI provider returned an incomplete analysis.");
    }

    state.aiResultData = data;
    state.selectedAiAnalysisId = data.ai_analysis_id ?? null;
    state.aiMessage = "AI analysis completed successfully.";
    state.aiMessageTone = "success";

    await refreshAiHistory();
    showToast("AI security analysis completed.", "success");
  } catch (error) {
    state.aiMessage = text(error?.message, "AI analysis failed.");
    state.aiMessageTone = "error";
    showToast(state.aiMessage, "error");
  } finally {
    state.isAiAnalyzing = false;
    els.aiConsent.checked = false;
    renderAiPanel();
  }
}

/* ---------- End AI Security Analysis ---------- */

async function refreshScanHistory() {
  try {
    const healthRes = await apiFetch("/api/health");

    if (!healthRes.ok) {
      throw new Error("Health check unavailable");
    }

    const healthData = await healthRes.json();

    if (healthData?.api_status !== "ok") {
      throw new Error("API unhealthy");
    }

    state.cloudMode = healthData.mode === "cloud";
    applyModeBranding();

    if (state.cloudMode) {
      const sessionRes = await apiFetch("/api/auth/session");

      if (!sessionRes.ok) {
        throw new Error("Cloud session check unavailable");
      }

      const sessionData = await sessionRes.json();

      if (sessionData?.authenticated !== true) {
        handleCloudLoggedOut();
        return;
      }

      const csrf = (readCookie("__Host-reconmind_csrf") || readCookie("reconmind_csrf"));

      if (!csrf) {
        handleCloudLoggedOut(
          "Secure session cookie is missing. Please sign in again."
        );
        return;
      }

      state.isAuthenticated = true;
      state.csrfToken = csrf;

      els.authScreen.hidden = true;
      document.body.classList.remove("cloud-auth-locked");
      updateCloudAccountUi(sessionData.user);
      if (typeof window.__v1SyncAuthState === "function") {
        window.__v1SyncAuthState(true);
      }
    } else {
      state.isAuthenticated = false;
      state.csrfToken = null;

      els.authScreen.hidden = true;
      updateCloudAccountUi(null);
      document.body.classList.remove("cloud-auth-locked");
    }

    const scansRes = await apiFetch("/api/scans");

    if (!scansRes.ok) {
      throw new Error("Failed to read stored scans");
    }

    const scansData = await scansRes.json();

    state.historyScans = Array.isArray(scansData?.scans)
      ? scansData.scans
      : [];

    updateApiConnectionUi(true);
    await refreshAiStatus();
    renderHistoryList();
  } catch {
    if (
      state.cloudMode &&
      !state.isAuthenticated &&
      els.authScreen.hidden
    ) {
      handleCloudLoggedOut(
        "Cloud services are temporarily unavailable. Please try again."
      );
    }

    state.historyScans = [];
    updateApiConnectionUi(false);
    state.aiStatus = null;
    renderAiPanel();
    renderHistoryList();
  }
}

async function loadStoredScan(scanId, triggerBtn = null) {
  if (triggerBtn) {
    triggerBtn.disabled = true;
    triggerBtn.textContent = "Loading...";
  }
  els.loadSpinner.hidden = false;
  els.loadStatus.dataset.state = "";
  els.loadStatus.textContent = `Loading Scan #${scanId} from ${state.cloudMode ? "cloud" : "local SQLite"} history...`;

  try {
    const response = await apiFetch(`/api/scans/${encodeURIComponent(String(scanId))}`, {
      credentials: "same-origin",
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.payload) {
      throw new Error(text(data?.detail, `Could not load Scan #${scanId}.`));
    }

    const displayName = data.scan?.original_filename || `scan-${scanId}.json`;
    const byteSize = new TextEncoder().encode(JSON.stringify(data.payload)).byteLength;
    const sha256 = text(data.scan?.artifact_sha256, "Recorded in SQLite store");

    state.rawPayload = data.payload;
    state.loadedScanId = data.scan?.id ?? scanId;
    state.aiHistory = [];
    state.selectedAiAnalysisId = null;
    state.aiResultData = null;
    state.aiMessage = "";
    state.aiMessageTone = "info";
    els.aiConsent.checked = false;
    state.loadedArtifact = normalizeArtifact(data.payload, displayName, byteSize, sha256);
    state.selectedGraphNodeId = null;
    els.fileName.textContent = displayName;

    renderAllViews();
    switchView(state.activeView === "settings" ? "overview" : state.activeView);

    els.loadStatus.dataset.state = "success";
    els.loadStatus.textContent = `Loaded Scan #${state.loadedScanId} (${displayName}) from ${state.cloudMode ? "cloud" : "local SQLite"} history.`;
    await refreshAiHistory();
    showToast(`Loaded Scan #${state.loadedScanId} from ${state.cloudMode ? "cloud" : "local"} history.`, "success");
  } catch (error) {
    els.loadStatus.dataset.state = "error";
    const msg = text(error?.message, `Could not load Scan #${scanId}.`);
    els.loadStatus.textContent = msg;
    showToast(msg, "error");
    renderHistoryList();
  } finally {
    els.loadSpinner.hidden = true;
  }
}

async function saveCurrentArtifactToHistory() {
  if (
    !state.rawPayload ||
    !state.loadedArtifact ||
    state.isSaving ||
    state.loadedScanId !== null ||
    !state.apiAvailable
  ) {
    return;
  }

  state.isSaving = true;
  updateSaveButtonState();
  els.loadSpinner.hidden = false;
  els.loadStatus.dataset.state = "";
  els.loadStatus.textContent = `Saving artifact to ${state.cloudMode ? "cloud" : "local SQLite"} history...`;

  try {
    const response = await apiFetch("/api/scans", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: state.loadedArtifact.name,
        artifact: state.rawPayload,
      }),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.scan) {
      throw new Error(text(data?.detail, "Could not save artifact to local history."));
    }

    state.loadedScanId = data.scan.id;
    state.aiHistory = [];
    state.selectedAiAnalysisId = null;
    await refreshScanHistory();
    await refreshAiHistory();

    const historyName = state.cloudMode ? "cloud history" : "local history";
    const message = data.duplicate
      ? `Artifact already exists in ${historyName} (Scan #${data.scan.id}).`
      : `Saved "${state.loadedArtifact.name}" to ${historyName} (Scan #${data.scan.id}).`;
    els.loadStatus.dataset.state = "success";
    els.loadStatus.textContent = message;
    showToast(message, "success");
  } catch (error) {
    const msg = text(error?.message, "Could not save artifact to local history.");
    els.loadStatus.dataset.state = "error";
    els.loadStatus.textContent = msg;
    showToast(msg, "error");
  } finally {
    state.isSaving = false;
    els.loadSpinner.hidden = true;
    updateSaveButtonState();
  }
}

/* ---------- Master Render & Artifact Lifecycle ---------- */


function resetLazyRenderingForArtifact(artifact) {
  if (lazyRenderedArtifact === artifact) {
    return;
  }

  lazyRenderedArtifact = artifact;
  lazyRenderedViews.clear();
  protocolOptionsArtifact = null;
  graphHostFilterArtifact = null;
  hostVisibleLimit = HOST_CARD_BATCH_SIZE;
  hostFilterSignature = "";
  servicesVisibleLimit = SERVICE_ROW_BATCH_SIZE;
  servicesFilterSignature = "";
}

function isLazyViewRendered(viewKey) {
  return lazyRenderedViews.has(viewKey);
}

function renderActiveView(viewName) {
  const artifact = state.loadedArtifact;
  if (!artifact) {
    return;
  }

  resetLazyRenderingForArtifact(artifact);

  const name = String(viewName || "").toLowerCase();
  const activePanel = Array.from(document.querySelectorAll("[data-view-panel]")).find(
    (panel) => panel.dataset.viewPanel === name,
  );
  const descriptor = `${name} ${VIEW_TITLES[name] || ""} ${activePanel?.id || ""}`.toLowerCase();

  let viewKey = "";
  if (descriptor.includes("host") || descriptor.includes("inventory")) {
    viewKey = "hosts";
  } else if (descriptor.includes("service") || descriptor.includes("endpoint")) {
    viewKey = "services";
  } else if (descriptor.includes("graph") || descriptor.includes("topology")) {
    viewKey = "graph";
  } else if (descriptor.includes("surface") || descriptor.includes("finding")) {
    viewKey = "surface";
  } else if (descriptor.includes("evidence") || descriptor.includes("provenance")) {
    viewKey = "evidence";
  } else if (descriptor.includes("report")) {
    viewKey = "reports";
  }

  if (!viewKey || lazyRenderedViews.has(viewKey)) {
    return;
  }

  if (viewKey === "hosts" || viewKey === "services") {
    if (protocolOptionsArtifact !== artifact) {
      populateProtocolOptions(artifact);
      protocolOptionsArtifact = artifact;
    }
  }

  if (viewKey === "hosts") {
    renderResults();
  } else if (viewKey === "services") {
    renderServicesView();
  } else if (viewKey === "graph") {
    if (graphHostFilterArtifact !== artifact) {
      populateGraphHostFilter(artifact);
      graphHostFilterArtifact = artifact;
    }
    renderGraph();
  } else if (viewKey === "surface") {
    renderSurfaceView(artifact);
  } else if (viewKey === "evidence") {
    renderEvidenceView(artifact);
  } else if (viewKey === "reports") {
    renderReportPreview();
  }

  lazyRenderedViews.add(viewKey);
}

function renderAllViews() {
  if (!state.loadedArtifact) {
    return;
  }
  const artifact = state.loadedArtifact;
  els.artifactName.textContent = artifact.name;
  els.clearArtifactBtn.hidden = false;
  els.importBanner.classList.add("is-compact");

  lazyRenderedArtifact = artifact;
  lazyRenderedViews.clear();
  protocolOptionsArtifact = null;
  graphHostFilterArtifact = null;
  hostVisibleLimit = HOST_CARD_BATCH_SIZE;
  hostFilterSignature = "";
  servicesVisibleLimit = SERVICE_ROW_BATCH_SIZE;
  servicesFilterSignature = "";

  renderMetrics(artifact);
  renderAiPanel();
  renderMetadata(artifact.metadata);
  updateSaveButtonState();
  renderHistoryList();
  renderActiveView(state.activeView);
}

function clearDashboard() {
  state.loadedArtifact = null;
  lazyRenderedArtifact = null;
  lazyRenderedViews.clear();
  protocolOptionsArtifact = null;
  graphHostFilterArtifact = null;
  hostVisibleLimit = HOST_CARD_BATCH_SIZE;
  hostFilterSignature = "";
  servicesVisibleLimit = SERVICE_ROW_BATCH_SIZE;
  servicesFilterSignature = "";
  state.rawPayload = null;
  state.loadedScanId = null;
  state.aiHistory = [];
  state.selectedAiAnalysisId = null;
  state.aiResultData = null;
  state.aiMessage = "";
  state.aiMessageTone = "info";
  state.selectedGraphNodeId = null;
  graphAnimatedArtifact = null;
  graphModelCache = null;
  graphPaginationArtifact = null;
  graphInspectorNodeId = null;
  graphInspectorEdgeLimit = GRAPH_INSPECTOR_EDGE_BATCH_SIZE;
  resetImportPipeline();
  closeHostDrawer();

  els.artifactName.textContent = "None loaded";
  els.fileName.textContent = "No artifact selected";
  els.clearArtifactBtn.hidden = true;
  els.importBanner.classList.remove("is-compact");

  els.navBadgeHosts.hidden = true;
  els.navBadgeServices.hidden = true;
  els.navBadgeSurface.hidden = true;

  els.metadataList.replaceChildren();
  els.hostList.replaceChildren();
  els.servicesTableBody.replaceChildren();
  els.networkGraphSvg.replaceChildren();
  els.evidenceProvenance.replaceChildren();
  els.validationChecksList.replaceChildren();
  els.validationSummary.replaceChildren();
  els.reportPreview.textContent = "";
  els.reportPreviewMeta.textContent =
    "Load an artifact to generate a report preview.";
  els.copyReportBtn.disabled = true;
  els.downloadReportBtn.disabled = true;

  els.filterStatus.textContent = "";
  els.hostFilter.value = "";
  els.portFilter.value = "";
  els.serviceFilter.value = "";
  els.statusFilter.value = "";
  els.protocolFilter.value = "";
  els.servicesSearch.value = "";
  els.servicesProtocolFilter.value = "";

  updateSaveButtonState();
  renderHistoryList();
  switchView(state.activeView);
}

async function handleArtifactFile(file) {
  if (!file) {
    return;
  }

  if (importInProgress) {
    showToast("An artifact import is already in progress. Please wait for it to finish.", "info");
    return;
  }

  importInProgress = true;
  const importStartedAt = performance.now();
  let currentStage = "read";
  let stateCommitted = false;
  const previousState = {
    rawPayload: state.rawPayload,
    loadedScanId: state.loadedScanId,
    aiHistory: state.aiHistory,
    selectedAiAnalysisId: state.selectedAiAnalysisId,
    aiResultData: state.aiResultData,
    aiMessage: state.aiMessage,
    aiMessageTone: state.aiMessageTone,
    loadedArtifact: state.loadedArtifact,
    selectedGraphNodeId: state.selectedGraphNodeId,
    activeView: state.activeView,
  };
  const previousConsent = els.aiConsent.checked;
  const previousFileName = els.fileName.textContent;

  resetImportPipeline();
  setImportPipelineStage("read", "CHECKING LOCAL FILE");
  els.fileName.textContent = file.name || "Selected JSON artifact";
  els.loadSpinner.hidden = false;
  els.loadStatus.dataset.state = "";
  els.loadStatus.textContent = "Reading and processing the selected JSON locally...";

  try {
    if (!Number.isSafeInteger(file.size) || file.size < 0) {
      throw new Error("The selected file has an invalid or unavailable size.");
    }
    if (file.size === 0) {
      throw new Error("The selected file is empty.");
    }
    if (file.size > MAX_ARTIFACT_FILE_BYTES) {
      throw new Error("This artifact exceeds the 10 MiB browser import limit. Export a smaller scan artifact and try again.");
    }

    await waitForNextPaint();
    const buffer = await file.arrayBuffer();
    if (buffer.byteLength === 0) {
      throw new Error("The selected file is empty.");
    }
    if (buffer.byteLength > MAX_ARTIFACT_FILE_BYTES) {
      throw new Error("The artifact exceeds the 10 MiB browser import limit.");
    }

    await waitForMinimumImportPipelineStageTime();
    currentStage = "decode";
    setImportPipelineStage("decode", "DECODING JSON");
    await waitForNextPaint();
    const rawText = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
    const payload = JSON.parse(rawText);

    await waitForMinimumImportPipelineStageTime();
    currentStage = "hash";
    setImportPipelineStage("hash", "CALCULATING SHA-256");
    await waitForNextPaint();
    const sha256 = await computeSha256(buffer);
    if (sha256.startsWith("Unavailable")) {
      markImportPipelineWarning("hash", "Unavailable");
    }

    await waitForMinimumImportPipelineStageTime();
    currentStage = "normalize";
    setImportPipelineStage("normalize", "NORMALIZING / VALIDATING");
    await waitForNextPaint();
    const normalizedArtifact = normalizeArtifact(payload, file.name, buffer.byteLength, sha256);

    await waitForMinimumImportPipelineStageTime();
    currentStage = "render";
    setImportPipelineStage("render", "RENDERING ARTIFACT VIEWS");
    await waitForNextPaint();

    // Commit the newly validated artifact only after read, decode, hashing and normalization succeed.
    stateCommitted = true;
    state.rawPayload = payload;
    state.loadedScanId = null;
    state.aiHistory = [];
    state.selectedAiAnalysisId = null;
    state.aiResultData = null;
    state.aiMessage = "";
    state.aiMessageTone = "info";
    els.aiConsent.checked = false;
    state.loadedArtifact = normalizedArtifact;
    state.selectedGraphNodeId = null;

    renderAllViews();
    switchView(state.activeView === "settings" ? "overview" : state.activeView);

    await waitForMinimumImportPipelineStageTime();
    await waitForMinimumImportPipelineTime(importStartedAt);
    completeImportPipeline();
    els.loadStatus.dataset.state = "success";
    els.loadStatus.textContent = `Loaded ${file.name} in browser memory (${state.loadedArtifact.hosts.length} host(s)).`;
    showToast(`Artifact "${file.name}" loaded in browser preview.`, "success");
  } catch (error) {
    // Failed imports must never erase the last known-good artifact or its AI/history context.
    if (stateCommitted) {
      Object.assign(state, previousState);
      els.aiConsent.checked = previousConsent;
      if (previousState.loadedArtifact) {
        try {
          renderAllViews();
          switchView(previousState.activeView);
        } catch {
          // Preserve the prior in-memory artifact even if a secondary recovery render also fails.
        }
      } else {
        clearDashboard();
        switchView(previousState.activeView);
      }
    }

    await waitForMinimumImportPipelineStageTime();
    failImportPipeline(currentStage);
    els.fileName.textContent = previousState.loadedArtifact?.name || previousFileName || "No artifact selected";
    els.loadStatus.dataset.state = "error";
    const detail = error instanceof SyntaxError
      ? "Could not read this file as valid JSON."
      : text(error?.message, "Could not load this artifact.");
    const message = previousState.loadedArtifact
      ? `${detail} The previously loaded artifact remains available.`
      : detail;
    els.loadStatus.textContent = message;
    showToast(message, "error");
  } finally {
    els.loadSpinner.hidden = true;
    await waitForMinimumImportPipelineTime(importStartedAt);
    await new Promise((resolve) =>
      window.setTimeout(resolve, IMPORT_PIPELINE_TERMINAL_HOLD_MS),
    );
    importPipelineFinishing = true;
    if (els.importPipeline && !els.importPipeline.hidden) {
      els.importPipeline.dataset.motion = "leaving";
      const reduceMotion =
        window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches === true;
      if (!reduceMotion) {
        await new Promise((resolve) => window.setTimeout(resolve, 420));
      }
    }
    importInProgress = false;
    importPipelineFinishing = false;
    if (els.importPipeline) {
      els.importPipeline.hidden = true;
      els.importPipeline.dataset.motion = "hidden";
    }
  }
}/* ---------- Event Listeners ---------- */

els.fileInput.addEventListener("change", () => {
  const file = els.fileInput.files?.[0];
  els.fileInput.value = "";
  handleArtifactFile(file);
});

els.dropzone.addEventListener("dragover", (event) => {
  event.preventDefault();
  els.dropzone.classList.add("is-dragover");
});

els.dropzone.addEventListener("dragleave", () => {
  els.dropzone.classList.remove("is-dragover");
});

els.dropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  els.dropzone.classList.remove("is-dragover");
  const file = event.dataTransfer?.files?.[0];
  if (file) {
    handleArtifactFile(file);
  }
});

els.navItems.forEach((button) => {
  button.addEventListener("click", () => {
    switchView(button.dataset.view);
  });
});

document.addEventListener("click", (event) => {
  const jumpTarget = event.target.closest("[data-jump-view]");
  if (jumpTarget) {
    switchView(jumpTarget.dataset.jumpView);
  }
});

els.sidebarToggle.addEventListener("click", openMobileSidebar);
els.sidebarClose.addEventListener("click", closeMobileSidebar);
els.sidebarBackdrop.addEventListener("click", closeMobileSidebar);

els.drawerClose.addEventListener("click", closeHostDrawer);
els.drawerBackdrop.addEventListener("click", closeHostDrawer);

document.addEventListener("keydown", (event) => {
  if (!els.hostDrawer.hidden && event.key === "Tab") {
    const focusable = Array.from(
      els.hostDrawer.querySelectorAll(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ).filter(
      (element) =>
        !element.hidden &&
        element.getAttribute("aria-hidden") !== "true" &&
        element.getClientRects().length > 0,
    );

    if (!focusable.length) {
      event.preventDefault();
      els.drawerClose.focus();
      return;
    }

    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const focusOutsideDrawer = !els.hostDrawer.contains(document.activeElement);

    if (event.shiftKey &&
        (document.activeElement === first || focusOutsideDrawer)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey &&
               (document.activeElement === last || focusOutsideDrawer)) {
      event.preventDefault();
      first.focus();
    }
  }

  if (event.key === "Escape") {
    if (!els.hostDrawer.hidden) {
      closeHostDrawer();
    } else if (els.sidebar.classList.contains("is-open")) {
      closeMobileSidebar();
      els.sidebarToggle.focus();
    }
  }
});

[els.hostFilter, els.portFilter, els.serviceFilter].forEach((input) =>
  input.addEventListener("input", renderResults),
);
[els.statusFilter, els.protocolFilter, els.hostSort].forEach((select) =>
  select.addEventListener("change", renderResults),
);

els.clearFilters.addEventListener("click", () => {
  els.hostFilter.value = "";
  els.portFilter.value = "";
  els.serviceFilter.value = "";
  els.statusFilter.value = "";
  els.protocolFilter.value = "";
  renderResults();
});

[els.servicesSearch].forEach((input) => input.addEventListener("input", renderServicesView));
[els.servicesProtocolFilter, els.servicesSort].forEach((select) =>
  select.addEventListener("change", renderServicesView),
);

[els.graphHostFilter, els.graphShowAddresses, els.graphShowServices].forEach((control) =>
  control.addEventListener("change", renderGraph),
);

els.graphRenderMore.addEventListener("click", () => {
  graphVisibleNodeLimit = Math.min(
    state.loadedArtifact ? buildGraphModel(state.loadedArtifact).nodes.length : graphVisibleNodeLimit,
    graphVisibleNodeLimit + GRAPH_NODE_BATCH_SIZE,
  );
  renderGraph();
});

els.graphTextAlternative.addEventListener("toggle", () => {
  if (els.graphTextAlternative.open && state.loadedArtifact) {
    renderGraphTextAlternative(buildGraphModel(state.loadedArtifact));
  }
});

els.graphZoomIn.addEventListener("click", () => {
  state.graphZoom = Math.min(2.2, Number((state.graphZoom + 0.2).toFixed(2)));
  renderGraph();
});

els.graphZoomOut.addEventListener("click", () => {
  state.graphZoom = Math.max(0.6, Number((state.graphZoom - 0.2).toFixed(2)));
  renderGraph();
});

els.graphReset.addEventListener("click", () => {
  state.graphZoom = 1;
  renderGraph();
});

els.reportFormatSelect.addEventListener("change", renderReportPreview);

els.copyReportBtn.addEventListener("click", async () => {
  if (!state.loadedArtifact) {
    return;
  }
  const content = els.reportPreview.textContent || "";
  try {
    await navigator.clipboard.writeText(content);
    showToast("Report copied to clipboard.", "success");
  } catch {
    showToast("Clipboard permission unavailable in this context.", "error");
  }
});

els.downloadReportBtn.addEventListener("click", () => {
  if (!state.loadedArtifact) {
    return;
  }
  const format = els.reportFormatSelect.value;
  const isJson = format === "json";
  const extension = isJson ? "json" : "md";
  const content = els.reportPreview.textContent || "";
  const blob = new Blob([content], {
    type: isJson ? "application/json" : "text/markdown",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const baseName = state.loadedArtifact.name.replace(/\.json$/i, "");
  link.href = url;
  link.download = `${baseName}-${format}-report.${extension}`;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  showToast("Local report download started.", "success");
});

function unloadSessionArtifact() {
  clearDashboard();
  els.loadStatus.dataset.state = "";
  els.loadStatus.textContent = "Artifact unloaded. Waiting for a JSON artifact.";
  showToast("Artifact unloaded from browser memory.", "info");
}

els.clearArtifactBtn.addEventListener("click", unloadSessionArtifact);
els.settingsClearArtifact.addEventListener("click", unloadSessionArtifact);

els.settingDensity.addEventListener("change", () => {
  state.density = els.settingDensity.value;
  document.body.dataset.density = state.density;
  showToast(`Density set to ${state.density}.`, "info");
});

els.settingTimezone.addEventListener("change", () => {
  state.timezone = els.settingTimezone.value;
  if (state.loadedArtifact) {
    renderMetadata(state.loadedArtifact.metadata);
    if (isLazyViewRendered("evidence")) {
      renderEvidenceView(state.loadedArtifact);
    }
    if (isLazyViewRendered("reports")) {
      renderReportPreview();
    }
  }
  renderHistoryList();
  showToast(`Timestamps set to ${state.timezone.toUpperCase()}.`, "info");
});

els.aiHistoryList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-ai-analysis-id]");

  if (!button || !els.aiHistoryList.contains(button)) {
    return;
  }

  const analysisId = Number(button.dataset.aiAnalysisId);
  const entry = state.aiHistory.find((item) => item.id === analysisId);

  if (!entry) {
    return;
  }

  state.selectedAiAnalysisId = entry.id;
  state.aiResultData = {
    scan_id: entry.scan_id,
    artifact_sha256: entry.artifact_sha256,
    analysis_sha256: entry.analysis_sha256,
    analysis: entry.analysis,
    ai: entry.ai,
    ai_analysis_id: entry.id,
    created_at: entry.created_at,
    cached: true,
  };

  state.aiMessage = `Loaded saved assessment #${entry.id}.`;
  state.aiMessageTone = "success";
  renderAiPanel();
});

els.aiConsent.addEventListener("change", () => {
  state.aiMessage = "";
  state.aiMessageTone = "info";
  renderAiPanel();
});

els.aiRunButton.addEventListener("click", runAiAnalysis);

els.saveHistoryBtn.addEventListener("click", saveCurrentArtifactToHistory);
els.refreshHistoryBtn.addEventListener("click", refreshScanHistory);

els.authModeToggle.addEventListener("click", () => {
  state.authMode = state.authMode === "login" ? "signup" : "login";
  updateAuthModeUi();
});

els.authForm.addEventListener("submit", submitCloudAuth);
els.cloudLogout.addEventListener("click", signOutCloudAccount);

updateAuthModeUi();
refreshScanHistory();
