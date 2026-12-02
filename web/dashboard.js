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
  artifactName: document.querySelector("#artifact-name"),
  clearArtifactBtn: document.querySelector("#clear-artifact"),

  emptyState: document.querySelector("#empty-state"),
  dashboard: document.querySelector("#dashboard"),
  noArtifactNotice: document.querySelector("#no-artifact-view-notice"),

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
  graphInspectorBody: document.querySelector("#graph-inspector-body"),

  evidenceProvenance: document.querySelector("#evidence-provenance"),
  validationOverallBadge: document.querySelector("#validation-overall-badge"),
  validationChecksList: document.querySelector("#validation-checks-list"),

  reportFormatSelect: document.querySelector("#report-format-select"),
  copyReportBtn: document.querySelector("#copy-report-btn"),
  downloadReportBtn: document.querySelector("#download-report-btn"),
  reportPreview: document.querySelector("#report-preview"),

  settingDensity: document.querySelector("#setting-density"),
  settingTimezone: document.querySelector("#setting-timezone"),
  settingsClearArtifact: document.querySelector("#settings-clear-artifact"),

  drawerBackdrop: document.querySelector("#host-drawer-backdrop"),
  hostDrawer: document.querySelector("#host-drawer"),
  drawerHostTitle: document.querySelector("#drawer-host-title"),
  drawerBody: document.querySelector("#drawer-body"),
  drawerClose: document.querySelector("#drawer-close"),

  toastRegion: document.querySelector("#toast-region"),
};

const state = {
  loadedArtifact: null,
  activeView: "overview",
  timezone: "utc",
  density: "comfortable",
  graphZoom: 1,
  selectedGraphNodeId: null,
  drawerReturnFocus: null,
};

/* ---------- Utility Helpers ---------- */

function text(value, fallback = "") {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

function array(value) {
  return Array.isArray(value) ? value : [];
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
  if (!VIEW_TITLES[viewName]) {
    return;
  }
  state.activeView = viewName;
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

  const hasArtifact = Boolean(state.loadedArtifact);
  els.emptyState.hidden = hasArtifact || viewName === "settings";
  els.noArtifactNotice.hidden = hasArtifact || viewName === "overview" || viewName === "settings";
  els.dashboard.hidden = !hasArtifact;

  els.viewPanels.forEach((panel) => {
    const panelView = panel.dataset.viewPanel;
    if (panelView === "settings") {
      panel.hidden = viewName !== "settings";
    } else {
      panel.hidden = !hasArtifact || panelView !== viewName;
    }
  });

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
    if (activeValue && String(activeValue).toLowerCase() === String(item.filterValue).toLowerCase()) {
      button.classList.add("is-selected");
    }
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
        const portKey = `${service.port}/${service.protocol}`;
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
    .map(([label, info]) => ({ label, count: info.count, filterValue: String(info.port) }));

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
    appendText(header, "span", `status-badge status-${finding.priority}`, finding.priority);
    card.append(header);

    appendText(card, "p", "finding-observation", finding.observation);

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

function renderResults() {
  if (!state.loadedArtifact) {
    return;
  }
  const filters = currentFilters();
  renderActiveFilterChips(filters);

  const hosts = filterHosts();
  const services = hosts.reduce((total, host) => total + host.services.length, 0);
  els.hostTotal.textContent = String(state.loadedArtifact.hosts.length);
  els.hostVisible.textContent = String(hosts.length);
  els.serviceTotal.textContent = String(services);
  els.filterStatus.textContent = `${hosts.length} of ${state.loadedArtifact.hosts.length} hosts shown (${services} open service observation${services === 1 ? "" : "s"})`;
  els.hostList.replaceChildren();

  if (!hosts.length) {
    appendText(els.hostList, "p", "empty-results", "No hosts match these filters.");
  } else {
    hosts.forEach((host, index) => els.hostList.append(renderHost(host, index)));
  }

  renderCharts(state.loadedArtifact);
}

/* ---------- Rendering: Services Catalog View ---------- */

function renderServicesView() {
  if (!state.loadedArtifact) {
    return;
  }
  const query = els.servicesSearch.value.trim().toLowerCase();
  const proto = els.servicesProtocolFilter.value.toLowerCase();
  const sortMode = els.servicesSort.value;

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

  filtered.forEach((row) => {
    const tr = document.createElement("tr");
    appendText(tr, "td", "mono", row.hostIdentity);
    appendText(tr, "td", "port-cell", row.port === null ? "unknown" : String(row.port));
    const protoTd = document.createElement("td");
    appendText(protoTd, "span", "proto-pill", row.protocol);
    tr.append(protoTd);
    appendText(tr, "td", "", row.name);
    appendText(tr, "td", "", row.product || "-");
    appendText(tr, "td", "", row.version || "-");
    appendText(tr, "td", "", row.reason || "-");

    const actionTd = document.createElement("td");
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

  return { nodes: Array.from(nodes.values()), edges };
}

function renderGraphInspector(node, model) {
  els.graphInspectorBody.replaceChildren();
  if (!node) {
    appendText(
      els.graphInspectorBody,
      "p",
      "muted-copy",
      "Select any host, address, or service node in the graph to inspect its observed properties and connections.",
    );
    return;
  }

  const badgeClass =
    node.type === "host" ? "status-up" : node.type === "address" ? "status-info" : "planned-badge";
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

  const connected = model.edges.filter((edge) => edge.source === node.id || edge.target === node.id);
  const connHeading = document.createElement("strong");
  connHeading.textContent = `Connected relationships (${connected.length})`;
  els.graphInspectorBody.append(connHeading);

  const ul = document.createElement("ul");
  ul.className = "inspector-edge-list";
  connected.forEach((edge) => {
    const otherId = edge.source === node.id ? edge.target : edge.source;
    const other = model.nodes.find((n) => n.id === otherId);
    appendText(ul, "li", "", `${edge.relationship} → ${other ? other.label : otherId}`);
  });
  els.graphInspectorBody.append(ul);

  if (Number.isInteger(node.hostIndex)) {
    const inspectBtn = document.createElement("button");
    inspectBtn.type = "button";
    inspectBtn.className = "btn btn-secondary btn-sm";
    inspectBtn.textContent = "Open host inspector";
    inspectBtn.addEventListener("click", (event) => openHostDrawer(node.hostIndex, event.currentTarget));
    els.graphInspectorBody.append(inspectBtn);
  }
}

function renderGraph() {
  if (!state.loadedArtifact) {
    return;
  }
  const svg = els.networkGraphSvg;
  svg.replaceChildren();

  const model = buildGraphModel(state.loadedArtifact);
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
    renderGraphInspector(null, model);
    return;
  }

  const addrNodes = model.nodes.filter((n) => n.type === "address");
  const hostNodes = model.nodes.filter((n) => n.type === "host");
  const svcNodes = model.nodes.filter((n) => n.type === "service");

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
    list.forEach((node, idx) => {
      positions.set(node.id, { x, y: step * (idx + 1) });
    });
  };

  layoutColumn(addrNodes, 175);
  layoutColumn(hostNodes, 460);
  layoutColumn(svcNodes, 745);

  const selectedId =
    state.selectedGraphNodeId && model.nodes.some((n) => n.id === state.selectedGraphNodeId)
      ? state.selectedGraphNodeId
      : hostNodes[0]?.id || model.nodes[0]?.id;
  state.selectedGraphNodeId = selectedId;

  const edgeLayer = createSvgElement("g");
  model.edges.forEach((edge) => {
    const from = positions.get(edge.source);
    const to = positions.get(edge.target);
    if (!from || !to) {
      return;
    }
    const isHighlighted = selectedId && (edge.source === selectedId || edge.target === selectedId);
    const line = createSvgElement("line", {
      x1: String(from.x),
      y1: String(from.y),
      x2: String(to.x),
      y2: String(to.y),
      class: isHighlighted ? "graph-edge is-highlighted" : "graph-edge",
    });
    edgeLayer.append(line);
  });
  svg.append(edgeLayer);

  const nodeColors = {
    host: { fill: "#132212", stroke: "#c4f06b", r: 19 },
    address: { fill: "#0e222b", stroke: "#22d3ee", r: 14 },
    service: { fill: "#1d142c", stroke: "#a855f7", r: 14 },
  };

  const nodeLayer = createSvgElement("g");
  model.nodes.forEach((node) => {
    const pos = positions.get(node.id);
    if (!pos) {
      return;
    }
    const style = nodeColors[node.type] || nodeColors.host;
    const isSelected = node.id === selectedId;
    const group = createSvgElement("g", {
      class: isSelected ? "graph-node is-selected" : "graph-node",
      tabindex: "0",
      role: "button",
      "aria-label": `${node.type} node ${node.label}`,
    });

    group.append(
      createSvgElement("circle", {
        cx: String(pos.x),
        cy: String(pos.y),
        r: String(style.r),
        fill: style.fill,
        stroke: style.stroke,
        "stroke-width": isSelected ? "3" : "1.8",
      }),
    );

    const textEl = createSvgElement("text", {
      x: String(pos.x),
      y: String(pos.y + style.r + 15),
      "text-anchor": "middle",
      class: "graph-node-label",
    });
    textEl.textContent = node.label.length > 26 ? `${node.label.slice(0, 24)}…` : node.label;
    group.append(textEl);

    const selectNode = () => {
      state.selectedGraphNodeId = node.id;
      renderGraph();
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

  const selectedNode = model.nodes.find((n) => n.id === selectedId) || null;
  renderGraphInspector(selectedNode, model);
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

  els.validationChecksList.replaceChildren();
  validation.checks.forEach((check) => {
    const item = document.createElement("div");
    item.className = "validation-item";
    const top = document.createElement("div");
    top.className = "validation-item-top";
    appendText(top, "code", "", check.checkId);
    appendText(top, "span", `status-badge status-${check.status}`, check.status);
    item.append(top);
    appendText(item, "p", "", check.message);
    els.validationChecksList.append(item);
  });
}

function buildExportMarkdown(artifact) {
  const lines = [
    "# RECONMIND Local Summary Report",
    "",
    `- Artifact: ${artifact.name}`,
    `- Format: ${artifact.format}`,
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

  artifact.hosts.forEach((host, idx) => {
    lines.push("", `### Host ${idx + 1}: ${host.addresses.join(", ") || host.identity} (${host.status})`);
    if (host.hostnames.length) {
      lines.push(`- Hostnames: ${host.hostnames.join(", ")}`);
    }
    if (host.services.length) {
      lines.push("", "| Port | Protocol | Service | Product | Version |", "| --- | --- | --- | --- | --- |");
      host.services.forEach((svc) => {
        lines.push(
          `| ${svc.port ?? "unknown"} | ${svc.protocol} | ${svc.name} | ${svc.product || "-"} | ${svc.version || "-"} |`,
        );
      });
    } else {
      lines.push("- No open services recorded.");
    }
  });

  lines.push("", "Note: These are observed Nmap service data, not confirmed vulnerabilities.");
  return lines.join("\n");
}

function buildExportJson(artifact) {
  const cleanMeta = {};
  Object.entries(artifact.metadata).forEach(([key, value]) => {
    if (value !== null && value !== undefined && String(value).trim() !== "") {
      cleanMeta[key] = String(value);
    }
  });

  const payload = {
    hosts_found: artifact.hosts.length,
    scan_metadata: cleanMeta,
    hosts: artifact.hosts.map((host, idx) => ({
      index: idx + 1,
      status: host.status,
      addresses: host.addresses,
      hostnames: host.hostnames,
      mac_addresses: host.macAddresses.map((m) => (m.vendor ? { address: m.address, vendor: m.vendor } : { address: m.address })),
      open_services: host.services.map((s) => ({
        port: s.port,
        protocol: s.protocol,
        service: s.name,
        ...(s.product ? { product: s.product } : {}),
        ...(s.version ? { version: s.version } : {}),
      })),
    })),
    note: "These are observed Nmap service data, not confirmed vulnerabilities.",
  };
  return JSON.stringify(payload, null, 2);
}

function renderReportPreview() {
  if (!state.loadedArtifact) {
    els.reportPreview.textContent = "";
    return;
  }
  const format = els.reportFormatSelect.value;
  els.reportPreview.textContent =
    format === "json" ? buildExportJson(state.loadedArtifact) : buildExportMarkdown(state.loadedArtifact);
}

/* ---------- Master Render & Artifact Lifecycle ---------- */

function renderAllViews() {
  if (!state.loadedArtifact) {
    return;
  }
  const artifact = state.loadedArtifact;
  els.artifactName.textContent = artifact.name;
  els.clearArtifactBtn.hidden = false;
  els.importBanner.classList.add("is-compact");

  renderMetrics(artifact);
  renderMetadata(artifact.metadata);
  populateProtocolOptions(artifact);
  populateGraphHostFilter(artifact);
  renderResults();
  renderSurfaceView(artifact);
  renderServicesView();
  renderGraph();
  renderEvidenceView(artifact);
  renderReportPreview();
}

function clearDashboard() {
  state.loadedArtifact = null;
  state.selectedGraphNodeId = null;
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
  els.reportPreview.textContent = "";

  els.filterStatus.textContent = "";
  els.hostFilter.value = "";
  els.portFilter.value = "";
  els.serviceFilter.value = "";
  els.statusFilter.value = "";
  els.protocolFilter.value = "";
  els.servicesSearch.value = "";
  els.servicesProtocolFilter.value = "";

  switchView(state.activeView);
}

async function handleArtifactFile(file) {
  if (!file) {
    return;
  }

  els.fileName.textContent = file.name;
  els.loadSpinner.hidden = false;
  els.loadStatus.dataset.state = "";
  els.loadStatus.textContent = "Reading and validating artifact locally...";

  try {
    const buffer = await file.arrayBuffer();
    if (buffer.byteLength === 0) {
      throw new Error("The selected file is empty.");
    }
    const rawText = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
    const payload = JSON.parse(rawText);
    const sha256 = await computeSha256(buffer);

    state.loadedArtifact = normalizeArtifact(payload, file.name, buffer.byteLength, sha256);
    state.selectedGraphNodeId = null;

    renderAllViews();
    switchView(state.activeView === "settings" ? "overview" : state.activeView);

    els.loadStatus.dataset.state = "success";
    els.loadStatus.textContent = `Loaded ${file.name} locally (${state.loadedArtifact.hosts.length} host(s)).`;
    showToast(`Artifact "${file.name}" loaded locally.`, "success");
  } catch (error) {
    clearDashboard();
    els.loadStatus.dataset.state = "error";
    const message =
      error instanceof SyntaxError
        ? "Could not read this file as valid JSON."
        : text(error?.message, "Could not load this artifact.");
    els.loadStatus.textContent = message;
    showToast(message, "error");
  } finally {
    els.loadSpinner.hidden = true;
  }
}

/* ---------- Event Listeners ---------- */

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
  const isJson = els.reportFormatSelect.value === "json";
  const content = els.reportPreview.textContent || "";
  const blob = new Blob([content], { type: isJson ? "application/json" : "text/markdown" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const baseName = state.loadedArtifact.name.replace(/\.json$/i, "");
  link.href = url;
  link.download = `${baseName}-summary.${isJson ? "json" : "md"}`;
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
    renderEvidenceView(state.loadedArtifact);
    renderReportPreview();
  }
  showToast(`Timestamps set to ${state.timezone.toUpperCase()}.`, "info");
});
