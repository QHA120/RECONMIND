"use strict";

const fileInput = document.querySelector("#scan-file");
const fileName = document.querySelector("#file-name");
const loadStatus = document.querySelector("#load-status");
const dashboard = document.querySelector("#dashboard");
const emptyState = document.querySelector("#empty-state");
const metadataList = document.querySelector("#metadata-list");
const hostList = document.querySelector("#host-list");
const hostFilter = document.querySelector("#host-filter");
const portFilter = document.querySelector("#port-filter");
const serviceFilter = document.querySelector("#service-filter");
const clearFilters = document.querySelector("#clear-filters");
const filterStatus = document.querySelector("#filter-status");
const artifactName = document.querySelector("#artifact-name");
const hostTotal = document.querySelector("#host-total");
const hostVisible = document.querySelector("#host-visible");
const serviceTotal = document.querySelector("#service-total");

let loadedArtifact = null;

const metadataLabels = {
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
  start: "Started (epoch)",
  start_human: "Started",
  summary: "Scan result",
  version: "Scanner version",
  xml_output_version: "XML format version",
};

function text(value, fallback = "") {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

function array(value) {
  return Array.isArray(value) ? value : [];
}

function normalizeMetadata(payload) {
  if (payload.scan_metadata && typeof payload.scan_metadata === "object") {
    return payload.scan_metadata;
  }

  const scan = payload.scan && typeof payload.scan === "object" ? payload.scan : {};
  const runstats = scan.runstats && typeof scan.runstats === "object" ? scan.runstats : {};
  const source = payload.source && typeof payload.source === "object" ? payload.source : {};
  const evidence =
    source.evidence && typeof source.evidence === "object" ? source.evidence : {};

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
        return { address, type: "" };
      }
      if (!address || typeof address !== "object") {
        return null;
      }
      return {
        address: text(address.address),
        type: text(address.type).toLowerCase(),
        vendor: text(address.vendor),
      };
    })
    .filter((address) => address && address.address);
}

function normalizeHostnames(host) {
  return array(host.hostnames)
    .map((hostname) => (typeof hostname === "string" ? hostname : text(hostname?.name)))
    .filter(Boolean);
}

function normalizeService(service) {
  const port = Number.isInteger(service?.port) ? service.port : null;
  return {
    port,
    protocol: text(service?.protocol, "unknown"),
    name: text(service?.service ?? service?.service_name ?? service?.name, "unknown"),
    product: text(service?.product),
    version: text(service?.version),
  };
}

function parseLegacyService(entry) {
  const match = text(entry).match(/^(\d+)\/([^:]+):\s*([^(\r\n]+?)(?:\s+\((.+)\))?$/);
  if (!match) {
    return { port: null, protocol: "unknown", name: text(entry, "unknown"), product: "", version: "" };
  }
  return {
    port: Number(match[1]),
    protocol: match[2].trim(),
    name: match[3].trim(),
    product: match[4] || "",
    version: "",
  };
}

function normalizeServices(host) {
  if (Array.isArray(host.open_services)) {
    return host.open_services.map(normalizeService);
  }
  if (Array.isArray(host.ports)) {
    return host.ports
      .filter((port) => port && typeof port === "object" && port.state === "open")
      .map((port) => normalizeService({
        port: port.port,
        protocol: port.protocol,
        name: port.service?.name,
        product: port.service?.product,
        version: port.service?.version,
      }));
  }
  return array(host.open_ports).map(parseLegacyService);
}

function normalizeHost(host) {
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

  return {
    addresses: normalAddresses,
    hostnames: normalizeHostnames(host),
    macAddresses,
    services: normalizeServices(host),
  };
}

function normalizeArtifact(payload, name) {
  if (!payload || typeof payload !== "object" || !Array.isArray(payload.hosts)) {
    throw new Error("The JSON file must contain a hosts array.");
  }
  return {
    name,
    metadata: normalizeMetadata(payload),
    hosts: payload.hosts
      .filter((host) => host && typeof host === "object")
      .map(normalizeHost),
  };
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

function renderMetadata(metadata) {
  metadataList.replaceChildren();
  for (const [key, value] of Object.entries(metadata).sort(([left], [right]) =>
    left.localeCompare(right),
  )) {
    if (value === null || value === undefined || String(value).trim() === "") {
      continue;
    }
    const item = document.createElement("div");
    const label = metadataLabels[key] || key.replaceAll("_", " ");
    appendText(item, "dt", "", label);
    appendText(item, "dd", "", String(value));
    metadataList.append(item);
  }
}

function currentFilters() {
  return {
    host: hostFilter.value.trim().toLocaleLowerCase(),
    port: portFilter.value.trim(),
    service: serviceFilter.value.trim().toLocaleLowerCase(),
  };
}

function filterHosts() {
  if (!loadedArtifact) {
    return [];
  }
  const filters = currentFilters();
  return loadedArtifact.hosts
    .map((host) => {
      const hostMatches =
        !filters.host ||
        [...host.addresses, ...host.hostnames]
          .some((value) => value.toLocaleLowerCase().includes(filters.host));
      const services = host.services.filter((service) => {
        const portMatches = !filters.port || String(service.port) === filters.port;
        const serviceMatches =
          !filters.service ||
          service.name.toLocaleLowerCase().includes(filters.service) ||
          service.product.toLocaleLowerCase().includes(filters.service);
        return portMatches && serviceMatches;
      });
      const serviceFilterActive = Boolean(filters.port || filters.service);
      return {
        ...host,
        services: serviceFilterActive ? services : host.services,
        matches: hostMatches && (!serviceFilterActive || services.length > 0),
      };
    })
    .filter((host) => host.matches);
}

function renderHost(host, index) {
  const card = document.createElement("article");
  card.className = "host-card";
  const heading = document.createElement("div");
  heading.className = "host-heading";
  appendText(
    heading,
    "h3",
    "",
    host.addresses.join(", ") || host.hostnames[0] || `Host ${index + 1}`,
  );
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

  if (!host.services.length) {
    appendText(card, "p", "empty-results", "No matching open services.");
    return card;
  }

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
    appendText(row, "td", "", service.protocol);
    appendText(row, "td", "", service.name);
    appendText(row, "td", "", service.product || "-");
    appendText(row, "td", "", service.version || "-");
    body.append(row);
  });
  table.append(body);
  card.append(table);
  return card;
}

function renderResults() {
  if (!loadedArtifact) {
    return;
  }
  const hosts = filterHosts();
  const services = hosts.reduce((total, host) => total + host.services.length, 0);
  hostTotal.textContent = String(loadedArtifact.hosts.length);
  hostVisible.textContent = String(hosts.length);
  serviceTotal.textContent = String(services);
  filterStatus.textContent = `${hosts.length} of ${loadedArtifact.hosts.length} hosts shown`;
  hostList.replaceChildren();

  if (!hosts.length) {
    appendText(hostList, "p", "empty-results", "No hosts match these filters.");
    return;
  }
  hosts.forEach((host, index) => hostList.append(renderHost(host, index)));
}

function clearDashboard() {
  loadedArtifact = null;
  dashboard.hidden = true;
  emptyState.hidden = false;
  metadataList.replaceChildren();
  hostList.replaceChildren();
  filterStatus.textContent = "";
  hostFilter.value = "";
  portFilter.value = "";
  serviceFilter.value = "";
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files?.[0];
  if (!file) {
    return;
  }
  fileInput.value = "";
  fileName.textContent = file.name;
  loadStatus.dataset.state = "";
  loadStatus.textContent = "Reading artifact locally...";
  try {
    const payload = JSON.parse(await file.text());
    loadedArtifact = normalizeArtifact(payload, file.name);
    artifactName.textContent = file.name;
    renderMetadata(loadedArtifact.metadata);
    dashboard.hidden = false;
    emptyState.hidden = true;
    loadStatus.textContent = "Artifact loaded locally.";
    renderResults();
  } catch (error) {
    clearDashboard();
    loadStatus.dataset.state = "error";
    loadStatus.textContent =
      error instanceof SyntaxError
        ? "Could not read this file as valid JSON."
        : text(error?.message, "Could not load this artifact.");
  }
});

[hostFilter, portFilter, serviceFilter].forEach((input) =>
  input.addEventListener("input", renderResults),
);

clearFilters.addEventListener("click", () => {
  hostFilter.value = "";
  portFilter.value = "";
  serviceFilter.value = "";
  renderResults();
});
