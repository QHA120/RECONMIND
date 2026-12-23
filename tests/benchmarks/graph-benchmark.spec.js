import { test, expect } from "@playwright/test";

const BENCHMARK_SIZES = [100, 500, 1_000, 2_500];
const INITIAL_GRAPH_NODE_LIMIT = 600;
const GRAPH_NODE_BATCH_SIZE = 500;
const HOST_CARD_BATCH_SIZE = 40;
const SERVICE_ROW_BATCH_SIZE = 100;

function makeGraphArtifact(hostCount) {
  return {
    scan: { scanner: "Nmap", purpose: "isolated RECONMIND graph benchmark" },
    source: {
      type: "playwright-performance-benchmark",
      authorization_required: "Synthetic test data only; no hosts are contacted",
    },
    hosts: Array.from({ length: hostCount }, (_, index) => {
      const thirdOctet = Math.floor(index / 254);
      const fourthOctet = (index % 254) + 1;
      return {
        status: "up",
        addresses: [
          { address: `10.40.${thirdOctet}.${fourthOctet}`, type: "ipv4" },
        ],
        hostnames: [{ name: `benchmark-${index + 1}.example.test`, type: "PTR" }],
        ports: [
          {
            port: 22,
            protocol: "tcp",
            state: "open",
            service: { name: "ssh", product: "OpenSSH", version: "9.2p1" },
          },
          {
            port: 443,
            protocol: "tcp",
            state: "open",
            service: { name: "https", product: "nginx", version: "1.26" },
          },
        ],
      };
    }),
  };
}

function graphCounts(hostCount) {
  return {
    nodes: hostCount * 4,
    edges: hostCount * 3,
  };
}

async function uploadArtifact(page, filename, artifact) {
  const buffer = Buffer.from(JSON.stringify(artifact));
  if (buffer.byteLength > 10 * 1024 * 1024) {
    throw new Error(`${filename} exceeded the 10 MiB browser import limit`);
  }
  await page.locator("#scan-file").setInputFiles({
    name: filename,
    mimeType: "application/json",
    buffer,
  });
  return buffer.byteLength;
}

async function readJsHeapBytes(page, cdp) {
  if (cdp) {
    try {
      const { metrics } = await cdp.send("Performance.getMetrics");
      const used = metrics.find((metric) => metric.name === "JSHeapUsedSize");
      if (Number.isFinite(used?.value)) {
        return { bytes: used.value, source: "cdp" };
      }
    } catch {
      // Fall back to performance.memory when CDP metrics are unavailable.
    }
  }
  const fallbackBytes = await page.evaluate(() =>
    Number.isFinite(performance.memory?.usedJSHeapSize)
      ? performance.memory.usedJSHeapSize
      : null,
  );
  return {
    bytes: fallbackBytes,
    source: fallbackBytes === null ? "unavailable" : "performance.memory",
  };
}

test("benchmarks RECONMIND graph import and interaction at four artifact sizes", async ({ page }, testInfo) => {
  test.setTimeout(240_000);
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await page.addInitScript(() => {
    window.__reconmindBenchmarkLongTasks = [];
    if (
      "PerformanceObserver" in window &&
      PerformanceObserver.supportedEntryTypes?.includes("longtask")
    ) {
      const observer = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          window.__reconmindBenchmarkLongTasks.push({
            startTime: entry.startTime,
            duration: entry.duration,
          });
        }
      });
      observer.observe({ type: "longtask", buffered: true });
    }
  });

  await page.route("**/api/v1/orgs", (route) =>
    route.fulfill({
      status: 404,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Not Found" }),
    }),
  );
  let cdp = null;
  try {
    cdp = await page.context().newCDPSession(page);
    await cdp.send("Performance.enable");
  } catch {
    cdp = null;
  }

  const results = [];

  try {
    for (const [sizeIndex, hostCount] of BENCHMARK_SIZES.entries()) {
      if (sizeIndex > 0) {
        await page.goto("about:blank");
      }
      await page.goto("/");
      await expect(page.locator("#auth-screen")).toHaveCount(0);
      await expect(page.locator("#scan-file")).toBeAttached();
      await page.locator('[data-view="overview"]').click();

    const filename = `graph-benchmark-${hostCount}.json`;
    const artifact = makeGraphArtifact(hostCount);
    const expected = graphCounts(hostCount);
    const payloadBytes = Buffer.byteLength(JSON.stringify(artifact));
    const importStartedAt = await page.evaluate(() => performance.now());

    await uploadArtifact(page, filename, artifact);
    await expect(page.locator("#load-status")).toContainText(
      `Loaded ${filename}`,
      { timeout: 120_000 },
    );

    const importMetrics = await page.evaluate((startTime) => {
      const longTasks = window.__reconmindBenchmarkLongTasks.filter(
        (task) => task.startTime >= startTime,
      );
      return {
        durationMs: Number((performance.now() - startTime).toFixed(1)),
        longTaskCount: longTasks.length,
        longestTaskMs: Number(
          Math.max(0, ...longTasks.map((task) => task.duration)).toFixed(1),
        ),
        totalLongTaskMs: Number(
          longTasks.reduce((sum, task) => sum + task.duration, 0).toFixed(1),
        ),
        domElementCount: document.querySelectorAll("*").length,
      };
    }, importStartedAt);
    const importHeap = await readJsHeapBytes(page, cdp);

    const graphSwitchStart = await page.evaluate(() => performance.now());
    await page.locator('[data-view="graph"]').click();
    const svg = page.locator("#network-graph-svg");
    const svgNodes = svg.locator(".graph-node");
    const initiallyVisibleNodes = Math.min(expected.nodes, INITIAL_GRAPH_NODE_LIMIT);
    await expect(svgNodes).toHaveCount(initiallyVisibleNodes, { timeout: 30_000 });
    const graphInitialRenderMs = await page.evaluate(
      (startTime) => Number((performance.now() - startTime).toFixed(1)),
      graphSwitchStart,
    );

    const graphStatus = await page.locator("#graph-render-status").innerText();
    if (expected.nodes > INITIAL_GRAPH_NODE_LIMIT) {
      expect(graphStatus).toContain(
        `Showing ${initiallyVisibleNodes.toLocaleString()} of ${expected.nodes.toLocaleString()} nodes`,
      );
    } else {
      expect(graphStatus).toContain(
        `All ${expected.nodes.toLocaleString()} nodes and ${expected.edges.toLocaleString()} relationships are rendered.`,
      );
    }

    let batchRenderMs = null;
    if (expected.nodes > initiallyVisibleNodes) {
      const batchStart = await page.evaluate(() => performance.now());
      await page.locator("#graph-render-more").click();
      const nextVisibleNodes = Math.min(
        expected.nodes,
        initiallyVisibleNodes + GRAPH_NODE_BATCH_SIZE,
      );
      await expect(svgNodes).toHaveCount(nextVisibleNodes, { timeout: 30_000 });
      batchRenderMs = await page.evaluate(
        (startTime) => Number((performance.now() - startTime).toFixed(1)),
        batchStart,
      );
    }

    const initialViewBox = await svg.getAttribute("viewBox");
    const zoomStart = await page.evaluate(() => performance.now());
    await page.locator("#graph-zoom-in").click();
    await expect.poll(() => svg.getAttribute("viewBox")).not.toBe(initialViewBox);
    const graphZoomUpdateMs = await page.evaluate(
      (startTime) => Number((performance.now() - startTime).toFixed(1)),
      zoomStart,
    );

    await page.locator("#graph-reset").click();
    await expect.poll(() => svg.getAttribute("viewBox")).toBe(initialViewBox);

    const visibleNodeIndex = await page.evaluate(() => {
      const svgEl = document.querySelector("#network-graph-svg");
      if (!svgEl) return 0;
      const rect = svgEl.getBoundingClientRect();
      const nodes = Array.from(svgEl.querySelectorAll(".graph-node"));
      const idx = nodes.findIndex((el) => {
        const box = el.getBoundingClientRect();
        const cx = box.left + box.width / 2;
        const cy = box.top + box.height / 2;
        return (
          box.width > 0 &&
          box.height > 0 &&
          cx >= rect.left &&
          cx <= rect.right &&
          cy >= rect.top &&
          cy <= rect.bottom
        );
      });
      return idx >= 0 ? idx : 0;
    });

    const targetNode = svg.locator(".graph-node").nth(visibleNodeIndex);
    await targetNode.scrollIntoViewIfNeeded();
    const selectionStart = await page.evaluate(() => performance.now());
    await targetNode.click();
    await expect(targetNode).toHaveAttribute("aria-pressed", "true");
    const selectionUpdateMs = await page.evaluate(
      (startTime) => Number((performance.now() - startTime).toFixed(1)),
      selectionStart,
    );

    const expectedInitialHosts = Math.min(hostCount, HOST_CARD_BATCH_SIZE);
    const hostsStart = await page.evaluate(() => performance.now());
    await page.locator('[data-view="hosts"]').click();
    const hostCards = page.locator("#host-list .host-card");
    await expect(hostCards).toHaveCount(expectedInitialHosts, { timeout: 30_000 });
    const hostsViewRenderMs = await page.evaluate(
      (startTime) => Number((performance.now() - startTime).toFixed(1)),
      hostsStart,
    );

    let hostsNextBatchMs = null;
    if (hostCount > expectedInitialHosts) {
      const hostBatchIncrement = Math.min(
        HOST_CARD_BATCH_SIZE,
        hostCount - expectedInitialHosts,
      );
      const hostsBatchStart = await page.evaluate(() => performance.now());
      await page.getByRole("button", {
        name: `Show ${hostBatchIncrement.toLocaleString()} more hosts`,
      }).click();
      await expect(hostCards).toHaveCount(expectedInitialHosts + hostBatchIncrement, {
        timeout: 30_000,
      });
      hostsNextBatchMs = await page.evaluate(
        (startTime) => Number((performance.now() - startTime).toFixed(1)),
        hostsBatchStart,
      );
    }

    const totalServices = hostCount * 2;
    const expectedInitialServices = Math.min(totalServices, SERVICE_ROW_BATCH_SIZE);
    const servicesStart = await page.evaluate(() => performance.now());
    await page.locator('[data-view="services"]').click();
    const serviceRows = page.locator("#services-table-body > tr:has(td:nth-child(2))");
    await expect(serviceRows).toHaveCount(expectedInitialServices, { timeout: 30_000 });
    const servicesViewRenderMs = await page.evaluate(
      (startTime) => Number((performance.now() - startTime).toFixed(1)),
      servicesStart,
    );

    let servicesNextBatchMs = null;
    if (totalServices > expectedInitialServices) {
      const serviceBatchIncrement = Math.min(
        SERVICE_ROW_BATCH_SIZE,
        totalServices - expectedInitialServices,
      );
      const servicesBatchStart = await page.evaluate(() => performance.now());
      await page.getByRole("button", {
        name: `Show ${serviceBatchIncrement.toLocaleString()} more endpoints`,
      }).click();
      await expect(serviceRows).toHaveCount(
        expectedInitialServices + serviceBatchIncrement,
        { timeout: 30_000 },
      );
      servicesNextBatchMs = await page.evaluate(
        (startTime) => Number((performance.now() - startTime).toFixed(1)),
        servicesBatchStart,
      );
    }

    const postMetrics = await page.evaluate(() => ({
      domElementCount: document.querySelectorAll("*").length,
    }));
    const postHeap = await readJsHeapBytes(page, cdp);

    const result = {
      hosts: hostCount,
      expectedNodes: expected.nodes,
      expectedRelationships: expected.edges,
      payloadKiB: Number((payloadBytes / 1024).toFixed(1)),
      importDurationMs: importMetrics.durationMs,
      longTaskCount: importMetrics.longTaskCount,
      longestLongTaskMs: importMetrics.longestTaskMs,
      totalLongTaskMs: importMetrics.totalLongTaskMs,
      graphNodesInitiallyRendered: initiallyVisibleNodes,
      graphInitialRenderMs,
      nextBatchRenderMs: batchRenderMs,
      graphZoomUpdateMs,
      nodeSelectionUpdateMs: selectionUpdateMs,
      hostsViewRenderMs,
      hostsNextBatchMs,
      servicesViewRenderMs,
      servicesNextBatchMs,
      browserHeapUsedMiB: importHeap.bytes === null
        ? null
        : Number((importHeap.bytes / (1024 * 1024)).toFixed(1)),
      postInteractionHeapMiB: postHeap.bytes === null
        ? null
        : Number((postHeap.bytes / (1024 * 1024)).toFixed(1)),
      heapSource: postHeap.source,
      documentElementCount: importMetrics.domElementCount,
      postInteractionDomCount: postMetrics.domElementCount,
    };
    results.push(result);
    console.log(`GRAPH_BENCHMARK ${JSON.stringify(result)}`);
    }
  } finally {
    await cdp?.detach().catch(() => {});
  }

  expect(pageErrors).toEqual([]);
  await testInfo.attach("reconmind-graph-benchmark.json", {
    body: Buffer.from(JSON.stringify(results, null, 2)),
    contentType: "application/json",
  });

  console.log("\nRECONMIND GRAPH BENCHMARK SUMMARY");
  console.table(results);
});
