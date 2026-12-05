import { test, expect } from "@playwright/test";

const BENCHMARK_SIZES = [100, 500, 1_000, 2_500];
const INITIAL_GRAPH_NODE_LIMIT = 600;
const GRAPH_NODE_BATCH_SIZE = 500;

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

test("benchmarks RECONMIND graph import and interaction at four artifact sizes", async ({ page }, testInfo) => {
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

  await page.goto("/");
  await expect(page.locator("#auth-screen")).toBeHidden();

  const results = [];

  for (const hostCount of BENCHMARK_SIZES) {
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
        jsHeapUsedBytes: Number.isFinite(performance.memory?.usedJSHeapSize)
          ? performance.memory.usedJSHeapSize
          : null,
        domElementCount: document.querySelectorAll("*").length,
      };
    }, importStartedAt);

    await page.locator('[data-view="graph"]').click();
    const svg = page.locator("#network-graph-svg");
    const svgNodes = svg.locator(".graph-node");
    const initiallyVisibleNodes = Math.min(expected.nodes, INITIAL_GRAPH_NODE_LIMIT);
    await expect(svgNodes).toHaveCount(initiallyVisibleNodes, { timeout: 30_000 });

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

    const firstNode = svg.locator(".graph-node").first();
    const selectionStart = await page.evaluate(() => performance.now());
    await firstNode.click();
    await expect(firstNode).toHaveAttribute("aria-pressed", "true");
    const selectionUpdateMs = await page.evaluate(
      (startTime) => Number((performance.now() - startTime).toFixed(1)),
      selectionStart,
    );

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
      nextBatchRenderMs: batchRenderMs,
      nodeSelectionUpdateMs: selectionUpdateMs,
      browserHeapUsedMiB: importMetrics.jsHeapUsedBytes === null
        ? null
        : Number((importMetrics.jsHeapUsedBytes / (1024 * 1024)).toFixed(1)),
      documentElementCount: importMetrics.domElementCount,
    };
    results.push(result);
    console.log(`GRAPH_BENCHMARK ${JSON.stringify(result)}`);
  }

  expect(pageErrors).toEqual([]);
  await testInfo.attach("reconmind-graph-benchmark.json", {
    body: Buffer.from(JSON.stringify(results, null, 2)),
    contentType: "application/json",
  });

  console.log("\nRECONMIND GRAPH BENCHMARK SUMMARY");
  console.table(results);
});
