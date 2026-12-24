import { test, expect } from "@playwright/test";

const validArtifact = {
  scan: { scanner: "Nmap", purpose: "isolated browser regression fixture" },
  source: { type: "playwright-browser-test", authorization_required: "Test-only fixture" },
  hosts: [],
};


function makeGraphArtifact(hostCount = 2) {
  return {
    scan: { scanner: "Nmap", purpose: "isolated graph browser fixture" },
    source: { type: "playwright-graph-test", authorization_required: "Test-only fixture" },
    hosts: Array.from({ length: hostCount }, (_, index) => ({
      status: "up",
      addresses: [{ address: `10.${Math.floor(index / 65025)}.${Math.floor((index % 65025) / 255)}.${(index % 255) + 1}`, type: "ipv4" }],
      hostnames: [{ name: `node-${String(index + 1).padStart(4, "0")}.lab.test`, type: "PTR" }],
      ports: [
        { port: 22, protocol: "tcp", state: "open", service: { name: "ssh", product: "OpenSSH", version: "9.2" } },
        { port: 443, protocol: "tcp", state: "open", service: { name: "https", product: "nginx", version: "1.26" } },
      ],
    })),
  };
}

async function uploadJson(page, filename, payload) {
  await page.locator("#scan-file").setInputFiles({
    name: filename,
    mimeType: "application/json",
    buffer: Buffer.isBuffer(payload)
      ? payload
      : Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload)),
  });
}

async function stubV1Unavailable(page) {
  await page.route("**/api/v1/orgs", (route) =>
    route.fulfill({
      status: 404,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Not Found" }),
    }),
  );
}

test.describe("RECONMIND local browser regression", () => {
  test("serves local health and baseline security headers without public docs", async ({ request }) => {
    const response = await request.get("/api/health");
    expect(response.ok()).toBeTruthy();
    const health = await response.json();
    expect(health.application).toBe("RECONMIND");
    expect(health.api_status).toBe("ok");

    const headers = response.headers();
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["x-frame-options"]).toBe("DENY");
    expect(headers["referrer-policy"]).toBe("no-referrer");
    expect(headers["cache-control"]).toContain("no-store");

    expect((await request.get("/docs")).status()).toBe(404);
    expect((await request.get("/openapi.json")).status()).toBe(404);
  });

  test("loads the dashboard in local mode without making external requests", async ({ page }) => {
    const externalRequests = [];
    const testOrigin = `http://127.0.0.1:${process.env.RECONMIND_BROWSER_TEST_PORT || "18765"}`;
    page.on("request", (request) => {
      const requestUrl = new URL(request.url());
      if (requestUrl.origin !== testOrigin) {
        externalRequests.push(request.url());
      }
    });

    await page.goto("/");
    await expect(page).toHaveTitle(/RECONMIND/i);
    await expect(page.locator("#auth-screen")).toHaveCount(0);
    await expect(page.locator("#scan-file")).toHaveCount(1);
    await expect(page.locator('[data-view="overview"]')).toHaveAttribute("aria-current", "page");
    expect(externalRequests).toEqual([]);
  });

  test("uploads a JSON artifact through the live local v1 SQLite workspace", async ({ page }) => {
    const pageErrors = [];
    const externalRequests = [];
    const testOrigin = `http://127.0.0.1:${process.env.RECONMIND_BROWSER_TEST_PORT || "18765"}`;
    page.on("pageerror", (error) => pageErrors.push(error.message));
    page.on("request", (request) => {
      const requestUrl = new URL(request.url());
      if (requestUrl.origin !== testOrigin) {
        externalRequests.push(request.url());
      }
    });

    await page.goto("/");
    await expect(page.locator("body")).toHaveClass(/v1-cloud-active/);

    const uploadResponsePromise = page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === "/api/v1/scans/upload" &&
        response.request().method() === "POST",
    );
    await uploadJson(page, "v1-workspace-valid.json", validArtifact);
    const uploadResponse = await uploadResponsePromise;
    expect(uploadResponse.status()).toBe(201);
    const uploadBody = await uploadResponse.json();
    expect(uploadBody.scan?.id).toBeTruthy();

    await expect(page.locator("#v1-workspace-root")).toBeVisible();
    await expect(page.locator('[data-view="graph"]')).toHaveAttribute("aria-current", "page");
    expect(externalRequests).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test("surfaces observation history, source states, and manual status overrides", async ({ page }) => {
    const pageErrors = [];
    const externalRequests = [];
    const testOrigin = `http://127.0.0.1:${process.env.RECONMIND_BROWSER_TEST_PORT || "18765"}`;
    page.on("pageerror", (error) => pageErrors.push(error.message));
    page.on("request", (request) => {
      const requestUrl = new URL(request.url());
      if (requestUrl.origin !== testOrigin) {
        externalRequests.push(request.url());
      }
    });

    const fixture = {
      scan: { scanner: "Nmap", purpose: "observation ui playwright fixture" },
      source: { type: "playwright-obs-ui-test", authorization_required: "Test-only fixture" },
      hosts: [
        {
          status: "up",
          addresses: [{ address: "10.250.0.10", type: "ipv4" }],
          hostnames: [{ name: "obs-ui-01.lab.test", type: "PTR" }],
          ports: [
            {
              port: 443,
              protocol: "tcp",
              state: "open",
              service: { name: "https", product: "nginx", version: "1.26" },
            },
          ],
        },
      ],
    };

    await page.goto("/");
    await expect(page.locator("body")).toHaveClass(/v1-cloud-active/);

    const uploadPromise = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/v1/scans/upload" &&
        res.request().method() === "POST",
    );
    await uploadJson(page, "obs-ui-fixture.json", fixture);
    const uploadRes = await uploadPromise;
    expect(uploadRes.status()).toBe(201);
    const uploadBody = await uploadRes.json();
    expect(uploadBody.scan?.finding_count).toBeGreaterThan(0);
    const sourceTool = uploadBody.scan?.source_tool || "nmap";

    const surfaceBtn = page.locator('.v1-rail-btn[title="Attack Surface"]');
    await expect(surfaceBtn).toBeVisible();
    await surfaceBtn.click();

    const row = page.locator("#view-surface .v1-table tbody tr", { hasText: "obs-ui-01.lab.test" }).first();
    await expect(row).toBeVisible();
    await expect(row.locator(".v1-obs-pill", { hasText: sourceTool }).first()).toBeVisible();
    await expect(row.locator(".v1-obs-pill.is-count")).toContainText("1 obs");
    await expect(row.locator(".v1-status-src-tag.is-auto")).toContainText("Auto");

    const detailPromise = page.waitForResponse(
      (res) =>
        /^\/api\/v1\/findings\/[^/]+$/.test(new URL(res.url()).pathname) &&
        res.request().method() === "GET",
    );
    await row.getByRole("button", { name: "Inspect" }).click();
    const detailRes = await detailPromise;
    expect(detailRes.status()).toBe(200);

    const dialog = page.locator("#v1-detail-modal");
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText("Per-Scanner State (1)");
    await expect(dialog.locator(".v1-src-state-pill")).toHaveCount(1);
    await expect(dialog).toContainText("Observations History (1)");
    await expect(dialog.locator(".v1-obs-card")).toHaveCount(1);

    const patchFixedPromise = page.waitForResponse(
      (res) =>
        /^\/api\/v1\/findings\/[^/]+$/.test(new URL(res.url()).pathname) &&
        res.request().method() === "PATCH",
    );
    await dialog.locator(".v1-status-pill-btn", { hasText: "Fixed" }).click();
    const patchFixedRes = await patchFixedPromise;
    expect(patchFixedRes.status()).toBe(200);
    await expect(dialog).toContainText("Manual override");

    const patchOpenPromise = page.waitForResponse(
      (res) =>
        /^\/api\/v1\/findings\/[^/]+$/.test(new URL(res.url()).pathname) &&
        res.request().method() === "PATCH",
    );
    await dialog.locator(".v1-status-pill-btn", { hasText: "Open" }).click();
    const patchOpenRes = await patchOpenPromise;
    expect(patchOpenRes.status()).toBe(200);

    await dialog.getByRole("button", { name: "Close" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(row.locator(".v1-status-src-tag.is-manual")).toContainText("Manual");

    expect(externalRequests).toEqual([]);
    expect(pageErrors).toEqual([]);
  });
});

test.describe("RECONMIND legacy browser-memory viewer (v1 API unavailable)", () => {
  test.beforeEach(async ({ page }) => {
    await stubV1Unavailable(page);
  });

  test("shows each authentic import stage in order and then dismisses the pipeline", async ({ page }) => {
    await page.goto("/");
    await uploadJson(page, "browser-valid.json", validArtifact);

    const pipeline = page.locator("#import-pipeline");
    await expect(pipeline).toBeVisible();

    for (const stage of ["read", "decode", "hash", "normalize", "render"]) {
      await expect(page.locator(`[data-import-stage="${stage}"]`)).toHaveAttribute(
        "data-state",
        "active",
        { timeout: 10_000 },
      );
    }

    await expect(page.locator("#load-status")).toContainText("Loaded browser-valid.json", {
      timeout: 15_000,
    });
    await expect(pipeline).toBeHidden({ timeout: 15_000 });
  });

  test("rejects malformed JSON without discarding the previously loaded artifact", async ({ page }) => {
    await page.goto("/");
    await uploadJson(page, "known-good.json", validArtifact);
    await expect(page.locator("#load-status")).toContainText("Loaded known-good.json", {
      timeout: 15_000,
    });
    await expect(page.locator("#import-pipeline")).toBeHidden({ timeout: 15_000 });

    await uploadJson(page, "malformed.json", "{ this is not valid JSON");
    await expect(page.locator("#load-status")).toContainText(
      "Could not read this file as valid JSON.",
      { timeout: 10_000 },
    );
    await expect(page.locator("#load-status")).toContainText(
      "The previously loaded artifact remains available.",
    );
    await expect(page.locator("#file-name")).toHaveText("known-good.json");
    await expect(page.locator("#dashboard")).toBeVisible();
  });

  test("rejects files larger than 10 MiB before reading their contents", async ({ page }) => {
    await page.addInitScript(() => {
      window.__browserTestBlobReads = 0;
      const originalArrayBuffer = Blob.prototype.arrayBuffer;
      Blob.prototype.arrayBuffer = function (...args) {
        window.__browserTestBlobReads += 1;
        return originalArrayBuffer.apply(this, args);
      };
    });
    await page.goto("/");
    const oversized = Buffer.alloc(10 * 1024 * 1024 + 1, 0x20);
    await uploadJson(page, "oversized.json", oversized);

    await expect(page.locator("#load-status")).toContainText("10 MiB", {
      timeout: 10_000,
    });
    await expect(page.locator("#load-status")).toHaveAttribute("data-state", "error");
    expect(await page.evaluate(() => window.__browserTestBlobReads)).toBe(0);
  });

  test("rejects a second import while the first import is running", async ({ page }) => {
    await page.goto("/");
    await uploadJson(page, "first-import.json", validArtifact);
    await uploadJson(page, "second-import.json", validArtifact);

    await expect(page.locator('.toast[data-tone="info"]')).toContainText(
      "An artifact import is already in progress",
      { timeout: 5_000 },
    );
    await expect(page.locator("#load-status")).toContainText("Loaded first-import.json", {
      timeout: 15_000,
    });
  });

  test("keeps navigation responsive after loading an artifact", async ({ page }) => {
    await page.goto("/");
    await uploadJson(page, "navigation-fixture.json", validArtifact);
    await expect(page.locator("#load-status")).toContainText("Loaded navigation-fixture.json", {
      timeout: 15_000,
    });

    for (const view of ["surface", "hosts", "services", "graph", "evidence", "reports", "settings", "overview"]) {
      const navigationItem = page.locator(`[data-view="${view}"]`);
      await navigationItem.click();
      await expect(navigationItem).toHaveAttribute("aria-current", "page");
    }
  });

  test("keeps graph selection, host filtering, and zoom responsive", async ({ page }) => {
    await page.goto("/");
    await uploadJson(page, "graph-interactions.json", makeGraphArtifact(2));
    await expect(page.locator("#load-status")).toContainText("Loaded graph-interactions.json", {
      timeout: 15_000,
    });
    await page.locator('[data-view="graph"]').click();

    const svg = page.locator("#network-graph-svg");
    await expect(svg.locator(".graph-node--host")).toHaveCount(2);
    await expect(svg.locator(".graph-node--service")).toHaveCount(4);

    const initialViewBox = await svg.getAttribute("viewBox");
    await page.locator("#graph-zoom-in").click();
    await expect.poll(() => svg.getAttribute("viewBox")).not.toBe(initialViewBox);

    await svg.locator(".graph-node--service").first().click();
    await expect(page.locator("#graph-inspector-body")).toContainText("OpenSSH");
    await expect(svg.locator(".graph-node--service").first()).toHaveAttribute("aria-pressed", "true");

    await page.locator("#graph-host-filter").selectOption("1");
    await expect(svg.locator(".graph-node--host")).toHaveCount(1);
    await expect(svg.locator(".graph-node--service")).toHaveCount(2);

    await page.locator("#graph-show-services").uncheck();
    await expect(svg.locator(".graph-node--service")).toHaveCount(0);
    await expect(svg.locator(".graph-node--host")).toHaveCount(1);
  });

  test("progressively renders large graphs and paginates the complete text alternative", async ({ page }) => {
    await page.goto("/");
    await uploadJson(page, "large-graph.json", makeGraphArtifact(260));
    await expect(page.locator("#load-status")).toContainText("Loaded large-graph.json", {
      timeout: 20_000,
    });
    await page.locator('[data-view="graph"]').click();

    const svgNodes = page.locator("#network-graph-svg .graph-node");
    await expect(svgNodes).toHaveCount(600);
    await expect(page.locator("#graph-render-status")).toContainText("Showing 600 of 1,040 nodes");
    await expect(page.locator("#graph-render-more")).toBeVisible();

    await page.locator("#graph-render-more").click();
    await expect(svgNodes).toHaveCount(1_040);
    await expect(page.locator("#graph-render-status")).toContainText("All 1,040 nodes and 780 relationships are rendered.");
    await expect(page.locator("#graph-render-more")).toBeHidden();

    await page.locator(".graph-text-alternative > summary").click();
    await expect(page.locator(".graph-text-node")).toHaveCount(100);
    await expect(page.locator(".graph-text-section").first()).toContainText("Nodes (100 of 1,040)");
    await page.getByRole("button", { name: "Show next 100 nodes" }).click();
    await expect(page.locator(".graph-text-node")).toHaveCount(200);
    await expect(page.locator(".graph-text-section").first()).toContainText("Nodes (200 of 1,040)");
  });

  test("progressively paginates large host and service views while keeping DOM bounded", async ({ page }) => {
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));

    await page.goto("/");
    await uploadJson(page, "large-inventory.json", makeGraphArtifact(260));
    await expect(page.locator("#load-status")).toContainText("Loaded large-inventory.json", {
      timeout: 20_000,
    });

    await page.locator('[data-view="hosts"]').click();
    const hostCards = page.locator("#host-list .host-card");
    await expect(hostCards).toHaveCount(40);
    await expect(page.locator("#filter-status")).toContainText("Showing 40 of 260 matching hosts");

    await page.getByRole("button", { name: "Show 40 more hosts" }).click();
    await expect(hostCards).toHaveCount(80);
    await expect(page.locator("#filter-status")).toContainText("Showing 80 of 260 matching hosts");

    await page.locator('[data-view="services"]').click();
    const serviceRows = page.locator("#services-table-body > tr:has(td:nth-child(2))");
    await expect(serviceRows).toHaveCount(100);

    await page.getByRole("button", { name: "Show 100 more endpoints" }).click();
    await expect(serviceRows).toHaveCount(200);

    await page.locator('[data-view="graph"]').click();
    await expect(page.locator("#network-graph-svg .graph-node")).toHaveCount(600);
    await expect(page.locator("#graph-render-more")).toHaveText("Render next 440 nodes");

    expect(pageErrors).toEqual([]);
  });

});
