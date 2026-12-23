import { defineConfig } from "@playwright/test";

const port = Number(process.env.RECONMIND_BROWSER_TEST_PORT || "18765");
if (!Number.isInteger(port) || port < 1024 || port > 65535) {
  throw new Error("RECONMIND_BROWSER_TEST_PORT must be a valid unprivileged TCP port.");
}

const baseURL = `http://127.0.0.1:${port}`;
const python = process.env.RECONMIND_TEST_PYTHON || "./.venv/bin/python";
const quote = (value) => `"${String(value).replaceAll('"', '\\"')}"`;
const channel =
  process.env.RECONMIND_BROWSER_CHANNEL ?? (process.env.CI ? "" : "chrome");

export default defineConfig({
  testDir: "./tests/browser",
  testMatch: "**/*.spec.js",
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  timeout: 30_000,
  expect: { timeout: 8_000 },
  reporter: "list",
  outputDir: "test-results/browser",
  use: {
    baseURL,
    browserName: "chromium",
    ...(channel ? { channel } : {}),
    headless: true,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  webServer: {
    command: `${quote(python)} tests/browser/server.py`,
    url: `${baseURL}/api/health`,
    timeout: 30_000,
    reuseExistingServer: false,
    env: {
      PYTHON_DOTENV_DISABLED: "1",
      RECONMIND_MODE: "local",
      RECONMIND_BROWSER_TEST_PORT: String(port),
    },
    stdout: "pipe",
    stderr: "pipe",
  },
});
