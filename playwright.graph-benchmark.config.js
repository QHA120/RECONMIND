import { defineConfig } from "@playwright/test";
import baseConfig from "./playwright.config.js";

export default defineConfig({
  ...baseConfig,
  testDir: "./tests/benchmarks",
  testMatch: "**/graph-benchmark.spec.js",
  outputDir: "test-results/graph-benchmark",
  reporter: "list",
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 15_000 },
  use: {
    ...baseConfig.use,
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
