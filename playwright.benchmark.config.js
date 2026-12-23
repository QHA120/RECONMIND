import baseConfig from "./playwright.config.js";

export default {
  ...baseConfig,
  testDir: "./tests/benchmarks",
  testMatch: "graph-benchmark.spec.js",
  retries: 0,
  timeout: 240_000,
  outputDir: "test-results/benchmark",
};
