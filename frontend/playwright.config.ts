import { existsSync } from "node:fs";
import { join } from "node:path";
import { defineConfig } from "@playwright/test";

// CENTER_TEST_CHROME may point at a browser binary or at its extracted directory.
const chrome = process.env.CENTER_TEST_CHROME;
const candidate = chrome && ["chrome", "chrome-linux64/chrome", "chrome-linux/chrome"].map((p) => join(chrome, p)).find((p) => existsSync(p));
const executablePath = candidate || chrome;

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  timeout: 30000,
  use: {
    baseURL: "http://127.0.0.1:8877",
    viewport: { width: 1440, height: 1050 },
    headless: true,
    launchOptions: {
      executablePath,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    },
  },
  webServer: {
    command: "cd ../backend && uv run --frozen python ../scripts/e2e-server.py",
    url: "http://127.0.0.1:8877/api/health",
    reuseExistingServer: false,
    timeout: 30000,
  },
  reporter: "list",
});
