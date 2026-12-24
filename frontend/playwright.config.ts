import { defineConfig, devices } from "@playwright/test";

/**
 * Browser tests for the screens of blueprint section 6.
 *
 * The suite needs the real backend, because the point is to exercise the
 * screens against real scan results. Start it before running the tests:
 *
 *   cd backend && APP_PASSWORD=<a test password> ../.venv/bin/python -m app.main
 *
 * The base URL and the password come from the environment so no password is
 * written into the repository. When APP_PASSWORD is not set the suite is
 * skipped rather than failed.
 */
const baseURL = process.env.SHIPSAFE_BASE_URL ?? "http://127.0.0.1:8080";

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [["list"]],
  timeout: 120_000,
  expect: { timeout: 15_000 },
  use: {
    baseURL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "phone-360",
      use: {
        ...devices["Pixel 7"],
        viewport: { width: 360, height: 800 },
        isMobile: true,
        hasTouch: true,
      },
    },
    {
      name: "desktop",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } },
    },
  ],
});
