import { expect, test } from "@playwright/test";
import { hasHorizontalOverflow, hasPassword, login, riskyZip } from "./helpers";

/**
 * Loading, empty and error states, at both widths.
 *
 * The backend is real, so the error states are produced by pointing the page at
 * routes that answer with an error, and the loading state is produced by
 * delaying the response.
 */
test.skip(!hasPassword, "APP_PASSWORD is not set, so no screen can be reached");

/** Upload a ZIP and wait for the report, without going through the Home form. */
async function scanZip(page: import("@playwright/test").Page, buffer: Buffer) {
  await page.getByLabel("Upload a ZIP of your code").setInputFiles({
    name: "risky.zip",
    mimeType: "application/zip",
    buffer,
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });
}

test.describe("States", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  test("History shows an empty state when there are no scans", async ({ page }) => {
    // The answer is replaced with an empty history, so the check does not
    // depend on what earlier tests stored in the database.
    await page.route("**/api/history", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ scans: [], most_common_problems: [] }),
      }),
    );
    await page.getByRole("button", { name: "History" }).click();
    await expect(page.getByRole("heading", { name: "No scans yet" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Run a scan" })).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("History shows an error with a retry when the request fails", async ({ page }) => {
    let attempts = 0;
    await page.route("**/api/history", (route) => {
      attempts += 1;
      if (attempts === 1) {
        return route.fulfill({
          status: 500,
          contentType: "application/json",
          body: JSON.stringify({ detail: "History is unavailable." }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ scans: [], most_common_problems: [] }),
      });
    });
    await page.getByRole("button", { name: "History" }).click();
    await expect(
      page.getByRole("heading", { name: "History could not be loaded" }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("History is unavailable.");
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByRole("heading", { name: "No scans yet" })).toBeVisible();
  });

  test("A finding that is not in the scan shows an empty state", async ({ page }) => {
    await page.route("**/api/scans/*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "abc",
          source: "zip",
          status: "complete",
          verdict: "No known issues found",
          created_at: "2026-01-01T00:00:00+00:00",
          scanner_states: {},
          skipped_files: 0,
          notes: [],
          counts: { critical: 0, high: 0, medium: 0, low: 0 },
          findings: [],
        }),
      }),
    );
    await page.goto("/finding/abc/not-a-real-finding");
    await expect(page.getByRole("heading", { name: "Finding not found" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Back to report" })).toBeVisible();
  });

  test("A report for an unknown scan shows an error with a retry", async ({ page }) => {
    await page.goto("/report/deadbeefdeadbeef");
    await expect(
      page.getByRole("heading", { name: "The report could not be loaded" }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("Scan not found");
    await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  });

  test("A finding for an unknown scan shows an error with a retry", async ({ page }) => {
    await page.goto("/report/deadbeefdeadbeef/finding/nope");
    await expect(
      page.getByRole("heading", { name: "The report could not be loaded" }),
    ).toBeVisible();
  });

  test("Progress without a scan in this tab explains itself", async ({ page }) => {
    await page.goto("/progress");
    await expect(page.getByRole("heading", { name: "No scan to follow" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Open History" })).toBeVisible();
  });

  test("The report shows a loading state while the request is in flight", async ({ page }) => {
    // Delay the report request so the loading state is observable.
    await page.route("**/api/scans/*", async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 1500));
      await route.continue();
    });
    await page.goto("/report/deadbeefdeadbeef");
    await expect(page.getByText("Loading the report…")).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "The report could not be loaded" }),
    ).toBeVisible();
  });

  test("A backend that cannot be reached shows an error with a retry", async ({ page }) => {
    await page.route("**/api/health", (route) => route.abort());
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Server unreachable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  });

  test("A refused upload shows the server's own message", async ({ page }) => {
    await page.getByLabel("Upload a ZIP of your code").setInputFiles({
      name: "not-a-zip.zip",
      mimeType: "application/zip",
      buffer: Buffer.from("this is not a zip file"),
    });
    await page.getByRole("button", { name: "Scan", exact: true }).click();
    await expect(page.getByRole("heading", { name: "The scan did not finish" })).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("not a ZIP");
  });

  test("A failed explanation shows an error with a retry", async ({ page }) => {
    await scanZip(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();
    // Wait for the English explanation to arrive before intercepting, so the
    // request that fails is the Bangla one this test asks for rather than the
    // first request the screen makes when it opens.
    await expect(page.locator("p", { hasText: /With shell=True/ })).toBeVisible();

    let attempts = 0;
    await page.route("**/api/findings/*/explain", (route) => {
      attempts += 1;
      if (attempts === 1) {
        return route.fulfill({
          status: 500,
          contentType: "application/json",
          body: JSON.stringify({ detail: "The explanation service is down." }),
        });
      }
      return route.continue();
    });

    await page.getByRole("button", { name: "বাংলা" }).click();
    await expect(page.getByText("The explanation could not be loaded.")).toBeVisible();
    // Scoped to the alert that carries the server's own message, because the
    // screen can show more than one alert at once.
    await expect(
      page.getByRole("alert").filter({ hasText: "The explanation service is down." }),
    ).toBeVisible();

    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByText(/shell=True থাকলে/)).toBeVisible();
  });

  test("A finding that cannot be explained still shows its file, line and prompt", async ({
    page,
  }) => {
    await scanZip(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    await page.route("**/api/findings/*/explain", (route) => route.abort());
    await page.getByRole("button", { name: "বাংলা" }).click();

    await expect(page.getByText("The explanation could not be loaded.")).toBeVisible();
    // The rule name is still shown, so the reader is never left with nothing.
    await expect(
      page.getByText("Rule: python-subprocess-shell-true", { exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("heading", { name: "Fix with Puku" })).toBeVisible();
  });

  test("The free-tier notice is shown before anything is sent to Gemini", async ({ page }) => {
    await scanZip(page, riskyZip());

    // The routes stand in for a server that has Gemini configured. They are
    // installed before the Finding screen opens, so its first requests are
    // already answered this way.
    let acknowledged = false;
    await page.route("**/api/languages", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          languages: ["en", "bn"],
          ai_configured: true,
          provider: "gemini",
          model: "gemini-3.5-flash-lite",
          notice_required: !acknowledged,
          notice:
            "On the free tier Google may use the submitted content to improve its products, and human reviewers may read it. Do not send private or customer code.",
          notice_title: "Gemini free tier: Google may use and review what is sent",
        }),
      }),
    );
    await page.route("**/api/ai/notice/acknowledge", (route) => {
      acknowledged = true;
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ status: "acknowledged" }),
      });
    });

    await page.getByRole("button", { name: /Open finding/ }).first().click();

    await expect(
      page.getByText("Gemini free tier: Google may use and review what is sent"),
    ).toBeVisible();
    await expect(page.getByRole("alert").first()).toContainText(
      "Do not send private or customer code.",
    );
    // Generate fix is held back until the notice has been read.
    await expect(page.getByRole("button", { name: "Generate fix" })).toBeDisabled();

    await page.getByRole("button", { name: "I understand, use Gemini" }).click();
    await expect(
      page.getByText("Gemini free tier: Google may use and review what is sent"),
    ).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Generate fix" })).toBeEnabled();
  });
});
