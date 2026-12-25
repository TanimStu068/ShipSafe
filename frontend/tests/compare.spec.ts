import { expect, test, type Page } from "@playwright/test";
import { cleanZip, hasHorizontalOverflow, hasPassword, login, riskyZip } from "./helpers";

/**
 * The Compare screen and the Rescan action.
 *
 * The rule these checks exist for: a finding that disappears because a file
 * was skipped or a scanner failed must never be shown as fixed.
 */
test.skip(!hasPassword, "APP_PASSWORD is not set, so no screen can be reached");

async function scanZip(page: Page, buffer: Buffer, name = "demo.zip") {
  await page.getByLabel("Upload a ZIP of your code").setInputFiles({
    name,
    mimeType: "application/zip",
    buffer,
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });
}

function reportBody(source: string) {
  return JSON.stringify({
    id: "abc",
    source,
    status: "complete",
    verdict: "Do not ship",
    created_at: "2026-01-01T00:00:00+00:00",
    scanner_states: {
      secrets: "ok",
      packages: "ok",
      vulnerabilities: "ok",
      risky_code: "ok",
    },
    skipped_files: 0,
    notes: [],
    counts: { critical: 0, high: 1, medium: 0, low: 0 },
    findings: [],
  });
}

/** A comparison body with no findings in any bucket. */
function comparisonBody(overrides: Record<string, unknown> = {}) {
  return JSON.stringify({
    old_scan_id: "old",
    new_scan_id: "new",
    old_verdict: "Do not ship",
    new_verdict: "Do not ship",
    fixed: [],
    remaining: [],
    new: [],
    not_confirmed_fixed: [],
    counts: { fixed: 0, remaining: 0, new: 0, not_confirmed_fixed: 0 },
    notes: [],
    ...overrides,
  });
}

const RUNNING_JOB = JSON.stringify({
  job_id: "job-1",
  status: "running",
  scanners: {
    secrets: "running",
    packages: "waiting",
    vulnerabilities: "waiting",
    risky_code: "waiting",
  },
  stages: {
    connect: { state: "done", detail: "" },
    fetch: { state: "done", detail: "clone" },
    read: { state: "done", detail: "12" },
    secrets: { state: "running", detail: "" },
    packages: { state: "waiting", detail: "" },
    vulnerabilities: { state: "waiting", detail: "" },
    risky_code: { state: "waiting", detail: "" },
    report: { state: "waiting", detail: "" },
  },
  scan_id: null,
  detail: null,
  reason: null,
});

test.describe("Compare and Rescan", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  test("Compare lists a real fix as fixed", async ({ page }) => {
    await scanZip(page, riskyZip(), "risky.zip");
    await page.getByRole("button", { name: "New scan" }).click();
    await scanZip(page, cleanZip(), "clean.zip");

    await page.getByRole("button", { name: "Past scans" }).click();
    await page
      .getByRole("button", { name: "Compare with the scan before" })
      .first()
      .click();

    await expect(page.getByRole("heading", { name: "Comparison" })).toBeVisible();
    // The newer scan read the code and no longer reports the risky line, so
    // this one is a confirmed fix rather than an unconfirmed disappearance.
    const fixedHeading = page.getByRole("heading", { name: "Fixed", exact: true });
    await expect(fixedHeading).toBeVisible();
    await expect(page.getByText("python-subprocess-shell-true")).toBeVisible();
    await expect(page.getByText("Nothing was confirmed fixed.")).toHaveCount(0);
    // The unconfirmed bucket is empty, so nothing was quietly called fixed.
    await expect(
      page.getByText("Every disappeared finding was checked by the newer scan."),
    ).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Compare shows no snippet and no secret", async ({ page }) => {
    await scanZip(page, riskyZip(), "risky.zip");
    await page.getByRole("button", { name: "New scan" }).click();
    await scanZip(page, cleanZip(), "clean.zip");
    await page.getByRole("button", { name: "Past scans" }).click();
    await page
      .getByRole("button", { name: "Compare with the scan before" })
      .first()
      .click();
    await expect(page.getByRole("heading", { name: "Comparison" })).toBeVisible();

    // The comparison names findings only: no scanned code is rendered here.
    await expect(page.locator("pre")).toHaveCount(0);
    const body = await page.locator("body").innerText();
    expect(body).not.toContain("shell=True");
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("A disappeared finding that was not checked is not shown as fixed", async ({ page }) => {
    await page.route("**/api/scans/*/compare/*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: comparisonBody({
          not_confirmed_fixed: [
            {
              fingerprint: "fp-1",
              scanner: "risky_code",
              rule: "python-subprocess-shell-true",
              severity: "high",
              file: "app/report.py",
              line: 5,
              reason: "scanner_failed",
              reason_text: "The scanner did not finish in the new scan.",
            },
          ],
          counts: { fixed: 0, remaining: 0, new: 0, not_confirmed_fixed: 1 },
          notes: [
            "Some findings from the earlier scan are not in this one, but the new scan did not check where they were. They are not counted as fixed.",
          ],
        }),
      }),
    );

    await page.goto("/compare/new/old");
    await expect(page.getByRole("heading", { name: "Comparison" })).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Not confirmed fixed" }),
    ).toBeVisible();
    await expect(
      page.getByText("The scanner did not finish in the new scan."),
    ).toBeVisible();
    // The fixed bucket is empty and says so, so the count and the list agree.
    await expect(page.getByText("Nothing was confirmed fixed.")).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("A comparison that fails shows an error with a retry", async ({ page }) => {
    let attempts = 0;
    await page.route("**/api/scans/*/compare/*", (route) => {
      attempts += 1;
      if (attempts === 1) {
        return route.fulfill({
          status: 404,
          contentType: "application/json",
          body: JSON.stringify({ detail: "Scan not found." }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: comparisonBody(),
      });
    });

    await page.goto("/compare/new/old");
    await expect(
      page.getByRole("heading", { name: "The comparison could not be loaded" }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("Scan not found.");
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByRole("heading", { name: "Comparison" })).toBeVisible();
  });

  test("Back to report returns to the newer scan", async ({ page }) => {
    await scanZip(page, riskyZip());
    const scanId = new URL(page.url()).pathname.split("/").pop() ?? "";
    await page.route("**/api/scans/*/compare/*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: comparisonBody({ old_scan_id: "old", new_scan_id: scanId }),
      }),
    );

    await page.goto(`/compare/${scanId}/old`);
    await expect(page.getByRole("heading", { name: "Comparison" })).toBeVisible();
    await page.getByRole("button", { name: "Back to report" }).click();
    await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible();
  });

  test("An uploaded ZIP says it cannot be rescanned", async ({ page }) => {
    await scanZip(page, riskyZip());
    await expect(
      page.getByText(
        "An uploaded ZIP cannot be fetched again, so upload it again to compare.",
      ),
    ).toBeVisible();
    // No button that could only fail.
    await expect(page.getByRole("button", { name: "Rescan", exact: true })).toHaveCount(0);
  });

  test("Rescan of a stored GitHub scan follows the four scanners", async ({ page }) => {
    // The rescan endpoints are answered here so the journey does not depend on
    // GitHub being reachable from the machine running the tests.
    await page.route("**/api/scans/abc", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: reportBody("github:octocat/Hello-World"),
      }),
    );
    await page.route("**/api/scans/abc/rescan/progress", (route) =>
      route.fulfill({ status: 202, contentType: "application/json", body: RUNNING_JOB }),
    );
    await page.route("**/api/scans/progress/*", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: RUNNING_JOB }),
    );

    await page.goto("/report/abc");
    await page.getByRole("button", { name: "Rescan", exact: true }).click();

    await expect(page.getByRole("heading", { name: "Scanning" })).toBeVisible();
    await expect(
      page.getByText("ShipSafe is scanning the same repository again."),
    ).toBeVisible();
    const list = page.getByRole("list", { name: "Scanner progress" });
    for (const label of ["Secrets", "Packages", "Known vulnerabilities", "Risky code"]) {
      await expect(list.getByText(label, { exact: true })).toBeVisible();
    }
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("A rescan that cannot start shows the server's own message", async ({ page }) => {
    await page.route("**/api/scans/abc", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: reportBody("github:octocat/Hello-World"),
      }),
    );
    await page.route("**/api/scans/abc/rescan/progress", (route) =>
      route.fulfill({
        status: 409,
        contentType: "application/json",
        body: JSON.stringify({ detail: "This scan cannot be repeated." }),
      }),
    );

    await page.goto("/report/abc");
    await page.getByRole("button", { name: "Rescan", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "The scan did not finish" }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("This scan cannot be repeated.");
  });
});
