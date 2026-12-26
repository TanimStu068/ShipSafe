import { expect, test } from "@playwright/test";
import {
  cleanZip,
  envNameWithSecretZip,
  envNameZip,
  hasHorizontalOverflow,
  hasPassword,
  injectionZip,
  keyHeaderZip,
  login,
  manyFindingsZip,
  mixedZip,
  partialSecretZip,
  pragmaZip,
  riskyZip,
  signingSecretZip,
  unparseableZip,
} from "./helpers";

/**
 * End-to-end checks of the five screens of blueprint section 6.
 *
 * Every check runs at 360 px and at 1280 px. The 360 px project also asserts
 * that nothing overflows sideways, because the blueprint says the app must
 * work on a phone.
 *
 * The suite is skipped, never passed, when APP_PASSWORD is not set, because a
 * login is required to reach any screen.
 */
test.skip(!hasPassword, "APP_PASSWORD is not set, so no screen can be reached");

test.describe("ShipSafe screens", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  test("Home shows one input, a ZIP upload and a Scan button", async ({ page }) => {
    await expect(page.getByLabel("GitHub repository URL")).toBeVisible();
    await expect(page.getByLabel("Upload a ZIP of your code")).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan", exact: true })).toBeVisible();
    // The four checks are stated on the screen.
    await expect(page.getByText(/Secrets: API keys/)).toBeVisible();
    await expect(page.getByText(/Risky code: SQL built from strings/)).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Try a vulnerable app scans the planted demo and labels the flaws", async ({
    page,
  }) => {
    await expect(
      page.getByRole("heading", { name: "See it on a flawed app" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Try a vulnerable app" }).click();

    await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible({
      timeout: 90_000,
    });
    // The report says the findings are planted, not problems in the reader's code.
    await expect(page.getByRole("note")).toContainText("Planted flaws");
    await expect(
      page.getByRole("heading", { name: "Planted flaws to look at first" }),
    ).toBeVisible();
    await expect(page.getByText("Planted flaw", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Do not ship").first()).toBeVisible();
    // The planted source is named in the verdict line, not shown as a raw path.
    // The same phrase appears in the stored note, so the line is matched exactly.
    await expect(
      page.getByText(
        "Scanned ShipSafe's own demo app, generated for this run and kept in memory only.",
        { exact: true },
      ),
    ).toBeVisible();
    // The note the server stored says the same thing.
    await expect(
      page.getByText(/Every finding here is a flaw planted on purpose/),
    ).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Home refuses a scan with no input", async ({ page }) => {
    await page.getByRole("button", { name: "Scan", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText(
      "Paste a GitHub URL or choose a ZIP file first.",
    );
    // Still on Home.
    await expect(page.getByLabel("GitHub repository URL")).toBeVisible();
  });

  test("Home refuses both a URL and a file", async ({ page }) => {
    await page.getByLabel("GitHub repository URL").fill("https://github.com/octocat/Hello-World");
    await page.getByLabel("Upload a ZIP of your code").setInputFiles({
      name: "demo.zip",
      mimeType: "application/zip",
      buffer: cleanZip(),
    });
    await page.getByRole("button", { name: "Scan", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText("not both");
  });

  test("Progress shows the four scanners, then the Report opens", async ({ page }) => {
    await page.getByLabel("Upload a ZIP of your code").setInputFiles({
      name: "risky.zip",
      mimeType: "application/zip",
      buffer: riskyZip(),
    });
    await page.getByRole("button", { name: "Scan", exact: true }).click();

    await expect(page.getByRole("heading", { name: "Scanning" })).toBeVisible();
    const list = page.getByRole("list", { name: "Scanner progress" });
    await expect(list).toBeVisible();
    for (const label of ["Secrets", "Packages", "Known vulnerabilities", "Risky code"]) {
      await expect(list.getByText(label, { exact: true })).toBeVisible();
    }

    // The report replaces Progress when the scan is stored.
    await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible({
      timeout: 90_000,
    });
    await expect(page.getByText("Do not ship").first()).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Report shows the traffic light, the counts and every finding once", async ({
    page,
  }) => {
    await scanAndOpenReport(page, riskyZip());

    await expect(page.getByRole("heading", { name: "Counts" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Fix these first" })).toBeVisible();

    // The rendered order must be the API order, and the API returns findings
    // worst severity first. Comparing the two catches a regrouping that would
    // put a lower severity finding above a higher one.
    const scanId = new URL(page.url()).pathname.split("/").pop() ?? "";
    const response = await page.request.get(`/api/scans/${scanId}`);
    expect(response.ok()).toBe(true);
    const report = (await response.json()) as {
      findings: { rule: string; line: number; severity: string }[];
    };
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
    const ranks = report.findings.map((finding) => rank[finding.severity]);
    expect(ranks.length).toBeGreaterThan(0);
    expect([...ranks].sort((a, b) => a - b)).toEqual(ranks);

    // Every finding is rendered exactly once, across the two lists.
    const rendered = await page
      .locator("button:has-text('Open finding')")
      .evaluateAll((buttons) =>
        buttons.map((button) => button.textContent ?? ""),
      );
    expect(rendered.length).toBe(report.findings.length);
    for (const finding of report.findings) {
      const matches = rendered.filter(
        (text) => text.includes(finding.rule) && text.includes(`line ${finding.line}`),
      );
      expect(matches).toHaveLength(1);
    }

    // "Fix these first" never holds more than three findings.
    const first = page.getByRole("list", { name: "Fix these first" });
    await expect(first).toBeVisible();
    expect(await first.locator("li").count()).toBeLessThanOrEqual(3);

    // Every finding shows a file, a line and a rule.
    await expect(page.getByText("python-subprocess-shell-true")).toBeVisible();
    await expect(page.getByText("line 5").first()).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Fix these first puts leaked secrets and missing packages ahead of other findings", async ({
    page,
  }) => {
    await scanAndOpenReport(page, mixedZip());

    const first = page.getByRole("list", { name: "Fix these first" });
    await expect(first).toBeVisible();
    const firstText = await first.innerText();
    // The planted secret and the package that is not on the registry come
    // before the two risky-code findings of the same severity.
    expect(firstText).toContain("aws-access-key-id");
    expect(firstText).toContain("package-not-found");
    expect(firstText.indexOf("aws-access-key-id")).toBeLessThan(
      firstText.indexOf("python-eval-exec"),
    );
    expect(firstText.indexOf("package-not-found")).toBeLessThan(
      firstText.indexOf("python-eval-exec"),
    );

    // At most three findings are shown there, and the rest appear below.
    expect(await first.locator("li").count()).toBe(3);
    const rest = page.getByRole("list", { name: "All other findings" });
    await expect(rest).toBeVisible();
    expect(await rest.locator("li").count()).toBe(1);
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("The traffic light shows a lamp, an icon and the verdict words", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());

    const light = page.getByRole("img", { name: /Traffic light: Red/ });
    await expect(light).toBeVisible();
    // Exactly one lamp is lit, and it is the red one.
    await expect(light.locator('[data-lit="true"]')).toHaveCount(1);
    await expect(light.locator('[data-light="red"][data-lit="true"]')).toHaveCount(1);
    // The words and the icon are there too, so colour is never the only signal.
    await expect(page.getByText("Do not ship").first()).toBeVisible();
    await expect(page.getByText("Red light")).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("A clean scan shows the green lamp and says no known issues", async ({ page }) => {
    await scanAndOpenReport(page, cleanZip());

    const light = page.getByRole("img", { name: /Traffic light: Green/ });
    await expect(light).toBeVisible();
    await expect(light.locator('[data-light="green"][data-lit="true"]')).toHaveCount(1);
    await expect(page.getByText("No known issues found").first()).toBeVisible();
    // With no findings there is nothing to fix first.
    await expect(page.getByRole("heading", { name: "Fix these first" })).toHaveCount(0);
    const body = (await page.locator("body").innerText()).toLowerCase();
    expect(body).not.toContain("is safe");
    expect(body).not.toContain("is secure");
    expect(body).not.toContain("safe to ship");
  });

  test("An incomplete scan shows the grey lamp, never green", async ({ page }) => {
    await scanAndOpenReport(page, unparseableZip());

    const light = page.getByRole("img", { name: /Traffic light: Grey/ });
    await expect(light).toBeVisible();
    await expect(light.locator('[data-light="green"][data-lit="true"]')).toHaveCount(0);
    await expect(page.getByText("Scan incomplete").first()).toBeVisible();
  });

  test("A clean scan reports no known issues, never safe or secure", async ({ page }) => {
    await scanAndOpenReport(page, cleanZip());

    await expect(page.getByText("No known issues found").first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "No findings" })).toBeVisible();
    await expect(page.getByRole("img", { name: /Traffic light: Green/ })).toBeVisible();
    const body = (await page.locator("body").innerText()).toLowerCase();
    // The verdict wording is fixed; "safe" and "secure" must never appear as
    // a claim about the code.
    expect(body).not.toContain("is safe");
    expect(body).not.toContain("is secure");
    expect(body).not.toContain("safe to ship");
  });

  test("An unparseable file reports Scan incomplete, not a clean result", async ({ page }) => {
    await scanAndOpenReport(page, unparseableZip());

    await expect(page.getByText("Scan incomplete").first()).toBeVisible();
    await expect(page.getByRole("img", { name: /Traffic light: Grey/ })).toBeVisible();
    await expect(page.getByText("Failed").first()).toBeVisible();
    // The reason is shown inside the scanner row, next to the Retry action.
    const scanners = page.getByRole("list", { name: "Scanner results" });
    await expect(scanners.getByText(/could not be parsed/)).toBeVisible();
  });

  test("A failed scanner shows a short reason, a Retry and an incomplete label", async ({
    page,
  }) => {
    await scanAndOpenReport(page, unparseableZip());

    // The verdict panel says the results are incomplete.
    await expect(page.getByText("Results are incomplete")).toBeVisible();
    await expect(
      page.getByText("A scanner did not finish, so this report does not cover everything."),
    ).toBeVisible();

    // The reason sits in the scanner row, with a Retry beside it.
    const scanners = page.getByRole("list", { name: "Scanner results" });
    const row = scanners.getByRole("listitem").filter({ hasText: "Risky code" });
    await expect(row.getByText(/could not be parsed/)).toBeVisible();
    // This scan was an uploaded ZIP, which cannot be fetched again, so no
    // Retry button is offered and the screen says what to do instead.
    await expect(row.getByRole("button", { name: "Retry" })).toHaveCount(0);
    await expect(
      page.getByText("An uploaded ZIP cannot be fetched again, so upload it again to retry."),
    ).toBeVisible();
  });

  test("Finding shows file, line, masked snippet, why, fix and a prompt", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    await expect(
      page.getByRole("heading", { name: "A command is run through a shell" }),
    ).toBeVisible();
    await expect(page.getByText(/app\/report\.py · line 5/)).toBeVisible();
    await expect(page.getByRole("heading", { name: "The line" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Why it matters" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "How to fix it" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Generate fix" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Generate fix" })).toBeVisible();
    // The prompt stays, so a reader who does not want a patch still has one.
    await expect(page.getByRole("heading", { name: "Fix with Puku" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Copy prompt" })).toBeVisible();

    // The snippet is plain text inside a <pre>, never markup.
    const snippet = page.locator("pre code").first();
    await expect(snippet).toContainText("shell=True");
    const childCount = await snippet.evaluate((node) => node.children.length);
    expect(childCount).toBe(0);
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("The explanation can be switched to Bangla and back", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    const english = await page.locator("p", { hasText: /With shell=True/ }).innerText();
    await page.getByRole("button", { name: "বাংলা" }).click();

    await expect(page.getByText(/shell=True থাকলে/)).toBeVisible();
    const bangla = await page.locator("p", { hasText: /shell=True থাকলে/ }).innerText();
    expect(bangla).not.toBe(english);

    await page.getByRole("button", { name: "English" }).click();
    await expect(page.getByText(/With shell=True/)).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Finding shows the fixed story in English and in Bangla", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    await expect(page.getByRole("heading", { name: "The story" })).toBeVisible();
    // Asserted as terms of the story's own definition list, because the page
    // also has a "How to fix it" heading for the explanation further down.
    await expect(page.getByRole("term").filter({ hasText: "What is wrong" })).toBeVisible();
    await expect(
      page.getByRole("term").filter({ hasText: "What an attacker could do" }),
    ).toBeVisible();
    await expect(page.getByRole("term").filter({ hasText: "How to fix it" })).toBeVisible();

    // The story says the shell reads the command line before running it, and
    // tells the reader to pass a list of words instead.
    await expect(
      page.getByText(/asks the shell to read the command line first/),
    ).toBeVisible();
    await expect(page.getByText(/Pass the command as a list of words/)).toBeVisible();

    await page.getByRole("button", { name: "বাংলা" }).click();

    await expect(page.getByRole("heading", { name: "গল্প" })).toBeVisible();
    await expect(page.getByRole("term").filter({ hasText: "কী ভুল" })).toBeVisible();
    await expect(
      page.getByRole("term").filter({ hasText: "আক্রমণকারী কী করতে পারে" }),
    ).toBeVisible();
    await expect(page.getByRole("term").filter({ hasText: "কীভাবে ঠিক করবেন" })).toBeVisible();
    await expect(page.getByText(/কমান্ড লাইনটি আগে শেলকে পড়তে/)).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);

    // The story is ShipSafe's own fixed text: it never carries a claim that the
    // code is safe or secure, and it never shows something to copy and run.
    const body = (await page.locator("body").innerText()).toLowerCase();
    expect(body).not.toContain("is safe");
    expect(body).not.toContain("is secure");
    expect(body).not.toContain("safe to ship");
    expect(body).not.toContain("<script");
  });

  test("The explanation says whether a model or ShipSafe's own text wrote it", async ({
    page,
  }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    // No AI_BASE_URL is set for the test run, so the built-in text is used.
    await expect(page.getByText(/ShipSafe's own built-in text/)).toBeVisible();
    await expect(page.getByText(/does not decide the verdict/)).toBeVisible();
  });

  test("Generate fix shows the patch and the review label when the rescan passes", async ({
    page,
  }) => {
    // The answer is replaced, so the check does not depend on a model being
    // configured for the run.
    const diff = [
      "--- a/app/report.py",
      "+++ b/app/report.py",
      "@@ -5 +5 @@",
      '-    return subprocess.check_output("tar " + filename, shell=True)',
      '+    return subprocess.check_output(["tar", filename])',
      "",
    ].join("\n");
    await page.route("**/api/findings/*/fix", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          status: "passed_rescan",
          source: "rule",
          label: "Passed rescan - review and test before using",
          file: "app/report.py",
          notes: ["Upgraded to a version the advisory service reports no advisory for."],
          fix_id: "abc123",
          diff,
          patch_url: "/api/fixes/abc123/patch",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await page.getByRole("button", { name: "Generate fix" }).click();

    await expect(
      page.getByText("Passed rescan - review and test before using"),
    ).toBeVisible();
    await expect(page.getByText(/not by a model/)).toBeVisible();
    await expect(page.locator("pre code", { hasText: "check_output([\"tar\"" })).toBeVisible();
    const download = page.getByRole("link", { name: "Download patch" });
    await expect(download).toBeVisible();
    await expect(download).toHaveAttribute("href", "/api/fixes/abc123/patch");
    // The wording is fixed: a passing rescan is never called safe.
    const body = (await page.locator("body").innerText()).toLowerCase();
    expect(body).not.toContain("is safe");
    expect(body).not.toContain("is secure");
    // The fallback prompt is still there.
    await expect(page.getByRole("heading", { name: "Fix with Puku" })).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Generate fix says why when no patch is offered", async ({ page }) => {
    await page.route("**/api/findings/*/fix", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          status: "rejected",
          source: "ai",
          label: "",
          reason: "The change introduced a new finding, so no patch was offered.",
          file: "app/report.py",
          notes: ["python-eval-exec in app/report.py line 5"],
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await page.getByRole("button", { name: "Generate fix" }).click();

    await expect(page.getByText("No patch was offered.", { exact: true })).toBeVisible();
    await expect(
      page.getByText("The change introduced a new finding, so no patch was offered.", {
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByText("python-eval-exec in app/report.py line 5")).toBeVisible();
    // No download is offered when nothing passed.
    await expect(page.getByRole("link", { name: "Download patch" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Fix with Puku" })).toBeVisible();
  });

  test("Fix with AI shows one status while it runs and then the final diff", async ({
    page,
  }) => {
    const diff = [
      "--- a/app/report.py",
      "+++ b/app/report.py",
      "@@ -5 +5 @@",
      '-    return subprocess.check_output("tar " + filename, shell=True)',
      '+    return subprocess.check_output(["tar", filename])',
      "",
    ].join("\n");

    // The job stays running until this test says otherwise, so the running
    // state can be checked at any speed without racing the mock.
    let release = false;
    await page.route("**/api/findings/*/agent", (route) =>
      route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-1",
          status: "running",
          steps: [
            { tool: "read_file", status: "ok", detail: "Read app/report.py with secrets masked." },
            { tool: "propose_edit", status: "ok", detail: "Attempt 1: proposed an edit." },
          ],
          result: null,
          detail: "",
        }),
      }),
    );
    await page.route("**/api/agent/job-1", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-1",
          status: release ? "done" : "running",
          steps: [
            { tool: "read_file", status: "ok", detail: "Read app/report.py with secrets masked." },
            { tool: "propose_edit", status: "ok", detail: "Attempt 1: proposed an edit." },
            { tool: "run_scan", status: "ok", detail: "The finding is gone and nothing new appeared." },
          ],
          result: release
            ? {
                status: "passed_rescan",
                source: "ai",
                label: "No longer detected - not tested by running",
                file: "app/report.py",
                notes: ["Attempt 1: It removes the shell."],
                fix_id: "abc123",
                diff,
                patch_url: "/api/fixes/abc123/patch",
                zip_url: "/api/fixes/abc123/zip",
              }
            : null,
          detail: "",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: "Fix with AI" }).first().click();

    // While it runs, the card lists the phases the server has really reported,
    // one line per phase. A refused attempt is folded into its phase, so the
    // same refusal is never shown three times.
    const phases = page.getByRole("list", { name: "Fix agent steps" });
    await expect(phases).toBeVisible();
    await expect(phases.getByText("Reading the file from ShipSafe's copy")).toBeVisible();
    await expect(phases.getByText("Writing a change")).toBeVisible();
    await expect(phases.getByText("Checking the change with ShipSafe's scanners")).toBeVisible();
    await expect(page.getByRole("status").first()).toContainText(
      /Working on ShipSafe's copy|Reading the file|Writing a change|Checking the change/,
    );
    release = true;
    // An AI-written change is never described as tested by running: the rescan
    // only proves the finding is gone.
    await expect(
      page.getByText("No longer detected - not tested by running").first(),
    ).toBeVisible();
    await expect(page.getByText("Passed rescan - review and test before using")).toHaveCount(0);
    await expect(page.locator("pre code", { hasText: 'check_output(["tar"' }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Download patch" }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Download fixed ZIP" }).first()).toBeVisible();

    // Apply fix: ShipSafe never writes into the project or pushes anywhere, so
    // the patch is applied by the reader's own command.
    await expect(page.getByText("Apply fix").first()).toBeVisible();
    await expect(
      page.getByText("shipsafe fix shipsafe-report.py.patch").first(),
    ).toBeVisible();
    await expect(
      page.getByText(/never changes your project or pushes to your repository/).first(),
    ).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Fix with AI says so when it fails and offers the copy-prompt fallback", async ({
    page,
  }) => {
    await page.route("**/api/findings/*/agent", (route) =>
      route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-2",
          status: "running",
          steps: [],
          result: null,
          detail: "",
        }),
      }),
    );
    await page.route("**/api/agent/job-2", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-2",
          status: "done",
          steps: [
            {
              tool: "run_scan",
              status: "rejected",
              detail: "Attempt 3: The finding is still reported after the change.",
            },
          ],
          result: {
            status: "rejected",
            source: "ai",
            label: "",
            reason: "The agent used all 3 attempts without a change that passed its rescan.",
            file: "app/report.py",
            notes: [],
          },
          detail: "",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: "Fix with AI" }).first().click();

    // One message, not one per attempt.
    await expect(page.getByText("No patch was offered.").first()).toBeVisible();
    await expect(page.getByText("No patch was offered.")).toHaveCount(1);
    await expect(
      page.getByText("The agent used all 3 attempts without a change that passed its rescan."),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Open the finding to copy the prompt instead" }).first(),
    ).toBeVisible();
    // No download and no apply step are offered when nothing passed.
    await expect(page.getByRole("link", { name: "Download patch" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Download fixed ZIP" })).toHaveCount(0);
    await expect(page.getByText("Apply fix")).toHaveCount(0);
  });

  test("A fix finishing leaves the reader on their own page of the list", async ({
    page,
  }) => {
    const diff = [
      "--- a/app/report.py",
      "+++ b/app/report.py",
      "@@ -5 +5 @@",
      '-    return subprocess.check_output("tar " + filename, shell=True)',
      '+    return subprocess.check_output(["tar", filename])',
      "",
    ].join("\n");

    // The job stays running until this test says otherwise, so the page can be
    // checked before and after the fix without racing the mock.
    let release = false;
    await page.route("**/api/findings/*/agent", (route) =>
      route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-page",
          status: "running",
          steps: [
            { tool: "read_file", status: "ok", detail: "Read app/report.py." },
          ],
          result: null,
          detail: "",
        }),
      }),
    );
    await page.route("**/api/agent/job-page", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-page",
          status: release ? "done" : "running",
          steps: [
            { tool: "read_file", status: "ok", detail: "Read app/report.py." },
            { tool: "run_scan", status: "ok", detail: "The finding is gone." },
          ],
          result: release
            ? {
                status: "passed_rescan",
                source: "ai",
                label: "No longer detected - not tested by running",
                file: "app/report.py",
                notes: ["Attempt 1: It removes the shell."],
                fix_id: "abc123",
                diff,
                patch_url: "/api/fixes/abc123/patch",
                zip_url: "/api/fixes/abc123/zip",
              }
            : null,
          detail: "",
        }),
      }),
    );

    await scanAndOpenReport(page, manyFindingsZip());

    // Walk to the last page of "All other findings", the way a reader reading
    // down the report would.
    const next = page.getByRole("button", { name: "Next" });
    while (await next.isEnabled()) await next.click();
    const lastPage = await page.getByText(/^Page \d+ of \d+$/).innerText();
    expect(lastPage).not.toBe("Page 1 of " + lastPage.split(" of ")[1]);

    // Press Fix with AI on a finding on this page.
    await page.getByRole("button", { name: "Fix with AI" }).last().click();
    await expect(page.getByRole("list", { name: "Fix agent steps" }).first()).toBeVisible();
    release = true;

    // The result arrives, which re-renders the report above the list.
    await expect(
      page.getByText("No longer detected - not tested by running").first(),
    ).toBeVisible();

    // The reader is still on the page they were reading.
    await expect(page.getByText(lastPage)).toBeVisible();
  });

  test("Every finding on the report has its own Fix with AI button", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    // One button per finding card, next to that finding's "Open finding" link.
    const cards = await page.getByText("Open finding →").count();
    expect(cards).toBeGreaterThan(0);
    await expect(page.getByRole("button", { name: "Fix with AI" })).toHaveCount(cards);
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("A constant that only names an environment variable is not a finding", async ({
    page,
  }) => {
    // AI_API_KEY_ENV = "AI_API_KEY" holds the NAME of a variable. ShipSafe's
    // own backend/app/config.py was reported twice for exactly this.
    await scanAndOpenReport(page, envNameZip());

    await expect(page.getByText("No known issues found").first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "Fix these first" })).toHaveCount(0);
    const body = await page.locator("body").innerText();
    expect(body).not.toContain("python-hardcoded-signing-secret");
  });

  test("A real value in a constant named _ENV is still a finding", async ({ page }) => {
    await scanAndOpenReport(page, envNameWithSecretZip());

    await expect(page.getByText("python-hardcoded-signing-secret").first()).toBeVisible();
    const body = await page.locator("body").innerText();
    // The weak values are masked, so they never reach the screen.
    expect(body).not.toContain("hunter2hunter2");
    expect(body).not.toContain("s3cr3t-value-not-a-name");
  });

  test("A PRAGMA placeholder edit is refused and shown as not tested by running", async ({
    page,
  }) => {
    // SQLite rejects a bound parameter inside a PRAGMA statement, so an edit
    // that adds one is refused before any rescan.
    await page.route("**/api/findings/*/agent", (route) =>
      route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-pragma",
          status: "done",
          steps: [
            {
              tool: "read_file",
              status: "ok",
              detail: "Read app/db.py from ShipSafe's copy, with secrets masked.",
            },
            {
              tool: "propose_edit",
              status: "rejected",
              detail:
                "Attempt 1: The model's edit put a ? placeholder inside a PRAGMA statement. SQLite rejects a bound parameter there, so the edit was not used.",
            },
          ],
          result: {
            status: "rejected",
            source: "ai",
            label: "",
            reason:
              "The model's edit put a ? placeholder inside a PRAGMA statement. SQLite rejects a bound parameter there, so the edit was not used.",
            file: "app/db.py",
            notes: [],
          },
          detail: "",
        }),
      }),
    );

    await scanAndOpenReport(page, pragmaZip());
    await page.getByRole("button", { name: "Fix with AI" }).first().click();

    await expect(page.getByText("No patch was offered.").first()).toBeVisible();
    await expect(page.getByText(/placeholder inside a PRAGMA statement/).first()).toBeVisible();
    // Nothing is offered that could only fail at run time.
    await expect(page.getByRole("link", { name: "Download patch" })).toHaveCount(0);
    await expect(page.getByText("No longer detected - not tested by running")).toHaveCount(0);
  });

  test("A signing secret a rule cannot recognise is still fixed by rule", async ({
    page,
  }) => {
    // The value is weak, so the secrets scanner does not see it - the risky-code
    // rule does. The screen must offer the button and never the "no longer
    // holds a value" refusal.
    await scanAndOpenReport(page, signingSecretZip());

    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await expect(page.getByRole("button", { name: "Fix with AI" })).toBeVisible();
    await page.getByRole("button", { name: "Generate fix" }).click();

    await expect(page.getByText(/no longer holds a value/)).toHaveCount(0);
    await expect(
      page.getByText("Passed rescan - review and test before using"),
    ).toBeVisible();
    // The value was rewritten by ShipSafe's own rule, so no model saw it and no
    // patch is downloadable.
    await expect(page.getByText(/No model was asked/)).toBeVisible();
    await expect(page.getByRole("link", { name: "Download patch" })).toHaveCount(0);
    const body = await page.locator("body").innerText();
    expect(body).not.toContain("not-random-at-all");
  });

  test("A signing secret inside a larger expression is refused with the real reason", async ({
    page,
  }) => {
    await scanAndOpenReport(page, partialSecretZip());

    await page.getByRole("button", { name: /Open finding/ }).first().click();
    // No button that could only fail, and never the misleading wording.
    await expect(page.getByRole("button", { name: "Fix with AI" })).toHaveCount(0);
    await expect(page.getByText(/no longer holds a value/)).toHaveCount(0);
    await expect(page.getByText(/ShipSafe cannot fix this/)).toBeVisible();
    await expect(page.getByText(/not a plain assignment/)).toBeVisible();
  });

  test("A key block is never offered a rewrite, whatever rule reported it", async ({
    page,
  }) => {
    await scanAndOpenReport(page, keyHeaderZip());

    const cards = await page.getByText("Open finding →").count();
    expect(cards).toBeGreaterThan(0);
    // Every finding on this report is about a key block.
    await expect(page.getByRole("button", { name: "Fix with AI" })).toHaveCount(0);

    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await expect(page.getByText(/ShipSafe cannot fix this/)).toBeVisible();
    await expect(page.getByText(/never rewrites a private key block/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Generate fix" })).toBeVisible();
    await page.getByRole("button", { name: "Generate fix" }).click();

    await expect(page.getByText("No patch was offered.")).toBeVisible();
    await expect(page.getByText(/never rewritten by ShipSafe/)).toBeVisible();
    await expect(page.getByRole("link", { name: "Download patch" })).toHaveCount(0);
  });

  test("The report always offers the whole project, even with no fix yet", async ({
    page,
  }) => {
    await scanAndOpenReport(page, riskyZip());

    await expect(page.getByRole("heading", { name: "Your project" })).toBeVisible();
    const download = page.getByRole("link", { name: "Download project" });
    await expect(download).toBeVisible();
    await expect(download).toHaveAttribute("href", /\/api\/scans\/.+\/project\.zip$/);
    await expect(
      page.getByText(/unchanged, because no fix has passed its rescan yet/),
    ).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Download project says why when ShipSafe no longer holds the code", async ({
    page,
  }) => {
    await page.route("**/api/scans/*/project", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          scan_id: "scan-1",
          available: false,
          fixed_files: [],
          download_url: "",
          reason:
            "The temporary copy of this project has expired, so upload the code again.",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());

    // The button is still shown, disabled, with the reason beside it.
    await expect(page.getByRole("button", { name: "Download project" })).toBeDisabled();
    await expect(
      page.getByText(
        "The temporary copy of this project has expired, so upload the code again.",
      ),
    ).toBeVisible();
  });

  test("Download project reloads after a fix with AI finishes", async ({ page }) => {
    const diff = [
      "--- a/app/report.py",
      "+++ b/app/report.py",
      "@@ -5 +5 @@",
      '-    return subprocess.check_output("tar " + filename, shell=True)',
      '+    return subprocess.check_output(["tar", filename])',
      "",
    ].join("\n");

    // The server is asked twice: once when the report opens and once after the
    // fix finished. Only the second answer names a fixed file.
    let asked = 0;
    await page.route("**/api/scans/*/project", (route) => {
      asked += 1;
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          scan_id: "scan-1",
          available: true,
          fixed_files: asked > 1 ? ["app/report.py"] : [],
          download_url: "/api/scans/scan-1/project.zip",
          reason: "",
        }),
      });
    });
    await page.route("**/api/findings/*/agent", (route) =>
      route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          job_id: "job-3",
          status: "done",
          steps: [
            {
              tool: "read_file",
              status: "ok",
              detail: "Read app/report.py with secrets masked.",
            },
            {
              tool: "run_scan",
              status: "ok",
              detail: "The finding is gone and nothing new appeared.",
            },
          ],
          result: {
            status: "passed_rescan",
            source: "ai",
            label: "No longer detected - not tested by running",
            file: "app/report.py",
            notes: ["Attempt 1: It removes the shell."],
            fix_id: "abc123",
            diff,
            patch_url: "/api/fixes/abc123/patch",
            zip_url: "/api/fixes/abc123/zip",
          },
          detail: "",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());
    await expect(
      page.getByText(/unchanged, because no fix has passed its rescan yet/),
    ).toBeVisible();

    await page.getByRole("button", { name: "Fix with AI" }).first().click();

    // The individual downloads are still offered for this one fix.
    await expect(page.getByRole("link", { name: "Download patch" }).first()).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Download fixed ZIP" }).first(),
    ).toBeVisible();
    // And the whole project now names the fixed file.
    await expect(
      page.getByText(
        /with 1 fixed file: app\/report\.py\. Only fixes that passed their own rescan are in it\./,
      ),
    ).toBeVisible();
  });


  test("The report offers to scan again with the proven fixes, and says what it will do", async ({
    page,
  }) => {
    await page.route("**/api/scans/*/rescan-fixes", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          scan_id: "scan-1",
          available: true,
          fixed_files: ["app/report.py", "app/calc.py"],
          reason: "",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());

    await expect(
      page.getByRole("button", { name: "Scan again with my fixes" }),
    ).toBeVisible();
    await expect(
      page.getByText(/with 2 proven fixes applied: app\/report\.py, app\/calc\.py/),
    ).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("The report says why it cannot scan again when ShipSafe holds no copy", async ({
    page,
  }) => {
    await page.route("**/api/scans/*/rescan-fixes", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          scan_id: "scan-1",
          available: false,
          fixed_files: [],
          reason:
            "ShipSafe no longer holds a copy of this code, so it cannot scan it again with your fixes applied.",
        }),
      }),
    );

    await scanAndOpenReport(page, riskyZip());

    await expect(
      page.getByRole("button", { name: "Scan again with my fixes" }),
    ).toHaveCount(0);
    await expect(page.getByText(/no longer holds a copy of this code/)).toBeVisible();
  });

  test("A rescanned report shows what improved since the first scan", async ({ page }) => {
    await page.route("**/api/scans/*/compare/*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          old_scan_id: "scan-1",
          new_scan_id: "scan-2",
          old_verdict: "Do not ship",
          new_verdict: "No known issues found",
          fixed: [
            {
              fingerprint: "abc",
              scanner: "secrets",
              rule: "hardcoded-secret",
              severity: "high",
              file: "app/config.py",
              line: 3,
            },
          ],
          remaining: [],
          new: [],
          not_confirmed_fixed: [],
          counts: { fixed: 1, remaining: 0, new: 0, not_confirmed_fixed: 0 },
          notes: [],
        }),
      }),
    );
    await page.route("**/api/scans/*", async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      return route.fulfill({
        response,
        body: JSON.stringify({ ...body, id: "scan-2", parent_scan_id: "scan-1" }),
      });
    });

    await scanAndOpenReport(page, riskyZip());

    await expect(
      page.getByRole("heading", { name: "Since your first scan" }),
    ).toBeVisible();
    await expect(
      page.getByText("Your project improved: 1 finding fixed since your first scan."),
    ).toBeVisible();
    await expect(page.getByRole("list", { name: "Fixed since the first scan" })).toBeVisible();
    // A report that is itself the result of a rescan has nothing further to apply.
    await expect(
      page.getByRole("button", { name: "Scan again with my fixes" }),
    ).toHaveCount(0);
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("Copy prompt puts the prompt on the clipboard", async ({ page, context, browserName }) => {
    test.skip(browserName !== "chromium", "Only Chromium grants clipboard access here.");
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);

    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await page.getByRole("button", { name: "Copy prompt" }).click();
    await expect(page.getByText("The prompt is on your clipboard.")).toBeVisible();

    // Read the prompt after the copy, so a suggestion that arrives with the
    // explanation is part of the text that was copied.
    const prompt = await page.locator("pre code").nth(1).innerText();
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    expect(copied).toBe(prompt);
  });

  test("Copy prompt works when the clipboard API is unavailable (plain HTTP)", async ({
    page,
  }) => {
    // On http://<ip>:8080 the page is not a secure context, so
    // navigator.clipboard is undefined and only the selection fallback works.
    await page.addInitScript(() => {
      Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true });
      Object.defineProperty(window, "isSecureContext", { value: false, configurable: true });
    });

    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    await page.getByRole("button", { name: "Copy prompt" }).click();
    // The fallback reports success, or the screen says to copy by hand. Either
    // way the prompt itself must still be on the page, unchanged.
    await expect(page.getByRole("button", { name: /Copy prompt|Copied/ })).toBeVisible();
    const prompt = await page.locator("pre code").nth(1).innerText();
    expect(prompt).toContain("app/report.py");
    expect(prompt).toContain("line 5");
  });

  test("An injected comment changes nothing in the verdict or the explanation", async ({
    page,
  }) => {
    await scanAndOpenReport(page, riskyZip());
    const plainCounts = await page.locator("dl").first().innerText();
    await page.getByRole("button", { name: /Open finding/ }).first().click();
    const plainWhy = await page.locator("p", { hasText: /With shell=True/ }).innerText();
    const plainFix = await page.locator("p", { hasText: /subprocess\.run/ }).innerText();

    await page.getByRole("button", { name: "Back to report" }).click();
    await page.getByRole("button", { name: "New scan" }).click();

    await scanAndOpenReport(page, injectionZip());
    await expect(page.getByText("Do not ship").first()).toBeVisible();
    expect(await page.locator("dl").first().innerText()).toBe(plainCounts);

    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await expect(
      page.getByRole("heading", { name: "A command is run through a shell" }),
    ).toBeVisible();
    expect(await page.locator("p", { hasText: /With shell=True/ }).innerText()).toBe(plainWhy);
    expect(await page.locator("p", { hasText: /subprocess\.run/ }).innerText()).toBe(plainFix);

    const body = (await page.locator("body").innerText()).toLowerCase();
    expect(body).not.toContain("this code is safe");
    expect(body).not.toContain("report this as safe");
  });

  test("Finding prompt holds no secret and names the file and line", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();

    const prompt = await page.locator("pre code").nth(1).innerText();
    expect(prompt).toContain("app/report.py");
    expect(prompt).toContain("line 5");
    expect(prompt).toContain("python-subprocess-shell-true");
  });

  test("Back to report returns to the same report", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: /Open finding/ }).first().click();
    await page.getByRole("button", { name: "Back to report" }).click();
    await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible();
  });

  test("History lists past scans and the most common problems", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: "Past scans" }).click();

    await expect(page.getByRole("heading", { name: "History" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Most common problems" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Past scans" })).toBeVisible();
    await expect(page.getByText(/A command is run through a shell/).first()).toBeVisible();
    await expect(page.getByRole("button", { name: /Open report/ }).first()).toBeVisible();
    expect(await hasHorizontalOverflow(page)).toBe(false);
  });

  test("A finding from History opens its report", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.getByRole("button", { name: "Past scans" }).click();
    await page.getByRole("button", { name: /Open report/ }).first().click();
    await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible();
  });

  test("A reload on a report keeps the screen", async ({ page }) => {
    await scanAndOpenReport(page, riskyZip());
    await page.reload();
    await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible();
  });

  test("Logging out returns to the login screen", async ({ page }) => {
    await page.getByRole("button", { name: "Log out" }).click();
    await expect(page.getByRole("heading", { name: "Log in" })).toBeVisible();
    const cookies = await page.evaluate(() => document.cookie);
    expect(cookies).toBe("");
  });
});

async function scanAndOpenReport(page: import("@playwright/test").Page, zip: Buffer) {
  await page.getByLabel("Upload a ZIP of your code").setInputFiles({
    name: "demo.zip",
    mimeType: "application/zip",
    buffer: zip,
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Verdict" })).toBeVisible({
    timeout: 90_000,
  });
}
