/**
 * The README screenshot journey, driven through the real UI.
 *
 * Run from frontend/ with an AI-configured server already running:
 *   SHIPSAFE_BASE_URL=http://127.0.0.1:8080 APP_PASSWORD=... \
 *     SHOT_DIR=../docs/screenshots node demo-journey-capture.mjs
 *
 * 1. Log in, capture Home.
 * 2. Upload a risky ZIP, capture Progress while it runs.
 * 3. Run the planted demo, capture the red report.
 * 4. Open a finding, accept the Gemini notice if shown, capture the
 *    model-written explanation.
 * 5. Run Fix with AI, capture the verified diff.
 * 6. Scan the risky and the fixed ZIP, open History, capture the comparison.
 *
 * Nothing secret is typed into a page that is captured.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { zipSync, strToU8 } from "fflate";

const base = process.env.SHIPSAFE_BASE_URL ?? "http://127.0.0.1:8080";
const password = process.env.APP_PASSWORD ?? "";
const outDir = process.env.SHOT_DIR ?? "../docs/screenshots";
mkdirSync(outDir, { recursive: true });

const zip = (entries) =>
  Buffer.from(
    zipSync(
      Object.fromEntries(
        Object.entries(entries).map(([name, text]) => [name, strToU8(text)]),
      ),
    ),
  );

const risky = zip({
  "app/report.py": [
    "import subprocess",
    "",
    "",
    "def export(filename):",
    '    return subprocess.check_output("tar " + filename, shell=True)',
    "",
  ].join("\n"),
});

const fixed = zip({
  "app/report.py": [
    "import subprocess",
    "",
    "",
    "def export(filename):",
    "    return subprocess.check_output([\"tar\", filename])",
    "",
  ].join("\n"),
});

async function shot(page, name, { fullPage = true } = {}) {
  await page.waitForTimeout(400);
  const path = `${outDir}/${name}.png`;
  await page.screenshot({ path, fullPage });
  console.log("captured", path);
}

async function waitReport(page) {
  await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 120_000 });
}

async function scanZip(page, buffer, name) {
  await page.getByLabel("Upload a ZIP of your code").setInputFiles({
    name,
    mimeType: "application/zip",
    buffer,
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
}

async function newScan(page) {
  await page
    .getByRole("navigation", { name: /navigation/ })
    .getByRole("button", { name: "New scan" })
    .click();
  await page.getByRole("heading", { name: /Check your code/ }).waitFor();
}

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

// 1. Log in and capture Home.
await page.goto(base);
await page.getByLabel("App password").fill(password);
await page.getByRole("button", { name: "Log in" }).click();
await page.getByRole("heading", { name: /Check your code/ }).waitFor();
await shot(page, "01-home");

// 2. Upload a risky ZIP and capture Progress while the scan runs.
await scanZip(page, risky, "risky.zip");
await page.getByRole("heading", { name: "Scanning" }).waitFor({ timeout: 60_000 });
await shot(page, "02-progress");
await waitReport(page);

// 3. Run the planted demo and capture the red report.
await newScan(page);
await page.getByRole("button", { name: "Try a vulnerable app" }).click();
await waitReport(page);
await shot(page, "03-report-red");

// 4. Open a finding, accept the Gemini notice if it is shown, and capture the
//    model-written explanation.
//
// The shell-command finding is used because it is the one the fix agent can
// actually repair. ShipSafe deliberately refuses to generate a patch for a
// hard-coded secret, so that finding would show a refusal instead of a diff.
await page.getByPlaceholder("Path, rule or masked line").fill("python-subprocess-shell-true");
await page
  .getByRole("button", { name: /python-subprocess-shell-true/ })
  .first()
  .click();
await page.getByRole("button", { name: "Back to report" }).waitFor();
const accept = page.getByRole("button", { name: "I understand, use Gemini" });
if (await accept.count()) {
  await accept.click();
  await accept.waitFor({ state: "detached", timeout: 30_000 });
}
await page.getByText(/Written by Gemini/).waitFor({ timeout: 120_000 });
await shot(page, "04-finding-detail");

// 5. Run Fix with AI and capture the verified diff.
await page.getByRole("button", { name: "Fix with AI" }).click();
await page.getByText(/Passed rescan/).waitFor({ timeout: 300_000 });
await shot(page, "05-ai-fix-diff");

// 6. Scan the risky and the fixed ZIP, open History, capture the comparison.
await newScan(page);
await scanZip(page, risky, "risky.zip");
await waitReport(page);
await newScan(page);
await scanZip(page, fixed, "fixed.zip");
await waitReport(page);

await page.getByRole("button", { name: "History" }).first().click();
await page.getByRole("heading", { name: "History" }).waitFor();
await shot(page, "07-history");

await page
  .getByRole("button", { name: "Compare with the scan before" })
  .first()
  .click();
await page.getByRole("heading", { name: "Comparison" }).waitFor({ timeout: 90_000 });
await shot(page, "06-rescan-comparison");

await browser.close();
console.log("done");
