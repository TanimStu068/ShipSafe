/**
 * Capture the main ShipSafe screens with demo data only.
 *
 * Run from frontend/ with the server already running:
 *   SHIPSAFE_BASE_URL=http://127.0.0.1:8090 APP_PASSWORD=... \
 *     npx tsx ../.verify-tmp/screenshots.mjs   (or: node ../.verify-tmp/screenshots.mjs)
 *
 * Nothing secret is typed into a page that is captured: the login screen is
 * never photographed, and the password is only used to log in.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { zipSync, strToU8 } from "fflate";

const base = process.env.SHIPSAFE_BASE_URL ?? "http://127.0.0.1:8080";
const password = process.env.APP_PASSWORD ?? "";
const outDir = process.env.SHOT_DIR ?? "../docs/screenshots";
mkdirSync(outDir, { recursive: true });

const risky = Buffer.from(
  zipSync({
    "app/report.py": strToU8(
      [
        "import subprocess",
        "",
        "",
        "def export(filename):",
        '    return subprocess.check_output("tar " + filename, shell=True)',
        "",
      ].join("\n"),
    ),
  }),
);

const fixed = Buffer.from(
  zipSync({
    "app/report.py": strToU8(
      [
        "import subprocess",
        "",
        "",
        "def export(filename):",
        '    return subprocess.check_output(["tar", filename])',
        "",
      ].join("\n"),
    ),
  }),
);

async function shot(page, name) {
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${outDir}/${name}.png`, fullPage: true });
  console.log("captured", name);
}

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

await page.goto(base);
await page.getByLabel("App password").fill(password);
await page.getByRole("button", { name: "Log in" }).click();
await page.getByRole("heading", { name: /Check your code/ }).waitFor();
await shot(page, "01-home");

// Progress: upload a ZIP and photograph the Progress screen while it runs.
await page.getByLabel("Upload a ZIP of your code").setInputFiles({
  name: "demo.zip",
  mimeType: "application/zip",
  buffer: risky,
});
await page.getByRole("button", { name: "Scan", exact: true }).click();
await page.getByRole("heading", { name: /four checks|Scanning|Checking/i }).first().waitFor({ timeout: 30_000 });
await shot(page, "02-progress");
await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });

// The red report of ShipSafe's own planted demo app.
await page.getByRole("button", { name: "Home" }).click();
await page.getByRole("button", { name: "Try a vulnerable app" }).click();
await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });
await shot(page, "03-report-red");

// Finding detail, with the free-tier notice accepted so the model text shows.
await page.getByRole("button", { name: /Open finding/ }).first().click();
const accept = page.getByRole("button", { name: "I understand, use Gemini" });
if (await accept.count()) {
  await accept.click();
  await page.getByText(/Written by/).first().waitFor({ timeout: 60_000 });
}
await shot(page, "04-finding-detail");

// AI fix diff: run the agent on the shell finding and photograph the diff.
await page.getByRole("heading", { name: "Fix with AI" }).waitFor();
const agentButtons = page.getByRole("button", { name: "Fix with AI" });
await agentButtons.first().click();
await page.getByText("Passed rescan - review and test before using").first().waitFor({ timeout: 300_000 });
await shot(page, "05-ai-fix-diff");

// A comparison: scan the risky ZIP, then the fixed one, and compare.
await page.getByRole("button", { name: "Home" }).click();
await page.getByLabel("Upload a ZIP of your code").setInputFiles({
  name: "before.zip",
  mimeType: "application/zip",
  buffer: risky,
});
await page.getByRole("button", { name: "Scan", exact: true }).click();
await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });
await page.getByRole("button", { name: "New scan" }).click();
await page.getByLabel("Upload a ZIP of your code").setInputFiles({
  name: "after.zip",
  mimeType: "application/zip",
  buffer: fixed,
});
await page.getByRole("button", { name: "Scan", exact: true }).click();
await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });

await page.getByRole("button", { name: "Past scans" }).click();
await page.getByRole("heading", { name: /Past scans|History/i }).first().waitFor();
await shot(page, "07-history");

await page.getByRole("button", { name: "Compare with the scan before" }).first().click();
await page.getByRole("heading", { name: "Comparison" }).waitFor({ timeout: 60_000 });
await shot(page, "06-rescan-comparison");

await browser.close();
console.log("done");
