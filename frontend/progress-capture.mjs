/**
 * Capture the Progress screen while a real scan is running.
 *
 * The scan is a real upload of a generated ZIP with many small files, so the
 * "Reading files" step takes long enough to photograph. Nothing is delayed or
 * faked: the page is photographed as soon as the server reports a step in
 * progress.
 *
 * Run from frontend/ with the server already running:
 *   SHIPSAFE_BASE_URL=http://127.0.0.1:8096 APP_PASSWORD="..." \
 *     node progress-capture.mjs
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { zipSync, strToU8 } from "fflate";

const base = process.env.SHIPSAFE_BASE_URL ?? "http://127.0.0.1:8080";
const password = process.env.APP_PASSWORD ?? "";
const outDir = process.env.SHOT_DIR ?? "../docs/screenshots";
mkdirSync(outDir, { recursive: true });

// A generated project: many small text files, no secret, no risky code.
const files = {};
for (let index = 0; index < 1500; index += 1) {
  files[`app/module_${index}.py`] = strToU8(
    `def handler_${index}(value):\n    return value + ${index}\n`,
  );
}
const archive = Buffer.from(zipSync(files));

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

await page.goto(base);
await page.getByLabel("App password").fill(password);
await page.getByRole("button", { name: "Log in" }).click();
await page.getByRole("heading", { name: /Check your code/ }).waitFor();

await page.getByLabel("Upload a ZIP of your code").setInputFiles({
  name: "demo.zip",
  mimeType: "application/zip",
  buffer: archive,
});
await page.getByRole("button", { name: "Scan", exact: true }).click();

await page.getByRole("list", { name: "Scan steps" }).waitFor({ timeout: 30_000 });

// Wait for a step that is really running, then photograph it at once.
await page
  .locator('ol[aria-label="Scan steps"] li:has-text("Running")')
  .first()
  .waitFor({ timeout: 60_000 });
await page.screenshot({ path: `${outDir}/02-progress.png`, fullPage: true });

const steps = await page
  .locator('ol[aria-label="Scan steps"] li')
  .allTextContents();
console.log("steps at capture:");
for (const step of steps) console.log("  " + step.replace(/\s+/g, " ").trim());

const bar = await page.getByRole("progressbar", { name: "Scan progress" }).getAttribute("aria-valuenow");
console.log("progress bar value:", bar);

// The animation must stop once the scan has ended.
await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 180_000 });
console.log("scan finished, report opened");

await browser.close();
