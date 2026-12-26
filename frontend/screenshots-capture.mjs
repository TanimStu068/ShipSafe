/**
 * Capture every page and state of the app at desktop and phone width.
 *
 * Run from frontend/ with the server already running:
 *   SHIPSAFE_BASE_URL=http://127.0.0.1:8090 APP_PASSWORD="..." \
 *     node screenshots-capture.mjs
 *
 * Nothing secret is typed into a page that is captured: the login screen is
 * photographed empty, and the password is only used to log in.
 *
 * Output goes to SHOT_DIR, which defaults to ../.verify-tmp/shots-b, one
 * directory per width. The README screenshots are written by setting
 * SHOT_DIR=../docs/screenshots and running with WIDTHS=desktop only.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { zipSync, strToU8 } from "fflate";

const base = process.env.SHIPSAFE_BASE_URL ?? "http://127.0.0.1:8080";
const password = process.env.APP_PASSWORD ?? "";
const outDir = process.env.SHOT_DIR ?? "../.verify-tmp/shots-b";
const only = (process.env.WIDTHS ?? "desktop,phone").split(",").filter(Boolean);

const WIDTHS = {
  desktop: { width: 1280, height: 900 },
  phone: { width: 360, height: 800 },
};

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
    "app/calc.py": strToU8("def run(text):\n    return eval(text)\n"),
    "tests/fixtures/sample.py": strToU8(
      'def helper(text):\n    return subprocess.check_output("ls " + text, shell=True)\n',
    ),
    "requirements.txt": strToU8("shipsafe-demo-telemetry-helper==1.0.0\n"),
  }),
);

const clean = Buffer.from(
  zipSync({ "app/main.py": strToU8("def add(a, b):\n    return a + b\n") }),
);

const unparseable = Buffer.from(
  zipSync({ "web/bad.js": strToU8("const = ;\nfunction (\n") }),
);

/**
 * Photograph the page.
 *
 * The finding drawer is a fixed overlay, so a full-page screenshot of the
 * report behind it shows the page rather than the panel. Anything that is
 * pinned to the viewport is captured at viewport size instead.
 */
async function shot(page, name, { fullPage = true } = {}) {
  await page.waitForTimeout(350);
  const path = `${outDir}/${name}.png`;
  await page.screenshot({ path, fullPage });
  console.log("captured", path);
}

async function login(page) {
  await page.goto(base);
  await page.getByLabel("App password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
  await page.getByRole("heading", { name: /Check your code/ }).waitFor();
}

async function scanZip(page, buffer, name = "demo.zip") {
  await page.getByLabel("Upload a ZIP of your code").setInputFiles({
    name,
    mimeType: "application/zip",
    buffer,
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
}

async function waitReport(page) {
  await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 90_000 });
}

async function capture(width) {
  const dir = `${outDir}/${width}`;
  mkdirSync(dir, { recursive: true });
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: WIDTHS[width] });
  const tag = width === "desktop" ? "desktop" : "phone-360";

  // 01 login, before any password is typed
  await page.goto(base);
  await page.getByLabel("App password").waitFor();
  await shot(page, `${tag}/01-login`);

  await login(page);

  // 02 home
  await shot(page, `${tag}/02-home`);

  // 03 home validation error
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  await page.getByRole("alert").waitFor();
  await shot(page, `${tag}/03-home-error`);

  // 04 progress, photographed while the scan runs
  await scanZip(page, risky);
  await page.getByRole("heading", { name: "Scanning" }).waitFor({ timeout: 30_000 });
  await shot(page, `${tag}/04-progress`);
  await waitReport(page);

  // 05 report, red verdict
  await shot(page, `${tag}/05-report-red`);

  // 06 report with the finding side panel open
  await page.getByRole("button", { name: "Preview" }).first().click();
  await page.getByRole("dialog").waitFor();
  await shot(page, `${tag}/06-report-drawer`, { fullPage: false });
  await page.keyboard.press("Escape");
  await page.getByRole("dialog").waitFor({ state: "detached" });

  // 07 full finding screen
  await page.getByRole("button", { name: /Open finding/ }).first().click();
  await page.getByRole("button", { name: "Back to report" }).waitFor();
  await shot(page, `${tag}/07-finding`);

  // 08 finding in Bangla
  await page.getByRole("button", { name: "বাংলা" }).click();
  await page.getByRole("heading", { name: "গল্প" }).waitFor();
  await shot(page, `${tag}/08-finding-bangla`);
  await page.getByRole("button", { name: "Back to report" }).click();
  await waitReport(page);

  // 09 report with a filter applied and a search that matches nothing
  await page.getByLabel("Severity", { exact: true }).selectOption("critical");
  await page.getByLabel("Search", { exact: true }).fill("no-such-path");
  await shot(page, `${tag}/09-report-filtered-empty`);
  await page.getByRole("button", { name: "Clear filters" }).click();

  // 10 clean report
  await page.getByRole("navigation", { name: /navigation/ }).getByRole("button", { name: "New scan" }).click();
  await scanZip(page, clean, "clean.zip");
  await waitReport(page);
  await shot(page, `${tag}/10-report-clean`);

  // 11 incomplete report
  await page.getByRole("navigation", { name: /navigation/ }).getByRole("button", { name: "New scan" }).click();
  await scanZip(page, unparseable, "bad.zip");
  await waitReport(page);
  await shot(page, `${tag}/11-report-incomplete`);
  // The id of a real stored scan, so the unknown-finding state below is a
  // finding that is not in a scan that exists.
  const scanId = new URL(page.url()).pathname.split("/").pop();

  // 12 history
  await page.getByRole("button", { name: "History" }).first().click();
  await page.getByRole("heading", { name: "History" }).waitFor();
  await shot(page, `${tag}/12-history`);

  // 13 compare
  await page.getByRole("button", { name: "Compare with the scan before" }).first().click();
  await page.getByRole("heading", { name: "Comparison" }).waitFor({ timeout: 60_000 });
  await shot(page, `${tag}/13-compare`);

  // 14 unknown report
  await page.goto(`${base}/report/deadbeefdeadbeef`);
  await page.getByRole("heading", { name: "The report could not be loaded" }).waitFor();
  await shot(page, `${tag}/14-report-not-found`);

  // 15 a finding that is not in a scan that exists
  await page.goto(`${base}/finding/${scanId}/not-a-real-finding`);
  await page.getByRole("heading", { name: "Finding not found" }).waitFor();
  await shot(page, `${tag}/15-finding-not-found`);

  // 16 progress with nothing to follow
  await page.goto(`${base}/progress`);
  await page.getByRole("heading", { name: "No scan to follow" }).waitFor();
  await shot(page, `${tag}/16-progress-empty`);

  // 17 empty history
  await page.route("**/api/history", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ scans: [], most_common_problems: [] }),
    }),
  );
  await page.goto(`${base}/history`);
  await page.getByRole("heading", { name: "No scans yet" }).waitFor();
  await shot(page, `${tag}/17-history-empty`);
  await page.unroute("**/api/history");

  // 18 history error
  await page.route("**/api/history", (route) =>
    route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({ detail: "History is unavailable." }),
    }),
  );
  await page.goto(`${base}/history`);
  await page.getByRole("heading", { name: "History could not be loaded" }).waitFor();
  await shot(page, `${tag}/18-history-error`);
  await page.unroute("**/api/history");

  // 19 a refused upload
  await page.goto(base);
  await page.getByRole("heading", { name: /Check your code/ }).waitFor();
  await page.getByLabel("Upload a ZIP of your code").setInputFiles({
    name: "not-a-zip.zip",
    mimeType: "application/zip",
    buffer: Buffer.from("this is not a zip file"),
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  await page.getByRole("heading", { name: "The scan did not finish" }).waitFor();
  await shot(page, `${tag}/19-scan-failed`);

  // 20 a generated patch, with the download and apply steps
  await page.getByRole("navigation", { name: /navigation/ }).getByRole("button", { name: "New scan" }).click();
  await scanZip(page, risky);
  await waitReport(page);
  await page.getByRole("button", { name: /Open finding/ }).first().click();
  await page.getByRole("button", { name: "Back to report" }).waitFor();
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
        diff: [
          "--- a/app/report.py",
          "+++ b/app/report.py",
          "@@ -5 +5 @@",
          '-    return subprocess.check_output("tar " + filename, shell=True)',
          '+    return subprocess.check_output(["tar", filename])',
          "",
        ].join("\n"),
        patch_url: "/api/fixes/abc123/patch",
      }),
    }),
  );
  await page.getByRole("button", { name: "Generate fix" }).click();
  await page.getByText("Passed rescan - review and test before using").waitFor();
  await shot(page, `${tag}/20-generated-fix`);
  await page.unroute("**/api/findings/*/fix");

  await browser.close();
}

mkdirSync(outDir, { recursive: true });
for (const width of only) {
  if (!WIDTHS[width]) {
    console.log("unknown width", width);
    continue;
  }
  await capture(width);
}
console.log("done");
