/**
 * Check the Progress screen at 360 px and with reduced motion.
 *
 * Three things must hold:
 * - no horizontal overflow at 360 px;
 * - the animation classes are absent once the scan has ended;
 * - with reduced motion the animation classes never produce motion.
 *
 * Run from frontend/ with the server already running:
 *   SHIPSAFE_BASE_URL=http://127.0.0.1:8096 APP_PASSWORD="..." \
 *     node progress-checks.mjs
 */
import { chromium } from "playwright";
import { zipSync, strToU8 } from "fflate";

const base = process.env.SHIPSAFE_BASE_URL ?? "http://127.0.0.1:8080";
const password = process.env.APP_PASSWORD ?? "";

const files = {};
for (let index = 0; index < 1500; index += 1) {
  files[`app/module_${index}.py`] = strToU8(
    `def handler_${index}(value):\n    return value + ${index}\n`,
  );
}
const archive = Buffer.from(zipSync(files));

const browser = await chromium.launch();

async function startScan(page) {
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
}

// --- 360 px ----------------------------------------------------------------
{
  const page = await browser.newPage({ viewport: { width: 360, height: 800 } });
  await startScan(page);
  await page
    .locator('ol[aria-label="Scan steps"] li:has-text("Running")')
    .first()
    .waitFor({ timeout: 60_000 });

  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
  );
  console.log("360px horizontal overflow:", overflow);

  const animated = await page.evaluate(
    () => document.querySelectorAll(".ss-sweep, .ss-pulse, .ss-spin").length,
  );
  console.log("animated elements while running:", animated);

  // A step row must not push its state off the screen.
  const clipped = await page.evaluate(() => {
    const rows = [...document.querySelectorAll('ol[aria-label="Scan steps"] li')];
    return rows.filter((row) => row.getBoundingClientRect().right > window.innerWidth).length;
  });
  console.log("clipped step rows at 360px:", clipped);

  await page.getByRole("heading", { name: "Verdict" }).waitFor({ timeout: 180_000 });
  const stillAnimated = await page.evaluate(
    () => document.querySelectorAll(".ss-sweep, .ss-pulse, .ss-spin").length,
  );
  console.log("animated elements after the scan ended:", stillAnimated);
  await page.close();
}

// --- reduced motion --------------------------------------------------------
{
  const context = await browser.newContext({
    viewport: { width: 1280, height: 900 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  await startScan(page);
  await page
    .locator('ol[aria-label="Scan steps"] li:has-text("Running")')
    .first()
    .waitFor({ timeout: 60_000 });

  const running = await page.evaluate(() => {
    const elements = [...document.querySelectorAll(".ss-sweep, .ss-pulse, .ss-spin")];
    return elements.map((element) => getComputedStyle(element).animationName);
  });
  console.log("reduced-motion animation names:", JSON.stringify(running));
  await context.close();
}

await browser.close();
