import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";

const ROUTES = ["/", "/compare", "/builder", "/rubric", "/history"];
const SAMPLES = [
  ["Hardened FinTech", "A+"],
  ["Legacy SaaS", "F"],
  ["Leaky API", "F"],
  ["Mixed redirect", "D+"],
  ["Marketing site", "B"],
] as const;

const metrics: Record<string, number> = {};

function track(name: string, value: number) {
  metrics[name] = Math.min(metrics[name] ?? value, value);
}

async function quiet(page: Page) {
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    const text = message.text();
    if (/favicon|grok|extensions\.js|Download the React DevTools/i.test(text)) return;
    problems.push(text);
  });
  page.on("requestfailed", (request) => {
    const url = request.url();
    if (/grok\.com|favicon|chrome-extension|googleapis/i.test(url)) return;
    const reason = request.failure()?.errorText ?? "";
    if (/ERR_ABORTED|NS_BINDING_ABORTED/i.test(reason)) return;
    problems.push(`${reason} ${url}`);
  });
  return problems;
}

async function settled(page: Page) {
  await page.locator("[data-hydrated=true]").waitFor();
}

async function overflow(page: Page) {
  return page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
}

async function minTouch(page: Page) {
  return page.evaluate(() => {
    const nodes = [
      ...document.querySelectorAll("button, a, select, textarea, input:not([type=checkbox])"),
    ];
    let min = 999;
    for (const node of nodes) {
      const style = getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden") continue;
      const box = node.getBoundingClientRect();
      if (box.width < 8 || box.height < 8) continue;
      if (node.classList.contains("skip-link")) continue;
      min = Math.min(min, box.width, box.height);
    }
    for (const input of document.querySelectorAll("input[type=checkbox]")) {
      const label = input.closest("label");
      const box = (label ?? input).getBoundingClientRect();
      if (box.width === 0 || box.height === 0) continue;
      min = Math.min(min, box.height);
    }
    return min;
  });
}

test.afterAll(() => {
  mkdirSync("screenshots", { recursive: true });
  writeFileSync("screenshots/qa-metrics.json", JSON.stringify(metrics, null, 2));
});

test("above the fold, header, skip link, and samples", async ({ page }) => {
  const problems = await quiet(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");
  await settled(page);
  const header = await page.getByRole("banner").boundingBox();
  expect(header?.height ?? 999).toBeLessThanOrEqual(64);
  track("headerDesktop", header?.height ?? 0);
  await expect(page.getByRole("heading", { name: "Latch down your HTTP headers." })).toBeVisible();
  await expect(page.getByLabel("URL to scan")).toBeVisible();
  await expect(page.getByRole("button", { name: "Hardened FinTech" })).toBeVisible();
  const grade = page.getByRole("region", { name: "Grade" });
  const gradeBox = await grade.boundingBox();
  expect(gradeBox?.y ?? 999).toBeLessThan(800);
  expect(gradeBox?.y ?? 0).toBeGreaterThan(40);

  const skip = page.getByRole("link", { name: "Skip to content" });
  const hidden = await skip.boundingBox();
  expect((hidden?.x ?? 0) + (hidden?.width ?? 0)).toBeLessThan(0);
  await skip.focus();
  const shown = await skip.boundingBox();
  expect(shown?.x ?? -1).toBeGreaterThanOrEqual(0);
  await page.keyboard.press("Enter");
  await expect(page.locator("#content")).toBeFocused();

  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/");
  await settled(page);
  const mobileHeader = await page.getByRole("banner").boundingBox();
  expect(mobileHeader?.height ?? 999).toBeLessThanOrEqual(100);
  track("headerMobile", mobileHeader?.height ?? 0);
  const mobileGrade = await page.getByRole("region", { name: "Grade" }).boundingBox();
  expect(mobileGrade?.y ?? 999).toBeLessThan(812);
  const touch = await minTouch(page);
  track("touch", touch);
  expect(touch).toBeGreaterThanOrEqual(44);
  expect(problems).toEqual([]);
});

test("no horizontal overflow on every route and sample", async ({ page }) => {
  const viewports = [
    { width: 320, height: 640 },
    { width: 375, height: 812 },
    { width: 768, height: 1024 },
    { width: 1280, height: 800 },
  ];
  for (const viewport of viewports) {
    await page.setViewportSize(viewport);
    for (const route of ROUTES) {
      await page.goto(route);
      await settled(page);
      expect(await overflow(page), `${route} ${viewport.width}`).toBeLessThanOrEqual(1);
    }
    await page.goto("/");
    await settled(page);
    for (const [name] of SAMPLES) {
      await page.getByRole("button", { name }).click();
      await expect(page.getByRole("region", { name: /^Grade / })).toBeVisible();
      expect(await overflow(page), `${name} ${viewport.width}`).toBeLessThanOrEqual(1);
      if (viewport.width === 375) {
        const touch = await minTouch(page);
        track("touch", touch);
        expect(touch, name).toBeGreaterThanOrEqual(44);
      }
    }
  }
});

test("sample grades, paste, permalink, keyboard, and exports", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");
  await settled(page);
  for (const [name, grade] of SAMPLES) {
    await page.getByRole("button", { name }).click();
    await expect(
      page.getByRole("link", { name: `${grade}: grade, see how scoring works` }),
    ).toBeVisible();
  }
  await page.goto("/?sample=legacy-saas");
  await settled(page);
  await expect(page.getByRole("link", { name: "F: grade, see how scoring works" })).toBeVisible();

  await page.evaluate(() => window.scrollTo(0, 0));
  await page.getByRole("radio", { name: "Paste" }).click();
  await page
    .getByLabel("Response headers")
    .fill(
      [
        "# url: http://start.example.net/",
        "HTTP/1.1 302 Found",
        "Location: https://www.example.net/",
        "",
        "HTTP/2 200",
        "content-security-policy: default-src 'none'",
        "x-content-type-options: nosniff",
      ].join("\n"),
    );
  await page.getByRole("button", { name: "Analyze paste" }).click();
  await expect(page.getByRole("tab", { name: "Redirects" })).toBeVisible();
  await page.getByRole("tab", { name: "Redirects" }).click();
  await expect(page.getByText("Hop 1:")).toBeVisible();
  await expect(page.getByText("Hop 2:")).toBeVisible();

  await page.getByRole("tab", { name: "Fixes" }).click();
  for (const label of ["Nginx", "Apache", "Vercel", "Workers", "Next.js", "Express"]) {
    await page.getByRole("tab", { name: label }).click();
    await page.getByRole("button", { name: "Copy", exact: true }).click();
    await expect(page.getByRole("button", { name: "Copied", exact: true })).toBeVisible();
  }
  const markdown = page.waitForEvent("download");
  await page.getByRole("button", { name: "Markdown" }).click();
  expect(await (await markdown).suggestedFilename()).toContain(".md");
  const json = page.waitForEvent("download");
  await page.getByRole("button", { name: "JSON" }).click();
  const file = await (await json).path();
  expect(file).toBeTruthy();

  await page.emulateMedia({ media: "print" });
  await expect(page.locator("footer")).toBeHidden();
  await page.emulateMedia({ media: "screen" });

  await page.goto("/");
  await settled(page);
  await page.getByRole("button", { name: "Leaky API" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name: "F: grade, see how scoring works" })).toBeVisible();
});

test("compare, builder, history, theme, and SSRF errors", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/compare");
  await settled(page);
  await expect(page.getByText(/F → A\+/)).toBeVisible();
  await expect(page.getByText("added").first()).toBeVisible();
  await page.getByLabel("Or paste before").fill("not headers");
  await page.getByRole("button", { name: "Use before paste" }).click();
  await expect(page.getByRole("alert")).toContainText(/couldn't find any headers/i);

  await page.goto("/builder");
  await settled(page);
  await page.getByRole("button", { name: "Marketing site" }).click();
  await expect(page.locator("pre")).toContainText("cdn.example.net");
  await page.getByLabel("Hosts the site needs").fill("fonts.googleapis.com");
  await page.getByLabel("Directive").selectOption("font-src");
  await page.getByRole("button", { name: "Merge" }).click();
  await expect(page.locator("pre")).toContainText("fonts.googleapis.com");
  await expect(page.getByRole("region", { name: "Live CSP evaluation" })).toBeVisible();

  await page.goto("/?sample=legacy-saas");
  await settled(page);
  await page.waitForFunction(() =>
    (localStorage.getItem("headlatch.history.v1") ?? "").includes("legacy-saas"),
  );
  await page.getByRole("link", { name: "History" }).click();
  await expect(page.getByText(/F ·/)).toBeVisible();
  await page.getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("No saved scans yet")).toBeVisible();
  await page.goto("/?sample=marketing-site");
  await page.goto("/history");
  await settled(page);
  await page.getByRole("button", { name: "Clear history" }).click();
  await page.getByRole("button", { name: "Delete all" }).click();
  await expect(page.getByText("No saved scans yet")).toBeVisible();

  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  await settled(page);
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  await page.reload();
  await settled(page);
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  await page.addInitScript(() => {
    localStorage.setItem("headlatch.history.v1", "{");
  });
  await page.goto("/");
  await settled(page);
  await expect(page.getByText("Your saved history couldn't be read")).toBeVisible();
  await page.getByRole("button", { name: "Dismiss" }).click();

  await page.getByLabel("URL to scan").fill("http://127.0.0.1");
  await page.getByRole("button", { name: "Scan" }).click();
  await expect(page.getByRole("alert")).toContainText(/SSRF/i);
  await page.getByLabel("URL to scan").fill("http://169.254.169.254/latest");
  await page.getByRole("button", { name: "Scan" }).click();
  await expect(page.getByRole("alert")).toContainText(/SSRF/i);

  await expect(page.getByRole("link", { name: "Resume" })).toHaveAttribute(
    "href",
    "https://zighresume.com",
  );
  await expect(page.getByRole("link", { name: "Contact" })).toHaveAttribute(
    "href",
    "mailto:zighsecdev@gmail.com",
  );
});

test("mobile menu stays within the header budget", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/rubric");
  await settled(page);
  const closed = await page.getByRole("banner").boundingBox();
  expect(closed?.height ?? 999).toBeLessThanOrEqual(100);
  await page.getByRole("button", { name: "Open menu" }).click();
  await page
    .getByRole("navigation", { name: "Primary mobile" })
    .getByRole("link", { name: "Compare" })
    .click();
  await expect(page.getByRole("heading", { name: "Compare" })).toBeVisible();
  expect(await overflow(page)).toBeLessThanOrEqual(1);
});

test("mobile menu, stale scans, unknown samples, tabs, and public files", async ({ page }) => {
  for (const width of [320, 375, 768, 1280]) {
    await page.setViewportSize({ width, height: width >= 768 ? 800 : 812 });
    await page.goto("/");
    await settled(page);
    expect(await overflow(page), `home ${width}`).toBeLessThanOrEqual(1);
  }

  for (const width of [320, 375]) {
    await page.setViewportSize({ width, height: 812 });
    await page.goto("/");
    await settled(page);
    const input = page.getByLabel("URL to scan");
    await page.getByRole("button", { name: "Open menu" }).click();
    const panel = page.getByRole("navigation", { name: "Primary mobile" });
    await expect(panel).toBeVisible();
    await expect(page.getByRole("button", { name: "Close menu" })).toHaveAttribute(
      "aria-expanded",
      "true",
    );
    const panelBox = await panel.boundingBox();
    const inputBox = await input.boundingBox();
    expect(panelBox, `panel ${width}`).toBeTruthy();
    expect(inputBox, `input ${width}`).toBeTruthy();
    expect(inputBox!.y).toBeGreaterThanOrEqual(panelBox!.y + panelBox!.height - 1);
    const background = await panel.evaluate((element) => getComputedStyle(element).backgroundColor);
    expect(background).not.toBe("rgba(0, 0, 0, 0)");
    expect(background).not.toBe("transparent");
    expect(await page.evaluate(() => document.body.style.overflow)).toBe("hidden");
    await page.keyboard.press("Escape");
    await expect(panel).toBeHidden();
    await expect(page.getByRole("button", { name: "Open menu" })).toBeFocused();
    await page.getByRole("button", { name: "Open menu" }).click();
    await page.getByRole("heading", { name: "Latch down your HTTP headers." }).click();
    await expect(panel).toBeHidden();
    await expect(page.getByRole("button", { name: "Open menu" })).toBeFocused();
    expect(await overflow(page), `menu ${width}`).toBeLessThanOrEqual(1);
  }

  await page.setViewportSize({ width: 320, height: 700 });
  await page.goto("/?sample=not-a-sample");
  await settled(page);
  await expect(page.getByText("That sample doesn't exist. Try one of these:")).toBeVisible();
  await expect(page.getByRole("button", { name: "Hardened FinTech" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Grade", exact: true })).toBeVisible();

  await page.goto("/?sample=hardened-fintech");
  await settled(page);
  await expect(page.getByRole("link", { name: "A+: grade, see how scoring works" })).toBeVisible();
  await expect(page.getByText(/Already at the top grade/)).toBeVisible();
  await page.getByLabel("URL to scan").fill("http://127.0.0.1");
  await page.getByRole("button", { name: "Scan" }).click();
  await expect(page.getByRole("alert")).toContainText(/SSRF/i);
  await expect(
    page.getByText("Showing your last successful scan of pay.example.net"),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "A+: grade, see how scoring works" })).toBeVisible();

  await page.getByRole("button", { name: "Leaky API" }).click();
  await page.getByRole("tab", { name: "Findings" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Headers" })).toBeFocused();
  await expect(page.getByRole("tab", { name: "Headers" })).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("End");
  await expect(page.getByRole("tab", { name: "Fixes" })).toBeFocused();
  await page.keyboard.press("Home");
  await expect(page.getByRole("tab", { name: "Findings" })).toBeFocused();
  await page.getByRole("tab", { name: "Fixes" }).click();
  await page.getByRole("tab", { name: "Nginx" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Apache" })).toBeFocused();
  expect(await overflow(page)).toBeLessThanOrEqual(1);

  const denied = await page.request.get("/api/scan");
  expect(denied.status()).toBe(405);
  expect(denied.headers()["allow"]).toBe("POST");
  expect(denied.headers()["content-type"] ?? "").toContain("application/json");
  expect(await denied.text()).not.toContain("<html");
  const put = await page.request.fetch("/api/scan", { method: "PUT" });
  expect(put.status()).toBe(405);
  expect(put.headers()["allow"]).toBe("POST");

  const robots = await page.request.get("/robots.txt");
  expect(robots.status()).toBe(200);
  const robotsText = await robots.text();
  expect(robotsText).toContain("Sitemap: https://headlatch.zighresume.com/sitemap.xml");
  expect(robotsText).not.toContain("<html");
  const sitemap = await page.request.get("/sitemap.xml");
  expect(sitemap.status()).toBe(200);
  const xml = await sitemap.text();
  expect(xml).toContain("https://headlatch.zighresume.com/rubric");
  expect(xml).toContain("https://headlatch.zighresume.com/compare");
  expect(xml).toContain("https://headlatch.zighresume.com/builder");
  expect(xml).toContain("https://headlatch.zighresume.com/history");
  expect(xml).not.toContain("<html");
});
