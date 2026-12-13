import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

async function axe(page: Page, label: string) {
  const result = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const summary = result.violations
    .map(
      (violation) =>
        `${violation.id}: ${violation.help} (${violation.nodes
          .slice(0, 3)
          .map((node) => node.target.join(" "))
          .join(" | ")})`,
    )
    .join("\n");
  expect(summary, label).toBe("");
}

async function theme(page: Page, mode: "light" | "dark") {
  await page.addInitScript((value) => {
    localStorage.setItem("headlatch.theme", value);
  }, mode);
}

test("routes and states @a11y", async ({ page }) => {
  test.setTimeout(180_000);
  const widths = [1280, 375];
  for (const mode of ["light", "dark"] as const) {
    for (const width of widths) {
      await theme(page, mode);
      await page.setViewportSize({ width, height: width === 375 ? 812 : 800 });
      const label = `${mode} ${width}`;
      await page.goto("/");
      await page.locator("[data-hydrated=true]").waitFor();
      await axe(page, `empty ${label}`);
      await page.getByRole("button", { name: "Legacy SaaS" }).click();
      await expect(page.getByRole("link", { name: /^F:/ })).toBeVisible();
      await page.getByRole("tab", { name: "Findings" }).click();
      await axe(page, `findings ${label}`);
      await page.getByLabel("URL to scan").fill("http://127.0.0.1");
      await page.getByRole("button", { name: "Scan" }).click();
      await expect(page.getByRole("alert")).toBeVisible();
      await axe(page, `error ${label}`);
      await page.goto("/compare");
      await page.locator("[data-hydrated=true]").waitFor();
      await axe(page, `compare ${label}`);
      await page.goto("/builder");
      await page.locator("[data-hydrated=true]").waitFor();
      await axe(page, `builder ${label}`);
      await page.goto("/rubric");
      await page.locator("[data-hydrated=true]").waitFor();
      await axe(page, `rubric ${label}`);
      await page.goto("/history");
      await page.locator("[data-hydrated=true]").waitFor();
      await axe(page, `history ${label}`);
      if (width === 375) {
        await page.getByRole("button", { name: "Open menu" }).click();
        await axe(page, `menu ${label}`);
      }
    }
  }
});
