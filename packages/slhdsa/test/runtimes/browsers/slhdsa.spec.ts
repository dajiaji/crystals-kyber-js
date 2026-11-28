import { expect, test } from "@playwright/test";

// Signing with an "s" parameter set takes seconds, and much longer with some
// browsers.
const TIMEOUT = 300000;

test("basic test", async ({ page }) => {
  test.setTimeout(TIMEOUT);
  await page.goto("/");
  await page.click("text=run");
  await expect(page.locator("id=pass")).toHaveText("4", { timeout: TIMEOUT });
  await expect(page.locator("id=fail")).toHaveText("0");
});
