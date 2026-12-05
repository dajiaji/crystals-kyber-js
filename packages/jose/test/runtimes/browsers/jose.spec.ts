import { expect, test } from "@playwright/test";

test("basic test", async ({ page }) => {
  await page.goto("/");
  await page.click("text=run");
  // The 12 algorithms for JWK, and the 4 of them for JWS.
  await expect(page.locator("id=pass")).toHaveText("16", { timeout: 30000 });
  await expect(page.locator("id=fail")).toHaveText("0");
});
