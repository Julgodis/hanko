import { test, expect } from "@playwright/test";
import { mockApi } from "./fixtures";

test("setup diagnostics identify a failed Hanko seal save", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/session", route => route.fulfill({
    json: { authenticated: true, setup_only: true },
  }));
  await page.route("**/api/account/hanko", route => route.fulfill({
    status: 503,
    json: { error: "temporarily unavailable" },
  }));

  await page.goto("/");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Register passkey" }).click();

  const diagnostics = page.getByRole("region", { name: "Support diagnostics" });
  await diagnostics.getByText("View details").click();
  expect(JSON.parse(await diagnostics.locator("pre").innerText())).toMatchObject({
    stage: "save_hanko",
    failure: { http_status: 503 },
  });
});
