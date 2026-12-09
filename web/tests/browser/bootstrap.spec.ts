import { test, expect } from "@playwright/test";
import { mockApi } from "./fixtures";

test("bootstrap checks the code before allowing profile customization", async ({ page }) => {
  await mockApi(page, false);
  await page.route("**/api/setup-status", route => route.fulfill({ json: { initialized: false, bootstrap_enabled: true } }));
  let calls = 0;
  await page.route("**/api/bootstrap", route => {
    calls++;
    return route.request().postDataJSON().token === "correct-code"
      ? route.fulfill({ json: { ok: true, setup_only: true } })
      : route.fulfill({ status: 401, json: { error: "unauthorized" } });
  });
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Continue", exact: true })).toBeDisabled();
  await page.locator('input[type="password"]').fill("wrong-code");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("setup code was not accepted");
  await expect(page.getByRole("heading", { name: "Enter setup code" })).toBeVisible();
  await page.locator('input[type="password"]').fill("correct-code");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "OIDC information" })).toBeVisible();
  expect(calls).toBe(2);
});

test("resuming bootstrap restores the saved profile and Hanko before editing", async ({ page }) => {
  await mockApi(page, false);
  let resumed = false;
  await page.route("**/api/setup-status", route => route.fulfill({ json: { initialized: false, bootstrap_enabled: true } }));
  await page.route("**/api/session", route => route.fulfill({ json: resumed
    ? { authenticated: true, setup_only: true, is_admin: true, oidc_name: "Saved name", hanko_seed: "saved-mark", hanko_color: "#123456" }
    : { authenticated: false, setup_only: false, is_admin: false } }));
  await page.route("**/api/bootstrap", route => {
    resumed = true;
    return route.fulfill({ json: { ok: true, setup_only: true, resumed: true } });
  });

  await page.goto("/");
  await page.locator('input[type="password"]').fill("setup-code");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByPlaceholder("How apps should know you")).toHaveValue("Saved name");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("radio", { name: "Current", exact: true })).toBeChecked();
});
