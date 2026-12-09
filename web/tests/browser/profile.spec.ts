import { expect, test } from "@playwright/test";
import { mockApi } from "./fixtures";

test("editing a saved profile clears its save confirmation", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/account/profile", route => route.fulfill({
    json: { ...route.request().postDataJSON(), sessions_revoked: false },
  }));
  await page.goto("/account/profile");
  const name = page.getByPlaceholder("How apps should know you");
  await name.fill("First name");
  await page.getByRole("button", { name: "Save OIDC profile" }).click();
  const confirmation = page.getByText("Your OIDC profile is saved.", { exact: true });
  await expect(confirmation).toBeVisible();
  await name.fill("Revised name");
  await expect(confirmation).toBeHidden();
});
