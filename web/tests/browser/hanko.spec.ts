import { test, expect } from "@playwright/test";
import { mockApi } from "./fixtures";

test("the saved confirmation follows the color and pattern that were submitted", async ({ page }) => {
  await mockApi(page);
  await page.goto("/account/profile");
  const save = page.getByRole("button", { name: "Save your Hanko" });
  const confirmation = page.getByText("Your personal hanko is saved.", { exact: true });

  await page.getByRole("radio", { name: "Ink 1", exact: true }).click();
  await save.click();
  await expect(confirmation).toBeVisible();

  const nextInk = page.getByRole("radio", { name: "Ink 2", exact: true });
  await nextInk.click();
  await expect(nextInk).toBeChecked();
  await expect(confirmation).toBeHidden();
  const pendingSave = Promise.withResolvers<void>();
  await page.route("**/api/account/hanko", async route => {
    await pendingSave.promise;
    await route.fulfill({ json: route.request().postDataJSON() });
  });
  await save.click();
  await expect(page.getByRole("button", { name: "Saving…" })).toBeDisabled();
  await page.getByRole("button", { name: "Random pattern" }).click();
  pendingSave.resolve();
  await expect(save).toBeEnabled();
  await expect(confirmation).toBeHidden();
});
