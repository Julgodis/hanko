import { expect, test } from "@playwright/test";
import { mockApi } from "./fixtures";

test("confirming deletion of the last group returns keyboard focus to Add a group", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [
    { id: "team", name: "team", display_name: "Team", member_count: 0, claims: [] },
  ] }));
  await page.route("**/api/admin/groups/team", route => route.fulfill({ status: 204 }));
  await page.goto("/admin/clients/groups");
  const remove = page.getByRole("button", { name: "Delete", exact: true });
  await remove.focus();
  page.once("dialog", dialog => dialog.dismiss());
  await page.keyboard.press("Enter");
  await expect(remove).toBeFocused();

  page.once("dialog", dialog => dialog.accept());
  await page.keyboard.press("Enter");
  await expect(page.getByText("No groups have been created.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Add a group" })).toBeFocused();
});
