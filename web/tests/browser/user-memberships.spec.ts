import { expect, test, type Page } from "@playwright/test";
import { editUser, mockApi, users } from "./fixtures";

const groups = ["media", "staff", "writers"].map(name => ({
  id: `group-${name}`, name, display_name: `${name} team`, member_count: 1, claims: [],
}));

async function openUser(page: Page) {
  await mockApi(page);
  const alice = { ...users[0], groups: ["media"] };
  await page.route("**/api/admin/users", route => route.fulfill({ json: [alice, users[1]] }));
  await page.route("**/api/admin/groups", route => route.fulfill({ json: groups }));
  await page.goto("/admin/clients/users");
  await page.getByRole("searchbox", { name: "Search accounts" }).fill("alice");
  await editUser(page, "alice");
  return alice;
}

test("a membership draft is private, cancellable, and independent of the claim editor", async ({ page }) => {
  await openUser(page);
  const writes: unknown[] = [];
  await page.route("**/api/admin/users/alice/groups", route => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });
  await page.getByRole("button", { name: "Add custom claim" }).click();
  await page.getByLabel("Claim name", { exact: true }).fill("department");
  const open = page.getByRole("button", { name: "Manage groups" });
  const dialog = page.getByRole("dialog", { name: "Manage groups" });
  const media = dialog.getByRole("checkbox", { name: "media team media" });
  const staff = dialog.getByRole("checkbox", { name: "staff team staff" });
  const save = dialog.getByRole("button", { name: "Save groups" });
  const search = dialog.getByRole("searchbox", { name: "Search groups" });
  await open.press("Enter");
  await expect(search).toBeFocused();
  await expect(media).toBeChecked();
  await expect(save).toBeDisabled();
  const label = dialog.getByText("staff team", { exact: true });
  await expect(label).toHaveCSS("filter", /blur/);
  await dialog.getByRole("button", { name: "Reveal hidden information" }).filter({ hasText: "staff team" }).press("Space");
  await expect(label).toHaveCSS("filter", "none");
  await expect(staff).not.toBeChecked();
  await staff.check();
  await page.keyboard.press("Escape");
  await expect(open).toBeFocused();
  await open.click();
  await expect(staff).not.toBeChecked();
  await expect(label).toHaveCSS("filter", /blur/);
  await media.uncheck();
  await search.fill("STAFF");
  await staff.check();
  await search.fill("no matches");
  await expect(dialog.getByRole("listitem")).toHaveText([/Remove .*media/, /Add .*staff/]);
  await expect(dialog.getByText("staff", { exact: true })).toHaveCSS("filter", /blur/);
  expect(writes).toEqual([]);
  await save.click();
  await expect(dialog).toBeHidden();
  await expect(open).toBeFocused();
  await expect(page.getByText("Group memberships saved.")).toBeVisible();
  await expect(page.getByLabel("Claim name", { exact: true })).toHaveValue("department");
  expect(writes).toEqual([{ groups: ["staff"], expected_groups: ["media"] }]);
  await page.getByRole("button", { name: "Back to users" }).click();
  await expect(page.getByRole("searchbox", { name: "Search accounts" })).toHaveValue("alice");
  await expect(page.getByRole("row").filter({ hasText: "alice" })).toContainText("staff");
  await expect(page.getByRole("row").filter({ hasText: "bob" })).toHaveCount(0);
});

test("reloading a conflicting membership change keeps new grants and the admin's choices", async ({ page }) => {
  const alice = await openUser(page);
  const writes: unknown[] = [];
  await page.route("**/api/admin/users/alice/groups", route => {
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) {
      alice.groups = ["media", "writers"];
      return route.fulfill({ status: 409, json: { error: "Group memberships have changed." } });
    }
    return route.fulfill({ status: 204 });
  });
  await page.getByRole("button", { name: "Manage groups" }).click();
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Save groups" });
  await dialog.getByRole("checkbox", { name: /^staff/ }).check();
  await save.click();
  await expect(dialog.getByRole("alert")).toContainText("memberships have changed");
  await expect(save).toHaveCount(0);
  await dialog.getByRole("button", { name: "Reload groups" }).click();
  await expect(dialog.getByRole("checkbox", { name: /^writers/ })).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: /^staff/ })).toBeChecked();
  await dialog.getByRole("listitem").getByRole("button", { name: "Reveal hidden information" }).click();
  await expect(dialog.getByText("Add staff")).toBeVisible();
  await save.click();
  await expect(dialog).toBeHidden();
  expect(writes).toEqual([
    { groups: ["media", "staff"], expected_groups: ["media"] },
    { groups: ["media", "staff", "writers"], expected_groups: ["media", "writers"] },
  ]);
});
