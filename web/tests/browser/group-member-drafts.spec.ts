import { expect, test, type Page } from "@playwright/test";
import { mockApi, users } from "./fixtures";

async function openOrchid(page: Page) {
  await mockApi(page);
  const writes: { path: string; body: unknown }[] = [];
  let members = ["alice"];
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [
    { id: "orchid", name: "orchid", display_name: "Orchid", member_count: members.length, claims: [] },
  ] }));
  await page.route("**/api/admin/users", route => route.fulfill({ json: users.map(user => ({
    ...user, groups: members.includes(user.id) ? ["orchid"] : [],
  })) }));
  await page.route(/\/api\/admin\/groups\/orchid(?:\/members)?$/, async route => {
    const path = new URL(route.request().url()).pathname;
    const body = route.request().postDataJSON();
    writes.push({ path, body });
    if (path.endsWith("/members")) members = body.users;
    await route.fulfill({ status: 204 });
  });
  await page.goto("/admin/clients/groups/orchid/edit");
  await expect(page.getByRole("checkbox", { name: /Toggle alice/ })).toBeChecked();
  return writes;
}

test("Keep editing retains the group name and filtered member changes without a write", async ({ page }) => {
  const writes = await openOrchid(page);
  const name = page.getByLabel("Display name", { exact: true });
  const bob = page.getByRole("checkbox", { name: /Toggle bob/ });
  const alice = page.getByRole("checkbox", { name: /Toggle alice/ });
  const search = page.getByRole("searchbox", { name: "Search users" });
  const save = page.getByRole("button", { name: "Save group", exact: true });

  await name.fill("Spring Orchid");
  await bob.check();
  await alice.uncheck();
  await search.fill("bob");
  await save.click();
  const dialog = page.getByRole("dialog", { name: "Unsaved member changes" });
  await expect(dialog.getByText("Add bob")).toBeVisible();
  await expect(dialog.getByText("Remove alice")).toBeVisible();
  await dialog.getByRole("button", { name: "Keep editing" }).click();
  await expect(save).toBeFocused();
  await expect(name).toHaveValue("Spring Orchid");
  await expect(bob).toBeChecked();
  await search.clear();
  await expect(alice).not.toBeChecked();
  expect(writes).toEqual([]);

  await page.getByRole("button", { name: "Save members" }).click();
  await expect(page.getByRole("status")).toHaveText("Members saved.");
  await save.click();
  await expect(page).toHaveURL(/\/admin\/clients\/groups$/);
  expect(writes).toEqual([
    { path: "/api/admin/groups/orchid/members", body: { users: ["bob"] } },
    { path: "/api/admin/groups/orchid", body: { display_name: "Spring Orchid", claims: [] } },
  ]);
});

test("Save group only explicitly discards pending membership", async ({ page }) => {
  const writes = await openOrchid(page);
  await page.getByRole("checkbox", { name: /Toggle bob/ }).check();
  await page.getByRole("button", { name: "Save group", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Save group only" }).click();
  await expect(page).toHaveURL(/\/admin\/clients\/groups$/);
  expect(writes).toEqual([{ path: "/api/admin/groups/orchid", body: { display_name: "Orchid", claims: [] } }]);
});

test("reverting membership selections lets Save group close directly", async ({ page }) => {
  const writes = await openOrchid(page);
  const alice = page.getByRole("checkbox", { name: /Toggle alice/ });
  await alice.uncheck();
  await alice.check();
  await page.getByRole("button", { name: "Save group", exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/clients\/groups$/);
  expect(writes).toEqual([{ path: "/api/admin/groups/orchid", body: { display_name: "Orchid", claims: [] } }]);
});
