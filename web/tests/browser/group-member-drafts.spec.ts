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
  const hiddenNames = dialog.getByRole("button", { name: "Reveal hidden information" });
  await expect(hiddenNames).toHaveCount(2);
  await hiddenNames.first().press("Space");
  await hiddenNames.first().press("Space");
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
    { path: "/api/admin/groups/orchid/members", body: { users: ["bob"], expected_users: ["alice"] } },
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

test("reviewing and resetting filtered member changes leaves the saved list untouched", async ({ page }) => {
  const writes = await openOrchid(page);
  const filter = page.getByRole("combobox", { name: "Filter members" });
  const save = page.getByRole("button", { name: "Save members" });
  const rows = page.locator(".group-member-table tbody tr");
  await expect(save).toBeDisabled();
  await filter.selectOption("unselected");
  await expect(rows).toHaveText([/bob/]);
  await rows.getByRole("checkbox").press("Space");
  await expect(filter).toBeFocused();
  await expect(rows).toHaveCount(0);
  await filter.selectOption("changes");
  await expect(rows).toHaveText([/bob.*Add/]);
  await page.getByRole("button", { name: "Reset changes" }).click();
  await expect(filter).toBeFocused();
  await expect(save).toBeDisabled();
  await filter.selectOption("selected");
  await expect(rows).toHaveText([/alice/]);
  expect(writes).toEqual([]);
});

test("a stale member list reloads without losing the group form or dropping a new member", async ({ page }) => {
  const writes = await openOrchid(page);
  const displayName = page.getByLabel("Display name", { exact: true });
  await displayName.fill("Orchid draft");
  await page.getByRole("checkbox", { name: /Toggle bob/ }).check();
  await page.route("**/api/admin/groups/orchid/members", route => route.fulfill({
    status: 409, json: { error: "Members changed." },
  }), { times: 1 });
  const save = page.getByRole("button", { name: "Save members" });
  await save.click();
  await expect(save).toBeDisabled();
  await page.route("**/api/admin/users", route => route.fulfill({ json: [
    { ...users[0], groups: ["orchid"] }, users[1], { ...users[1], id: "c", username: "carol", display_name: "carol", groups: ["orchid"] },
  ] }));
  await page.getByRole("button", { name: "Reload members" }).click();
  await expect(displayName).toHaveValue("Orchid draft");
  await expect(page.getByRole("checkbox", { name: /Toggle carol/ })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: /Toggle bob/ })).toBeChecked();
  await save.click();
  await expect(page.getByRole("status")).toHaveText("Members saved.");
  expect(writes).toEqual([{ path: "/api/admin/groups/orchid/members", body: {
    users: ["alice", "c", "bob"], expected_users: ["alice", "c"],
  } }]);
});

test("membership changes across roster pages save together with off-page members", async ({ page }) => {
  await mockApi(page);
  const accounts = Array.from({ length: 50 }, (_, i) => ({
    ...users[0], id: String(i), username: `person-${i}`, display_name: `Person ${i}`, groups: [1, 25].includes(i) ? ["orchid"] : [],
  }));
  await page.route("**/api/admin/users", route => route.fulfill({ json: accounts }));
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [
    { id: "orchid", name: "orchid", display_name: "Orchid", member_count: 2, claims: [] },
  ] }));
  await page.goto("/admin/clients/groups/orchid/edit");
  await page.getByRole("checkbox", { name: "Toggle Person 1 in Orchid" }).uncheck();
  await page.getByRole("combobox", { name: "Group members page" }).selectOption({ label: "Page 3 of 3" });
  await page.getByRole("checkbox", { name: "Toggle Person 49 in Orchid" }).check();
  await page.getByRole("combobox", { name: "Filter members" }).selectOption("changes");
  await expect(page.locator(".group-member-table tbody tr")).toHaveText([/Person 1.*Remove/, /Person 49.*Add/]);
  const saved = page.waitForRequest(request => request.url().endsWith("/orchid/members"));
  await page.getByRole("button", { name: "Save members" }).click();
  expect((await saved).postDataJSON()).toEqual({ users: ["25", "49"], expected_users: ["1", "25"] });
  await expect(page.getByText("Members saved.")).toBeVisible();
  await page.getByRole("combobox", { name: "Filter members" }).selectOption("selected");
  await expect(page.locator(".group-member-table tbody tr")).toHaveText([/Person 25/, /Person 49/]);
});
