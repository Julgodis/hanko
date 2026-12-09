import { test, expect, type Route } from "@playwright/test";
import { mockApi, users } from "./fixtures";

test("retry recovers the Users list after a failed load", async ({ page }) => {
  await mockApi(page);
  await page.goto("/admin/clients/clients");
  await expect(page.getByRole("heading", { name: /Registered clients/ })).toBeVisible();

  let available = false;
  await page.route("**/api/admin/users", route => available
    ? route.fulfill({ json: users })
    : route.fulfill({ status: 503, json: { error: "Directory unavailable" } }));
  const usersLink = page.getByRole("link", { name: "Users", exact: true });
  await usersLink.click();
  const alert = page.getByRole("alert");
  await expect(alert).toContainText("Directory unavailable");
  await expect(page.getByText("No accounts found.")).toBeHidden();
  await usersLink.click();
  await expect(alert).toContainText("Directory unavailable");

  available = true;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("row").filter({ hasText: "alice" })).toBeVisible();
  await expect(alert).toBeHidden();
});

test("late Clients and Users loads leave the current Groups list intact", async ({ page }) => {
  await mockApi(page);
  const group = { id: "team", name: "team", display_name: "Current team", member_count: 0, claims: [] };
  let groupList = [group];
  await page.route("**/api/admin/groups", route => route.fulfill({ json: groupList }));
  await page.goto("/admin/clients/groups");
  const teamRow = page.getByRole("row").filter({ hasText: "Current team" });
  await expect(teamRow).toBeVisible();

  // Hold a shared list from Clients and an independent failure from Users.
  const oldGroups = Promise.withResolvers<Route>();
  await page.route("**/api/admin/groups", oldGroups.resolve, { times: 1 });
  await page.getByRole("link", { name: "Clients", exact: true }).click();
  const groupsRequest = await oldGroups.promise;
  const oldInvitations = Promise.withResolvers<Route>();
  await page.route("**/api/admin/invitations", oldInvitations.resolve, { times: 1 });
  await page.getByRole("link", { name: "Users", exact: true }).click();
  const invitationsRequest = await oldInvitations.promise;
  groupList = [{ ...group, display_name: "Updated team" }];
  await page.getByRole("link", { name: "Groups", exact: true }).click();
  const updatedRow = page.getByRole("row").filter({ hasText: "Updated team" });
  await expect(updatedRow).toBeVisible();

  const finished = [groupsRequest, invitationsRequest].map(route =>
    page.waitForEvent("requestfinished", request => request === route.request()));
  await groupsRequest.fulfill({ json: [] });
  await invitationsRequest.fulfill({ status: 503, json: { error: "Invitations unavailable" } });
  await Promise.all(finished);
  await expect(updatedRow).toBeVisible();
  await expect(page.getByRole("alert")).toBeHidden();
});
