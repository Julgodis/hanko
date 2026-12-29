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

test("rotation failures are alerts and a late success leaves the current form alone", async ({ page }) => {
  await mockApi(page);
  await page.goto("/admin/clients/keys");
  const rotate = page.getByRole("button", { name: "Rotate signing key" });
  await expect(rotate).toBeVisible();
  await page.route("**/api/admin/signing-keys", route => route.fulfill({
    status: 503, json: { error: "Rotation unavailable" },
  }), { times: 1 });
  await rotate.click();
  await expect(page.getByRole("alert")).toHaveText("Rotation unavailable");
  await expect(page.getByRole("status")).toHaveCount(0);

  const pending = Promise.withResolvers<Route>();
  await page.route("**/api/admin/signing-keys", pending.resolve, { times: 1 });
  await rotate.click();
  const request = await pending.promise;
  await page.getByRole("link", { name: "Groups", exact: true }).click();
  await page.getByRole("button", { name: "Add a group" }).click();
  const name = page.getByLabel("Group name", { exact: true });
  await name.fill("work-in-progress");
  const finished = page.waitForEvent("requestfinished", action => action === request.request());
  await request.fulfill({ json: {} });
  await finished;
  await page.getByLabel("Display name", { exact: true }).fill("Team");
  await expect(name).toHaveValue("work-in-progress");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByText("A new signing key is active.")).toHaveCount(0);
});

test("mobile account holders can revoke an application without exposing its name in feedback", async ({ page }) => {
  await mockApi(page);
  await page.setViewportSize({ width: 360, height: 720 });
  await page.route("**/api/session", route => route.fulfill({
    json: { authenticated: true, is_admin: false, setup_only: false },
  }));
  const requests: string[] = [];
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/admin/") || path.startsWith("/api/account/")) requests.push(`${request.method()} ${path}`);
  });
  await page.route("**/api/account/consents", route => route.fulfill({ json: [
    { client_id: "music", client_name: "Living room player", scopes: ["profile", "openid"], granted_at: 5, expires_at: null },
  ] }));
  await page.goto("/account/applications");
  await expect(page.getByText("Living room player")).toHaveCSS("filter", /blur/);
  // Strict Mode can repeat mount effects. Check the initial endpoints and
  // the user-initiated mutation separately.
  expect(new Set(requests)).toEqual(new Set(["GET /api/account/consents"]));
  requests.length = 0;
  await page.getByRole("button", { name: "Revoke access" }).click();
  await expect(page.getByRole("status")).toHaveText("Application access revoked.");
  await expect(page.getByText("You haven’t authorized any applications.")).toBeVisible();
  await expect(page.getByText("Living room player")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Section" }).getByRole("option")).toHaveCount(3);
  expect(requests).toEqual(["DELETE /api/account/consents/music"]);
});
