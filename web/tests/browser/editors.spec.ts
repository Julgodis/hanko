import { test, expect } from "@playwright/test";
import { mockApi, users } from "./fixtures";

const client = {
  client_id: "one", name: "First client", client_type: "public", token_endpoint_auth_method: "none",
  pkce_policy: "required", enabled: true, redirect_uris: ["https://app.example/callback"],
  post_logout_redirect_uris: [], scopes: ["openid"], allowed_groups: [], claims: [], user_count: 0,
};

test("client drafts reset when leaving an editor and creation submits its own data", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/clients", route => route.fulfill({ json: route.request().method() === "POST" ? { ...client, client_id: "new", name: "New client", client_secret: "shown-once" } : [client] }));
  await page.goto("/admin/clients/clients/one/edit");
  await expect(page.getByLabel("Application name", { exact: true })).toHaveValue("First client");
  await page.getByLabel("Application name", { exact: true }).fill("Unsaved edit");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Add a client" }).click();
  await expect(page.getByLabel("Application name", { exact: true })).toBeEmpty();
  await page.getByLabel("Application name", { exact: true }).fill("New client");
  await page.locator('textarea').first().fill("https://new.example/callback");
  const saved = page.waitForRequest(request => request.method() === "POST" && request.url().endsWith("/api/admin/clients"));
  await page.getByRole("button", { name: "Create OIDC client" }).click();
  expect((await saved).postDataJSON()).toMatchObject({ name: "New client", redirect_uris: ["https://new.example/callback"] });
  await expect(page.getByRole("heading", { name: "Client created" })).toBeVisible();
  await expect(page.locator('input[value="shown-once"]')).toBeVisible();
});

test("group member search matches canonically equivalent display names", async ({ page }) => {
  await mockApi(page);
  const members = [{ ...users[0], display_name: "A\u030Asa Lind" }, { ...users[1], display_name: "René" }];
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [{ id: "team", name: "team", display_name: "Team", member_count: 0, claims: [] }] }));
  await page.route("**/api/admin/users", route => route.fulfill({ json: members }));
  await page.goto("/admin/clients/groups/team/edit");
  const rows = page.locator(".group-member-table tbody tr");
  await expect(rows).toHaveCount(2);
  const search = page.getByRole("searchbox", { name: "Search users" });
  await search.fill("åsa");
  await expect(rows).toHaveText([/alice/]);
  await search.fill("Rene\u0301");
  await expect(rows).toHaveText([/bob/]);
});

test("group membership drafts survive a visit to a member's claim editor", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [{ id: "team", name: "team", display_name: "Team", member_count: 0, claims: [] }] }));
  await page.goto("/admin/clients/groups/team/edit");
  await page.getByRole("checkbox", { name: "Toggle bob in Team" }).check();
  await page.getByLabel("Display name", { exact: true }).fill("Team draft");
  await page.locator("tr").filter({ hasText: "bob" }).getByRole("button", { name: "Edit claims" }).click();
  await expect(page.getByRole("heading", { name: "Edit user", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Back to group" }).click();
  await expect(page.getByRole("checkbox", { name: "Toggle bob in Team draft" })).toBeChecked();
  const saved = page.waitForRequest(request => request.method() === "PUT" && request.url().endsWith("/team/members"));
  await page.getByRole("button", { name: "Save members" }).click();
  expect((await saved).postDataJSON()).toEqual({ users: ["bob"], expected_users: [] });
});

test("invitation creation shows the returned link and can start a fresh draft", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/invitations", route => route.fulfill({ json: route.request().method() === "POST" ? { id: "invite", enrollment_url: "https://id.example/?enroll=one", expires_at: 2000000000 } : [] }));
  await page.goto("/admin/clients/users/invite");
  await page.getByLabel("Admin-only user label", { exact: false }).fill("Team invite");
  await page.getByRole("button", { name: "Create invite link" }).click();
  await expect(page.getByRole("heading", { name: "Invite link ready" })).toBeVisible();
  await expect(page.locator('input[value="https://id.example/?enroll=one"]')).toBeVisible();
  await page.getByRole("button", { name: "Create another invite" }).click();
  await expect(page.getByLabel("Admin-only user label", { exact: false })).toBeEmpty();
});

test("removing an email recipient restores the invite's chosen user limit", async ({ page }) => {
  await mockApi(page);
  await page.goto("/admin/clients/users");
  await page.getByRole("button", { name: "Create an invite" }).click();
  await page.getByLabel("Admin-only user label").fill("Workshop");
  const limit = page.getByLabel("User limit");
  const recipient = page.getByLabel("Email recipient");
  await limit.fill("12");
  await recipient.fill("organizer@example.com");
  await expect(limit).toBeDisabled();
  await expect(limit).toHaveValue("1");
  await recipient.clear();
  await expect(limit).toBeEnabled();
  await expect(limit).toHaveValue("12");

  await page.route("**/api/admin/invitations", route => route.fulfill({
    json: route.request().method() === "POST"
      ? { id: "invite", enrollment_url: "https://id.example/?enroll=workshop", expires_at: 2000000000 }
      : [],
  }));
  const posted = page.waitForRequest(request => request.method() === "POST" && request.url().endsWith("/api/admin/invitations"));
  await page.getByRole("button", { name: "Create invite link" }).click();
  expect((await posted).postDataJSON()).toMatchObject({ email: null, max_uses: 12 });
  await expect(page.getByRole("heading", { name: "Invite link ready" })).toBeVisible();
  await page.getByRole("button", { name: "Back to users" }).click();
  await expect(page).toHaveURL(/\/admin\/clients\/users$/);
});

test("removing a client scope keeps affected claim mappings visible for correction", async ({ page }) => {
  await mockApi(page);
  const claim = { claim_name: "department", user_attribute_path: "/department", required_scope: "profile" };
  await page.route("**/api/admin/clients", route => route.fulfill({ json: [
    { ...client, scopes: ["openid", "profile"], claims: [claim] },
  ] }));
  await page.goto("/admin/clients/clients/one/edit");
  const requiredScope = page.getByLabel("Required scope");
  await expect(requiredScope).toHaveValue("profile");
  await page.getByRole("checkbox", { name: /^profile/ }).uncheck();
  await expect(requiredScope).toHaveValue("profile");
  const save = page.getByRole("button", { name: "Save changes" });
  await save.click();
  await expect(page.getByRole("alert")).toContainText("department");
  await requiredScope.selectOption("openid");
  const saved = page.waitForRequest(request => request.method() === "PUT" && request.url().endsWith("/clients/one"));
  await save.click();
  expect((await saved).postDataJSON()).toMatchObject({
    scopes: ["openid"], claims: [{ ...claim, required_scope: "openid" }],
  });
});

test("one-time credentials survive a failed list refresh and are cleared on leaving the screen", async ({ page }) => {
  await mockApi(page);
  let created = 0;
  let available = true;
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: undefined });
  });
  await page.route("**/api/admin/clients", route => {
    if (route.request().method() === "POST") {
      created++;
      available = false;
      return route.fulfill({ json: { ...client, client_secret: "one-time-value" } });
    }
    return available ? route.fulfill({ json: [client] }) : route.fulfill({ status: 503, json: { error: "Clients unavailable" } });
  });
  await page.goto("/admin/clients/clients/new");
  await page.getByLabel("Application name", { exact: true }).fill("Confidential app");
  await page.locator("textarea").first().fill("https://app.example/callback");
  await page.getByRole("button", { name: "Create OIDC client" }).click();
  const panel = page.getByRole("region", { name: "Client created" });
  await expect(panel).toBeFocused();
  await expect(page.getByRole("alert")).toHaveText("Clients unavailable");
  const secret = panel.getByRole("textbox", { name: "Client secret" });
  await expect(secret).toHaveValue("one-time-value");
  await panel.getByRole("button", { name: "Copy Client secret" }).click();
  await expect(panel.getByRole("alert")).toContainText("copy it manually");
  await secret.focus();
  expect(await secret.evaluate((input: HTMLInputElement) => [input.selectionStart, input.selectionEnd])).toEqual([0, "one-time-value".length]);
  available = true;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("table", { name: "Registered clients" })).toBeVisible();
  await expect(secret).toHaveValue("one-time-value");
  expect(created).toBe(1);
  await page.getByRole("link", { name: "Users", exact: true }).click();
  await expect(page.getByRole("table", { name: "Accounts" })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("table", { name: "Registered clients" })).toBeVisible();
  await expect(panel).toHaveCount(0);
  await expect(page.locator('input[value="one-time-value"]')).toHaveCount(0);
});

test("unavailable editor links offer retry and a way back to their directory", async ({ page }) => {
  await mockApi(page);
  for (const [section, noun] of [["groups", "group"], ["clients", "client"], ["users", "user"]]) {
    await page.goto(`/admin/clients/${section}/missing/edit`);
    await expect(page.getByRole("alert")).toContainText(`This ${noun} is unavailable`);
    await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
    await page.getByRole("button", { name: `Back to ${section}` }).click();
    await expect(page).toHaveURL(`/admin/clients/${section}`);
    await expect(page.getByRole("alert")).toHaveCount(0);
  }
});
