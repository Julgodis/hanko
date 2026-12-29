import { expect, test, type Page } from "@playwright/test";
import { mockApi, users } from "./fixtures";

const group = {
  id: "staff", display_name: "Staff team", name: "staff", member_count: 2,
  claims: [{ claim_name: "department", claim_value: "Design", required_scope: "groups" }],
};
const client = {
  client_id: "media-one", name: "Music player", client_type: "public", token_endpoint_auth_method: "none",
  pkce_policy: "required", enabled: true, redirect_uris: ["https://audio.example/callback"],
  post_logout_redirect_uris: [], scopes: ["openid", "profile"], allowed_groups: ["staff"], claims: [], user_count: 3,
};

test("admin directory searches combine fields, filters and canonically equivalent spelling locally", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/users", route => route.fulfill({ json: [
    { ...users[0], display_name: "A\u030Asa Lind", email: "hello@arts.test", groups: ["staff"], invitation_label: "Workshop" },
    { ...users[1], is_admin: true },
  ] }));
  await page.goto("/admin/clients/users");
  const search = page.getByRole("searchbox", { name: "Search accounts" });
  const filter = page.getByRole("combobox", { name: "Filter accounts" });
  const rows = page.locator(".user-table tbody tr");
  await expect(rows).toHaveCount(2);
  const requests: string[] = [];
  page.on("request", request => { if (request.url().includes("/api/")) requests.push(request.url()); });
  await search.fill("ÅSA arts.test worK STAFF");
  await expect(rows).toHaveText([/alice/]);
  await expect(page.getByRole("heading", { name: "Accounts 1 of 2" })).toBeVisible();
  await filter.selectOption("Administrators");
  await expect(page.getByText("No accounts match these filters.")).toBeVisible();
  await expect(page.getByText("ÅSA arts.test worK STAFF")).toHaveCount(0);
  await page.getByRole("button", { name: "Clear filters" }).press("Enter");
  await expect(search).toBeFocused();
  await expect(search).toBeEmpty();
  await expect(rows).toHaveCount(2);
  await filter.selectOption("No groups");
  await expect(rows).toHaveText([/bob/]);
  expect(requests).toEqual([]);
  await expect(page).toHaveURL(/\/admin\/clients\/users$/);
  await page.reload();
  await expect(filter).toHaveValue("");
  await expect(rows).toHaveCount(2);
});

test("client and group filters are independent and survive returning from an editor", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/clients", route => route.fulfill({ json: [
    client, { ...client, client_id: "media-two", name: "Books", enabled: false },
  ] }));
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [
    group, { ...group, name: "other", id: "empty", display_name: "Other", claims: [], member_count: 0 },
  ] }));
  await page.goto("/admin/clients/clients");
  const search = page.getByRole("searchbox", { name: "Search registered clients" });
  const filter = page.getByRole("combobox", { name: "Filter registered clients" });
  await search.fill("audio.example profile");
  await filter.selectOption("Disabled");
  await expect(page.locator(".client-table tbody tr")).toHaveText([/Books/]);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("button", { name: "Back to clients" }).click();
  await expect(search).toHaveValue("audio.example profile");
  await expect(filter).toHaveValue("Disabled");
  await page.getByRole("link", { name: "Groups" }).click();
  const groupSearch = page.getByRole("searchbox", { name: "Search groups" });
  await expect(groupSearch).toBeEmpty();
  await groupSearch.fill("department");
  await expect(page.locator(".group-table tbody tr")).toHaveText([/Staff team/]);
  await page.getByRole("button", { name: "Clear groups search" }).click();
  await expect(groupSearch).toBeFocused();
  await page.getByRole("combobox", { name: "Filter groups" }).selectOption("No members");
  await expect(page.locator(".group-table tbody tr")).toHaveText([/Other/]);
});

async function checkTables(page: Page) {
  await expect(page.getByRole("table").first()).toBeVisible();
  for (const width of [320, 620, 1041, 1280]) {
    await page.setViewportSize({ width, height: 750 });
    const clipped = await page.locator(".admin-scene,.admin-content,.admin-table-scroll,.record-value,.table-actions,.directory-toolbar,.admin-nav")
      .evaluateAll(nodes => nodes.filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.className));
    expect(clipped, `Clipped fields at ${width}px`).toEqual([]);
    for (const action of await page.locator(".record-actions button").all()) {
      const bounds = await action.boundingBox();
      expect(bounds!.x).toBeGreaterThanOrEqual(0);
      expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(width);
    }
  }
}

test("long private values and table actions fit at phone, tablet and desktop widths", async ({ page }) => {
  await mockApi(page);
  const longName = "M".repeat(120);
  const email = "local@".concat("subdomain".repeat(24), ".test");
  const longId = "g".repeat(64);
  const responses = {
    "admin/users": [{ ...users[0], username: longId, display_name: longName, email, groups: [longId], invitation_label: longId, is_admin: true }],
    "admin/invitations": [{ id: "i", label: longId, email, groups: [longId], use_count: 0, pending_count: 0, max_uses: 1, expires_at: 2_000_000_000, revoked: false }],
    "admin/groups": [{ ...group, display_name: longName, name: longId }],
    "admin/clients": [{ ...client, name: longName, client_id: longId, scopes: ["openid", "offline_access", "profile"] }],
    "admin/signing-keys": [{ kid: longId, algorithm: "ES256", status: "retiring", created_at: 1, retire_after: 2_000_000_000 }],
    "passkeys": [{ id: "key", label: longName, created_at: 1, last_used_at: null }],
    "account/consents": [{ client_id: longId, client_name: longName, scopes: ["openid", "offline_access"], granted_at: 1, expires_at: null }],
  };
  for (const [path, json] of Object.entries(responses)) {
    await page.route(`**/api/${path}`, route => route.fulfill({ json }));
  }
  for (const path of ["users", "clients", "groups", "groups/staff/edit", "keys", "/account/passkeys", "/account/applications"]) {
    await page.goto(path.startsWith("/") ? path : `/admin/clients/${path}`);
    await checkTables(page);
  }
});

test("large lists search all pages and retain the current page through an editor visit", async ({ page }) => {
  await mockApi(page);
  const accounts = Array.from({ length: 49 }, (_, i) => ({
    ...users[0], id: String(i), username: `person-${i}`, display_name: `Person ${i}`, is_admin: i === 47,
  }));
  await page.route("**/api/admin/users", route => route.fulfill({ json: accounts }));
  await page.goto("/admin/clients/users");
  const table = page.getByRole("table", { name: "Accounts" });
  const rows = table.locator("tbody tr");
  const jump = page.getByRole("combobox", { name: "Accounts page" });
  const search = page.getByRole("searchbox", { name: "Search accounts" });
  await expect(rows).toHaveCount(24);
  await expect(rows.first()).toContainText("Person 0");
  await expect(page.getByRole("button", { name: "Previous accounts page" })).toBeDisabled();
  await page.getByRole("button", { name: "Next accounts page" }).press("Enter");
  await expect(table).toBeFocused();
  await expect(rows.first()).toContainText("Person 24");
  await rows.first().getByRole("button", { name: "Edit user" }).click();
  await page.getByRole("button", { name: "Back to users" }).click();
  await expect(rows.first()).toContainText("Person 24");
  await jump.selectOption({ label: "Page 3 of 3" });
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Person 48");
  await expect(page.getByRole("button", { name: "Next accounts page" })).toBeDisabled();
  await search.fill("person-37");
  await expect(rows).toHaveText([/Person 37/]);
  await expect(jump).toHaveCount(0);
  await search.clear();
  await expect(rows.first()).toContainText("Person 0");
  await page.setViewportSize({ width: 320, height: 700 });
  await jump.selectOption({ label: "Page 3 of 3" });
  await expect(rows).toHaveText([/Person 48/]);
  const clipped = await page.locator(".table-pagination").evaluateAll(nodes => nodes.some(node => node.scrollWidth > node.clientWidth));
  expect(clipped).toBe(false);
  await page.getByRole("combobox", { name: "Filter accounts" }).selectOption("Administrators");
  await expect(rows).toHaveText([/Person 47/]);
});
