import { expect, test } from "@playwright/test";
import { mockApi } from "./fixtures";

const invite = {
  id: "spring", label: "Spring workshop", email: "hello@example.org", groups: ["writers"],
  max_uses: 2, use_count: 1, pending_count: 1, created_at: 1, expires_at: 2_000_000_000, revoked: false,
};

test("revoking an in-progress invitation keeps its record until removal is confirmed", async ({ page }) => {
  await mockApi(page);
  const writes: string[] = [];
  await page.route("**/api/admin/invitations", route => route.fulfill({ json: [invite] }));
  await page.route("**/api/admin/invitations/spring**", route => {
    const request = route.request();
    writes.push(`${request.method()} ${new URL(request.url()).pathname}`);
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "Try again later" } });
    return route.fulfill({ status: 204 });
  });
  await page.goto("/admin/clients/users");
  await page.getByRole("link", { name: "Invite links" }).press("Enter");
  const row = page.getByRole("row").filter({ hasText: invite.label });
  await expect(row.getByText("writers")).toHaveCSS("filter", /blur/);
  await expect(row.getByText("1 in setup")).toBeVisible();
  await expect(row.getByText("In progress")).toBeVisible();
  const revoke = row.getByRole("button", { name: "Revoke" });
  await revoke.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await expect(dialog.getByText(invite.label)).toHaveCSS("filter", /blur/);
  await expect(dialog).toContainText("unfinished setups");
  await page.keyboard.press("Escape");
  await expect(revoke).toBeFocused();
  expect(writes).toEqual([]);
  await revoke.click();
  await dialog.getByRole("button", { name: "Revoke link" }).click();
  await expect(dialog.getByRole("alert")).toContainText("Try again later");
  await dialog.getByRole("button", { name: "Revoke link" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("status")).toBeFocused();
  await expect(row.getByText("Revoked")).toBeVisible();
  await expect(row.getByText("1 in setup")).toHaveCount(0);
  await expect(revoke).toHaveCount(0);
  const remove = row.getByRole("button", { name: "Remove invite" });
  await remove.click();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(remove).toBeFocused();
  await remove.click();
  await dialog.getByRole("button", { name: "Remove link" }).click();
  await expect(page.getByText("No invite links yet.")).toBeVisible();
  await expect(page.getByRole("status")).toBeFocused();
  expect(writes).toEqual([
    "POST /api/admin/invitations/spring/revoke",
    "POST /api/admin/invitations/spring/revoke",
    "DELETE /api/admin/invitations/spring",
  ]);
});

test("invite filters update at expiry and refreshing keeps the account and invite searches separate", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-01-01T10:00:00Z") });
  await mockApi(page);
  const now = Date.parse("2026-01-01T10:00:00Z") / 1000;
  const first = { ...invite, pending_count: 0, expires_at: now + 30 };
  let links = [first, { ...invite, id: "long", label: "Other", email: "guest@example.org", groups: ["staff"] }];
  await page.route("**/api/admin/invitations", route => route.fulfill({ json: links }));
  await page.goto("/admin/clients/users");
  const accounts = page.getByRole("searchbox", { name: "Search accounts" });
  await accounts.fill("alice");
  const search = page.getByRole("searchbox", { name: "Search invite links" });
  const filter = page.getByRole("combobox", { name: "Filter invite links" });
  await search.fill("WRITERS hello@");
  await filter.selectOption("Active");
  const visible = page.locator(".invitation-table tbody tr");
  await expect(visible).toHaveText([/Spring workshop/]);
  await expect(page.locator(".user-table tbody tr")).toHaveText([/alice/]);
  await page.clock.fastForward(31_000);
  await expect(page.getByText("No invite links match these filters.")).toBeVisible();
  await filter.selectOption("Expired");
  await expect(visible).toContainText("Expired");
  await expect(visible.getByRole("button", { name: "Revoke" })).toHaveCount(0);
  links = [{ ...first, label: "Refreshed workshop" }];
  await page.getByRole("button", { name: "Refresh invite links" }).click();
  await expect(visible).toContainText("Refreshed workshop");
  await expect(accounts).toHaveValue("alice");
  await expect(search).toHaveValue("WRITERS hello@");
  await expect(filter).toHaveValue("Expired");
  await expect(page).toHaveURL(/\/admin\/clients\/users$/);
});

test("removing the only link on a later page returns to the preceding page", async ({ page }) => {
  await mockApi(page);
  const links = Array.from({ length: 25 }, (_, index) => ({ ...invite, id: String(index), label: `Invite ${index}` }));
  await page.route("**/api/admin/invitations", route => route.fulfill({ json: links }));
  await page.goto("/admin/clients/users");
  await page.getByRole("combobox", { name: "Invite links page" }).selectOption({ label: "Page 2 of 2" });
  const rows = page.locator(".invitation-table tbody tr");
  await expect(rows).toHaveText([/Invite 24/]);
  await rows.getByRole("button", { name: "Remove invite" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("writers")).toHaveCSS("filter", /blur/);
  await dialog.getByRole("button", { name: "Remove link" }).click();
  await expect(page.getByRole("status")).toHaveText("Invite link removed.");
  await expect(rows).toHaveCount(24);
  await expect(rows.first()).toContainText("Invite 0");
  await expect(page.getByRole("combobox", { name: "Invite links page" })).toHaveCount(0);
});

test("a superseded invite refresh cannot replace newer links after navigating away", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/invitations", route => route.fulfill({ json: [invite] }));
  await page.goto("/admin/clients/users");
  await expect(page.getByText(invite.label)).toBeVisible();
  const pending = Promise.withResolvers<import("@playwright/test").Route>();
  await page.route("**/api/admin/invitations", pending.resolve, { times: 1 });
  await page.getByRole("button", { name: "Refresh invite links" }).click();
  const previous = await pending.promise;
  const aborted = page.waitForEvent("requestfailed", request => request === previous.request());
  await page.getByRole("button", { name: "Create an invite" }).click();
  await expect(page.getByLabel("Admin-only user label")).toBeVisible();
  await aborted;
  await previous.fulfill({ json: [] });
  await page.getByRole("button", { name: "Back to users" }).click();
  await expect(page.getByText(invite.label)).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("the invite confirmation keeps its title and actions in view on a landscape phone", async ({ page }) => {
  await page.setViewportSize({ width: 568, height: 320 });
  await mockApi(page);
  await page.route("**/api/admin/invitations", route => route.fulfill({ json: [invite] }));
  await page.goto("/admin/clients/users");
  await page.getByRole("button", { name: "Revoke", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Revoke invite link?" })).toBeInViewport({ ratio: 1 });
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await expect(dialog.getByRole("button", { name: "Revoke link" })).toBeInViewport({ ratio: 1 });
});
