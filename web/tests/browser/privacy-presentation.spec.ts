import { expect, test } from "@playwright/test";
import { mockApi } from "./fixtures";

test("group names in user claim choices follow the dashboard privacy controls", async ({ page }) => {
  await mockApi(page);
  const group = { id: "g1", name: "sample-team", display_name: "Sample Team", member_count: 0, claims: [] };
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [group] }));
  await page.route("**/api/admin/users/alice/claims", route => route.fulfill({
    json: [{ claim_name: "department", claim_value: "sample", required_scope: null, included_groups: [] }],
  }));

  await page.goto("/admin/clients/users");
  await expect(page.getByText("alice", { exact: true }).first()).toHaveCSS("filter", /blur/);
  await page.getByRole("button", { name: "Show private information" }).press("Space");
  await page.getByRole("link", { name: "Groups", exact: true }).press("Enter");
  await expect(page.getByText(group.display_name, { exact: true })).toHaveCSS("filter", "none");
  await page.getByRole("button", { name: "Hide private information" }).press("Enter");
  await expect(page.getByText(group.display_name, { exact: true })).toHaveCSS("filter", /blur/);
  await page.goBack();

  await page.getByRole("row").filter({ hasText: "alice" }).getByRole("button", { name: "Edit user" }).press("Enter");
  const choice = page.getByRole("group", { name: /Include only for groups/ });
  const displayName = choice.getByText(group.display_name, { exact: true });
  const name = choice.getByText(group.name, { exact: true });
  const checkbox = choice.getByRole("checkbox", { name: `${group.display_name} ${group.name}`, exact: true });
  await expect(displayName).toHaveCSS("filter", /blur/);
  await expect(name).toHaveCSS("filter", /blur/);
  await checkbox.focus();
  await page.keyboard.press("Tab");
  const reveal = choice.getByRole("button", { name: "Reveal hidden information" }).filter({ hasText: group.display_name });
  await expect(reveal).toBeFocused();
  await expect(reveal).toHaveCSS("filter", "none");
  await expect(displayName).toHaveAttribute("aria-hidden", "true");
  await page.keyboard.press("Space");
  await expect(choice.getByRole("button", { name: group.display_name, exact: true })).toBeFocused();
  await expect(displayName).toHaveCSS("filter", "none");
  await expect(name).toHaveCSS("filter", /blur/);
  await expect(checkbox).not.toBeChecked();
  await checkbox.press("Space");
  await expect(checkbox).toBeChecked();

  await page.getByRole("button", { name: "Show private information" }).press("Enter");
  await page.goBack();
  await expect(page.getByText("alice", { exact: true }).first()).toHaveCSS("filter", "none");
  await page.goForward();
  await expect(name).toHaveCSS("filter", "none");
  await page.reload();
  await expect(displayName).toHaveCSS("filter", /blur/);
  await expect(name).toHaveCSS("filter", /blur/);
});
