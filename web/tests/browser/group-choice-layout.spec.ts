import { expect, test } from "@playwright/test";
import { mockApi } from "./fixtures";

test("long group choices fit the client form on a narrow phone", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await mockApi(page);
  const group = {
    id: "team", name: "g".repeat(64), display_name: "M".repeat(120), member_count: 0, claims: [],
  };
  await page.route("**/api/admin/groups", route => route.fulfill({ json: [group] }));
  await page.goto("/admin/clients/clients/new");

  const choice = page.locator("label").filter({ hasText: group.display_name });
  await expect(choice).toBeVisible();
  for (const text of [group.display_name, `${group.name} · 0 members`]) {
    const bounds = await choice.getByText(text, { exact: true }).boundingBox();
    expect(bounds!.x).toBeGreaterThanOrEqual(0);
    expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  }
  await choice.getByRole("checkbox").check();
  await expect(choice.getByRole("checkbox")).toBeChecked();
});
