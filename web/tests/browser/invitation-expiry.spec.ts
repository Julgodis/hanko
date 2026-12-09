import { expect, test } from "@playwright/test";
import { mockApi } from "./fixtures";

test("correcting the expiry in the selected unit preserves the invitation draft", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/admin/groups", route => route.fulfill({
    json: [{ id: "studio", name: "studio", display_name: "Studio", member_count: 0 }],
  }));
  await page.route("**/api/admin/invitations", route => route.fulfill({
    json: route.request().method() === "POST"
      ? { id: "guest", enrollment_url: "https://id.example.test/enroll/guest", expires_at: 2000000000 }
      : [],
  }));
  await page.goto("/admin/clients/users/invite");
  await page.getByLabel("Admin-only user label").fill("Workshop guests");
  await page.getByLabel("User limit").fill("3");
  await page.getByRole("group", { name: /Groups/ }).getByRole("checkbox").check();

  const expiry = page.getByRole("spinbutton", { name: "Link expires in" });
  const unit = page.getByRole("combobox", { name: "Unit", exact: true });
  const submit = page.getByRole("button", { name: "Create invite link" });
  await expiry.fill("11");
  await unit.selectOption("years");
  await expect(expiry).toHaveAccessibleDescription("Enter 1–10 years.");
  await expect(submit).toBeDisabled();
  await unit.selectOption("days");
  await expect(expiry).toHaveAccessibleDescription("Range: 1–3650 days.");
  await expect(submit).toBeEnabled();

  await unit.selectOption("years");
  await expiry.fill("10");
  await expect(page.getByText("Enter 1–10 years.")).toHaveCount(0);
  await expect(submit).toBeEnabled();
  const posted = page.waitForRequest(request =>
    request.method() === "POST" && new URL(request.url()).pathname === "/api/admin/invitations");
  await submit.click();
  expect((await posted).postDataJSON()).toEqual({
    label: "Workshop guests", email: null, max_uses: 3, expires_in: 10, expires_unit: "years", groups: ["studio"],
  });
  await expect(page.getByRole("heading", { name: "Invite link ready" })).toBeVisible();
});
