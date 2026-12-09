import { test, expect } from "@playwright/test";
import { mockApi } from "./fixtures";

test("an invitation survives reload before a setup session exists", async ({ page }) => {
  await mockApi(page, false);
  await page.goto("/?enroll=invitation-token");
  await expect(page.getByRole("heading", { name: "Set up your account" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Set up your account" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue", exact: true })).toBeEnabled();
  await expect(page).toHaveURL(/enroll=invitation-token/);
});

test("the prefilled invitation email keeps the admin-only label out of the message", async ({ page }) => {
  await mockApi(page);
  const label = "Workshop roster";
  const email = "guest@example.test";
  const enrollmentUrl = "https://id.example.test/?enroll=workshop";
  await page.route("**/api/admin/invitations", route => route.fulfill({
    json: route.request().method() === "POST"
      ? { id: "workshop", enrollment_url: enrollmentUrl, expires_at: 2000000000 }
      : [],
  }));
  await page.goto("/admin/clients/users/invite");
  await page.getByLabel("Admin-only user label").fill(label);
  await page.getByLabel("Email recipient").fill(email);
  await page.getByRole("button", { name: "Create invite link" }).click();

  const link = page.getByRole("link", { name: "Email this invite" });
  await expect(link).toBeVisible();
  const draft = new URL((await link.getAttribute("href"))!);
  expect(decodeURIComponent(draft.pathname)).toBe(email);
  expect(draft.searchParams.get("subject")).toBe("Your Hanko invite");
  const body = draft.searchParams.get("body");
  expect(body).toContain(enrollmentUrl);
  expect(body).not.toContain(label);
});
