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

test("only the invitation reserved by this setup restores the saved profile", async ({ page }) => {
  await mockApi(page, false);
  await page.route("**/api/session", route => route.fulfill({ json: {
    authenticated: true, setup_only: true, is_admin: false,
    oidc_username: "saved-guest", oidc_name: "Guest", oidc_phone: "+46123456789",
    oidc_profile_claims: { nickname: "Saved nickname" }, hanko_seed: "saved-seal", hanko_color: "#123456",
  } }));
  const checked: string[] = [];
  await page.route("**/api/invitations/validate", route => {
    const token = route.request().postDataJSON().token;
    checked.push(token);
    return route.fulfill({ json: {
      valid: token === "new", in_progress: token !== "new", resumable: token === "mine",
    } });
  });
  const username = page.getByPlaceholder("Used as preferred_username");
  const phone = page.getByRole("textbox", { name: /^Phone number/ });
  const next = page.getByRole("button", { name: "Continue", exact: true });

  await page.goto("/?enroll=mine");
  await expect(username).toHaveValue("saved-guest");
  await expect(page.getByPlaceholder("How apps should know you")).toHaveValue("Guest");
  await expect(phone).toHaveValue("+46123456789");
  await expect(page.getByText(/Your invite is reserved/)).toBeVisible();
  await expect(next).toBeEnabled();

  await page.goto("/?enroll=another-reservation");
  await expect(username).toBeEmpty();
  await expect(next).toBeDisabled();
  await page.goto("/?enroll=new");
  await expect(username).toBeEmpty();
  await expect(page.getByPlaceholder("How apps should know you")).toBeEmpty();
  await expect(phone).toBeEmpty();
  await expect(next).toBeEnabled();
  expect(checked).toEqual(["mine", "another-reservation", "new"]);
});

test("invite validation failure keeps the link for retry without showing account details", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/session", route => route.fulfill({ json: {
    authenticated: true, setup_only: false, is_admin: true, oidc_username: "admin", oidc_name: "Administrator",
  } }));
  await page.route("**/api/invitations/validate", route => route.fulfill({
    status: 503, json: { error: "temporarily unavailable" },
  }), { times: 1 });
  await page.goto("/?enroll=invitation-token");
  await expect(page.getByRole("heading", { name: "We couldn’t check this invite" })).toBeVisible();
  await expect(page.getByPlaceholder("Used as preferred_username")).toHaveCount(0);
  await expect(page).toHaveURL(/enroll=invitation-token/);
  await page.getByRole("button", { name: "Try again", exact: true }).click();
  await expect(page.getByPlaceholder("Used as preferred_username")).toBeEmpty();
  await expect(page.getByPlaceholder("How apps should know you")).toBeEmpty();
  await expect(page).toHaveURL(/enroll=invitation-token/);
});

test.describe("recipient message", () => {
  test.use({ locale: "en-GB", timezoneId: "Europe/Stockholm", permissions: ["clipboard-read", "clipboard-write"] });

  for (const email of ["guest@example.test", ""]) {
    test(`previews and copies the exact invitation ${email ? "with" : "without"} an email recipient`, async ({ page }) => {
      await mockApi(page);
      const label = "Workshop roster";
      const enrollmentUrl = "https://id.example.test/?enroll=workshop&source=test";
      const writes: string[] = [];
      page.on("request", request => {
        if (request.method() === "POST") writes.push(new URL(request.url()).pathname);
      });
      await page.route("**/api/admin/invitations", route => route.fulfill({
        json: route.request().method() === "POST"
          ? { id: "workshop", enrollment_url: enrollmentUrl, expires_at: 2000000000 }
          : [],
      }));
      await page.goto("/admin/clients/users/invite");
      await page.getByLabel("Admin-only user label").fill(label);
      await page.getByLabel("Email recipient").fill(email);
      await page.getByRole("button", { name: "Create invite link" }).click();
      await page.getByRole("button", { name: "Copy Invite link" }).click();
      await expect(page.getByText("Invite link copied.")).toBeAttached();
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(enrollmentUrl);
      await page.getByText("Preview invitation message", { exact: true }).click();

      const preview = await page.locator(".invitation-message").innerText();
      expect(preview).toContain("Your Hanko invite");
      expect(preview).toContain(enrollmentUrl);
      expect(preview).toContain("18 May 2033");
      expect(preview).toMatch(/\b0?5:33:20 GMT\+02:00/);
      expect(preview).not.toContain(label);
      const link = page.getByRole("link", { name: "Email this invite" });
      if (email) {
        const draft = new URL((await link.getAttribute("href"))!);
        expect(decodeURIComponent(draft.pathname)).toBe(email);
        expect(draft.searchParams.get("subject")).toBe("Your Hanko invite");
        expect(preview).toBe(`${draft.searchParams.get("subject")}\n\n${draft.searchParams.get("body")}`);
      } else {
        await expect(link).toHaveCount(0);
      }

      await page.getByRole("button", { name: "Copy message" }).click();
      await expect(page.getByRole("button", { name: "Message copied" })).toBeVisible();
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(preview);
      expect(writes).toEqual(["/api/admin/invitations"]);
    });
  }
});
