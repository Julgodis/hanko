import { test, expect } from "@playwright/test";
import { createHash } from "node:crypto";

test("OIDC sign-in and invitation recovery work against the initialized backend", async ({ page, context }) => {
  test.setTimeout(90_000);
  const authenticator = await context.newCDPSession(page);
  await authenticator.send("WebAuthn.enable");
  await authenticator.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
  } });
  await page.goto("/");
  await page.locator('input[type="password"]').fill("browser-test-bootstrap");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "OIDC information" })).toBeVisible();
  await page.getByPlaceholder("Used as preferred_username").fill("browser-admin");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Create your Hanko" })).toBeVisible();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Register passkey", exact: true }).click();
  await expect(page).toHaveURL(/\/account\/profile$/);

  for (const byName of [false, true]) {
    await test.step(byName ? "sign in by account name" : "sign in with a discoverable passkey", async () => {
      await context.clearCookies();
      await page.goto("/account/profile");
      if (byName) {
        await page.getByRole("button", { name: "Passkey not listed? Use account name" }).click();
        await page.getByLabel("Account name or email").fill("browser-admin");
      }
      await page.getByRole("button", { name: "Sign in with passkey", exact: true }).click();
      await expect(page.getByRole("heading", { name: "Your profile", exact: true })).toBeVisible();
      expect(await (await context.request.get("/api/session")).json()).toMatchObject({
        authenticated: true, is_admin: true, username: "browser-admin", setup_only: false,
      });
    });
  }

  const csrf = (await context.cookies()).find(cookie => cookie.name === "hanko_csrf")!.value;
  const callback = "http://127.0.0.1:5179/tests/browser/client.html";
  const clientResponse = await context.request.post("/api/admin/clients", {
    headers: { Origin: "http://localhost:5179", "X-CSRF-Token": csrf },
    data: {
      name: "Browser test client", client_type: "public", token_endpoint_auth_method: "none", pkce_policy: "required",
      redirect_uris: [callback], post_logout_redirect_uris: [], scopes: ["openid", "profile"], allowed_groups: [], claims: [],
    },
  });
  expect(clientResponse.ok()).toBeTruthy();
  const client = await clientResponse.json();
  const verifier = "test-verifier-with-enough-entropy-for-pkce-validation";
  const query = new URLSearchParams({
    response_type: "code", client_id: client.client_id, redirect_uri: callback, scope: "openid profile",
    state: "first-tab", code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256", prompt: "consent",
  });
  await page.goto(`/authorize?${query}`);
  await expect(page.getByRole("button", { name: "Allow", exact: true })).toBeVisible();
  const second = await context.newPage();
  query.set("state", "second-tab");
  await second.goto(`/authorize?${query}`);
  await expect(second.getByRole("button", { name: "Allow", exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  await expect(page).toHaveURL(/127\.0\.0\.1:5179\/tests\/browser\/client.html\?.*code=/);
  expect(new URL(page.url()).searchParams.get("state")).toBe("first-tab");
  const code = new URL(page.url()).searchParams.get("code")!;
  await second.getByRole("button", { name: "Allow", exact: true }).click();
  await expect(second).toHaveURL(/127\.0\.0\.1:5179\/tests\/browser\/client.html\?.*code=/);
  expect(new URL(second.url()).searchParams.get("state")).toBe("second-tab");

  // Real fetches from the application's distinct origin exercise browser CORS,
  // including the Authorization-header preflight for userinfo.
  const result = await page.evaluate(async ({ code, verifier, clientId, callback }) => {
    // Bypass Vite so its development CORS headers cannot mask a server bug.
    const origin = "http://localhost:38127";
    const endpoint = (url: string) => `${origin}${new URL(url).pathname}`;
    const discovery = await (await fetch(`${origin}/.well-known/openid-configuration`)).json();
    const keys = await (await fetch(endpoint(discovery.jwks_uri))).json();
    const tokenResponse = await fetch(endpoint(discovery.token_endpoint), {
      method: "POST", body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, code, code_verifier: verifier, redirect_uri: callback }),
    });
    const tokens = await tokenResponse.json();
    const infoResponse = await fetch(endpoint(discovery.userinfo_endpoint), { headers: { Authorization: `Bearer ${tokens.access_token}` } });
    return { tokenStatus: tokenResponse.status, infoStatus: infoResponse.status, info: await infoResponse.json(), keyCount: keys.keys.length };
  }, { code, verifier, clientId: client.client_id, callback });
  expect(result.tokenStatus).toBe(200);
  expect(result.infoStatus).toBe(200);
  expect(result.info.sub).toBeTruthy();
  expect(result.keyCount).toBeGreaterThan(0);

  async function createInvite(label: string) {
    const response = await context.request.post("/api/admin/invitations", {
      headers: { Origin: "http://localhost:5179", "X-CSRF-Token": csrf },
      data: { label, max_uses: 1, expires_in: 1, expires_unit: "days", groups: [] },
    });
    expect(response.ok()).toBeTruthy();
    return await response.json() as { enrollment_url: string };
  }
  const completedInvite = await createInvite("one-use recovery invite");
  const otherInvite = await createInvite("second valid invite");

  // This is the one initialized test server. Exercise the dashboard while the
  // bootstrap administrator is still signed in, before switching accounts.
  await test.step("manage the same membership from the account and group editors", async () => {
    await page.goto("/admin/clients/groups");
    await page.getByRole("button", { name: "Add a group" }).click();
    await page.getByLabel("Group name").fill("reviewers");
    await page.getByLabel("Display name").fill("Review team");
    await page.getByRole("button", { name: "Create group" }).click();
    await expect(page.getByRole("row").filter({ hasText: "reviewers" })).toBeVisible();
    await page.getByRole("link", { name: "Users", exact: true }).click();
    await page.getByRole("button", { name: "Edit user" }).click();
    await page.getByRole("button", { name: "Manage groups" }).click();
    await page.getByRole("dialog").getByRole("checkbox", { name: "Review team reviewers" }).check();
    await page.getByRole("button", { name: "Save groups" }).click();
    await expect(page.getByText("Group memberships saved.")).toBeVisible();
    await page.reload();
    await expect(page.locator(".membership-names").getByText("reviewers", { exact: true })).toBeVisible();
    await page.getByRole("link", { name: "Groups", exact: true }).click();
    await page.getByRole("row").filter({ hasText: "reviewers" }).getByRole("button", { name: "Edit" }).click();
    const member = page.getByRole("checkbox", { name: /in Review team/ });
    await expect(member).toBeChecked();
    await member.uncheck();
    await page.getByRole("button", { name: "Save members" }).click();
    await expect(page.getByText("Members saved.")).toBeVisible();
    const accounts = await (await context.request.get("/api/admin/users")).json();
    expect(accounts).toMatchObject([{ groups: [] }]);
  });

  await test.step("create, revoke, and remove a group invite without affecting other links", async () => {
    await page.getByRole("link", { name: "Users", exact: true }).click();
    await page.getByRole("button", { name: "Create an invite" }).click();
    await page.getByLabel("Admin-only user label").fill("Review invitations");
    await page.getByRole("checkbox", { name: "Review team reviewers" }).check();
    await page.getByRole("button", { name: "Create invite link" }).click();
    await expect(page.getByRole("heading", { name: "Invite link ready" })).toBeVisible();
    await page.getByRole("button", { name: "Back to users" }).click();
    const invite = page.getByRole("row").filter({ hasText: "Review invitations" });
    await expect(invite).toContainText("reviewers");
    await invite.getByRole("button", { name: "Revoke" }).click();
    await page.getByRole("button", { name: "Revoke link" }).click();
    await expect(invite).toContainText("Revoked");
    await page.reload();
    await expect(invite).toContainText("Revoked");
    await invite.getByRole("button", { name: "Remove invite" }).click();
    await page.getByRole("button", { name: "Remove link" }).click();
    await expect(invite).toHaveCount(0);
    const links = await (await context.request.get("/api/admin/invitations")).json();
    expect(links).toHaveLength(2);
  });

  await test.step("confirm passkey changes with the current authenticator", async () => {
    await page.goto("/account/passkeys");
    const remove = page.getByRole("button", { name: "Remove", exact: true });
    await expect(remove).toBeDisabled();
    await page.getByRole("button", { name: "Add passkey", exact: true }).click();
    await expect(remove).toHaveCount(2);
    await remove.first().click();
    await page.getByPlaceholder("Type REMOVE").fill("REMOVE");
    await page.getByRole("button", { name: "Remove passkey", exact: true }).click();
    await expect(page.getByText("Passkey removed.", { exact: true })).toBeVisible();
    await expect(remove).toBeDisabled();
    expect(await (await context.request.get("/api/passkeys")).json()).toHaveLength(1);
  });

  let failSetupStatus = false;
  let registrationVerifications = 0;
  await page.route("**/api/setup-status", async route => {
    if (failSetupStatus) {
      failSetupStatus = false;
      await route.fulfill({ status: 503, json: { error: "temporarily unavailable" } });
      return;
    }
    await route.continue();
  });
  await page.route("**/api/passkeys/register/verify", async route => {
    registrationVerifications++;
    failSetupStatus = true;
    await route.continue();
  });

  await page.goto(completedInvite.enrollment_url);
  await expect(page.getByRole("heading", { name: "Set up your account" })).toBeVisible();
  await expect(page.getByPlaceholder("Used as preferred_username")).toBeEmpty();
  await expect(page).toHaveURL(completedInvite.enrollment_url);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Create your Hanko" })).toBeVisible();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Register passkey", exact: true }).click();

  await expect(page.getByRole("heading", { name: "Your account is ready" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("Your passkey is registered");
  await expect(page).not.toHaveURL(/enroll=/);
  expect(registrationVerifications).toBe(1);
  const identity = await (await context.request.get("/api/session")).json();
  expect(identity.authenticated).toBe(true);
  expect(identity.setup_only).toBe(false);
  const passkeys = await (await context.request.get("/api/passkeys")).json();
  expect(passkeys).toHaveLength(1);

  await page.getByRole("button", { name: "Continue to account", exact: true }).click();
  await expect(page).toHaveURL(/\/account/);
  await expect(page.getByRole("heading", { name: "Your profile" })).toBeVisible();
  expect(registrationVerifications).toBe(1);

  await page.reload();
  await expect(page.getByRole("heading", { name: "Your profile" })).toBeVisible();

  await page.goto(otherInvite.enrollment_url);
  await expect(page.getByRole("heading", { name: "Set up your account" })).toBeVisible();
});
