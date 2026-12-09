import { test, expect } from "@playwright/test";
import { generateHankoPalette } from "../../src/components/generateHankoPath";
import { mockApi } from "./fixtures";

test("the saved confirmation follows the color and pattern that were submitted", async ({ page }) => {
  await mockApi(page);
  await page.goto("/account/profile");
  const save = page.getByRole("button", { name: "Save your Hanko" });
  const confirmation = page.getByText("Your personal hanko is saved.", { exact: true });

  await page.getByRole("radio", { name: "Ink 1", exact: true }).click();
  await save.click();
  await expect(confirmation).toBeVisible();

  const nextInk = page.getByRole("radio", { name: "Ink 2", exact: true });
  await nextInk.click();
  await expect(nextInk).toBeChecked();
  await expect(confirmation).toBeHidden();
  const pendingSave = Promise.withResolvers<void>();
  await page.route("**/api/account/hanko", async route => {
    await pendingSave.promise;
    await route.fulfill({ json: route.request().postDataJSON() });
  });
  await save.click();
  await expect(page.getByRole("button", { name: "Saving…" })).toBeDisabled();
  await page.getByRole("button", { name: "Random pattern" }).click();
  pendingSave.resolve();
  await expect(save).toBeEnabled();
  await expect(confirmation).toBeHidden();
});

test("keyboard navigation enters the checked color, wraps, and leaves in one tab", async ({ page }) => {
  await mockApi(page);
  await page.goto("/account/profile");
  const group = page.getByRole("radiogroup", { name: "Generated Hanko colors" });
  const radio = (name: string) => group.getByRole("radio", { name, exact: true });
  const random = page.getByRole("button", { name: "Random color" });
  await random.focus();
  await page.keyboard.press("Shift+Tab");
  await expect(radio("Hanko original")).toBeFocused();

  for (const [key, name] of [
    ["ArrowLeft", "Blend 4"], ["ArrowDown", "Hanko original"],
    ["ArrowRight", "Ink 1"], ["ArrowUp", "Hanko original"],
  ]) {
    await page.keyboard.press(key);
    await expect(radio(name)).toBeFocused();
    await expect(radio(name)).toBeChecked();
    await expect(group.getByRole("radio", { checked: true })).toHaveCount(1);
  }
  await radio("Ink 2").click();
  await expect(radio("Ink 2")).toBeChecked();
  await page.keyboard.press("Tab");
  await expect(random).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(radio("Ink 2")).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(group.locator(":focus")).toHaveCount(0);
  await page.keyboard.press("Tab");
  await expect(radio("Ink 2")).toBeFocused();
});

test("random color saves the selected paint and restores the current swatch", async ({ page }) => {
  await mockApi(page);
  let style = { color: "#123456", seed: "account-palette" };
  await page.route("**/api/session", route => route.fulfill({ json: {
    authenticated: true, is_admin: false, setup_only: false, hanko_color: style.color, hanko_seed: style.seed,
  } }));
  await page.route("**/api/account/hanko", route => {
    style = route.request().postDataJSON();
    return route.fulfill({ json: style });
  });
  await page.goto("/account/profile");
  const group = page.getByRole("radiogroup", { name: "Generated Hanko colors" });
  const checked = group.getByRole("radio", { checked: true });
  const random = page.getByRole("button", { name: "Random color" });
  await expect(checked).toHaveAccessibleName("Current");
  // Pin the random palette and choice so the saved color is always outside the account palette.
  await page.evaluate(() => {
    Object.defineProperty(crypto, "getRandomValues", {
      value: (values: Uint8Array | Uint32Array) => values.fill(4),
    });
  });
  await random.click();
  await expect(random).toBeFocused();
  await expect(checked).toHaveAccessibleName("Blend 1");
  await page.keyboard.press("Shift+Tab");
  await expect(checked).toBeFocused();
  const paint = await checked.locator("span").evaluate(el => el.style.background);
  await page.getByRole("button", { name: "Save your Hanko" }).click();
  await expect(page.getByText("Your personal hanko is saved.")).toBeVisible();
  expect(style.seed).toBe("account-palette");
  expect(style.color).toBe(generateHankoPalette("04".repeat(16)).find(variant => variant.name === "Blend 1")?.color);

  await page.reload();
  await expect(checked).toHaveAccessibleName("Current");
  expect(await checked.locator("span").evaluate(el => el.style.background)).toBe(paint);
  await random.focus();
  await page.keyboard.press("Shift+Tab");
  await expect(checked).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(checked).toHaveAccessibleName("Hanko original");
  await expect(checked).toBeFocused();
});

test("undo restores the previous palette and custom gradient without changing the seal pattern", async ({ page }) => {
  await mockApi(page);
  const original = { color: "linear(#123456,#abcdef)", seed: "undo-test" };
  await page.route("**/api/session", route => route.fulfill({ json: {
    authenticated: true, is_admin: false, setup_only: false, hanko_color: original.color, hanko_seed: original.seed,
  } }));
  await page.route("**/api/account/hanko", route => route.fulfill({ json: route.request().postDataJSON() }));
  await page.goto("/account/profile");
  const random = page.getByRole("button", { name: "Random color" });
  const undo = page.getByRole("button", { name: "Undo", exact: true });
  const group = page.getByRole("radiogroup", { name: "Generated Hanko colors" });
  const checked = group.getByRole("radio", { checked: true });
  const paints = () => group.locator('[role="radio"] span').evaluateAll(spans => spans.map(span => span.getAttribute("style")));
  const preview = page.getByRole("img", { name: "Your personal Hanko preview" });
  const glyph = preview.locator(".hanko-generated-glyph");
  await expect(checked).toHaveAccessibleName("Current");
  const palette = await paints();
  const pattern = await glyph.getAttribute("d");
  await expect(undo).toBeHidden();
  await random.click();
  expect(await paints()).not.toEqual(palette);
  await expect(glyph).toHaveAttribute("d", pattern!);
  await undo.click();
  await expect(random).toBeFocused();
  await expect(undo).toBeHidden();
  expect(await paints()).toEqual(palette);
  await expect(checked).toHaveAccessibleName("Current");
  await expect(preview.locator("stop").first()).toHaveAttribute("stop-color", "#123456");
  await expect(preview.locator("stop").last()).toHaveAttribute("stop-color", "#abcdef");
  await expect(glyph).toHaveAttribute("d", pattern!);
  const save = page.waitForRequest(request => request.url().endsWith("/api/account/hanko"));
  await page.getByRole("button", { name: "Save your Hanko" }).click();
  expect((await save).postDataJSON()).toEqual(original);

  await random.click();
  const shuffledPalette = await paints();
  const shuffledChoice = await checked.getAttribute("aria-label");
  await random.click();
  await undo.click();
  expect(await paints()).toEqual(shuffledPalette);
  await expect(checked).toHaveAccessibleName(shuffledChoice!);
  await expect(undo).toBeHidden();
});

test("Replay restarts only the Accepted stamp and keeps keyboard focus", async ({ page }) => {
  await mockApi(page);
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.goto("/account/profile");
  await page.getByRole("radio", { name: "Ink 1", exact: true }).click();
  await page.getByRole("button", { name: "Random pattern" }).click();
  await page.getByRole("button", { name: "Preview states" }).click();
  const accepted = page.getByRole("img", { name: "Accepted Hanko preview", exact: true });
  const replay = page.getByRole("button", { name: "Replay Accepted stamp" });
  await page.keyboard.press("Tab");
  await expect(replay).toBeFocused();

  const gallery = page.locator(".seal-animation-gallery");
  const starts = await gallery.evaluateHandle(el => {
    const labels: string[] = [];
    el.addEventListener("animationstart", event => {
      const target = event.target as Element;
      const label = target.closest('[role="img"]')?.getAttribute("aria-label");
      if (label) labels.push(label);
    });
    return labels;
  });
  for (const key of ["Enter", "Space"]) {
    await accepted.evaluate(async el => { await Promise.all(el.getAnimations().map(anim => anim.finished)); });
    await starts.evaluate(labels => { labels.length = 0; });
    await page.keyboard.press(key);
    await expect.poll(() => starts.evaluate(labels => [...new Set(labels)]))
      .toEqual(["Accepted Hanko preview"]);
    await expect(accepted).toHaveCSS("animation-name", "hanko-impact");
    await expect(replay).toBeFocused();
  }
});

test("reduced-motion previews show the complete seal as soon as the gallery opens", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/session", route => route.fulfill({ json: {
    authenticated: true, is_admin: false, setup_only: false, hanko_seed: "gallery", hanko_color: "#ab3728",
  } }));
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/account/profile");
  const open = page.getByRole("button", { name: "Preview states" });
  const image = (label: string) => page.getByRole("img", { name: label + " Hanko preview", exact: true });
  const outline = image("Preparing").locator(".hanko-outline");

  async function checkStaticGallery() {
    for (const label of ["Ready", "Preparing", "Authenticating", "Accepted", "Not accepted"]) {
      const seal = image(label);
      await expect(seal).toBeVisible();
      const glyph = seal.locator(".hanko-generated-glyph");
      await expect(glyph).toBeVisible();
      await expect(glyph).not.toHaveCSS("stroke", "none");
      await expect(seal.locator(".hanko-splatter")).toHaveCSS("opacity", "0");
      await expect(seal.locator(".hanko-impact")).toHaveCSS("opacity", "0");
      expect(await seal.evaluate(el => el.getAnimations({ subtree: true }).length)).toBe(0);
    }
    await expect(outline).toHaveCSS("stroke-dashoffset", "0px");
  }

  await open.click();
  await checkStaticGallery();
  const replay = page.getByRole("button", { name: "Replay Accepted stamp" });
  await replay.press("Enter");
  await expect(replay).toBeFocused();
  await checkStaticGallery();
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await expect(outline).toHaveCSS("animation-name", "hanko-draw");
  await expect(image("Authenticating")).toHaveCSS("animation-iteration-count", "infinite");
  await expect(image("Accepted")).toHaveCSS("animation-name", "hanko-impact");
  await page.emulateMedia({ reducedMotion: "reduce" });
  await checkStaticGallery();
  await page.getByRole("radio", { name: "Blend 1", exact: true }).click();
  await checkStaticGallery();
  await page.getByRole("button", { name: "Random pattern" }).click();
  await expect(image("Ready")).toHaveCount(0);
  await open.click();
  await checkStaticGallery();
});
