import { expect, test, type Page } from '@playwright/test';
import { createText, openText } from './helpers';

/** Serve /api/config as the real server does, with `email` forced on or off. */
async function emailConfig(page: Page, email: boolean) {
  await page.route('**/api/config', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), email } });
  });
}

const scene = (page: Page) => page.getByTestId('scene');

/** Animations running on the scene, with when each one ends. */
const sceneAnimations = (page: Page) =>
  scene(page).evaluate((svg) =>
    svg.getAnimations({ subtree: true }).map((a) => ({
      name: (a as CSSAnimation).animationName,
      end: Number(a.effect?.getComputedTiming().endTime ?? 0),
    })),
  );

/** Computed opacity of a part of the scene, such as the lid or the link. */
const opacity = (page: Page, part: string) =>
  scene(page).evaluate((svg, sel) => getComputedStyle(svg.querySelector(sel)!).opacity, `.iso-${part}`);

test.describe('email option', () => {
  test('is offered when the server has email turned on', async ({ page }) => {
    await emailConfig(page, true);
    await createText(page, 'email on');
    const button = page.getByRole('button', { name: 'Email the link' });
    await expect(button).toBeVisible();
    await expect(button).toHaveAttribute('aria-expanded', 'false');
    await button.click();
    const form = page.locator('#email-link');
    await expect(form.getByLabel("Recipient's email")).toBeVisible();
    await expect(form.getByLabel('Put the key in the email too')).not.toBeChecked();
    await expect(form.getByText('We email the link without its key')).toBeVisible();
  });

  test('is hidden when the server has email turned off', async ({ page }) => {
    await emailConfig(page, false);
    await createText(page, 'email off');
    await expect(page.getByRole('button', { name: 'Send link and key separately' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Email the link' })).toHaveCount(0);
  });
});

test.describe('scene', () => {
  test('follows the secret from sealing to burning, hidden from screen readers', async ({ page }) => {
    await page.goto('/');
    await expect(scene(page)).toHaveAttribute('data-state', 'idle');
    await expect(scene(page)).toHaveAttribute('aria-hidden', 'true');

    const link = await createText(page, 'watch it burn');
    await expect(scene(page)).toHaveAttribute('data-state', 'sent');
    const sent = await sceneAnimations(page);
    expect(sent.map((a) => a.name)).toEqual(expect.arrayContaining(['iso-drop', 'iso-lid-close', 'iso-emit']));
    for (const a of sent) expect(a.end, a.name).toBeLessThanOrEqual(1500);

    await page.goto(link);
    await expect(scene(page)).toHaveAttribute('data-state', 'locked');
    await openText(page, link);
    await expect(scene(page)).toHaveAttribute('data-state', 'burning');
    for (const a of await sceneAnimations(page)) expect(a.end, a.name).toBeLessThanOrEqual(1500);

    await page.goto(link);
    await expect(scene(page)).toHaveAttribute('data-state', 'burned');
  });

  test('a secret that opens more than once is revealed without burning', async ({ page }) => {
    const link = await createText(page, 'still here', { keep: true });
    await openText(page, link);
    await expect(scene(page)).toHaveAttribute('data-state', 'revealed');
  });
});

test.describe('reduced motion', () => {
  test.use({ reducedMotion: 'reduce' });

  test('nothing animates, each step shows its final frame, and the flow still works', async ({ page }) => {
    await page.goto('/');
    await expect(scene(page)).toHaveAttribute('data-state', 'idle');
    expect(await sceneAnimations(page)).toEqual([]);
    expect(await opacity(page, 'tile')).toBe('1');

    const link = await createText(page, 'no motion please');
    await expect(scene(page)).toHaveAttribute('data-state', 'sent');
    expect(await sceneAnimations(page)).toEqual([]);
    expect(await scene(page).evaluate((svg) => getComputedStyle(svg.querySelector('.iso-lid')!).animationName)).toBe('none');
    expect(await opacity(page, 'tile')).toBe('0');
    expect(await opacity(page, 'link')).toBe('1');

    expect(await openText(page, link)).toBe('no motion please');
    await expect(scene(page)).toHaveAttribute('data-state', 'burning');
    expect(await sceneAnimations(page)).toEqual([]);
    expect(await opacity(page, 'tile')).toBe('1');
    expect(await opacity(page, 'ghost')).toBe('1');
    expect(await opacity(page, 'lid')).toBe('0');
  });
});
