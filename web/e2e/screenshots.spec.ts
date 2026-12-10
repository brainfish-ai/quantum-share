import { test, expect } from '@playwright/test';

test.describe('Screenshots for Slack integration', () => {
  test('capture home page with Slack button', async ({ page }) => {
    await page.goto('/');
    
    // Wait for page to be fully loaded
    await expect(page.getByRole('heading', { name: /quantum share/i })).toBeVisible();
    
    // Scroll to show the Slack promo card
    await page.evaluate(() => window.scrollTo(0, 400));
    await page.waitForTimeout(500);
    
    // Take screenshot
    await page.screenshot({
      path: '/opt/cursor/artifacts/home-page-with-slack-button.png',
      fullPage: false,
    });
  });

  test('capture Slack install page', async ({ page }) => {
    await page.goto('/slack');
    
    // Wait for page to be fully loaded
    await expect(page.getByRole('heading', { name: /quantum share/i })).toBeVisible();
    await expect(page.getByRole('link', { name: /Add to Slack/i })).toBeVisible();
    
    // Wait a moment for fonts/styles to settle
    await page.waitForTimeout(500);
    
    // Take screenshot
    await page.screenshot({
      path: '/opt/cursor/artifacts/slack-install-page.png',
      fullPage: true,
    });
  });
});
