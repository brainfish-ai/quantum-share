import { test, expect } from '@playwright/test';

test.describe('Slack integration', () => {
  test('shows Add to Slack button on How it works page', async ({ page }) => {
    await page.goto('/how-it-works');
    
    // Check that the Slack section exists
    await expect(page.getByRole('heading', { name: 'Slack' })).toBeVisible();
    
    // Check that the Add to Slack button exists in the content (not just footer)
    const main = page.locator('main');
    const slackButton = main.getByRole('link', { name: /Add.*Slack/i });
    await expect(slackButton).toBeVisible();
    await expect(slackButton).toHaveAttribute('href', '/slack');
    
    // Check that it has proper accessibility
    await expect(slackButton).toHaveAttribute('aria-label', 'Add Quantum Share to Slack');
    
    // Check that it has the Slack logo
    const logo = slackButton.locator('svg');
    await expect(logo).toBeVisible();
  });

  test('shows Add to Slack button on home page', async ({ page }) => {
    await page.goto('/');
    
    // Check that the home page has the Slack promo card
    await expect(page.getByText('Share secrets from Slack')).toBeVisible();
    await expect(page.getByText('/qshare')).toBeVisible();
    
    // Check that the button exists and links to /slack
    const main = page.locator('main');
    const slackButton = main.getByRole('link', { name: /Add.*Slack/i });
    await expect(slackButton).toBeVisible();
    await expect(slackButton).toHaveAttribute('href', '/slack');
  });

  test('shows Add to Slack button in footer', async ({ page }) => {
    await page.goto('/');
    
    // Check that the footer contains the Slack button
    const footer = page.locator('footer');
    const slackButton = footer.getByRole('link', { name: /Add.*Slack/i });
    await expect(slackButton).toBeVisible();
    await expect(slackButton).toHaveAttribute('href', '/slack');
  });

  test('Slack button has visible focus state', async ({ page }) => {
    await page.goto('/how-it-works');
    
    // Focus the button in the main content
    const main = page.locator('main');
    const slackButton = main.getByRole('link', { name: /Add.*Slack/i });
    
    // Focus the button with keyboard
    await slackButton.focus();
    
    // Check that focus is visible (the button should have outline)
    await expect(slackButton).toBeFocused();
    
    // The button should have focus-visible styles
    const hasOutline = await slackButton.evaluate((el) => {
      const styles = window.getComputedStyle(el);
      return styles.outlineWidth !== '0px' && styles.outlineWidth !== '';
    });
    expect(hasOutline).toBe(true);
  });
});
