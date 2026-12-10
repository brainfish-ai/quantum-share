import { test, expect } from '@playwright/test';
import { createRequest, otherBrowser } from './helpers';

test.describe('Slack request flow', () => {
  test('request flow: receive, compose, open', async ({ page, browser }, info) => {
    // Create a request (as the sender)
    const link = await createRequest(page);
    expect(link).toMatch(/\/r\/[A-Za-z0-9_-]+#[a-z2-7]{32}$/);
    await expect(page.getByTestId('request-row')).toHaveCount(1);
    await expect(page.getByTestId('request-row')).toContainText('Waiting for reply');

    // Recipient receives and composes reply
    const recipient = await otherBrowser(browser, info);
    await recipient.page.goto(link);
    await expect(recipient.page.getByRole('heading', { name: 'Someone asked you for a secret' })).toBeVisible();
    
    // Compose and send reply
    const secretText = 'Test secret from Slack request flow';
    await recipient.page.getByLabel('Secret', { exact: true }).fill(secretText);
    await recipient.page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(recipient.page.getByRole('heading', { name: 'Sent' })).toBeVisible();
    await recipient.context.close();

    // Sender opens the reply
    await page.goto('/request');
    await expect(page.getByTestId('request-row')).toContainText('Reply ready');
    await page.getByRole('link', { name: 'Read reply' }).click();
    await expect(page.getByRole('heading', { name: 'Someone replied to your request' })).toBeVisible();
    
    await page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(page.getByTestId('secret-text')).toHaveText(secretText);
    
    await page.goto('/request');
    await expect(page.getByTestId('request-row')).toContainText('Read');
  });

  test('expired link page shows when token is invalid', async ({ page }) => {
    // Visit with an invalid token
    await page.goto('/request/receive?token=invalid_token_12345');
    
    // Should redirect to expired page
    await expect(page).toHaveURL(/\/expired\?reason=/);
    await expect(page.getByText(/Invalid link|Link expired|Link already used/i)).toBeVisible();
  });

  test('expired link page shows when token is used', async ({ page }) => {
    // Visit expired page directly with reason=used
    await page.goto('/expired?reason=used');
    
    await expect(page.getByRole('heading', { name: /Link already used/i })).toBeVisible();
    await expect(page.getByText(/already been used/i)).toBeVisible();
  });

  test('expired link page shows when token expired', async ({ page }) => {
    // Visit expired page directly with reason=expired
    await page.goto('/expired?reason=expired');
    
    await expect(page.getByRole('heading', { name: /Link expired/i })).toBeVisible();
    await expect(page.getByText(/link has expired/i)).toBeVisible();
  });
});
