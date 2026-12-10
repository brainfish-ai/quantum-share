import { test, expect } from '@playwright/test';

test.describe('Slack integration endpoints', () => {
  test('verify endpoint returns 400 for invalid token', async ({ request }) => {
    const response = await request.post('/slack/verify', {
      data: { token: 'invalid-token' },
    });
    
    expect(response.status()).toBe(400);
  });

  test('post endpoint returns 400 for invalid token', async ({ request }) => {
    const response = await request.post('/slack/post', {
      data: { 
        token: 'invalid-token',
        link: 'https://share.brainfish.ai/s/test'
      },
    });
    
    expect(response.status()).toBe(400);
  });

  test('verify and post endpoints are accessible at /slack/* not /api/slack/*', async ({ request }) => {
    // These should work (even if they return errors due to invalid tokens)
    const verifyResponse = await request.post('/slack/verify', {
      data: { token: 'test' },
    });
    expect([400, 403]).toContain(verifyResponse.status());

    const postResponse = await request.post('/slack/post', {
      data: { token: 'test', link: 'https://test' },
    });
    expect([400, 403]).toContain(postResponse.status());

    // These should 404
    const wrongVerify = await request.post('/api/slack/verify', {
      data: { token: 'test' },
      failOnStatusCode: false,
    });
    expect(wrongVerify.status()).toBe(404);

    const wrongPost = await request.post('/api/slack/post', {
      data: { token: 'test', link: 'https://test' },
      failOnStatusCode: false,
    });
    expect(wrongPost.status()).toBe(404);
  });

  test('web app calls correct Slack endpoints', async ({ page }) => {
    // Monitor network requests
    const requests: string[] = [];
    page.on('request', (request) => {
      const url = request.url();
      if (url.includes('/slack/')) {
        requests.push(url);
      }
    });

    // Navigate to upload page with a fake slack_context parameter
    await page.goto('/upload?slack_context=fake-token');
    
    // The page should attempt to verify the token
    await page.waitForTimeout(1000);
    
    // Check that requests went to /slack/verify, not /api/slack/verify
    const verifyRequests = requests.filter(url => url.includes('/slack/verify'));
    expect(verifyRequests.length).toBeGreaterThan(0);
    expect(verifyRequests.some(url => url.includes('/api/slack'))).toBe(false);
  });
});
