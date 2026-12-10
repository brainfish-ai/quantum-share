import { expect, test } from '@playwright/test';
import { createText, openText } from './helpers';

// Run against a Worker with no Slack secrets, which is how a deploy looks before anyone adds them.
test.describe('Slack not configured', () => {
  test.skip(!process.env.NO_SLACK_E2E, 'set NO_SLACK_E2E against a server without Slack secrets');

  for (const [method, path] of [
    ['GET', '/slack'],
    ['GET', '/slack/install'],
    ['POST', '/slack/commands'],
    ['POST', '/slack/events'],
    ['POST', '/slack/post'],
    ['GET', '/slack/oauth/callback?code=x&state=y'],
  ] as const) {
    test(`${method} ${path} says Slack isn't configured, not a 500`, async ({ request }) => {
      const res = await request.fetch(path, { method, data: method === 'POST' ? {} : undefined });
      expect(res.status()).toBe(503);
      expect(await res.json()).toEqual({ error: 'slack_not_configured', message: 'Slack not configured' });
      expect(res.headers()['x-robots-tag']).toBe('noindex, nofollow');
    });
  }

  test('the rest of the site still works', async ({ page, request }) => {
    expect((await request.get('/health')).ok()).toBe(true);
    expect((await request.get('/api/config')).ok()).toBe(true);
    const link = await createText(page, 'no slack here');
    expect(await openText(page, link)).toBe('no slack here');
  });
});
