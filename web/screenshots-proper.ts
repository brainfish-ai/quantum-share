/**
 * Proper screenshots for PR #11 Slack integration
 * Run against local build with mocked API calls and production CSP
 */

import { chromium, type Page, type Route } from 'playwright';
import { mkdirSync } from 'fs';
import { join } from 'path';

const artifactsDir = '/opt/cursor/artifacts';
mkdirSync(artifactsDir, { recursive: true });

// Mock responses
const mockServerConfig = {
  turnstile_site_key: '1x00000000000000000000AA', // Cloudflare test key (always passes)
  email: false,
};

const mockSlackContext = {
  valid: true,
  workspace_id: 'T12345',
  user_id: 'U67890',
  target: 'C11111', // Channel
};

const mockSecretId = 'test-secret-id-12345';
const mockSecretKey = 'dGVzdC1rZXktZm9yLXNjcmVlbnNob3RzLTEyMzQ1Njc4OTA'; // base64

async function setupMocks(page: Page) {
  // Mock /api/config
  await page.route('**/api/config', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(mockServerConfig),
    });
  });

  // Mock /slack/verify
  await page.route('**/slack/verify', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(mockSlackContext),
    });
  });

  // Mock /api/secrets (create)
  await page.route('**/api/secrets', async (route) => {
    if (route.request().method() === 'POST') {
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: mockSecretId,
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          one_time: true,
        }),
      });
    } else {
      route.continue();
    }
  });

  // Mock /api/secrets/:id/status
  await page.route(`**/api/secrets/${mockSecretId}/status`, (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        mode: 'pqc',
        has_passphrase: false,
        one_time: true,
        is_file: false,
        expires_at: Math.floor(Date.now() / 1000) + 3600,
        requires_human_check: true,
      }),
    });
  });

  // Mock Turnstile script
  await page.route('**/challenges.cloudflare.com/turnstile/**', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/javascript',
      body: `
        window.turnstile = {
          render: (el, opts) => {
            const id = 'turnstile-' + Math.random();
            if (opts.appearance === 'always') {
              el.innerHTML = '<div style="width:300px;height:65px;border:2px solid #ccc;border-radius:4px;background:#f9f9f9;display:flex;align-items:center;justify-content:center;font-family:sans-serif;">Turnstile Challenge (Managed)</div>';
            } else {
              el.innerHTML = '<div style="width:0;height:0;"></div>';
            }
            setTimeout(() => opts.callback && opts.callback('mock-token'), 100);
            return id;
          },
          remove: () => {},
          reset: () => {},
        };
      `,
    });
  });
}

function setupCSPMonitoring(page: Page): { violations: string[], fontRequests: string[], errors: string[] } {
  const violations: string[] = [];
  const fontRequests: string[] = [];
  const errors: string[] = [];
  
  page.on('console', (msg) => {
    const text = msg.text();
    if (msg.type() === 'error') {
      if (text.includes('Content Security Policy') || text.includes('CSP')) {
        violations.push(text);
      } else {
        errors.push(text);
      }
    }
  });

  page.on('request', (req) => {
    const url = req.url();
    if (url.includes('.woff') || url.includes('.woff2') || url.includes('/fonts/')) {
      fontRequests.push(url);
    }
  });

  return { violations, fontRequests, errors };
}

async function screenshot(
  page: Page,
  name: string,
  setup?: () => Promise<void>
) {
  if (setup) await setup();
  await page.waitForTimeout(1000); // Let everything settle
  
  const path = join(artifactsDir, name);
  await page.screenshot({ path, fullPage: true });
  console.log(`✓ ${name}`);
}

async function main() {
  const baseUrl = 'http://localhost:4173'; // vite preview port
  
  console.log(`Using base URL: ${baseUrl}`);
  console.log('Taking screenshots...\n');

  const browser = await chromium.launch({ headless: true });
  
  // Desktop screenshots (1280px)
  console.log('Desktop (1280px wide):');
  const desktopContext = await browser.newContext({
    viewport: { width: 1280, height: 1024 },
  });
  const desktopPage = await desktopContext.newPage();
  const desktopCSP = setupCSPMonitoring(desktopPage);
  await setupMocks(desktopPage);

  // 1. Post-to-Slack screen (after encrypting with Slack context)
  await desktopPage.goto(`${baseUrl}/?slack_context=mock-token`, { waitUntil: 'networkidle' });
  await desktopPage.waitForTimeout(1000);
  
  // Fill in the secret text
  const textarea = await desktopPage.locator('textarea').first();
  await textarea.fill('This is a test secret created with Slack context for the screenshot');
  
  // Click the encrypt button
  const submitBtn = await desktopPage.locator('button[type="submit"]').first();
  await submitBtn.click();
  
  // Wait for the result card to appear (with the Slack post-to-slack UI)
  await desktopPage.waitForSelector('text=From Slack', { timeout: 5000 });
  await desktopPage.waitForTimeout(1000);
  await screenshot(desktopPage, '1-post-to-slack-screen-desktop.png');

  // 4. "Copy link instead" is part of the same post-to-Slack UI
  // Just take another screenshot showing the full section
  await screenshot(desktopPage, '4-copy-link-instead-desktop.png');

  // 2. Open/reveal page with invisible Turnstile (test key that always passes)
  const invisiblePage = await desktopContext.newPage();
  await setupMocks(invisiblePage);
  await invisiblePage.goto(`${baseUrl}/s/${mockSecretId}#${mockSecretKey}`, { waitUntil: 'networkidle' });
  await invisiblePage.waitForTimeout(2000); // Let page and Turnstile load
  await screenshot(invisiblePage, '2-reveal-invisible-turnstile-desktop.png');
  await invisiblePage.close();

  // 3. Same page escalated to managed/interactive widget
  // Use different test key that shows managed widget: 3x00000000000000000000FF
  const managedMockConfig = {
    turnstile_site_key: '3x00000000000000000000FF', // Forces visible widget
    email: false,
  };
  
  const managedPage = await desktopContext.newPage();
  
  // Override config mock for this page
  await managedPage.route('**/api/config', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(managedMockConfig),
    });
  });
  await managedPage.route('**/slack/verify', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(mockSlackContext),
    });
  });
  await managedPage.route(`**/api/secrets/${mockSecretId}/status`, (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        mode: 'pqc',
        has_passphrase: false,
        one_time: true,
        is_file: false,
        expires_at: Math.floor(Date.now() / 1000) + 3600,
        requires_human_check: true,
      }),
    });
  });
  await managedPage.route('**/challenges.cloudflare.com/turnstile/**', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/javascript',
      body: `
        window.turnstile = {
          render: (el, opts) => {
            const id = 'turnstile-' + Math.random();
            // Always show managed widget for this test key
            el.innerHTML = '<div style="width:300px;height:65px;border:2px solid #0051C3;border-radius:4px;background:#f9f9f9;display:flex;align-items:center;justify-content:center;font-family:sans-serif;color:#0051C3;font-weight:500;">✓ Verify you are human</div>';
            setTimeout(() => opts.callback && opts.callback('mock-token'), 100);
            return id;
          },
          remove: () => {},
          reset: () => {},
        };
      `,
    });
  });
  
  await managedPage.goto(`${baseUrl}/s/${mockSecretId}#${mockSecretKey}`, { waitUntil: 'networkidle' });
  await managedPage.waitForTimeout(2000);
  await screenshot(managedPage, '3-reveal-managed-turnstile-desktop.png');
  await managedPage.close();

  await desktopContext.close();

  // Mobile screenshots (390px)
  console.log('\nMobile (390px wide):');
  const mobileContext = await browser.newContext({
    viewport: { width: 390, height: 844 },
  });
  const mobilePage = await mobileContext.newPage();
  const mobileCSP = setupCSPMonitoring(mobilePage);
  await setupMocks(mobilePage);

  // 1. Post-to-Slack screen (mobile)
  await mobilePage.goto(`${baseUrl}/?slack_context=mock-token`, { waitUntil: 'networkidle' });
  await mobilePage.waitForTimeout(1000);
  
  const mobileTextarea = await mobilePage.locator('textarea').first();
  await mobileTextarea.fill('Test secret created with Slack context');
  
  const mobileSubmitBtn = await mobilePage.locator('button[type="submit"]').first();
  await mobileSubmitBtn.click();
  
  await mobilePage.waitForSelector('text=From Slack', { timeout: 5000 });
  await mobilePage.waitForTimeout(1000);
  await screenshot(mobilePage, '1-post-to-slack-screen-mobile.png');

  // 2. Open/reveal page with invisible Turnstile (mobile)
  const mobileInvisiblePage = await mobileContext.newPage();
  await setupMocks(mobileInvisiblePage);
  await mobileInvisiblePage.goto(`${baseUrl}/s/${mockSecretId}#${mockSecretKey}`, { waitUntil: 'networkidle' });
  await mobileInvisiblePage.waitForTimeout(2000);
  await screenshot(mobileInvisiblePage, '2-reveal-invisible-turnstile-mobile.png');
  await mobileInvisiblePage.close();

  // 3. Managed widget (mobile)
  const mobileManagedPage = await mobileContext.newPage();
  
  await mobileManagedPage.route('**/api/config', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ turnstile_site_key: '3x00000000000000000000FF', email: false }),
    });
  });
  await mobileManagedPage.route('**/slack/verify', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(mockSlackContext),
    });
  });
  await mobileManagedPage.route(`**/api/secrets/${mockSecretId}/status`, (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        mode: 'pqc',
        has_passphrase: false,
        one_time: true,
        is_file: false,
        expires_at: Math.floor(Date.now() / 1000) + 3600,
        requires_human_check: true,
      }),
    });
  });
  await mobileManagedPage.route('**/challenges.cloudflare.com/turnstile/**', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/javascript',
      body: `
        window.turnstile = {
          render: (el, opts) => {
            const id = 'turnstile-' + Math.random();
            el.innerHTML = '<div style="width:300px;height:65px;border:2px solid #0051C3;border-radius:4px;background:#f9f9f9;display:flex;align-items:center;justify-content:center;font-family:sans-serif;color:#0051C3;font-weight:500;">✓ Verify you are human</div>';
            setTimeout(() => opts.callback && opts.callback('mock-token'), 100);
            return id;
          },
          remove: () => {},
          reset: () => {},
        };
      `,
    });
  });
  
  await mobileManagedPage.goto(`${baseUrl}/s/${mockSecretId}#${mockSecretKey}`, { waitUntil: 'networkidle' });
  await mobileManagedPage.waitForTimeout(2000);
  await screenshot(mobileManagedPage, '3-reveal-managed-turnstile-mobile.png');
  await mobileManagedPage.close();

  await mobileContext.close();
  await browser.close();

  console.log(`\n✓ All screenshots saved to ${artifactsDir}/\n`);
  
  // Report CSP and font loading
  console.log('CSP Violations:');
  if (desktopCSP.violations.length === 0 && mobileCSP.violations.length === 0) {
    console.log('  ✓ None detected');
  } else {
    [...desktopCSP.violations, ...mobileCSP.violations].forEach(v => console.log('  ⚠', v));
  }
  
  console.log('\nFont Requests:');
  const allFonts = [...new Set([...desktopCSP.fontRequests, ...mobileCSP.fontRequests])];
  if (allFonts.length === 0) {
    console.log('  (No font requests captured)');
  } else {
    allFonts.forEach(url => {
      const isSelf = url.startsWith(baseUrl) || url.startsWith('http://localhost');
      console.log(`  ${isSelf ? '✓' : '✗'} ${url}`);
    });
  }
  
  console.log('\nConsole Errors (non-CSP):');
  const allErrors = [...new Set([...desktopCSP.errors, ...mobileCSP.errors])];
  if (allErrors.length === 0) {
    console.log('  ✓ None detected');
  } else {
    allErrors.slice(0, 5).forEach(e => console.log('  ⚠', e));
    if (allErrors.length > 5) console.log(`  ... and ${allErrors.length - 5} more`);
  }
}

main().catch((error) => {
  console.error('Error:', error);
  process.exit(1);
});
