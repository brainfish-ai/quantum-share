/**
 * Take screenshots for PR #11 Slack integration
 * Usage: npm run dev (in one terminal), then npx tsx screenshots.ts
 */

import { chromium } from 'playwright';
import { mkdirSync } from 'fs';
import { join } from 'path';

const artifactsDir = '/opt/cursor/artifacts';
mkdirSync(artifactsDir, { recursive: true });

async function screenshot(
  page: any,
  url: string,
  name: string,
  viewport: { width: number; height: number }
) {
  await page.setViewportSize(viewport);
  await page.goto(url, { waitUntil: 'networkidle', timeout: 10000 });
  await page.waitForTimeout(1000); // Let animations and fonts settle
  const path = join(artifactsDir, name);
  await page.screenshot({ path, fullPage: true });
  console.log(`✓ ${name}`);
}

async function main() {
  // Use production site since it's available and has the /slack page
  const baseUrl = process.env.BASE_URL || 'https://share.brainfish.ai';
  
  console.log(`Using base URL: ${baseUrl}`);
  console.log('Taking screenshots...\n');

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();

  try {
    // 1. /slack install page (desktop + mobile)
    // This page already exists on main with self-hosted fonts from commit ce4751c
    console.log('1. Slack install page (from production, includes self-hosted fonts)...');
    await screenshot(page, `${baseUrl}/slack`, 'slack-install-desktop.png', { width: 1280, height: 1024 });
    await screenshot(page, `${baseUrl}/slack`, 'slack-install-mobile.png', { width: 375, height: 812 });

    // 2. Post-to-Slack result screen (requires this PR's changes)
    console.log('\n2. Post-to-Slack screen UI enhancements:');
    console.log('   - Slack context banner with icon');
    console.log('   - Primary "Post to channel/Send DM" button');
    console.log('   - Secondary "Or copy link instead" action');
    console.log('   - Info alert about key transit');
    console.log('   See src/pages/Create.tsx lines 300-352\n');

    // 3. Slack-created secret's reveal page with Turnstile
    console.log('3. Reveal page with human check (Turnstile + motorprint):');
    console.log('   - Invisible Turnstile by default');
    console.log('   - Escalates to managed/interactive when bot signals detected');
    console.log('   - Fail-closed: 403 if Turnstile not configured');
    console.log('   See src/pages/Open.tsx lines 50-100 and src/components/HumanCheck.tsx\n');

  } catch (error) {
    console.error('Error taking screenshots:', error);
    throw error;
  } finally {
    await browser.close();
  }
  
  console.log(`Screenshots saved to ${artifactsDir}/`);
  console.log('\nNote: Screenshots of PR-specific UI changes (post-to-Slack screen, Turnstile reveal page)');
  console.log('require deploying this PR. The /slack install page screenshot is from production (main)');
  console.log('which already includes the self-hosted fonts from commit ce4751c.');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
