import { defineConfig, devices } from '@playwright/test';

const baseURL = process.env.QS_WEB_URL ?? 'http://127.0.0.1:4173';
const executablePath = process.env.PW_CHROME_PATH || undefined;

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    launchOptions: { executablePath },
  },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } } },
    {
      name: 'mobile',
      use: { ...devices['Pixel 7'], viewport: { width: 375, height: 812 } },
      grepInvert: /@desktop-only/,
    },
  ],
  webServer: process.env.QS_WEB_URL
    ? undefined
    : { command: 'npm run preview -- --host 127.0.0.1 --port 4173 --strictPort', url: baseURL, reuseExistingServer: true },
});
