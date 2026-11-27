import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: './tests',
  timeout: 120000,
  expect: { timeout: 15000 },
  retries: 0,
  workers: 1,
  forbidOnly: true,
  use: { baseURL: process.env.DTFS_TEST_BASE_URL, headless: true, trace: 'off', screenshot: 'off', video: 'off', acceptDownloads: true },
  reporter: [['list'], ['junit', { outputFile: 'test-results/e2e.xml' }]],
});
